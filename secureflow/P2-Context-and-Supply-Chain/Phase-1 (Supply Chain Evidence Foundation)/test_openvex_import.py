import hashlib
import json
import os
from contextlib import closing, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import psycopg2
import pytest
from fastapi.testclient import TestClient
from psycopg2 import sql
from psycopg2.extras import RealDictCursor

from p2.phase01.evidence import VexReview, openvex
from p2.phase01.openvex_import import parse_openvex

PHASE = Path(__file__).parent
LOCAL = PHASE.parent / "Phase-0 (Ground Truth and Safety Net)" / "local"
PURL = "pkg:npm/p2-import@1.0.0"


def artifact():
    return openvex(
        "urn:example:p2-fixture",
        "Fixture review",
        datetime(2026, 12, 3, tzinfo=UTC),
        1,
        VexReview(
            product=PURL,
            vulnerability="CVE-2099-5555",
            status="fixed",
            rationale="Fixture",
        ),
    )


def test_openvex_requires_exact_products_and_rejects_duplicate_decisions():
    parsed = parse_openvex(json.dumps(artifact()).encode(), {PURL})
    assert parsed.reviews[0].product == PURL
    with pytest.raises(ValueError, match="missing from the SBOM"):
        parse_openvex(parsed.source, {"pkg:npm/p2-import@2.0.0"})
    duplicate = artifact()
    duplicate["statements"] *= 2
    with pytest.raises(ValueError, match="repeats"):
        parse_openvex(json.dumps(duplicate).encode(), {PURL})


@pytest.fixture
def openvex_database(local_supabase_accounts, monkeypatch):
    from p2.phase01 import store
    from services import db_service

    dsn = os.environ["DATABASE_URL"]
    name = "p2_vex_scratch_" + uuid4().hex

    @contextmanager
    def scratch():
        with (
            closing(
                psycopg2.connect(dsn, dbname=name, cursor_factory=RealDictCursor)
            ) as conn,
            conn,
        ):
            yield conn

    with closing(psycopg2.connect(dsn)) as admin:
        admin.autocommit = True
        with admin.cursor() as cur:
            cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        try:
            with scratch() as conn, conn.cursor() as cur:
                for filename in (
                    LOCAL / "postgres_auth_stub.sql",
                    LOCAL / "provisional_core.sql",
                    PHASE / "migrations" / "001_supply_chain.sql",
                    PHASE / "migrations" / "002_openvex_import.sql",
                ):
                    cur.execute(filename.read_text(encoding="utf-8"))
                for owner, _ in local_supabase_accounts:
                    cur.execute("INSERT INTO auth.users (id) VALUES (%s)", (owner,))
            monkeypatch.setattr(db_service, "get_db", scratch)
            monkeypatch.setattr(store, "get_db", scratch)
            yield scratch
        finally:
            with admin.cursor() as cur:
                cur.execute(sql.SQL("DROP DATABASE {}").format(sql.Identifier(name)))


def test_local_openvex_source_history_retry_scope_and_rollback(
    local_supabase_accounts, openvex_database, monkeypatch
):
    from main import app
    from services import db_service

    monkeypatch.setenv("P2_VEX_IMPORT_ENABLED", "true")
    owner, signed_in = local_supabase_accounts[0]
    _, wrong_user = local_supabase_accounts[1]
    project = db_service.get_or_create_project(
        owner, "Disposable VEX project", "upload"
    )
    other_project = db_service.get_or_create_project(
        owner, "Disposable other project", "upload"
    )
    scan = db_service.create_scan(owner, project, "sca")
    path = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
    client = TestClient(app)
    bom = client.post(
        path,
        headers=signed_in,
        json={
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [{"type": "library", "name": "p2-import", "purl": PURL}],
        },
    )
    assert bom.status_code == 201
    route = f"{path}/{bom.json()['digest']}/vex"
    raw = json.dumps(artifact(), indent=2).encode()
    import_url = route + "/imports"
    assert client.post(import_url, headers=wrong_user, content=raw).status_code == 404
    assert (
        client.post(
            import_url.replace(f"/projects/{project}/", f"/projects/{other_project}/"),
            headers=signed_in,
            content=raw,
        ).status_code
        == 404
    )
    assert client.post(import_url, headers=signed_in, content=b"{}").status_code == 422
    assert (
        client.post(import_url, headers=signed_in, content=b"x" * 262145).status_code
        == 413
    )
    imported = client.post(import_url, headers=signed_in, content=raw)
    assert imported.status_code == 201
    assert imported.json()["source_digest"] == hashlib.sha256(raw).hexdigest()
    assert (
        client.post(import_url, headers=signed_in, content=raw).json()
        == imported.json()
    )
    assert len(client.get(route, headers=signed_in).json()["reviews"]) == 1

    with openvex_database() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT source_document, has_table_privilege(
                       'authenticated', 'sf_p2.openvex_imports', 'SELECT') AS direct_read
               FROM sf_p2.openvex_imports WHERE user_id=%s AND project_id=%s AND scan_id=%s""",
            (owner, project, scan),
        )
        row = cur.fetchone()
        assert bytes(row["source_document"]) == raw
        assert not row["direct_read"]
        cur.execute(
            (PHASE / "rollback" / "002_openvex_import.down.sql").read_text(
                encoding="utf-8"
            )
        )
        cur.execute("SELECT to_regclass('sf_p2.openvex_imports') AS source_table")
        assert cur.fetchone()["source_table"] is None
    assert len(client.get(route, headers=signed_in).json()["reviews"]) == 1
