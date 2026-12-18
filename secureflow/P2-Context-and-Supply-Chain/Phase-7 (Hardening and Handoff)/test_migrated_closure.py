import hashlib
import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from models.finding import Finding
from p2.phase01.evidence import VexReview, openvex
from p2.phase04.reachability import OSV_SCANNER_VERSION, Observation
from p2.phase04.receipts import AssessmentReceipt, FindingScope, assessment_source

P2 = Path(__file__).resolve().parent.parent


@pytest.mark.skipif(
    os.getenv("P2_CLOSURE_SCHEMA") != "true",
    reason="requires the fully migrated closure stack",
)
def test_migrated_app_vex_reachability_and_rls(
    closure_database, local_supabase_accounts, monkeypatch
):
    from main import app
    from services import db_service

    monkeypatch.setenv("P2_VEX_IMPORT_ENABLED", "true")
    monkeypatch.setenv("P2_VEX_PUBLISHER_NAME", "SecureFlow fixture")
    monkeypatch.setenv(
        "P2_VEX_PUBLISHER_NAMESPACE", "https://secureflow-test.example/csaf"
    )
    user, auth = local_supabase_accounts[0]
    other_user, denied = local_supabase_accounts[1]
    project = db_service.get_or_create_project(user, "P2 migrated app", "upload")
    scan = db_service.create_scan(user, project, "sca")
    root = f"/api/p2/v1/projects/{project}"
    path = f"{root}/scans/{scan}/sboms"
    purl = "pkg:maven/example/fixture@1.0.0"
    try:
        client = TestClient(app)
        uploaded = client.post(
            path,
            headers=auth,
            json={
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [{"type": "library", "name": "fixture", "purl": purl}],
            },
        )
        assert uploaded.status_code == 201
        digest = uploaded.json()["digest"]
        assert (
            client.post(
                f"{root}/graph/rebuild/{scan}/{digest}", headers=auth
            ).status_code
            == 200
        )
        document = openvex(
            "urn:example:migrated-fixture",
            "Fixture",
            datetime(2026, 12, 3, tzinfo=UTC),
            1,
            VexReview(
                product=purl,
                status="fixed",
                vulnerability="CVE-2099-0100",
                rationale="Fixture review.",
            ),
        )
        raw = json.dumps(document).encode()
        imported = client.post(
            f"{path}/{digest}/vex/imports", headers=auth, content=raw
        )
        assert imported.status_code == 201
        assert imported.json()["source_digest"] == hashlib.sha256(raw).hexdigest()
        review_id = imported.json()["review_ids"][0]
        assert (
            client.post(
                f"{path}/{digest}/vex/imports", headers=denied, content=raw
            ).status_code
            == 404
        )
        review_url = f"{path}/{digest}/vex/{review_id}"
        draft = client.get(f"{review_url}/openvex", headers=auth)
        assert (
            draft.status_code == 200
            and draft.headers["X-SecureFlow-VEX-State"] == "draft"
        )
        assert client.get(f"{review_url}/csaf", headers=auth).status_code == 409
        assert client.post(f"{review_url}/publication", headers=auth).status_code == 403

        # Provision two separate synthetic reviews. A grant for the sibling must
        # never authorize the imported review.
        sibling = client.post(
            f"{path}/{digest}/vex",
            headers=auth,
            json={
                "product": purl,
                "status": "affected",
                "vulnerability": "CVE-2099-0101",
                "rationale": "Separate fixture review",
            },
        )
        assert sibling.status_code == 201
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO sf_p2.publisher_grants
                   (user_id,project_id,scan_id,digest,review_id,publisher_name,
                    publisher_namespace,authority_ref,expires_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,now()+interval '1 hour')""",
                (
                    user,
                    project,
                    scan,
                    digest,
                    sibling.json()["id"],
                    "SecureFlow fixture",
                    "https://secureflow-test.example/csaf",
                    "authorized-test:publisher",
                ),
            )
        assert (
            client.post(f"{review_url}/publication", headers=denied).status_code == 404
        )
        assert client.post(f"{review_url}/publication", headers=auth).status_code == 403
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM sf_p2.vex_reviews WHERE id=%s", (sibling.json()["id"],)
            )
            cur.execute(
                """INSERT INTO sf_p2.publisher_grants
                   (user_id,project_id,scan_id,digest,review_id,publisher_name,
                    publisher_namespace,authority_ref,expires_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,now()+interval '1 hour')""",
                (
                    user,
                    project,
                    scan,
                    digest,
                    review_id,
                    "SecureFlow fixture",
                    "https://secureflow-test.example/csaf",
                    "authorized-test:publisher",
                ),
            )
        assert client.post(f"{review_url}/publication", headers=auth).status_code == 201
        published = client.get(f"{review_url}/csaf", headers=auth)
        assert published.status_code == 200
        assert published.headers["X-SecureFlow-VEX-State"] == "published"
        assert (
            published.headers["X-SecureFlow-VEX-Source-SHA256"]
            == imported.json()["source_digest"]
        )
        db_service.insert_findings(
            user,
            scan,
            project,
            [
                Finding(
                    title="fixture",
                    severity="HIGH",
                    scanner="trivy",
                    file="fixture",
                    line=0,
                    installed_version="1.0.0",
                    description="Fixture",
                    rule="fixture",
                )
            ],
        )
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM public.findings WHERE user_id=%s AND scan_id=%s",
                (user, scan),
            )
            finding = cur.fetchone()["id"]
            cur.execute("SET LOCAL ROLE authenticated")
            for principal, expected in ((user, 1), (other_user, 0)):
                cur.execute(
                    "SELECT set_config('request.jwt.claim.sub', %s, true)", (principal,)
                )
                cur.execute(
                    "SELECT count(*) AS visible FROM sf_p2.sbom_documents WHERE digest=%s",
                    (digest,),
                )
                assert cur.fetchone()["visible"] == expected
        endpoint = f"{root}/findings/{finding}/reachability"
        assert (
            client.get(endpoint, headers=auth).json()["result"]["status"] == "PRESENT"
        )

        class Source:
            scope = FindingScope(user, project, scan, finding, "sca")

            def for_finding(self, scope):
                return AssessmentReceipt(
                    self.scope,
                    "call_analysis",
                    Observation(
                        "REACHABLE",
                        "OSV-Scanner",
                        OSV_SCANNER_VERSION,
                        "fixture:analysis",
                        True,
                    ),
                    full_scope=True,
                    language="go",
                )

        source = Source()
        app.dependency_overrides[assessment_source] = lambda: source
        assert client.get(endpoint, headers=denied).status_code == 404
        assert (
            client.get(endpoint, headers=auth).json()["result"]["status"] == "REACHABLE"
        )
        source.scope = FindingScope(other_user, project, scan, finding, "sca")
        assert (
            client.get(endpoint, headers=auth).json()["result"]["status"] == "PRESENT"
        )
        _drill_migration_recovery(
            client, auth, path, digest, raw, imported.json(), closure_database
        )
    finally:
        app.dependency_overrides.pop(assessment_source, None)
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM sf_p2.sbom_documents WHERE user_id=%s AND project_id=%s",
                (user, project),
            )


def _drill_migration_recovery(client, auth, path, digest, raw, imported, database):
    from services.db_service import get_db

    phase1 = P2 / "Phase-1 (Supply Chain Evidence Foundation)"
    phase2 = P2 / "Phase-2 (Asset Identity and Graph Storage)"
    backup = f"/tmp/p2-closure-{uuid4().hex}.dump"

    def docker(*args):
        return subprocess.run(
            ["docker", "exec", database, *args],
            check=True,
            capture_output=True,
            timeout=40,
        )

    def migrate(*files):
        for file in files:
            with get_db() as conn, conn.cursor() as cur:
                cur.execute(file.read_text(encoding="utf-8"))

    import_url = f"{path}/{digest}/vex/imports"
    history = f"{path}/{digest}/vex"
    docker(
        "pg_dump",
        "-U",
        "postgres",
        "-d",
        "postgres",
        "-Fc",
        "-t",
        "sf_p2.openvex_imports",
        "-f",
        backup,
    )
    try:
        migrate(
            phase2 / "rollback" / "002_live_scope.down.sql",
            phase1 / "rollback" / "002_openvex_import.down.sql",
        )
        try:
            assert (
                client.get(history, headers=auth).json()["reviews"][0]["id"]
                == imported["review_ids"][0]
            )
            with get_db() as conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT to_regclass('sf_p2.openvex_imports') IS NULL AS rolled_back"
                )
                assert cur.fetchone()["rolled_back"]
        finally:
            migrate(
                phase1 / "migrations" / "002_openvex_import.sql",
                phase2 / "migrations" / "002_live_scope.sql",
            )
            docker(
                "pg_restore",
                "-U",
                "postgres",
                "-d",
                "postgres",
                "--data-only",
                "--exit-on-error",
                backup,
            )
        assert client.post(import_url, headers=auth, content=raw).json() == imported
        assert len(client.get(history, headers=auth).json()["reviews"]) == 1
    finally:
        docker("rm", "-f", backup)
