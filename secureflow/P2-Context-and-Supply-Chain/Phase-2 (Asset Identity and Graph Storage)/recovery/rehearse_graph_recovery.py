"""Rehearse graph-only recovery on two new synthetic databases in the named fixture."""

import hashlib
import json
import os
import re
import subprocess
import sys
from contextlib import closing, contextmanager
from pathlib import Path
from time import perf_counter
from unittest.mock import patch
from urllib.parse import urlsplit, urlunsplit
from uuid import uuid4

import psycopg2
from psycopg2 import sql
from psycopg2.extras import Json, RealDictCursor

from p2.phase01.evidence import import_cyclonedx
from p2.phase02 import store

PHASES = Path(__file__).resolve().parents[2]
BACKEND = PHASES.parent.parent / "backend"
P0 = next(PHASES.glob("Phase-0 *")) / "local"
P1 = next(PHASES.glob("Phase-1 *")) / "migrations"
P2 = next(PHASES.glob("Phase-2 *")) / "migrations"
FORWARD = (
    P1 / "001_supply_chain.sql",
    P2 / "001_graph.sql",
    P1 / "002_openvex_import.sql",
    P2 / "002_live_scope.sql",
    P1 / "003_evidence_lifecycle.sql",
    P1 / "004_vex_publication.sql",
    P1 / "005_scan_coverage.sql",
    P2 / "003_application_root.sql",
    P1 / "006_native_evidence_permissions.sql",
    P1 / "007_publisher_lifecycle.sql",
)
GRAPH = ("graph_snapshots", "graph_nodes", "graph_edges")
OWNER = "00000000-0000-4000-8000-000000000101"
FOREIGN = "00000000-0000-4000-8000-000000000102"


def docker(container, *args, check=True, input_text=None):
    return subprocess.run(
        ["docker", "exec", "-i", container, *args],
        input=input_text,
        capture_output=True,
        encoding="utf-8",
        check=check,
        timeout=30,
    )


def query(dsn, statement, args=None):
    with closing(psycopg2.connect(dsn)) as conn, conn, conn.cursor() as cur:
        cur.execute(statement, args)
        return cur.fetchall() if cur.description else None


def initialize(admin, dsn, database):
    with closing(psycopg2.connect(admin)) as conn:
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
    for name in (
        "postgres_auth_stub.sql",
        "provisional_core.sql",
        "provisional_auxiliary.sql",
    ):
        query(dsn, (P0 / name).read_text(encoding="utf-8"))
    subprocess.run(
        [sys.executable, "scripts/migrate_dedup_lifecycle.py"],
        cwd=BACKEND,
        env={**os.environ, "DATABASE_URL": dsn},
        check=True,
        timeout=30,
    )
    query(dsn, (P0 / "target_preflight.sql").read_text(encoding="utf-8"))
    for file in FORWARD:
        query(dsn, file.read_text(encoding="utf-8"))
    print(f"Applied clean compatible schema and 10 historical migrations to {database}")


def seed_native(dsn):
    query(dsn, "INSERT INTO auth.users VALUES (%s),(%s)", (OWNER, FOREIGN))
    query(
        dsn,
        """INSERT INTO public.projects(id,user_id,name,source_type)
           VALUES (1,%s,'Source fixture','upload'),(2,%s,'Foreign fixture','upload')""",
        (OWNER, FOREIGN),
    )
    query(
        dsn,
        """INSERT INTO public.scans(id,user_id,project_id,scan_type,status)
           VALUES (1,%s,1,'sca','completed')""",
        (OWNER,),
    )
    query(
        dsn,
        """INSERT INTO public.findings(id,user_id,project_id,scan_id,title,severity,cve,installed_version)
           VALUES (1,%s,1,1,'fixture','LOW','CVE-2099-0001','1')""",
        (OWNER,),
    )
    query(
        dsn,
        """INSERT INTO public.sbom_documents(user_id,project_id,scan_id,format,document)
           VALUES (%s,1,1,'cyclonedx-1.7','{"synthetic":true}')""",
        (OWNER,),
    )
    query(
        dsn,
        """INSERT INTO public.finding_vex
           (user_id,project_id,finding_id,cve,finding_title,installed_version,status,statement,created_by)
           VALUES (%s,1,1,'CVE-2099-0001','fixture','1','affected','synthetic',%s)""",
        (OWNER, OWNER),
    )


def seed_evidence(dsn, document):
    query(
        dsn,
        """INSERT INTO sf_p2.sbom_documents
           (user_id,project_id,scan_id,digest,input_digest,origin,observed_at,bom)
           VALUES (%s,1,1,%s,%s,'customer',%s,%s)""",
        (
            OWNER,
            document.digest,
            document.input_digest,
            document.observed_at,
            Json(document.bom),
        ),
    )
    query(
        dsn,
        """INSERT INTO sf_p2.vex_reviews
           (user_id,project_id,scan_id,digest,product,vulnerability,status,rationale)
           VALUES (%s,1,1,%s,'pkg:npm/fixture-a@1','CVE-2099-0001','affected','synthetic')""",
        (OWNER, document.digest),
    )
    query(
        dsn,
        """INSERT INTO sf_p2.evidence_holds(user_id,project_id,scan_id,digest,authorization_ref)
           VALUES (%s,1,1,%s,'synthetic-hold')""",
        (OWNER, document.digest),
    )


def protected_rows(dsn):
    return tuple(
        query(dsn, f"SELECT to_jsonb(t) FROM {table} AS t")
        for table in (
            "public.sbom_documents",
            "public.finding_vex",
            "public.findings",
            "sf_p2.sbom_documents",
            "sf_p2.vex_reviews",
            "sf_p2.evidence_holds",
        )
    )


def graph_rows(dsn):
    return tuple(
        query(
            dsn,
            f"SELECT to_jsonb(t) FROM sf_p2.{table} AS t ORDER BY to_jsonb(t)::text",
        )
        for table in GRAPH
    )


@contextmanager
def connection(dsn):
    with closing(psycopg2.connect(dsn, cursor_factory=RealDictCursor)) as conn, conn:
        yield conn


def rebuild(dsn, document):
    with patch.object(store, "get_db", lambda: connection(dsn)):
        start = perf_counter()
        rebuilt = store.rebuild(OWNER, 1, 1, document.digest)
        assert rebuilt is not None
        elapsed = round((perf_counter() - start) * 1000, 2)
        assert store.latest(OWNER, 2) is None
        assert store.latest(FOREIGN, 1) is None
        _, loaded = store.latest(OWNER, 1)
        assert loaded == rebuilt
    return rebuilt, elapsed


def rls_check(dsn):
    with closing(psycopg2.connect(dsn)) as conn:
        for owner, expected in ((OWNER, 1), (FOREIGN, 0)):
            with conn, conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE authenticated")
                cur.execute(
                    "SELECT set_config('request.jwt.claim.sub', %s, true)", (owner,)
                )
                cur.execute("SELECT count(*) FROM sf_p2.graph_snapshots")
                assert cur.fetchone() == (expected,)
                cur.execute("SELECT count(*) FROM sf_p2.graph_edges")
                assert cur.fetchone() == (expected,)
        try:
            with conn, conn.cursor() as cur:
                cur.execute("SET LOCAL ROLE authenticated")
                cur.execute("UPDATE sf_p2.graph_nodes SET label = label WHERE false")
        except psycopg2.errors.InsufficientPrivilege:
            return
    raise AssertionError("Authenticated graph mutation was not denied")


def run(container, admin, source_name, target_name, scratch):
    url = urlsplit(admin)
    source = urlunsplit(url._replace(path=f"/{source_name}"))
    target = urlunsplit(url._replace(path=f"/{target_name}"))
    initialize(admin, source, source_name)
    initialize(admin, target, target_name)
    seed_native(source)
    seed_native(target)
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": "Fixture", "bom-ref": "app"}
        },
        "components": [
            {
                "type": "library",
                "name": "fixture-a",
                "bom-ref": "a",
                "purl": "pkg:npm/fixture-a@1",
            }
        ],
        "dependencies": [{"ref": "app", "dependsOn": ["a"]}],
    }
    document = import_cyclonedx(json.dumps(bom).encode())
    seed_evidence(source, document)
    protected_source = protected_rows(source)
    projection, time_ms = rebuild(source, document)
    counts = tuple(map(len, graph_rows(source)))
    assert counts == (1, 2, 1)
    backup = docker(
        container,
        "pg_dump",
        "-U",
        "postgres",
        "-d",
        source_name,
        "--data-only",
        "--no-owner",
        "--no-privileges",
        "--strict-names",
        *[f"--table=sf_p2.{table}" for table in GRAPH],
    ).stdout
    copy_lines = re.findall(r"(?m)^COPY (sf_p2\.graph_\w+) ", backup)
    assert copy_lines == [f"sf_p2.{table}" for table in GRAPH]
    backup_path = scratch / "synthetic-graph-data.sql"
    backup_path.write_text(backup, encoding="utf-8", newline="\n")
    backup_sha = hashlib.sha256(backup_path.read_bytes()).hexdigest()
    print(f"Graph-only pg_dump SHA-256 {backup_sha}, counts {counts}")
    inside = "/tmp/" + target_name + ".sql"
    subprocess.run(
        ["docker", "cp", str(backup_path), f"{container}:{inside}"],
        check=True,
        timeout=20,
    )
    procedure = (
        Path(__file__).with_name("restore_empty_graph.sql").read_text(encoding="utf-8")
    )

    def restore(database=target_name, expected_edges=counts[2]):
        assert hashlib.sha256(backup_path.read_bytes()).hexdigest() == backup_sha
        return docker(
            container,
            "psql",
            "-X",
            "-U",
            "postgres",
            "-d",
            database,
            "-v",
            f"expected_database={target_name}",
            "-v",
            f"graph_dump={inside}",
            "-v",
            f"expected_snapshots={counts[0]}",
            "-v",
            f"expected_nodes={counts[1]}",
            "-v",
            f"expected_edges={expected_edges}",
            "-f",
            "-",
            check=False,
            input_text=procedure,
        )

    wrong_db = restore(source_name)
    assert (
        wrong_db.returncode
        and "explicitly named isolated recovery database" in wrong_db.stderr
    )
    print("PASS wrong-database guard")
    no_parent = restore()
    assert (
        no_parent.returncode and "violates foreign key constraint" in no_parent.stderr
    ), no_parent.stderr
    assert all(not rows for rows in graph_rows(target))
    print("PASS graph dump with missing required source evidence rolled back")
    seed_evidence(target, document)
    before = protected_rows(target)
    count_mismatch = restore(expected_edges=counts[2] + 1)
    assert count_mismatch.returncode and "counts differ" in count_mismatch.stderr
    assert all(not rows for rows in graph_rows(target))
    print("PASS incorrect receipt count rolled back the complete copy")
    result = restore()
    assert result.returncode == 0, result.stderr
    assert graph_rows(source) == graph_rows(target)
    blocked = restore()
    assert blocked.returncode and "requires empty graph tables" in blocked.stderr
    print("PASS exact graph restore and occupied-target refusal")
    rls_check(target)
    print("PASS PostgreSQL owner/foreign SELECT and direct client write denial")
    rebuilt, recovered_ms = rebuild(target, document)
    assert rebuilt == projection
    assert graph_rows(source) == graph_rows(target)
    assert (
        protected_rows(target) == before and protected_rows(source) == protected_source
    )
    print(
        f"PASS exact reconstruction with held evidence, history and native records unchanged. Rebuild ms {time_ms}, {recovered_ms}"
    )


def bounded_workload(dsn):
    for size in (64, 256):
        project = size
        scan = size
        query(
            dsn,
            "INSERT INTO public.projects(id,user_id,name,source_type) VALUES (%s,%s,'Workload fixture','upload')",
            (project, OWNER),
        )
        query(
            dsn,
            "INSERT INTO public.scans(id,user_id,project_id,scan_type,status) VALUES (%s,%s,%s,'sca','completed')",
            (scan, OWNER, project),
        )
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {
                    "type": "library",
                    "name": f"fixture-{i}",
                    "bom-ref": f"ref-{i}",
                    "purl": f"pkg:npm/fixture-{i}@1",
                }
                for i in range(size)
            ],
            "dependencies": [
                {"ref": f"ref-{i}", "dependsOn": [f"ref-{i + 1}"]}
                for i in range(size - 1)
            ],
        }
        doc = import_cyclonedx(json.dumps(bom).encode())
        query(
            dsn,
            """INSERT INTO sf_p2.sbom_documents
            (user_id,project_id,scan_id,digest,input_digest,origin,observed_at,bom)
            VALUES (%s,%s,%s,%s,%s,'customer',%s,%s)""",
            (
                OWNER,
                project,
                scan,
                doc.digest,
                doc.input_digest,
                doc.observed_at,
                Json(doc.bom),
            ),
        )
        rebuild_ms, read_ms = [], []
        expected = None
        with patch.object(store, "get_db", lambda: connection(dsn)):
            for _ in range(4):
                start = perf_counter()
                result = store.rebuild(OWNER, project, scan, doc.digest)
                rebuild_ms.append(round((perf_counter() - start) * 1000, 2))
                assert (
                    result is not None
                    and len(result.nodes) == size
                    and len(result.edges) == size - 1
                )
                expected = expected or result
                assert result == expected
                start = perf_counter()
                snapshot = store.latest(OWNER, project)
                read_ms.append(round((perf_counter() - start) * 1000, 2))
                assert snapshot is not None and snapshot[1] == expected
            with connection(dsn) as blocker, blocker.cursor() as cur:
                cur.execute(
                    "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                    (f"sf_p2:graph:{OWNER}/{project}",),
                )
                start = perf_counter()
                try:
                    store.rebuild(OWNER, project, scan, doc.digest)
                except store.RebuildInProgress:
                    conflict_ms = round((perf_counter() - start) * 1000, 2)
                else:
                    raise AssertionError("Competing rebuild was not rejected")
            assert store.latest(OWNER, project)[1] == expected
        print(
            json.dumps(
                {
                    "nodes": size,
                    "edges": size - 1,
                    "rebuild_ms": rebuild_ms,
                    "read_ms": read_ms,
                    "expected_lock_conflicts": 1,
                    "conflict_ms": conflict_ms,
                    "unexpected_failures": 0,
                }
            )
        )


def main():
    scratch = Path(sys.argv[1]).resolve()
    container = os.environ["P2_TEST_DB_CONTAINER"]
    admin = os.environ["DATABASE_URL"]
    url = urlsplit(admin)
    if not re.fullmatch(r"supabase_db_sf-phase2-[a-f0-9]{8}", container):
        raise SystemExit("A Phase 2 test container is required")
    if (url.hostname, url.port, url.path) != ("127.0.0.1", 54522, "/postgres"):
        raise SystemExit("Unexpected isolated database coordinates")
    mapping = subprocess.run(
        ["docker", "port", container, "5432/tcp"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    ).stdout
    if not mapping or any(not line.endswith(":54522") for line in mapping.splitlines()):
        raise SystemExit("Container port does not match isolated DSN")
    suffix = uuid4().hex[:10]
    source, target = f"p2_graph_source_{suffix}", f"p2_graph_recovery_{suffix}"
    print(
        f"Disposable synthetic databases {source}, {target}; container {container}; port 54522"
    )
    run(container, admin, source, target, scratch)
    bounded_workload(urlunsplit(url._replace(path=f"/{source}")))


if __name__ == "__main__":
    main()
