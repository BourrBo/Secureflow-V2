import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def owned_bom(closure_database, local_supabase_accounts):
    from main import app
    from services import db_service

    owner, auth = local_supabase_accounts[0]
    _, denied = local_supabase_accounts[1]
    project = db_service.get_or_create_project(
        owner, "Audit remediation fixture", "upload"
    )
    scan = db_service.create_scan(owner, project, "sca")
    prefix = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
    client = TestClient(app)
    product = "pkg:npm/audit-fixture@1.0.0"
    result = client.post(
        prefix,
        headers=auth,
        json={
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "components": [
                {"type": "library", "name": "audit-fixture", "purl": product}
            ],
        },
    )
    assert result.status_code == 201
    digest = result.json()["digest"]
    yield (
        client,
        owner,
        auth,
        denied,
        project,
        scan,
        digest,
        f"{prefix}/{digest}",
        product,
    )
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute("SELECT to_regclass('sf_p2.evidence_holds') AS holds")
        if cur.fetchone()["holds"]:
            cur.execute(
                "DELETE FROM sf_p2.evidence_holds WHERE user_id=%s AND project_id=%s",
                (owner, project),
            )
        cur.execute(
            "DELETE FROM sf_p2.sbom_documents WHERE user_id=%s AND project_id=%s",
            (owner, project),
        )


def test_publisher_grant_expiry_revocation_rotation_and_withdrawal(
    owned_bom, monkeypatch
):
    from services.db_service import get_db

    client, owner, auth, denied, project, scan, digest, root, product = owned_bom
    publisher = "Synthetic Publisher"
    namespace = "https://publisher.secureflow-test.example"
    monkeypatch.setenv("P2_VEX_PUBLISHER_NAME", publisher)
    monkeypatch.setenv("P2_VEX_PUBLISHER_NAMESPACE", namespace)
    created = client.post(
        f"{root}/vex",
        headers=auth,
        json={
            "product": product,
            "vulnerability": "CVE-2099-0101",
            "status": "affected",
            "rationale": "Synthetic review",
        },
    )
    assert created.status_code == 201
    review = created.json()["id"]
    scope = owner, project, scan, digest, review
    endpoint = f"{root}/vex/{review}"

    def issue(start_hours, expiry_hours):
        with get_db() as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO sf_p2.publisher_grants
                   (user_id,project_id,scan_id,digest,review_id,publisher_name,
                    publisher_namespace,authority_ref,starts_at,expires_at)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,'audit fixture',now()+%s*interval '1 hour',
                           now()+%s*interval '1 hour') RETURNING id""",
                (*scope, publisher, namespace, start_hours, expiry_hours),
            )
            return cur.fetchone()["id"]

    issue(-2, -1)
    issue(1, 2)
    assert client.post(f"{endpoint}/publication", headers=auth).status_code == 403
    revoked = issue(-1, 1)
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE sf_p2.publisher_grants SET revoked_at=now() WHERE id=%s", (revoked,)
        )
    assert client.post(f"{endpoint}/publication", headers=auth).status_code == 403
    issue(-1, 1)
    assert client.post(f"{endpoint}/publication", headers=denied).status_code == 404
    assert client.post(f"{endpoint}/publication", headers=auth).status_code == 201
    assert client.post(f"{endpoint}/publication", headers=auth).status_code == 409
    current = client.get(f"{endpoint}/csaf", headers=auth)
    assert current.status_code == 200
    assert current.headers["X-SecureFlow-VEX-State"] == "published"

    monkeypatch.setenv(
        "P2_VEX_PUBLISHER_NAMESPACE", "https://successor.secureflow-test.example"
    )
    assert client.get(f"{endpoint}/csaf", headers=auth).status_code == 409
    history = client.get(f"{endpoint}/csaf-history", headers=auth)
    assert history.status_code == 200
    assert history.json()["document"] == current.json()
    assert client.get(f"{endpoint}/csaf-history", headers=denied).status_code == 404

    monkeypatch.setenv("P2_VEX_PUBLISHER_NAMESPACE", namespace)
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO sf_p2.vex_publication_withdrawals
               (user_id,project_id,scan_id,digest,review_id,reason)
               VALUES (%s,%s,%s,%s,%s,'Synthetic withdrawal')""",
            scope,
        )
    assert client.get(f"{endpoint}/csaf", headers=auth).status_code == 409
    history = client.get(f"{endpoint}/csaf-history", headers=auth).json()
    assert history["withdrawn_at"] and history["document"] == current.json()


def test_a01_deletion_removes_physical_evidence(owned_bom):
    from services import db_service

    _, owner, _, _, _, scan, digest, _, _ = owned_bom
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "DELETE FROM public.scans WHERE id=%s AND user_id=%s", (scan, owner)
        )
        cur.execute(
            "SELECT count(*) AS n FROM sf_p2.sbom_documents WHERE scan_id=%s AND digest=%s",
            (scan, digest),
        )
        assert cur.fetchone()["n"] == 0


def test_a01_disposable_auth_account_removal_cascades_to_evidence(owned_bom):
    from services import db_service

    client, owner, auth, _, _, scan, digest, document, product = owned_bom
    review = client.post(
        f"{document}/vex",
        headers=auth,
        json={
            "product": product,
            "vulnerability": "CVE-2099-0101",
            "status": "fixed",
            "rationale": "Synthetic account retention case.",
        },
    )
    assert review.status_code == 201
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM auth.users WHERE id=%s", (owner,))
        assert cur.rowcount == 1
        cur.execute(
            """SELECT EXISTS(SELECT 1 FROM sf_p2.sbom_documents WHERE scan_id=%s AND digest=%s) AS sbom,
                      EXISTS(SELECT 1 FROM sf_p2.vex_reviews WHERE scan_id=%s AND digest=%s) AS vex""",
            (scan, digest, scan, digest),
        )
        assert cur.fetchone() == {"sbom": False, "vex": False}


def test_a01_explicit_hold_is_atomic_and_not_user_writable(owned_bom):
    from psycopg2.errors import ForeignKeyViolation

    from services import db_service

    client, owner, auth, denied, project, scan, digest, _, _ = owned_bom
    key = (owner, project, scan, digest)
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO sf_p2.evidence_holds(user_id,project_id,scan_id,digest,authorization_ref) "
            "VALUES (%s,%s,%s,%s,'fixture-retention-decision')",
            key,
        )
    assert client.delete(f"/api/projects/{project}", headers=denied).status_code == 404
    assert client.delete(f"/api/projects/{project}", headers=auth).status_code == 409
    assert client.delete("/api/findings/all", headers=auth).status_code == 409
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute("SAVEPOINT hold_check")
        with pytest.raises(ForeignKeyViolation):
            cur.execute(
                "DELETE FROM public.projects WHERE id=%s AND user_id=%s",
                (project, owner),
            )
        cur.execute("ROLLBACK TO SAVEPOINT hold_check")
        cur.execute(
            "SELECT count(*) AS n FROM sf_p2.sbom_documents WHERE scan_id=%s", (scan,)
        )
        assert cur.fetchone()["n"] == 1
        cur.execute(
            "SELECT has_table_privilege('authenticated','sf_p2.evidence_holds','INSERT') AS allowed"
        )
        assert not cur.fetchone()["allowed"]
        cur.execute(
            "DELETE FROM sf_p2.evidence_holds WHERE (user_id,project_id,scan_id,digest)=(%s,%s,%s,%s)",
            key,
        )
        cur.execute(
            "DELETE FROM public.projects WHERE id=%s AND user_id=%s", (project, owner)
        )
        cur.execute(
            "SELECT count(*) AS n FROM sf_p2.sbom_documents WHERE scan_id=%s", (scan,)
        )
        assert cur.fetchone()["n"] == 0


def test_a02_project_ownership_is_not_publisher_authority(owned_bom):
    client, _, auth, denied, _, _, _, document, product = owned_bom
    review = client.post(
        f"{document}/vex",
        headers=auth,
        json={
            "product": product,
            "vulnerability": "CVE-2099-0100",
            "status": "fixed",
            "rationale": "Synthetic regression case.",
        },
    )
    assert review.status_code == 201
    review_url = f"{document}/vex/{review.json()['id']}"
    assert client.get(f"{review_url}/csaf", headers=denied).status_code == 404
    assert client.get(f"{review_url}/csaf", headers=auth).status_code == 409


def test_a03_customer_only_topology_stays_declared():
    from p2.phase01.evidence import import_cyclonedx
    from p2.phase02.graph import project_sbom
    from p2.phase03.paths import dependency_paths

    document = import_cyclonedx(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "components": [
                    {
                        "type": "library",
                        "name": name,
                        "bom-ref": name,
                        "purl": f"pkg:npm/{name}@1.0.0",
                    }
                    for name in ("a", "b")
                ],
                "dependencies": [{"ref": "a", "dependsOn": ["b"]}],
            }
        ).encode()
    )
    graph = project_sbom("fixture", 1, 2, document)
    paths, _ = dependency_paths(graph, graph.edges[0].source_asset_id, 2, 5)
    assert paths[0]["evidence_level"] == "Potential Lead"


def test_a05_configured_path_review_reaches_scoped_http_route(owned_bom, sealed_feed):
    from p2.phase01.evidence import from_trivy_report
    from p2.phase01.store import save_document

    client, owner, auth, _, project, scan, _, _, _ = owned_bom
    evidence = from_trivy_report(
        {
            "Results": [
                {
                    "Target": "sample",
                    "Packages": [
                        {
                            "ID": "root",
                            "Identifier": {"PURL": "pkg:npm/root@1.0.0"},
                            "DependsOn": ["leaf"],
                        },
                        {"ID": "leaf", "Identifier": {"PURL": "pkg:npm/leaf@1.0.0"}},
                    ],
                }
            ]
        },
        "0.73.0",
        inventory_requested=True,
    )
    assert save_document(owner, project, scan, evidence)
    graph = f"/api/p2/v1/projects/{project}/graph"
    assert (
        client.post(
            f"{graph}/rebuild/{scan}/{evidence.digest}", headers=auth
        ).status_code
        == 200
    )
    edge = client.get(graph, headers=auth).json()["edges"][0]
    url = f"{graph}/paths/{edge['source_asset_id']}"
    assert (
        client.get(url, headers=auth).json()["paths"][0]["evidence_level"]
        == "Evidence-backed Path"
    )
    now = datetime.now(UTC)
    record = {
        "user_id": owner,
        "project_id": project,
        "scan_id": scan,
        "digest": evidence.digest,
        "edge_ids": [edge["edge_id"]],
        "authorization_ref": "fixture-approval",
        "receipt_ref": "fixture-review",
        "observed_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=15)).isoformat(),
        "outcome": "verified",
    }
    sealed_feed("P2_PATH_REVIEW_FEED", "path_review", [record], issued_at=now)
    validated = client.get(url, headers=auth).json()["paths"][0]
    assert validated["evidence_level"] == "Validated in Authorised Test Environment"
    assert validated["validation_refs"][0].startswith("sha256:")
    sealed_feed(
        "P2_PATH_REVIEW_FEED",
        "path_review",
        [record, {**record, "outcome": "contradicted"}],
        issued_at=now,
    )
    assert (
        client.get(url, headers=auth).json()["paths"][0]["evidence_level"]
        == "Evidence-backed Path"
    )


def test_a04_missing_inventory_for_one_target_is_partial():
    from p2.phase01.evidence import from_trivy_report

    document = from_trivy_report(
        {
            "Results": [
                {
                    "Target": "one",
                    "Packages": [
                        {"Name": "x", "Identifier": {"PURL": "pkg:npm/x@1.0.0"}}
                    ],
                },
                {"Target": "two"},
            ]
        },
        "0.73.0",
        inventory_requested=True,
    )
    assert document.bom["compositions"][0]["aggregate"] == "incomplete"


def test_a04_persistence_rolls_back_with_invalid_capture_state(owned_bom):
    from psycopg2.errors import CheckViolation

    from p2.phase01.evidence import from_trivy_report
    from p2.phase01.store import get_capture_state, get_document, save_document

    _, owner, _, _, project, scan, _, _, _ = owned_bom
    document = from_trivy_report(
        {"Results": [{"Target": "example", "Packages": []}]},
        "0.73.0",
        inventory_requested=True,
    )
    with pytest.raises(CheckViolation):
        save_document(owner, project, scan, document, capture_state="invalid")
    assert get_document(owner, project, scan, document.digest) is None
    assert get_capture_state(owner, project, scan)["state"] == "not_recorded"
    assert save_document(owner, project, scan, document, capture_state="complete")
    assert get_capture_state(owner, project, scan)["state"] == "complete"


def test_a06_withdrawn_snapshot_record_is_not_active(tmp_path):
    from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories

    row = Advisory.model_validate(
        {
            "id": "FIXTURE-1",
            "source": "https://osv.dev/vulnerability/FIXTURE-1",
            "modified": "2026-01-02T00:00:00Z",
            "withdrawn": "2026-01-02T00:00:00Z",
            "affected": [
                {
                    "package": {"ecosystem": "Maven", "name": "org.example:fixture"},
                    "versions": ["1.0.0"],
                }
            ],
        }
    )
    index_advisories(tmp_path / "withdrawn.sqlite", [row])
    assert (
        compare_snapshot(
            tmp_path / "withdrawn.sqlite", ["pkg:maven/org.example/fixture@1.0.0"]
        )["matches"]
        == []
    )


def test_a06_refresh_keeps_original_snapshot_and_selects_active_revision(tmp_path):
    from contextlib import closing
    from sqlite3 import connect

    from p2.phase05.depsentry import Advisory, compare_snapshot, index_advisories

    def revision(identifier, month, version, **lifecycle):
        return Advisory.model_validate(
            {
                "id": identifier,
                "source": f"https://osv.dev/vulnerability/{identifier}",
                "modified": f"2026-{month:02d}-01T00:00:00Z",
                "affected": [
                    {
                        "package": {"ecosystem": "NuGet", "name": "Demo"},
                        "versions": [version],
                    }
                ],
                **lifecycle,
            }
        )

    first = tmp_path / "first.sqlite"
    refreshed = tmp_path / "refreshed.sqlite"
    original = revision("FIXTURE-1", 1, "1.0.0")
    index_advisories(first, [original])
    index_advisories(
        refreshed,
        [
            revision("FIXTURE-1", 3, "1.0.0", superseded_by="FIXTURE-2"),
            revision("FIXTURE-2", 2, "1.0.0"),
            revision("FIXTURE-2", 3, "2.0.0"),
            original,
        ],
    )
    old = ["pkg:nuget/Demo@1.0.0"]
    assert len(compare_snapshot(first, old)["matches"]) == 1
    assert not compare_snapshot(refreshed, old)["matches"]
    assert len(compare_snapshot(refreshed, ["pkg:nuget/Demo@2.0.0"])["matches"]) == 1
    with closing(connect(refreshed)) as db:
        assert db.execute(
            "SELECT superseded_by FROM advisory_states WHERE id='FIXTURE-1'"
        ).fetchone() == ("FIXTURE-2",)


def test_a12_history_has_scoped_stable_pages(owned_bom):
    from services import db_service

    client, owner, auth, denied, project, scan, digest, document, product = owned_bom
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO sf_p2.vex_reviews (user_id,project_id,scan_id,digest,product,vulnerability,status,rationale)
               SELECT %s,%s,%s,%s,%s,'FIXTURE-'||n,'fixed','Fixture evidence'
               FROM generate_series(1, 102) AS fixture(n)""",
            (owner, project, scan, digest, product),
        )
    first = client.get(f"{document}/vex", headers=auth).json()
    assert len(first["reviews"]) == 100
    second = client.get(
        f"{document}/vex", params={"before_id": first["next_before_id"]}, headers=auth
    ).json()
    assert len(second["reviews"]) == 2 and second["next_before_id"] is None
    ids = [row["id"] for row in first["reviews"] + second["reviews"]]
    assert ids == sorted(set(ids), reverse=True)
    assert client.get(f"{document}/vex", headers=denied).status_code == 404


def test_a07_parallel_rebuild_does_not_wait_for_the_same_project(
    owned_bom, monkeypatch
):
    from p2.phase02 import store
    from services import db_service

    client, owner, auth, _, project, scan, digest, _, _ = owned_bom
    url = f"/api/p2/v1/projects/{project}/graph/rebuild/{scan}/{digest}"
    original = store.read_document
    calls = []

    def tracked_read(*args):
        calls.append(args[1:])
        return original(*args)

    monkeypatch.setattr(store, "read_document", tracked_read)
    with db_service.get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
            (f"sf_p2:graph:{owner}/{project}",),
        )
        assert client.post(url, headers=auth).status_code == 409
        assert calls == []
    assert client.post(url, headers=auth).status_code == 200
    assert calls == [(owner, project, scan, digest)]
    monkeypatch.setattr(store, "REBUILD_BUDGET_SECONDS", 0)
    assert client.post(url, headers=auth).status_code == 503
    current = client.get(f"/api/p2/v1/projects/{project}/graph", headers=auth)
    assert current.status_code == 200 and len(current.json()["nodes"]) == 1


def test_a08_curated_snapshot_must_be_fresh_and_digest_pinned(
    owned_bom, sealed_feed, monkeypatch
):
    client, _, auth, _, _, _, _, document, product = owned_bom
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    monkeypatch.setenv(
        "P2_SIGNALS_TRUSTED_HOSTS", '{"typosquat":["advisory.example.invalid"]}'
    )
    url = f"{document}/signals"
    now = datetime.now(UTC)
    signal = {
        "kind": "typosquat",
        "product": product,
        "source_url": "https://advisory.example.invalid/review",
        "observed_at": now.isoformat(),
        "evidence": "Synthetic approved classification",
    }
    path = sealed_feed("P2_SIGNALS_SNAPSHOT", "curated_signals", [signal])
    accepted = client.get(url, headers=auth)
    assert accepted.status_code == 200
    assert len(accepted.json()["signals"][0]["snapshot_sha256"]) == 64
    path.write_bytes(path.read_bytes() + b" ")
    assert client.get(url, headers=auth).status_code == 503
    sealed_feed(
        "P2_SIGNALS_SNAPSHOT",
        "curated_signals",
        [signal],
        issued_at=now - timedelta(days=2),
        expires_at=now - timedelta(days=1),
    )
    assert client.get(url, headers=auth).status_code == 503
    sealed_feed(
        "P2_SIGNALS_SNAPSHOT",
        "curated_signals",
        [{**signal, "observed_at": (now - timedelta(days=31)).isoformat()}],
        issued_at=now - timedelta(days=2),
        expires_at=now + timedelta(days=1),
    )
    aged = client.get(url, headers=auth)
    assert aged.status_code == 200 and aged.json()["signals"] == []


def test_a09_native_project_scoped_asset_is_projected_and_persisted(
    owned_bom, sealed_feed
):
    client, owner, auth, denied, project, scan, digest, _, _ = owned_bom

    def record(principal, resource):
        return {
            "user_id": principal,
            "project_id": project,
            "scan_id": scan,
            "digest": digest,
            "engine": "Checkov",
            "report": [
                {
                    "results": {
                        "failed_checks": [
                            {"repo_file_path": "infra/main.tf", "resource": resource},
                        ]
                    }
                }
            ],
        }

    sealed_feed(
        "P2_ASSET_OBSERVATION_FEED",
        "asset_observations",
        [
            record(owner, "aws_s3_bucket.fixture"),
            record("unrelated", "aws_s3_bucket.foreign"),
        ],
    )
    graph = f"/api/p2/v1/projects/{project}/graph"
    assert (
        client.post(f"{graph}/rebuild/{scan}/{digest}", headers=auth).json()["nodes"]
        == 2
    )
    observed = client.get(graph, params={"kind": "infrastructure"}, headers=auth).json()
    assert [node["label"] for node in observed["nodes"]] == ["aws_s3_bucket.fixture"]
    assert not observed["edges"]
    assert client.get(graph, headers=denied).status_code == 404


def test_a09_application_root_preserves_declared_dependency():
    from p2.phase01.evidence import import_cyclonedx
    from p2.phase02.graph import project_sbom
    from p2.phase02.identity import application_id

    document = import_cyclonedx(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "version": 1,
                "metadata": {
                    "component": {
                        "type": "application",
                        "name": "App",
                        "bom-ref": "app",
                    }
                },
                "components": [
                    {
                        "type": "library",
                        "name": "Example",
                        "bom-ref": "dependency",
                        "purl": "pkg:npm/example@1.0.0",
                    }
                ],
                "dependencies": [{"ref": "app", "dependsOn": ["dependency"]}],
            }
        ).encode()
    )
    graph = project_sbom("fixture-owner", 7, 20, document)
    root = next(node for node in graph.nodes if node.kind == "application")
    assert root.id == application_id("fixture-owner", 7, "app")
    assert graph.edges[0].source_asset_id == root.id
    assert graph.edges[0].evidence_level == "DECLARED"
    assert not graph.partial
