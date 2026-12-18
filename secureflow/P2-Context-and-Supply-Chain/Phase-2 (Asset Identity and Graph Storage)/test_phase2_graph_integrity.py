import json
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
from psycopg2 import errors

from p2.phase01.evidence import from_trivy_report, import_cyclonedx
from p2.phase02 import store
from p2.phase02.graph import project_sbom
from p2.phase02.identity import (
    endpoint_id,
    image_id,
    infrastructure_id,
    package_id,
    repository_id,
)

COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
DIGEST_A = "sha256:" + "a" * 64
DIGEST_B = "sha256:" + "b" * 64


@pytest.mark.parametrize(
    ("factory", "left", "right"),
    [
        (package_id, ("a", "pkg:npm/local@1"), ("a", "pkg:gem/local@1")),
        (package_id, ("a", "pkg:npm/local@1"), ("a", "pkg:npm/local@2")),
        (
            repository_id,
            ("a", "https://example.invalid/a/repo", COMMIT_A),
            ("a", "https://example.invalid/a/repo", COMMIT_B),
        ),
        (
            repository_id,
            ("a", "https://example.invalid/a/repo", COMMIT_A),
            ("a", "https://example.invalid/b/repo", COMMIT_A),
        ),
        (image_id, ("a", DIGEST_A), ("a", DIGEST_B)),
        (
            endpoint_id,
            ("a", "service-a", "GET", "/items/{id}"),
            ("a", "service-b", "GET", "/items/{id}"),
        ),
        (
            endpoint_id,
            ("a", "service-a", "GET", "/items/{id}"),
            ("a", "service-a", "POST", "/items/{id}"),
        ),
        (
            infrastructure_id,
            ("a", "project:1", "main.tf", "fixture.bucket"),
            ("a", "project:2", "main.tf", "fixture.bucket"),
        ),
        (package_id, ("a", "pkg:npm/local@1"), ("b", "pkg:npm/local@1")),
    ],
)
def test_canonical_inputs_separate_otherwise_similar_assets(factory, left, right):
    stable = factory(*left)
    assert stable == factory(*left)
    assert stable != factory(*right)


def graph_bom():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "one",
                "bom-ref": "one",
                "purl": "pkg:npm/one@1",
            },
            {
                "type": "library",
                "name": "two",
                "bom-ref": "two",
                "purl": "pkg:npm/two@1",
            },
            {
                "type": "library",
                "name": "three",
                "bom-ref": "three",
                "purl": "pkg:npm/three@1",
            },
        ],
        "dependencies": [{"ref": "one", "dependsOn": ["two", "three"]}],
    }


def test_projection_bounds_and_duplicate_or_orphan_reconciliation(monkeypatch):
    bom = graph_bom()
    document = import_cyclonedx(json.dumps(bom).encode())
    extra = deepcopy(bom)
    # Exercise the projection boundary even if a legacy producer admitted repeated refs.
    extra["components"].append({**extra["components"][2], "purl": "pkg:npm/other@1"})
    extra["dependencies"][0]["dependsOn"] = ["two", "two", "three", "missing"]
    projection = project_sbom("owner", 1, 4, document.model_copy(update={"bom": extra}))
    assert projection.partial
    assert projection.duplicate_refs == ("three",)
    assert projection.orphan_refs == ("missing", "three")
    assert len(projection.edges) == 1
    assert projection.edges[0].evidence_level == "DECLARED"
    monkeypatch.setattr("p2.phase02.graph.MAX_EDGES", 1)
    with pytest.raises(ValueError, match="edge limit"):
        project_sbom("owner", 1, 4, document)


def test_unavailable_scanner_inventory_remains_partial():
    document = from_trivy_report({"Results": [{}]}, "0.73.0", inventory_requested=True)
    snapshot = project_sbom("owner", 1, 4, document)
    assert snapshot.partial
    assert not snapshot.nodes and not snapshot.edges


def test_local_phase2_graph_rebuild_checks_scope_and_live_parent(
    local_supabase_accounts,
):
    from main import app
    from services import db_service

    (owner, auth), (foreign, foreign_auth) = local_supabase_accounts
    with TestClient(app) as client:
        project = db_service.get_or_create_project(
            owner, "Phase 2 scope fixture", "upload"
        )
        wrong = db_service.get_or_create_project(
            owner, "Phase 2 wrong project fixture", "upload"
        )
        scan = db_service.create_scan(owner, project, "sca")
        failed = db_service.create_scan(owner, project, "sca")
        db_service.finish_scan(owner, failed, "failed")
        prefix = f"/api/p2/v1/projects/{project}"
        response = client.post(
            f"{prefix}/scans/{scan}/sboms", json=graph_bom(), headers=auth
        )
        assert response.status_code == 201
        digest = response.json()["digest"]
        rebuild = f"{prefix}/graph/rebuild/{scan}/{digest}"
        assert client.post(rebuild, headers=foreign_auth).status_code == 404
        assert (
            client.post(
                f"/api/p2/v1/projects/{wrong}/graph/rebuild/{scan}/{digest}",
                headers=auth,
            ).status_code
            == 404
        )
        assert (
            client.post(
                f"{prefix}/graph/rebuild/{failed}/{digest}", headers=auth
            ).status_code
            == 404
        )
        response = client.post(rebuild, headers=auth)
        assert response.status_code == 200 and response.json()["edges"] == 2
        assert (
            client.get(f"{prefix}/scans/{scan}/sboms", headers=foreign_auth).status_code
            == 404
        )
        with pytest.raises(errors.ForeignKeyViolation):
            with db_service.get_db() as conn, conn.cursor() as cur:
                cur.execute(
                    """UPDATE sf_p2.graph_edges SET target_asset_id = 'missing-fixture-node'
                       WHERE (user_id,project_id,scan_id,digest)=(%s,%s,%s,%s)""",
                    (owner, project, scan, digest),
                )
        with db_service.get_db() as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM public.scans WHERE user_id=%s AND id=%s", (owner, scan)
            )
            for name in ("graph_snapshots", "graph_nodes", "graph_edges"):
                cur.execute(
                    f"SELECT count(*) AS count FROM sf_p2.{name} WHERE user_id=%s AND scan_id=%s",
                    (owner, scan),
                )
                assert cur.fetchone()["count"] == 0
        assert store.rebuild(owner, project, scan, digest) is None
        assert store.latest(owner, project) is None
        assert store.latest(foreign, project) is None
