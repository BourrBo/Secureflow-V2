import json

import pytest
from fastapi.testclient import TestClient

from p2.phase01.evidence import import_cyclonedx
from p2.phase02.graph import project_sbom
from p2.phase02.identity import (
    endpoint_id,
    image_id,
    infrastructure_id,
    package_id,
    repository_id,
)


def fixture_bom():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "duplicate",
                "bom-ref": "alpha",
                "purl": "pkg:maven/alpha/demo@1",
            },
            {
                "type": "library",
                "name": "duplicate",
                "bom-ref": "beta",
                "purl": "pkg:maven/beta/demo@1",
            },
        ],
        "dependencies": [{"ref": "alpha", "dependsOn": ["beta", "missing"]}],
    }


def test_identity_is_scoped_and_does_not_use_short_names():
    digest = f"sha256:{'a' * 64}"
    commit = "a" * 40
    assert package_id("a", "pkg:maven/alpha/demo@1") != package_id(
        "a", "pkg:maven/beta/demo@1"
    )
    assert package_id("a", "pkg:npm/item@1") != package_id("b", "pkg:npm/item@1")
    assert image_id("a", digest) != image_id("b", digest)
    assert endpoint_id("a", "service", "get", "/tasks/{id}") == endpoint_id(
        "a", "service", "GET", "/tasks/{name}"
    )
    assert endpoint_id("a", "other", "get", "/tasks/{id}") != endpoint_id(
        "a", "service", "GET", "/tasks/{name}"
    )
    assert repository_id(
        "a", "https://EXAMPLE.invalid/one/repo.git", commit
    ) == repository_id("a", "https://example.invalid/one/repo", commit)
    assert repository_id(
        "a", "https://example.invalid/one/repo.git", commit
    ) != repository_id("a", "https://example.invalid/two/repo", commit)
    assert infrastructure_id(
        "a", "source1", "./main.tf", "module.one.resource"
    ) != infrastructure_id("a", "source1", "main.tf", "module.two.resource")


def test_graph_reconciles_missing_references_keeps_stable_asset_ids_and_bounds(
    monkeypatch,
):
    document = import_cyclonedx(json.dumps(fixture_bom()).encode())
    graph = project_sbom("test-user", 17, 19, document)
    repeat = project_sbom("test-user", 17, 20, document)
    assert graph.partial and graph.orphan_refs == ("missing",)
    assert len(graph.nodes) == 2
    assert len(graph.edges) == 1
    assert [node.id for node in graph.nodes] == [node.id for node in repeat.nodes]
    monkeypatch.setattr("p2.phase02.graph.MAX_NODES", 1)
    with pytest.raises(ValueError, match="node limit"):
        project_sbom("test-user", 17, 19, document)


def test_local_supabase_graph_rebuild_scope_and_deterministic_paths(
    local_supabase_accounts,
):
    from main import app
    from services import db_service

    (owner, auth), (other, denied) = local_supabase_accounts
    with TestClient(app) as client:
        project = db_service.get_or_create_project(owner, "Graph fixture", "upload")
        scan = db_service.create_scan(owner, project, "sca")
        prefix = f"/api/p2/v1/projects/{project}"
        try:
            response = client.post(
                f"{prefix}/scans/{scan}/sboms", json=fixture_bom(), headers=auth
            )
            assert response.status_code == 201
            digest = response.json()["digest"]
            rebuild = f"{prefix}/graph/rebuild/{scan}/{digest}"
            assert client.post(rebuild, headers=denied).status_code == 404
            assert client.post(rebuild, headers=auth).json()["nodes"] == 2
            graph = client.get(f"{prefix}/graph", headers=auth).json()
            assert graph["state"] == "partial"
            assert len(graph["edges"]) == 1
            assert client.post(rebuild, headers=auth).status_code == 200
            assert graph == client.get(f"{prefix}/graph", headers=auth).json()
            assert client.get(f"{prefix}/graph", headers=denied).status_code == 404
            root = graph["edges"][0]["source_asset_id"]
            path = client.get(f"{prefix}/graph/paths/{root}", headers=auth).json()[
                "paths"
            ][0]
            assert path["evidence_level"] == "Potential Lead"
            assert path["risk"] is None
            assert (
                client.get(
                    f"{prefix}/graph/paths/{root}?depth=100", headers=auth
                ).status_code
                == 422
            )
            with db_service.get_db() as connection, connection.cursor() as cursor:
                cursor.execute("SET LOCAL ROLE authenticated")
                for subject, expected in [(owner, 1), (other, 0)]:
                    cursor.execute(
                        "SELECT set_config('request.jwt.claim.sub', %s, true)",
                        (subject,),
                    )
                    cursor.execute(
                        "SELECT count(*) AS total FROM sf_p2.graph_edges WHERE digest = %s",
                        (digest,),
                    )
                    assert cursor.fetchone()["total"] == expected
        finally:
            with db_service.get_db() as connection, connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM sf_p2.sbom_documents WHERE user_id = %s AND project_id = %s",
                    (owner, project),
                )
