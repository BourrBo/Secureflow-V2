import json

from p2.phase01.evidence import from_trivy_report, import_cyclonedx
from p2.phase02.graph import project_sbom
from p2.phase02.identity import repository_id


def test_verified_scanner_repository_metadata_projects_canonical_commit():
    url, commit = "https://example.invalid/team/repository.git", "a" * 40
    report = {
        "Metadata": {
            "RepoURL": url,
            "Commit": commit,
            "CommitMsg": "fixture-private-text",
        },
        "Results": [{"Packages": []}],
    }
    document = from_trivy_report(report, "0.73.0")
    graph = project_sbom("owner", 2, 3, document)
    assert graph.nodes[0].id == repository_id(
        "owner", "https://EXAMPLE.invalid/team/repository", commit
    )
    assert graph.nodes[0].kind == "repository"
    assert not graph.edges
    assert "fixture-private-text" not in document.model_dump_json()
    customer = import_cyclonedx(json.dumps(document.bom).encode())
    assert not project_sbom("owner", 2, 3, customer).nodes


def test_missing_inventory_is_partial_when_requested():
    document = from_trivy_report({"Results": []}, "0.73.0", inventory_requested=True)
    assert document.bom["compositions"] == [{"aggregate": "incomplete"}]
    assert not document.bom["components"]
