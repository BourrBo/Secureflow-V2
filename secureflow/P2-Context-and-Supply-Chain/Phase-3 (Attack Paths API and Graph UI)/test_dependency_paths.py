from datetime import UTC, datetime

from p2.phase00.contracts import GraphEdge
from p2.phase02.graph import Snapshot
from p2.phase03.paths import FindingRisk, dependency_paths


def observed_edge(edge_id, source, target, level):
    return GraphEdge(
        tenant_id="fixture",
        project_id=1,
        scan_id=2,
        edge_id=edge_id,
        source_asset_id=source,
        target_asset_id=target,
        relationship_type="DEPENDS_ON",
        evidence_type="fixture_relationship",
        evidence_ref=f"fixture:{edge_id}",
        evidence_level=level,
        extractor_version="fixture-1",
        observed_at=datetime(2026, 12, 3, tzinfo=UTC),
    )


def test_declared_edge_cannot_promote_path_and_depth_is_bounded():
    snapshot = Snapshot(
        nodes=(),
        edges=(
            observed_edge("first", "root", "declared", "DECLARED"),
            observed_edge("second", "declared", "parsed", "PARSED"),
            observed_edge("third", "parsed", "root", "PARSED"),
        ),
        orphan_refs=(),
        duplicate_refs=(),
        skipped_components=0,
        partial=False,
    )
    results, truncated = dependency_paths(snapshot, "root", 1, 10)
    assert truncated
    assert [result["evidence_level"] for result in results] == ["Potential Lead"]
    results, truncated = dependency_paths(snapshot, "root", 3, 10)
    assert not truncated
    assert [result["evidence_level"] for result in results] == [
        "Potential Lead",
        "Potential Lead",
    ]


def test_paths_order_by_mock_p1_score_then_kev_before_the_page_limit():
    snapshot = Snapshot(
        nodes=(),
        edges=(
            observed_edge("first", "root", "baseline", "DECLARED"),
            observed_edge("second", "root", "known-exploited", "DECLARED"),
            observed_edge("third", "root", "unscored", "DECLARED"),
        ),
        orphan_refs=(),
        duplicate_refs=(),
        skipped_components=0,
        partial=False,
    )
    existing = FindingRisk(11, 40.0, "fixture-p1-v1", False)
    known = FindingRisk(12, 40.0, "fixture-p1-v1", True)
    assessments = {"baseline": (existing,), "known-exploited": (known,)}
    page, truncated = dependency_paths(
        snapshot, "root", 1, 1, risk_by_asset=assessments
    )
    assert truncated
    assert page[0]["edge_ids"] == ("second",)
    assert page[0]["risk"] == known
    paths, truncated = dependency_paths(
        snapshot, "root", 1, 3, risk_by_asset=assessments
    )
    assert not truncated
    assert [path["risk"] for path in paths] == [known, existing, None]


def test_parsed_dependency_chain_is_not_hidden_by_declared_shortcut():
    def parsed(edge_id, source, target):
        return observed_edge(edge_id, source, target, "PARSED").model_copy(
            update={
                "evidence_type": "SBOM_DEPENDENCY",
                "evidence_origin": "trivy",
                "evidence_ref": f"sbom:fixture#{edge_id}",
            }
        )

    snapshot = Snapshot(
        nodes=(),
        edges=(
            observed_edge("declared", "root", "leaf", "DECLARED"),
            parsed("first", "root", "intermediate"),
            parsed("second", "intermediate", "leaf"),
        ),
        orphan_refs=(),
        duplicate_refs=(),
        skipped_components=0,
        partial=False,
    )
    shallow, truncated = dependency_paths(snapshot, "root", 1, 10)
    assert truncated
    assert shallow[0]["evidence_level"] == "Potential Lead"
    full, truncated = dependency_paths(snapshot, "root", 2, 10)
    assert not truncated
    leaf = next(path for path in full if path["asset_ids"][-1] == "leaf")
    assert leaf["evidence_level"] == "Evidence-backed Path"
    assert leaf["edge_ids"] == ("first", "second")
