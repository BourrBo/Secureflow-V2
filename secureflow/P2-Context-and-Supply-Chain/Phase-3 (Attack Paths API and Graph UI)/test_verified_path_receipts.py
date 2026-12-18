from dataclasses import replace
from datetime import UTC, datetime, timedelta

from p2.phase00.contracts import GraphEdge
from p2.phase02.graph import Snapshot
from p2.phase03.paths import VerifiedPathReceipt, dependency_paths


def test_reviewed_path_cannot_promote_an_unmatched_or_unsupported_relation():
    now = datetime.now(UTC)
    edge = GraphEdge(
        tenant_id="t",
        project_id=1,
        scan_id=2,
        edge_id="exact",
        source_asset_id="root",
        target_asset_id="leaf",
        relationship_type="DEPENDS_ON",
        evidence_type="SBOM_DEPENDENCY",
        evidence_ref="sbom:fixture#root->leaf",
        evidence_level="PARSED",
        evidence_origin="trivy",
        extractor_version="fixture",
        observed_at=now - timedelta(minutes=5),
    )
    graph = Snapshot(
        nodes=(),
        edges=(edge,),
        orphan_refs=(),
        duplicate_refs=(),
        skipped_components=0,
        partial=False,
    )
    receipt = VerifiedPathReceipt(
        "t",
        1,
        2,
        ("exact",),
        "authorized:record",
        "review:record",
        now - timedelta(minutes=2),
        now + timedelta(minutes=30),
    )
    for unmatched in [
        replace(receipt, project_id=7),
        replace(receipt, edge_ids=("other",)),
        replace(receipt, authorization_ref=""),
        replace(receipt, expires_at=now - timedelta(minutes=1)),
    ]:
        assert (
            dependency_paths(graph, "root", 1, 10, receipts=(unmatched,))[0][0][
                "evidence_level"
            ]
            == "Evidence-backed Path"
        )
    assert (
        dependency_paths(graph, "root", 1, 10, receipts=(receipt,))[0][0][
            "evidence_level"
        ]
        == "Validated in Authorised Test Environment"
    )
    disputed = replace(receipt, outcome="contradicted")
    assert (
        dependency_paths(graph, "root", 1, 10, receipts=(receipt, disputed))[0][0][
            "evidence_level"
        ]
        == "Evidence-backed Path"
    )
    declared = graph.model_copy(
        update={
            "edges": (edge.model_copy(update={"evidence_type": "DECLARED_EXPOSURE"}),)
        }
    )
    assert (
        dependency_paths(declared, "root", 1, 10, receipts=(receipt,))[0][0][
            "evidence_level"
        ]
        == "Potential Lead"
    )
