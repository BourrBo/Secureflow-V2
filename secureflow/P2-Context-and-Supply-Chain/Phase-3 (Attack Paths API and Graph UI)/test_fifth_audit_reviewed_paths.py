"""Regression coverage for exact reviewed alternates in the bounded path walker."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from p2.phase00.contracts import GraphEdge
from p2.phase02.graph import MAX_DEPTH, MAX_OUTPUT, Node, Snapshot
from p2.phase03.paths import VerifiedPathReceipt, dependency_paths

NOW = datetime.now(UTC).replace(microsecond=0)
DIGEST = "c" * 64


def edge(identifier, start, end, *, declared=False):
    return GraphEdge(
        tenant_id="fixture-owner",
        project_id=7,
        scan_id=8,
        edge_id=identifier,
        source_asset_id=start,
        target_asset_id=end,
        relationship_type="DEPENDS_ON",
        evidence_type="SBOM_DEPENDENCY",
        evidence_ref=f"sbom:{DIGEST}#{identifier}",
        evidence_level="DECLARED" if declared else "PARSED",
        evidence_origin="customer" if declared else "trivy",
        extractor_version="fixture",
        observed_at=NOW - timedelta(minutes=2),
    )


def snapshot(edges, *, partial=False):
    ids = sorted(
        {node for row in edges for node in (row.source_asset_id, row.target_asset_id)}
    )
    return Snapshot(
        nodes=tuple(
            Node(id=node, kind="package", label=node, identity=node, evidence_refs=())
            for node in ids
        ),
        edges=tuple(edges),
        orphan_refs=(),
        duplicate_refs=(),
        skipped_components=0,
        partial=partial,
    )


def review(*ids, reference="fixture-review"):
    return VerifiedPathReceipt(
        "fixture-owner",
        7,
        8,
        ids,
        "fixture-authorization",
        reference,
        NOW - timedelta(minutes=1),
        NOW + timedelta(minutes=5),
    )


def diamond():
    return [
        edge("a", "root", "left"),
        edge("b", "root", "right"),
        edge("c", "left", "leaf"),
        edge("d", "right", "leaf"),
    ]


def leaf(rows):
    return next(row for row in rows if row["asset_ids"][-1] == "leaf")


def test_validated_alternate_wins_over_unreviewed_and_declared_routes():
    edges = diamond() + [edge("00", "root", "leaf", declared=True)]
    rows, _ = dependency_paths(
        snapshot(edges),
        "root",
        4,
        MAX_OUTPUT,
        receipts=(review("b", "d"),),
        evidence_digest=DIGEST,
    )
    result = leaf(rows)
    assert result["edge_ids"] == ("b", "d")
    assert result["evidence_level"] == "Validated in Authorised Test Environment"
    assert result["validation_refs"] == ("fixture-review",)


@pytest.mark.parametrize(
    "kind",
    [
        "unauthorized",
        "foreign-project",
        "foreign-tenant",
        "foreign-scan",
        "stale",
        "contradiction",
        "other-path",
        "deleted",
        "partial",
        "declared",
        "cycle",
        "wrong-digest",
    ],
)
def test_ineligible_alternate_never_relabels_any_path(kind):
    edges = diamond()
    candidate = review("b", "d")
    supplied = (candidate,)
    if kind == "unauthorized":
        supplied = (replace(candidate, authorization_ref=""),)
    elif kind == "foreign-project":
        supplied = (replace(candidate, project_id=77),)
    elif kind == "foreign-tenant":
        supplied = (replace(candidate, tenant_id="other-owner"),)
    elif kind == "foreign-scan":
        supplied = (replace(candidate, scan_id=88),)
    elif kind == "stale":
        supplied = (replace(candidate, expires_at=NOW - timedelta(seconds=1)),)
    elif kind == "contradiction":
        supplied = (candidate, replace(candidate, outcome="contradicted"))
    elif kind == "other-path":
        supplied = (replace(candidate, edge_ids=("a", "d")),)
    elif kind == "deleted":
        edges.pop()
    elif kind == "declared":
        edges[-1] = edge("d", "right", "leaf", declared=True)
    elif kind == "cycle":
        edges += [edge("cycle", "right", "root")]
        supplied = (replace(candidate, edge_ids=("b", "cycle", "a", "c")),)
    elif kind == "wrong-digest":
        edges[-1] = edges[-1].model_copy(
            update={"evidence_ref": "sbom:" + "d" * 64 + "#d"}
        )
    rows, _ = dependency_paths(
        snapshot(edges, partial=kind == "partial"),
        "root",
        4,
        40,
        receipts=supplied,
        evidence_digest=DIGEST,
    )
    result = leaf(rows)
    assert result["edge_ids"] == ("a", "c")
    assert result["evidence_level"] == "Evidence-backed Path"
    assert all(not row["validation_refs"] for row in rows)


def test_duplicate_edges_and_ordering_choose_stable_shortest_review():
    edges = diamond()
    reviews = (review("b", "d"), review("a", "c", reference="other-review"))
    initial = dependency_paths(
        snapshot(edges), "root", 3, 40, receipts=reviews, evidence_digest=DIGEST
    )
    replay = dependency_paths(
        snapshot(list(reversed(edges)) + [edges[0]]),
        "root",
        3,
        40,
        receipts=tuple(reversed(reviews)),
        evidence_digest=DIGEST,
    )
    assert initial == replay
    assert leaf(initial[0])["edge_ids"] == ("a", "c")


def test_receipts_respect_depth_and_output_bounds():
    edges = [edge(str(i), str(i), str(i + 1)) for i in range(MAX_DEPTH + 1)]
    keys = tuple(row.edge_id for row in edges)
    rows, truncated = dependency_paths(
        snapshot(edges),
        "0",
        MAX_DEPTH,
        MAX_OUTPUT,
        receipts=(review(*keys), review(*keys[:-1])),
        evidence_digest=DIGEST,
    )
    assert len(rows) == MAX_DEPTH and truncated
    assert rows[-1]["validation_refs"] == ("fixture-review",)
    first, truncated = dependency_paths(
        snapshot(edges),
        "0",
        MAX_DEPTH,
        1,
        receipts=(review(*keys[:-1]),),
        evidence_digest=DIGEST,
    )
    assert len(first) == 1 and truncated
