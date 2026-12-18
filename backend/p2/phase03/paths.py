from collections import defaultdict, deque
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from p2.phase00.contracts import GraphEdge
from p2.phase02.graph import MAX_DEPTH, MAX_OUTPUT, Snapshot


@dataclass(frozen=True)
class VerifiedPathReceipt:
    """Adapter input from a reviewer that already verified an authorized record."""

    tenant_id: str
    project_id: int
    scan_id: int
    edge_ids: tuple[str, ...]
    authorization_ref: str
    receipt_ref: str
    observed_at: datetime | None = None
    expires_at: datetime | None = None
    outcome: str = "verified"

    def matches(self, edges: tuple[GraphEdge, ...]) -> bool:
        now = datetime.now(UTC)
        return (
            bool(self.authorization_ref.strip() and self.receipt_ref.strip())
            and self.observed_at is not None
            and self.observed_at.utcoffset() is not None
            and self.expires_at is not None
            and self.expires_at.utcoffset() is not None
            and self.observed_at
            <= now
            < self.expires_at
            <= self.observed_at + timedelta(days=1)
            and all(edge.observed_at <= self.observed_at for edge in edges)
            and tuple(edge.edge_id for edge in edges) == self.edge_ids
            and all(
                (edge.tenant_id, edge.project_id, edge.scan_id)
                == (self.tenant_id, self.project_id, self.scan_id)
                for edge in edges
            )
        )


@dataclass(frozen=True)
class FindingRisk:
    """Projection of one existing P1 explanation for a linked finding."""

    finding_id: int
    risk_score: float | None
    score_version: str | None
    cisa_kev: bool | None

    def ordering_key(self) -> tuple[float, bool]:
        score = self.risk_score if self.risk_score is not None else -float("inf")
        return score, self.cisa_kev is True


def _parsed_dependency(edge: GraphEdge) -> bool:
    return (
        edge.relationship_type == "DEPENDS_ON"
        and edge.evidence_type == "SBOM_DEPENDENCY"
        and edge.evidence_ref.startswith("sbom:")
        and edge.evidence_level in {"PARSED", "VALIDATED"}
        and edge.evidence_origin == "trivy"
    )


def _reviewed_route(
    root: str, edge_ids: tuple[str, ...], edges_by_id: dict[str, GraphEdge]
) -> tuple[tuple[str, ...], tuple[GraphEdge, ...]] | None:
    nodes = [root]
    edges = []
    for edge_id in edge_ids:
        edge = edges_by_id.get(edge_id)
        if (
            edge is None
            or edge.source_asset_id != nodes[-1]
            or edge.target_asset_id in nodes
            or not _parsed_dependency(edge)
        ):
            return None
        nodes.append(edge.target_asset_id)
        edges.append(edge)
    return tuple(nodes), tuple(edges)


def dependency_paths(
    snapshot: Snapshot,
    root: str,
    depth: int,
    limit: int,
    *,
    receipts: tuple[VerifiedPathReceipt, ...] = (),
    risk_by_asset: Mapping[str, tuple[FindingRisk, ...]] | None = None,
    evidence_digest: str | None = None,
) -> tuple[list[dict], bool]:
    if not 1 <= depth <= MAX_DEPTH or not 1 <= limit <= MAX_OUTPUT:
        raise ValueError("Path search exceeds graph bounds")
    outgoing = defaultdict(list)
    labels = {node.id: node.label for node in snapshot.nodes}
    edges_by_id: dict[str, GraphEdge] = {}
    for edge in sorted(snapshot.edges, key=lambda item: item.edge_id):
        if (
            edge.relationship_type != "DEPENDS_ON"
            or not edge.evidence_ref.strip()
            or edge.edge_id in edges_by_id
            or (
                labels
                and (
                    edge.source_asset_id not in labels
                    or edge.target_asset_id not in labels
                )
            )
            or (
                evidence_digest is not None
                and not edge.evidence_ref.startswith(f"sbom:{evidence_digest}#")
            )
        ):
            continue
        edges_by_id[edge.edge_id] = edge
        outgoing[edge.source_asset_id].append(edge)

    def describe(nodes, edges, level, validation_refs=()):
        risk = None
        if risk_by_asset:
            risk = max(
                (row for node in nodes for row in risk_by_asset.get(node, ())),
                key=FindingRisk.ordering_key,
                default=None,
            )
        return {
            "asset_ids": nodes,
            "asset_labels": tuple(labels.get(node, node) for node in nodes),
            "edge_ids": tuple(edge.edge_id for edge in edges),
            "evidence_level": level,
            "evidence_origins": tuple(sorted({edge.evidence_origin for edge in edges})),
            "evidence_refs": tuple(edge.evidence_ref for edge in edges),
            "validation_refs": validation_refs,
            "risk": risk,
        }

    pending = deque([(root, (root,), (), True)])
    visited = {(root, True), (root, False)}
    paths_by_asset = {}
    truncated = False
    while pending:
        node_id, nodes, edges, substantiated = pending.popleft()
        # A short declared shortcut must not hide a longer parsed path.
        # BFS still visits each asset at most once at each evidence strength.
        if edges and (substantiated or node_id not in paths_by_asset):
            level = "Evidence-backed Path" if substantiated else "Potential Lead"
            paths_by_asset[node_id] = describe(nodes, edges, level)
        if len(edges) >= depth:
            truncated |= any(
                edge.target_asset_id not in nodes
                and (
                    edge.target_asset_id,
                    substantiated and _parsed_dependency(edge),
                )
                not in visited
                for edge in outgoing[node_id]
            )
            continue
        for edge in outgoing[node_id]:
            target = edge.target_asset_id
            supported = substantiated and _parsed_dependency(edge)
            state = (target, supported)
            if target not in nodes and state not in visited:
                visited.add(state)
                pending.append((target, (*nodes, target), (*edges, edge), supported))
    # Replay only exact reviewed edge sequences. This preserves eligible alternates
    # without expanding the search frontier or enumerating paths through a dense graph.
    reviews = defaultdict(list)
    if not snapshot.partial:
        for receipt in receipts:
            if 1 <= len(receipt.edge_ids) <= depth:
                reviews[receipt.edge_ids].append(receipt)
    validated_assets = set()
    for edge_ids in sorted(reviews, key=lambda ids: (len(ids), ids)):
        route = _reviewed_route(root, edge_ids, edges_by_id)
        if route is None:
            continue
        nodes, edges = route
        target = nodes[-1]
        if target in validated_assets:
            continue
        matching = [receipt for receipt in reviews[edge_ids] if receipt.matches(edges)]
        if matching and all(receipt.outcome == "verified" for receipt in matching):
            paths_by_asset[target] = describe(
                nodes,
                edges,
                "Validated in Authorised Test Environment",
                tuple(sorted({receipt.receipt_ref for receipt in matching})),
            )
            validated_assets.add(target)
    results = list(paths_by_asset.values())
    if risk_by_asset:
        results.sort(
            key=lambda path: (
                path["risk"].ordering_key() if path["risk"] else (-float("inf"), False)
            ),
            reverse=True,
        )
    return results[:limit], truncated or len(results) > limit
