from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg2.errors import LockNotAvailable, QueryCanceled

from p2.phase00.contracts import REACHABILITY_STATUSES, Scanner
from p2.phase01 import store as sbom_store
from p2.phase01.access import owned_project
from p2.phase01.finding_links import stored_finding_ids
from p2.phase01.routes import Digest, RecordId, Session
from p2.phase02 import store
from p2.phase02.graph import MAX_DEPTH, MAX_NODES, MAX_OUTPUT
from p2.phase02.identity import AssetKind
from p2.phase03.asset_filters import matching_assets
from p2.phase03.budget import graph_capacity
from p2.phase03.context import (
    GraphContextSource,
    GraphScope,
    graph_context_source,
    verified_context,
)
from p2.phase03.legacy_context import legacy_with_evidence
from p2.phase03.paths import dependency_paths
from p2.phase03.references import public_reference
from p2.phase03.validation_source import reviewed_paths
from p2.phase04.receipts import AssessmentSource, assessment_source
from services.db_service import get_project

router = APIRouter(
    prefix="/api/p2/v1/projects/{project_id}/graph",
    tags=["p2-graph"],
    dependencies=[Depends(graph_capacity)],
)
AssetId = Annotated[str | None, Query(pattern=r"^[a-f0-9]{64}$")]
EvidenceLevel = Literal["DECLARED", "PARSED", "INFERRED", "VALIDATED"]
Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
RECORDED_REACHABILITY = frozenset().union(*REACHABILITY_STATUSES.values())
AssessmentMode = Literal[
    "passive", "evidence_backed", "declared", "validated", "inconclusive"
]
ContextSource = Annotated[GraphContextSource | None, Depends(graph_context_source)]


@router.get("/legacy-context")
def legacy_context(project_id: RecordId, user_id: Session):
    project = get_project(user_id, project_id)
    if project is None:
        raise HTTPException(404, "Project not found")
    return legacy_with_evidence(user_id, project)


def _snapshot(user_id: str, project_id: int, scanner: Scanner | None):
    owned_project(user_id, project_id)
    try:
        return store.latest(user_id, project_id, scanner)
    except (LockNotAvailable, QueryCanceled) as exc:
        raise HTTPException(
            503, "Graph read exceeded its database budget", headers={"Retry-After": "1"}
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            409, "Stored graph must be rebuilt for the current limits"
        ) from exc


@router.post("/rebuild/{scan_id}/{digest}")
def rebuild(project_id: RecordId, scan_id: RecordId, digest: Digest, user_id: Session):
    try:
        snapshot = store.rebuild(user_id, project_id, scan_id, digest)
    except store.RebuildInProgress as exc:
        raise HTTPException(409, "A graph rebuild is already in progress") from exc
    except (LockNotAvailable, QueryCanceled, store.RebuildBudgetExpired) as exc:
        raise HTTPException(
            503,
            "Graph rebuild exceeded its work budget",
            headers={"Retry-After": "1"},
        ) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if snapshot is None:
        raise HTTPException(404, "SBOM not found")
    return {
        "schema_version": "1.0",
        "nodes": len(snapshot.nodes),
        "edges": len(snapshot.edges),
        "partial": snapshot.partial,
        "orphan_refs": snapshot.orphan_refs,
        "duplicate_refs": snapshot.duplicate_refs,
        "skipped_components": snapshot.skipped_components,
    }


@router.get("")
def graph(
    project_id: RecordId,
    user_id: Session,
    context_source: ContextSource,
    assessment: Annotated[AssessmentSource | None, Depends(assessment_source)],
    asset: AssetId = None,
    kind: AssetKind | None = None,
    evidence_level: EvidenceLevel | None = None,
    scanner: Scanner | None = None,
    severity: Severity | None = None,
    reachability: Annotated[str | None, Query(max_length=64)] = None,
    assessment_mode: AssessmentMode | None = None,
    environment: Annotated[str | None, Query(min_length=1, max_length=80)] = None,
    kev: bool | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
    offset: Annotated[int, Query(ge=0, le=MAX_NODES)] = 0,
):
    if reachability is not None and reachability not in RECORDED_REACHABILITY:
        raise HTTPException(422, "Unsupported reachability status")
    current = _snapshot(user_id, project_id, scanner)
    if current is None:
        return {
            "schema_version": "1.0",
            "state": "empty",
            "nodes": [],
            "edges": [],
            "next_offset": None,
            "unavailable_filters": [
                name
                for name, value in (("environment", environment), ("kev", kev))
                if value is not None
            ],
        }
    metadata, snapshot = current
    scope = GraphScope(user_id, project_id, metadata["scan_id"], metadata["digest"])
    environments, risks = verified_context(context_source, scope, snapshot)
    kev_available = any(
        risk.cisa_kev is not None for records in risks.values() for risk in records
    )
    unavailable_filters = []
    if environment is not None and not environments:
        unavailable_filters.append("environment")
    if kev is not None and not kev_available:
        unavailable_filters.append("kev")
    nodes = {node.id: node for node in snapshot.nodes}
    if asset is not None and asset not in nodes:
        raise HTTPException(404, "Asset not found")
    reviews = []
    finding_ids = []
    if asset is not None and nodes[asset].kind == "package":
        reviews = sbom_store.latest_product_reviews(
            user_id,
            project_id,
            metadata["scan_id"],
            metadata["digest"],
            nodes[asset].identity,
        )
        document = sbom_store.get_document(
            user_id, project_id, metadata["scan_id"], metadata["digest"]
        )
        if document:
            finding_ids = sbom_store.live_finding_ids(
                user_id,
                project_id,
                metadata["scan_id"],
                stored_finding_ids(document, nodes[asset].identity),
            )
    edges = [
        edge
        for edge in snapshot.edges
        if (asset is None or asset in (edge.source_asset_id, edge.target_asset_id))
        and (evidence_level is None or edge.evidence_level == evidence_level)
        and (
            kind is None
            or kind
            in (nodes[edge.source_asset_id].kind, nodes[edge.target_asset_id].kind)
        )
    ]
    related = {
        endpoint
        for edge in edges
        for endpoint in (edge.source_asset_id, edge.target_asset_id)
    }
    matches = None
    if severity or reachability or assessment_mode:
        matches = matching_assets(
            user_id,
            project_id,
            metadata,
            snapshot.nodes,
            severity,
            reachability,
            assessment,
            assessment_mode,
        )
    candidates = [
        node
        for node in snapshot.nodes
        if (kind is None or node.kind == kind)
        and (matches is None or node.id in matches)
        and (
            environment is None
            or (node.id in environments and environments[node.id].name == environment)
        )
        and (
            kev is None
            or any(
                risk.cisa_kev is kev
                and (matches is None or risk.finding_id in matches[node.id])
                for risk in risks.get(node.id, ())
            )
        )
        and (
            (asset is None and evidence_level is None)
            or node.id == asset
            or node.id in related
        )
    ]
    page = candidates[offset : offset + limit]
    selected = {node.id for node in page}
    matching = selected.copy()
    if asset:
        selected.add(asset)
        if all(node.id != asset for node in page):
            page.append(nodes[asset])
    visible_edges = [
        edge
        for edge in edges
        if edge.source_asset_id in selected and edge.target_asset_id in selected
    ]
    if asset is None:
        adjacent = [
            edge
            for edge in edges
            if edge.source_asset_id in selected or edge.target_asset_id in selected
        ]
        visible_edges = adjacent[:MAX_OUTPUT]
        endpoints = {
            endpoint
            for edge in visible_edges
            for endpoint in (edge.source_asset_id, edge.target_asset_id)
        }
        page.extend(
            nodes[node_id] for node_id in sorted(endpoints - selected)[:MAX_OUTPUT]
        )
        included = {node.id for node in page}
        visible_edges = [
            edge
            for edge in visible_edges
            if edge.source_asset_id in included and edge.target_asset_id in included
        ]
    return {
        "schema_version": "1.0",
        "state": "partial" if snapshot.partial else "ready",
        "scan_id": metadata["scan_id"],
        "observed_at": metadata["observed_at"],
        "extractor_version": metadata.get("extractor_version"),
        "provenance": {
            "sbom_digest": metadata["digest"],
            "input_digest": metadata["input_digest"],
            "origin": metadata["origin"],
            "engine_version": metadata["engine_version"],
            "scanner": metadata["scan_type"],
        },
        "vex_reviews": reviews,
        "finding_ids": finding_ids,
        "environment_options": sorted({row.name for row in environments.values()}),
        "kev_available": kev_available,
        "kev_freshness": "unavailable",
        "unavailable_filters": unavailable_filters,
        "context_asset_ids": sorted({node.id for node in page} - matching),
        "selected_environment": environments.get(asset),
        "selected_risk": risks.get(asset, ()),
        "nodes": [
            node.model_copy(
                update={
                    "identity": f"cyclonedx-root:{node.id}"
                    if node.kind == "application"
                    else node.identity,
                    "evidence_refs": tuple(
                        safe
                        for ref in node.evidence_refs
                        if (safe := public_reference(ref))
                    ),
                }
            )
            for node in page
        ],
        "edges": [
            edge.model_copy(
                update={"evidence_ref": public_reference(edge.evidence_ref)}
            )
            for edge in visible_edges[:MAX_OUTPUT]
        ],
        "next_offset": offset + limit if offset + limit < len(candidates) else None,
    }


@router.get("/paths/{asset_id}")
def paths(
    project_id: RecordId,
    asset_id: Digest,
    user_id: Session,
    context_source: ContextSource,
    scanner: Scanner | None = None,
    depth: Annotated[int, Query(ge=1, le=MAX_DEPTH)] = 3,
    limit: Annotated[int, Query(ge=1, le=100)] = 30,
    scan_id: Annotated[int | None, Query(gt=0)] = None,
    sbom_digest: Annotated[str | None, Query(pattern=r"^[a-f0-9]{64}$")] = None,
):
    if (scan_id is None) != (sbom_digest is None):
        raise HTTPException(422, "Supply both the graph scan ID and SBOM digest")
    current = _snapshot(user_id, project_id, scanner)
    if current is None:
        raise HTTPException(404, "Asset not found")
    metadata, snapshot = current
    if scan_id is not None and (scan_id, sbom_digest) != (
        metadata["scan_id"],
        metadata["digest"],
    ):
        raise HTTPException(
            409, "The graph snapshot changed. Refresh the graph and retry"
        )
    if all(node.id != asset_id for node in snapshot.nodes):
        raise HTTPException(404, "Asset not found")
    scope = GraphScope(user_id, project_id, metadata["scan_id"], metadata["digest"])
    _, risks = verified_context(context_source, scope, snapshot)
    results, truncated = dependency_paths(
        snapshot,
        asset_id,
        depth,
        limit,
        risk_by_asset=risks,
        receipts=reviewed_paths(scope),
        evidence_digest=scope.digest,
    )
    for result in results:
        result["evidence_refs"] = tuple(
            public_reference(ref) for ref in result["evidence_refs"]
        )
    return {
        "schema_version": "1.0",
        "paths": results,
        "truncated": truncated,
        "partial": snapshot.partial,
    }
