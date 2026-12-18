import hashlib
from collections import Counter

from pydantic import BaseModel

from p2.phase00.contracts import GraphEdge
from p2.phase01.evidence import (
    EvidenceDocument,
    canonical_purl,
    digest_pinned_reference,
)
from p2.phase02.identity import (
    AssetKind,
    application_id,
    image_id,
    package_id,
    repository_id,
)

MAX_NODES = 2500
MAX_EDGES = 10000
MAX_OUTPUT = 500
MAX_DEPTH = 6
EXTRACTOR_VERSION = "sbom-graph/1.1"


class Node(BaseModel):
    id: str
    kind: AssetKind
    label: str
    identity: str
    evidence_refs: tuple[str, ...]


class Snapshot(BaseModel):
    nodes: tuple[Node, ...]
    edges: tuple[GraphEdge, ...]
    orphan_refs: tuple[str, ...]
    duplicate_refs: tuple[str, ...]
    skipped_components: int
    partial: bool


def project_sbom(
    tenant: str,
    project: int,
    scan: int,
    document: EvidenceDocument,
    *,
    check_budget=None,
) -> Snapshot:
    nodes: dict[str, Node] = {}
    reference_counts: Counter[str] = Counter()
    by_ref: dict[str, str] = {}
    missing: set[str] = set()
    skipped = 0
    processed_components = 0
    components = list(document.bom.get("components", []))
    if document.origin == "trivy":
        properties = {
            prop["name"]: prop["value"]
            for prop in document.bom.get("metadata", {}).get("properties", [])
        }
        repository = properties.get("secureflow:repository:url")
        revision = properties.get("secureflow:repository:commit")
        if repository and revision:
            asset_id = repository_id(tenant, repository, revision)
            nodes[asset_id] = Node(
                id=asset_id,
                kind="repository",
                label=repository,
                identity=f"{repository}@{revision}",
                evidence_refs=(f"sbom:{document.digest}#repository-revision",),
            )
        for prop in document.bom.get("metadata", {}).get("properties", []):
            if prop.get("name") != "secureflow:image:reference":
                continue
            reference = prop.get("value") or ""
            try:
                pinned = digest_pinned_reference(reference, [])
            except ValueError:
                continue
            identity = pinned.split("@", 1)[1]
            asset_id = image_id(tenant, identity)
            nodes[asset_id] = Node(
                id=asset_id,
                kind="image",
                label=pinned.split("@", 1)[0],
                identity=identity,
                evidence_refs=(f"sbom:{document.digest}#image-reference",),
            )
    root = document.bom.get("metadata", {}).get("component")
    if root:
        components.append(root)

    while components:
        if check_budget:
            check_budget()
        processed_components += 1
        if processed_components > MAX_NODES * 2:
            raise ValueError("SBOM exceeds the graph component work limit")
        component = components.pop()
        components.extend(component.get("components", []))
        ref = component.get("bom-ref")
        if ref:
            reference_counts[ref] += 1
        try:
            purl = canonical_purl(component.get("purl") or "")
        except ValueError:
            if component is root and ref and root["type"] == "application":
                asset_id = application_id(tenant, project, ref)
                kind, identity = "application", f"cyclonedx-root:{ref}"
            else:
                skipped += 1
                continue
        else:
            asset_id = package_id(tenant, purl)
            kind, identity = "package", purl
        label = component.get("name") or identity
        evidence_ref = f"sbom:{document.digest}#{ref or identity}"
        existing = nodes.get(asset_id)
        nodes[asset_id] = Node(
            id=asset_id,
            kind=kind,
            label=min(label, existing.label) if existing else label,
            identity=identity,
            evidence_refs=tuple(
                sorted(
                    set((*(existing.evidence_refs if existing else ()), evidence_ref))
                )
            ),
        )
        if len(nodes) > MAX_NODES:
            raise ValueError("SBOM exceeds the graph node limit")
        if ref:
            by_ref[ref] = asset_id

    duplicates = {ref for ref, count in reference_counts.items() if count > 1}
    for ref in duplicates:
        by_ref.pop(ref, None)
    edges: dict[str, GraphEdge] = {}
    processed_dependencies = 0
    for relation in document.bom.get("dependencies", []):
        if check_budget:
            check_budget()
        source_ref = relation["ref"]
        source = by_ref.get(source_ref)
        if source is None:
            missing.add(source_ref)
            continue
        for target_ref in relation.get("dependsOn", []):
            if check_budget:
                check_budget()
            processed_dependencies += 1
            if processed_dependencies > MAX_EDGES * 2:
                raise ValueError("SBOM exceeds the graph dependency work limit")
            target = by_ref.get(target_ref)
            if target is None:
                missing.add(target_ref)
            elif source != target:
                identity = f"{project}:{scan}:{document.digest}:{source}:{target}"
                edge_id = hashlib.sha256(identity.encode()).hexdigest()
                evidence_ref = f"sbom:{document.digest}#{source_ref}->{target_ref}"
                existing = edges.get(edge_id)
                if existing and existing.evidence_ref <= evidence_ref:
                    continue
                edges[edge_id] = GraphEdge(
                    tenant_id=tenant,
                    project_id=project,
                    scan_id=scan,
                    edge_id=edge_id,
                    source_asset_id=source,
                    target_asset_id=target,
                    relationship_type="DEPENDS_ON",
                    evidence_type="SBOM_DEPENDENCY",
                    evidence_ref=evidence_ref,
                    evidence_level="PARSED"
                    if document.origin == "trivy"
                    else "DECLARED",
                    evidence_origin=document.origin,
                    extractor_version=EXTRACTOR_VERSION,
                    observed_at=document.observed_at,
                )
                if len(edges) > MAX_EDGES:
                    raise ValueError("SBOM exceeds the graph edge limit")
    return Snapshot(
        nodes=tuple(nodes[key] for key in sorted(nodes)),
        edges=tuple(edges[key] for key in sorted(edges)),
        orphan_refs=tuple(sorted(missing)),
        duplicate_refs=tuple(sorted(duplicates)),
        skipped_components=skipped,
        partial=bool(
            missing or duplicates or skipped or document.bom.get("compositions")
        ),
    )
