"""Filter graph assets by evidence scoped to the current stored scan."""

from p2.phase01 import store
from p2.phase01.finding_links import finding_inventory
from p2.phase02.graph import Node
from p2.phase04.assessment import resolve_assessment
from p2.phase04.receipts import AssessmentSource


def matching_assets(
    user_id: str,
    project_id: int,
    metadata: dict,
    nodes: tuple[Node, ...],
    severity: str | None,
    reachability: str | None,
    source: AssessmentSource | None = None,
    mode: str | None = None,
) -> dict[str, set[int]]:
    document = store.get_document(
        user_id, project_id, metadata["scan_id"], metadata["digest"]
    )
    engine = {"sca": "trivy", "container": "container"}.get(metadata["scan_type"])
    if not document or not engine:
        return {}
    inventory = finding_inventory(document)
    if not inventory:
        return {}
    ids = set()
    for row in store.scanned_finding_identifiers(
        user_id, project_id, metadata["scan_id"], engine
    ):
        if severity and row["severity"] != severity:
            continue
        if reachability or mode:
            result, assessment_mode = resolve_assessment(
                row, user_id, project_id, source
            )
            if (reachability and (not result or result.status != reachability)) or (
                mode and mode != assessment_mode
            ):
                continue
        ids.add(row["id"])
    return {
        node.id: findings
        for node in nodes
        if node.kind == "package"
        and (findings := ids.intersection(inventory.get(node.identity, ())))
    }
