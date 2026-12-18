"""Read-only view over findings, lifecycle triage actions, and workspace-
reset actions."""

import logging

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg2.errors import ForeignKeyViolation
from pydantic import BaseModel

from services.auth_service import (
    Principal,
    enforce_project_access,
    require_project_scope,
    require_session,
)
from services.db_service import (
    VALID_FINDING_STATUS,
    delete_all_findings,
    delete_all_workspace_data,
    get_finding,
    get_scan,
    list_duplicate_findings,
    list_findings,
    update_finding,
)

router = APIRouter(prefix="/api/findings", tags=["findings"])
logger = logging.getLogger(__name__)


@router.get("")
def get_findings(
    project_id: int | None = Query(default=None),
    scan_id: int | None = Query(default=None),
    severity: str | None = Query(default=None, description="CRITICAL/HIGH/MEDIUM/LOW"),
    scanner: str | None = Query(default=None),
    status: str | None = Query(default=None, description="Open/Triaged/Fixed/Accepted/False Positive"),
    include_duplicates: bool = Query(
        default=False,
        description="Include duplicate detections, not just canonical findings.",
    ),
    include_false_positives: bool = Query(
        default=False,
        description="Also return findings dismissed as false positives (hidden by default). "
                    "Filtering with status=False Positive shows only those.",
    ),
    q: str | None = Query(default=None),
    limit: int | None = Query(default=None),
    offset: int = Query(default=0, ge=0),
    principal: Principal = Depends(require_project_scope("findings:read")),
):
    project_id = enforce_project_access(principal, project_id)
    user_id = principal.user_id
    if scan_id is not None:
        scan = get_scan(user_id, scan_id)
        if scan:
            enforce_project_access(principal, scan["project_id"])
    if status is not None and status not in VALID_FINDING_STATUS:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid status: {status!r}. Must be one of {sorted(VALID_FINDING_STATUS)}.",
        )

    findings, total = list_findings(
        user_id,
        project_id=project_id,
        scan_id=scan_id,
        severity=severity,
        scanner=scanner,
        status=status,
        q=q,
        limit=limit,
        offset=offset,
        include_duplicates=include_duplicates,
        include_false_positives=include_false_positives,
    )
    return {"count": len(findings), "total": total, "findings": findings}


@router.get("/{finding_id}")
def get_finding_detail(
    finding_id: int,
    principal: Principal = Depends(require_project_scope("findings:read")),
):
    user_id = principal.user_id
    finding = get_finding(user_id, finding_id, project_id=principal.project_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.get("/{finding_id}/duplicates")
def get_finding_duplicates(
    finding_id: int,
    principal: Principal = Depends(require_project_scope("findings:read")),
):
    """Every other detection of the same underlying finding -- what
    answers "is this a duplicate?" / "what else detected it?" from the
    Definition of Done. Empty for a finding nothing else has matched, and
    for a duplicate row itself (duplicates don't have their own
    duplicates -- see its `duplicate_of` field instead)."""
    user_id = principal.user_id
    finding = get_finding(user_id, finding_id, project_id=principal.project_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    return {
        "duplicates": list_duplicate_findings(
            user_id,
            finding_id,
            project_id=principal.project_id,
        )
    }


class UpdateFindingRequest(BaseModel):
    status: str | None = None
    owner: str | None = None
    notes: str | None = None


@router.patch("/{finding_id}")
def patch_finding(
    finding_id: int,
    body: UpdateFindingRequest,
    principal: Principal = Depends(require_project_scope("findings:write")),
):
    """Reviewer triage action: set status (Open/Triaged/Fixed/Accepted/False Positive),
    owner, and/or notes on a finding. Only the fields actually included in
    the request body are changed. Rejected with 400 if aimed at a
    duplicate row -- lifecycle state only lives on the canonical
    finding (see `duplicate_of` on the error, and GET .../duplicates)."""
    try:
        updated = update_finding(
            principal.user_id,
            finding_id,
            status=body.status,
            owner=body.owner,
            notes=body.notes,
            project_id=principal.project_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")
    return updated


@router.delete("")
def clear_findings(
    project_id: int | None = Query(default=None),
    scanner: str | None = Query(default=None),
    principal: Principal = Depends(require_project_scope("findings:write")),
):
    project_id = enforce_project_access(principal, project_id)
    try:
        deleted = delete_all_findings(principal.user_id, project_id=project_id, scanner=scanner)
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed to clear findings (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Workspace cleanup failed.") from None

    return {"deleted": deleted}


@router.delete("/all")
def clear_all_workspace_data(
    user_id: str = Depends(require_session),
):
    """Completely reset the authenticated user's SecureFlow workspace."""
    try:
        deleted = delete_all_workspace_data(user_id)
    except ForeignKeyViolation as exc:
        if exc.diag.constraint_name == "p2_evidence_hold_restrict":
            raise HTTPException(409, "Workspace has evidence under a retention hold") from exc
        logger.error("Failed to clear all workspace data (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Workspace cleanup failed.") from None
    except Exception as exc:  # noqa: BLE001
        logger.error("Failed to clear all workspace data (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Workspace cleanup failed.") from None

    return {"status": "cleared", **deleted}
