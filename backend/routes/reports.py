"""
routes/reports.py

POST /api/reports/pdf
    Accepts the findings array the frontend already has in memory (from a
    completed scan) plus a scan_type label, and returns a downloadable PDF
    report formatted in the ISO/IEC 27001:2022 style (cover page + findings
    table + Annex A control reference appendix).
"""

import json
import logging

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel

from models.finding import Finding
from services.auth_service import (
    Principal,
    enforce_project_access,
    require_project_scope,
)
from services.db_service import get_project, get_scan, list_findings, list_scans
from services.report_service import generate_pdf_report
from services.sarif_service import findings_to_sarif

router = APIRouter()

logger = logging.getLogger(__name__)


class ReportRequest(BaseModel):
    findings: list[Finding]
    scan_type: str = "all"          # "sast" | "sca" | "iac" | "secrets" | "all"
    repo_label: str | None = ""  # e.g. repo URL or uploaded file name, shown on the cover page
    project_id: int | None = None

    # VAPT "Closing Report" metadata — all optional, sensible defaults applied
    client_name: str | None = "Client"
    client_contact: str | None = ""
    client_email: str | None = ""
    prepared_by: str | None = "SecureFlow Automated Platform"
    reviewed_by: str | None = "SecureFlow Automated Platform"
    released_by: str | None = "SecureFlow Automated Platform"
    doc_version: str | None = "1.0"


def _require_report_tenant(principal: Principal) -> None:
    if principal.organization_id is not None:
        raise HTTPException(
            status_code=403,
            detail=(
                "Organization-scoped reports are unavailable until scan "
                "projects are linked to an organization"
            ),
        )


def _get_authorized_report_scan(
    principal: Principal,
    scan_id: int,
) -> tuple[dict, dict]:
    _require_report_tenant(principal)
    scan = get_scan(principal.user_id, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    enforce_project_access(principal, scan["project_id"])
    project = get_project(principal.user_id, scan["project_id"])
    if not project:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan, project


@router.post("/api/reports/pdf")
def generate_report(
    request: ReportRequest,
    principal: Principal = Depends(require_project_scope("reports:read")),
):
    _require_report_tenant(principal)
    if principal.project_id is not None and request.project_id is None:
        raise HTTPException(status_code=403, detail="A project_id is required for this API key")
    project_id = enforce_project_access(principal, request.project_id)
    if project_id is not None and not get_project(principal.user_id, project_id):
        raise HTTPException(status_code=404, detail="Project not found")
    try:
        findings_dicts = [f.model_dump() for f in request.findings]
        pdf_bytes = generate_pdf_report(
            findings=findings_dicts,
            scan_type=request.scan_type,
            repo_label=request.repo_label or "",
            client_name=request.client_name or "Client",
            client_contact=request.client_contact or "",
            client_email=request.client_email or "",
            prepared_by=request.prepared_by or "SecureFlow Automated Platform",
            reviewed_by=request.reviewed_by or "SecureFlow Automated Platform",
            released_by=request.released_by or "SecureFlow Automated Platform",
            doc_version=request.doc_version or "1.0",
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("PDF report generation failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Report generation failed.") from None

    filename = f"secureflow_{request.scan_type}_vapt_report.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ── Phase 2 — list past scans, regenerate a PDF from stored findings ──

@router.get("/api/reports")
def get_reports(
    project_id: int | None = None,
    principal: Principal = Depends(require_project_scope("reports:read")),
):
    """Lists every completed (report-able) scan belonging to the
    signed-in user, instead of only being able to generate a PDF
    on-the-fly right after a scan finishes."""
    _require_report_tenant(principal)
    project_id = enforce_project_access(principal, project_id)
    if project_id is not None and not get_project(principal.user_id, project_id):
        raise HTTPException(status_code=404, detail="Project not found")
    scans = list_scans(principal.user_id, project_id=project_id)
    return {"count": len(scans), "reports": scans}


@router.get("/api/reports/{scan_id}/pdf")
def regenerate_report(
    scan_id: int,
    principal: Principal = Depends(require_project_scope("reports:read")),
):
    """Rebuilds the same ISO 27001-style PDF for a past scan, using the
    findings already stored in the DB — no re-scanning required. Only
    works for scans owned by the signed-in user."""
    user_id = principal.user_id
    scan, project = _get_authorized_report_scan(principal, scan_id)
    findings, _total = list_findings(user_id, scan_id=scan_id, exclude_statuses=["False Positive"])

    try:
        pdf_bytes = generate_pdf_report(
            findings=findings,
            scan_type=scan["scan_type"],
            repo_label=(project or {}).get("repo_url") or (project or {}).get("name", ""),
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("PDF report regeneration failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Report generation failed.") from None

    filename = f"secureflow_{scan['scan_type']}_scan{scan_id}_vapt_report.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/api/reports/{scan_id}/sarif")
def report_sarif(
    scan_id: int,
    principal: Principal = Depends(require_project_scope("reports:read")),
):
    """SARIF 2.1.0 export of a past scan's findings -- the format GitHub
    Code Scanning / GitLab natively render as inline PR annotations."""
    user_id = principal.user_id
    _scan, _project = _get_authorized_report_scan(principal, scan_id)
    findings, _total = list_findings(user_id, scan_id=scan_id, exclude_statuses=["False Positive"])
    sarif = findings_to_sarif(findings)
    filename = f"secureflow_scan{scan_id}.sarif"

    return Response(
        content=json.dumps(sarif),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/api/reports/{scan_id}/json")
def report_json(
    scan_id: int,
    principal: Principal = Depends(require_project_scope("reports:read")),
):
    """Raw JSON export of a past scan's findings -- for teams that want
    to pipe results into their own tooling instead of PDF/SARIF."""
    user_id = principal.user_id
    scan, _project = _get_authorized_report_scan(principal, scan_id)
    findings, _total = list_findings(user_id, scan_id=scan_id)
    filename = f"secureflow_scan{scan_id}.json"

    return Response(
        content=json.dumps({"scan": scan, "findings": findings}, default=str),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
