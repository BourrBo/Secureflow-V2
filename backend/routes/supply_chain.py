"""CycloneDX SBOM and human-reviewed VEX endpoints."""
import json
import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field

from services.auth_service import require_scope
from services.db_service import (
    get_finding,
    get_latest_sbom,
    get_project,
    list_vex_history,
    list_vex_statements,
    save_vex_statement,
)
from services.sbom_service import build_vex_document

router = APIRouter(tags=["supply-chain"])

VEX_JUSTIFICATIONS = {
    "code_not_present", "code_not_reachable", "requires_configuration",
    "requires_dependency", "requires_environment", "protected_by_compiler",
    "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control",
}


def _download(document: dict, name: str) -> Response:
    safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "-", name).strip("-.") or "project"
    return Response(
        content=json.dumps(document, ensure_ascii=False, separators=(",", ":")),
        media_type="application/vnd.cyclonedx+json",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}.cdx.json"'},
    )


@router.get("/api/projects/{project_id}/sbom")
def download_project_sbom(
    project_id: int,
    user_id: str = Depends(require_scope("reports:read")),
):
    project = get_project(user_id, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    record = get_latest_sbom(user_id, project_id)
    if not record:
        raise HTTPException(status_code=404, detail="No SBOM is available yet. Run an SCA or container scan first.")
    return _download(record["document"], f"{project['name']}-sbom")


@router.get("/api/projects/{project_id}/sbom/summary")
def get_project_sbom_summary(
    project_id: int,
    user_id: str = Depends(require_scope("reports:read")),
):
    project = get_project(user_id, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    record = get_latest_sbom(user_id, project_id)
    if not record:
        return {"available": False}
    document = record["document"]
    source_records: dict[str, dict] = {}
    for prop in document.get("metadata", {}).get("properties", []):
        match = re.fullmatch(r"secureflow:source:(\d+):(path|sha256)", str(prop.get("name", "")))
        if match and prop.get("value"):
            source_records.setdefault(match.group(1), {})[match.group(2)] = prop["value"]
    sources = [source_records[key] for key in sorted(source_records, key=int) if source_records[key].get("path")]
    targets = {
        prop.get("value")
        for component in document.get("components", [])
        for prop in component.get("properties", [])
        if prop.get("name") == "secureflow:source-target" and prop.get("value")
    }
    return {
        "available": True,
        "generated_at": record["created_at"],
        "scan_id": record["scan_id"],
        "component_count": len(document.get("components", [])),
        "vulnerability_count": len(document.get("vulnerabilities", [])),
        "source_targets": sorted(targets),
        "source_files": sources,
        "inventory_scope": "incomplete",
    }


@router.get("/api/projects/{project_id}/vex")
def get_project_vex_statements(
    project_id: int,
    user_id: str = Depends(require_scope("findings:read")),
):
    if not get_project(user_id, project_id):
        raise HTTPException(status_code=404, detail="Project not found")
    return {"statements": list_vex_statements(user_id, project_id)}


@router.get("/api/projects/{project_id}/vex/export")
def download_project_vex(
    project_id: int,
    user_id: str = Depends(require_scope("reports:read")),
):
    project = get_project(user_id, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    record = get_latest_sbom(user_id, project_id)
    if not record:
        raise HTTPException(status_code=404, detail="No SBOM is available yet. Run an SCA or container scan first.")
    statements = list_vex_statements(user_id, project_id)
    if not statements:
        raise HTTPException(status_code=404, detail="No reviewed VEX statements are available for this project.")
    document = build_vex_document(record["document"], statements)
    document.setdefault("metadata", {}).setdefault("properties", []).append(
        {"name": "secureflow:vex:authority", "value": "native-finding-review"}
    )
    response = _download(document, f"{project['name']}-vex")
    response.headers["X-SecureFlow-VEX-State"] = "native-review"
    return response


@router.get("/api/findings/{finding_id}/vex")
def get_finding_vex_history(
    finding_id: int,
    user_id: str = Depends(require_scope("findings:read")),
):
    if not get_finding(user_id, finding_id):
        raise HTTPException(status_code=404, detail="Finding not found")
    return {"statements": list_vex_history(user_id, finding_id)}


class VexStatementRequest(BaseModel):
    status: Literal["affected", "not_affected", "under_investigation", "fixed"]
    justification: str | None = None
    statement: str = Field(min_length=3, max_length=4000)


@router.put("/api/findings/{finding_id}/vex")
def put_finding_vex_statement(
    finding_id: int,
    body: VexStatementRequest,
    user_id: str = Depends(require_scope("projects:write")),
):
    if body.status == "not_affected" and body.justification not in VEX_JUSTIFICATIONS:
        raise HTTPException(status_code=422, detail="A valid CycloneDX justification is required for not_affected.")
    if body.status != "not_affected" and body.justification is not None:
        raise HTTPException(status_code=422, detail="Justification is only supported with not_affected status.")
    try:
        saved = save_vex_statement(user_id, finding_id, body.status, body.justification, body.statement.strip())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not saved:
        raise HTTPException(status_code=404, detail="Finding not found")
    return saved
