"""CRUD/read view over the projects table."""

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from psycopg2.errors import ForeignKeyViolation
from pydantic import BaseModel, Field

from services.auth_service import (
    Principal,
    enforce_project_access,
    require_project_scope,
)
from services.db_service import (
    delete_project,
    get_project,
    get_scans_for_project,
    list_projects,
    update_project_context,
)

router = APIRouter(prefix="/api/projects", tags=["projects"])


class ProjectContextUpdate(BaseModel):
    environment: Literal["unknown", "development", "staging", "production"] | None = None
    internet_exposure: Literal["unknown", "internal", "restricted", "public"] | None = None
    business_criticality: Literal["unknown", "low", "medium", "high", "critical"] | None = None
    data_sensitivity: Literal["unknown", "public", "internal", "confidential", "restricted"] | None = None
    owner_team: str | None = Field(default=None, max_length=120)


@router.get("")
def get_projects(principal: Principal = Depends(require_project_scope("projects:read"))):
    projects = list_projects(principal.user_id)
    if principal.project_id is not None:
        projects = [project for project in projects if project["id"] == principal.project_id]
    return {"projects": projects}


@router.get("/{project_id}")
def get_single_project(
    project_id: int,
    principal: Principal = Depends(require_project_scope("projects:read")),
):
    enforce_project_access(principal, project_id)
    user_id = principal.user_id
    project = get_project(user_id, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return project


@router.patch("/{project_id}/context")
def patch_project_context(
    project_id: int,
    body: ProjectContextUpdate,
    principal: Principal = Depends(require_project_scope("projects:write")),
):
    enforce_project_access(principal, project_id)
    values = body.model_dump(exclude_unset=True)
    for field in {"environment", "internet_exposure", "business_criticality", "data_sensitivity"}:
        if field in values and values[field] is None:
            raise HTTPException(status_code=422, detail=f"{field} cannot be null")
    updated = update_project_context(principal.user_id, project_id, values)
    if not updated:
        raise HTTPException(status_code=404, detail="Project not found")
    return updated


@router.get("/{project_id}/scans")
def get_project_scans(
    project_id: int,
    principal: Principal = Depends(require_project_scope("projects:read")),
):
    enforce_project_access(principal, project_id)
    user_id = principal.user_id
    project = get_project(user_id, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return {"project": project, "scans": get_scans_for_project(user_id, project_id)}


@router.delete("/{project_id}")
def remove_project(
    project_id: int,
    principal: Principal = Depends(require_project_scope("projects:write")),
):
    enforce_project_access(principal, project_id)
    try:
        deleted = delete_project(principal.user_id, project_id)
    except ForeignKeyViolation as exc:
        if exc.diag.constraint_name == "p2_evidence_hold_restrict":
            raise HTTPException(409, "Project has evidence under a retention hold") from exc
        raise
    if not deleted:
        raise HTTPException(status_code=404, detail="Project not found")
    return {"status": "deleted", "project_id": project_id}
