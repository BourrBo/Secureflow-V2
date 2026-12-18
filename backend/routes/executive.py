from fastapi import APIRouter, Depends, Query

from integrations import store as integrations_store
from integrations.permissions import require_role_permission
from services.auth_service import (
    Principal,
    enforce_project_access,
    require_project_scope,
)
from services.db_service import get_executive_summary

router = APIRouter(prefix="/api/executive", tags=["executive"])


@router.get("/summary")
def executive_summary(
    project_id: int | None = Query(default=None),
    organization_id: int | None = Query(default=None),
    principal: Principal = Depends(require_project_scope("reports:read")),
):
    project_id = enforce_project_access(principal, project_id)

    if organization_id is not None:
        role = integrations_store.role_for(organization_id, principal.user_id)
        require_role_permission(role, "reports:read")

    summary = get_executive_summary(
        principal.user_id,
        project_id=project_id,
    )
    summary["scope"] = {
        "project_id": project_id,
        "organization_id": organization_id,
    }
    summary["organization_filter"] = (
        "Organization membership validated; core project data has no organization mapping."
        if organization_id is not None
        else "No organization selected."
    )
    return summary
