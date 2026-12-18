"""Project-scoped graph and attack-path candidates."""

from fastapi import APIRouter, Depends, HTTPException, Query

from services.attack_path_service import build_project_attack_paths
from services.auth_service import require_scope
from services.db_service import get_project

router = APIRouter(prefix="/api/attack-paths", tags=["attack-paths"])


@router.get("")
def get_attack_paths(
    project_id: int = Query(..., gt=0),
    user_id: str = Depends(require_scope("projects:read")),
):
    project = get_project(user_id, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    return build_project_attack_paths(user_id, project)
