import os

from fastapi import Depends, HTTPException

from services.auth_service import Principal, get_current_principal
from services.db_service import get_project, get_scan


def p2_session(principal: Principal = Depends(get_current_principal)) -> str:
    if os.getenv("P2_CONTEXT_ENABLED", "").lower() != "true":
        raise HTTPException(404, "P2 context is disabled")
    if principal.auth_method != "session":
        raise HTTPException(403, "P2 context requires a user session")
    return principal.user_id


def owned_project(user_id: str, project_id: int) -> None:
    if not get_project(user_id, project_id):
        raise HTTPException(404, "Project not found")


def owned_scan(user_id: str, project_id: int, scan_id: int) -> dict:
    owned_project(user_id, project_id)
    scan = get_scan(user_id, scan_id)
    if not scan or scan["project_id"] != project_id:
        raise HTTPException(404, "Scan not found")
    return scan
