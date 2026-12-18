"""
services/entitlements.py

`require_module("sast")` -- FastAPI dependency that lets a request through
only if the installed license includes that module. Enforced on the BACKEND:
hiding a tab in the frontend is cosmetic, this is the real gate.

Drop-in replacement for `require_scope(...)` / `get_current_user_id`:
it still authenticates the caller and still enforces the API-key scope, and
returns the user id exactly like they do.
"""

from fastapi import Depends, HTTPException

from services.auth_service import Principal, get_current_user_id, require_project_scope, require_scope
from services.license_service import get_license


def require_module(module: str, scope: str | None = "scans:run"):
    base_dependency = require_scope(scope) if scope else get_current_user_id

    def dependency(user_id: str = Depends(base_dependency)) -> str:
        lic = get_license()
        if not lic.allows(module):
            reason = lic.error or f"The '{module}' module is not included in this license."
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "module_not_licensed",
                    "module": module,
                    "message": f"{module.upper()} is not enabled for this installation. {reason}",
                },
            )
        return user_id

    return dependency


def require_module_principal(module: str, scope: str = "scans:run"):
    """License gate + project-scoped auth: returns the caller's Principal.

    Combines V2 module licensing with the hardened project-scope/API-key
    restrictions (`require_project_scope`).
    """

    def dependency(principal: Principal = Depends(require_project_scope(scope))) -> Principal:
        lic = get_license()
        if not lic.allows(module):
            reason = lic.error or f"The '{module}' module is not included in this license."
            raise HTTPException(
                status_code=403,
                detail={
                    "code": "module_not_licensed",
                    "module": module,
                    "message": f"{module.upper()} is not enabled for this installation. {reason}",
                },
            )
        return principal

    return dependency
