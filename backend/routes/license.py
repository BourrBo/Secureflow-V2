"""GET /api/license -- what this installation is licensed for. The frontend
uses it to hide modules (tabs) the customer didn't buy; the backend itself
enforces the same list via services.entitlements.require_module."""

from fastapi import APIRouter, Depends

from services.auth_service import get_current_user_id
from services.license_service import get_license

router = APIRouter(prefix="/api/license", tags=["license"])


@router.get("")
def license_status(_user_id: str = Depends(get_current_user_id)):
    return get_license().to_public_dict()
