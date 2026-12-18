"""Auth, encrypted-secret, and API-key primitives for the isolated service."""

from __future__ import annotations

import hashlib
import os
import secrets

import httpx
from fastapi import Header, HTTPException

from security_config import require_production_https_url
from services.rate_limit_service import authenticated_rate_limits, enforce_rate_limits
from services.secret_store import get_secret_store
from utils.business_email import is_business_email

SUPABASE_URL = os.getenv("SUPABASE_URL", "").rstrip("/")
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY", "")


def integration_secret_context(organization_id: int, provider: str) -> tuple[str, str]:
    providers = {"github", "gitlab", "bitbucket", "dockerhub", "ecr", "ghcr"}
    if not isinstance(organization_id, int) or organization_id <= 0 or provider not in providers:
        raise ValueError("A valid organization and integration provider are required")
    return f"organization:{organization_id}", f"integration:{provider}"


def encrypt_secret(value: str, *, organization_id: int, provider: str) -> str:
    tenant_id, purpose = integration_secret_context(organization_id, provider)
    return get_secret_store().encrypt(value, tenant_id=tenant_id, purpose=purpose)


def decrypt_secret(value: str, *, organization_id: int, provider: str) -> str:
    tenant_id, purpose = integration_secret_context(organization_id, provider)
    return get_secret_store().decrypt(value, tenant_id=tenant_id, purpose=purpose)


def generate_api_key() -> tuple[str, str, str]:
    raw = "sfk_" + secrets.token_urlsafe(32)
    return raw, raw[:10], hashlib.sha256(raw.encode()).hexdigest()


def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def current_user_id(authorization: str | None = Header(default=None)) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Bearer token required")
    if not SUPABASE_URL or not SUPABASE_ANON_KEY:
        raise HTTPException(status_code=503, detail="Authentication is not configured")
    require_production_https_url(SUPABASE_URL, "SUPABASE_URL")
    token = authorization.split(" ", 1)[1]
    try:
        response = httpx.get(
            f"{SUPABASE_URL}/auth/v1/user",
            headers={"Authorization": f"Bearer {token}", "apikey": SUPABASE_ANON_KEY},
            timeout=5,
        )
    except httpx.HTTPError:
        raise HTTPException(status_code=503, detail="Authentication service unavailable") from None
    if response.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    user = response.json()
    if not user.get("id"):
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    if not is_business_email(user.get("email")):
        raise HTTPException(
            status_code=403,
            detail="SecureFlow requires a business/company email address. Please sign in with your work account.",
        )
    user_id = str(user["id"])
    enforce_rate_limits(authenticated_rate_limits(user_id))
    return user_id
