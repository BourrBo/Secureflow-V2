"""
services/auth_service.py

Identity comes from Supabase Auth, not a hand-rolled JWT. The frontend
signs users in directly against Supabase (email/password, Google, and
GitHub are all configured as Supabase Auth providers) and sends the
resulting Supabase access token as `Authorization: Bearer <token>` on every
API call. This module verifies that token, enforces the business-email-only
policy, and returns the user's Supabase UUID.

Verification calls Supabase's own `/auth/v1/user` endpoint with the token
instead of decoding the JWT locally. This is slightly slower (one extra
HTTP round-trip per request) but means:
  - it works for every provider identically (password, Google, GitHub —
    they all mint the same kind of Supabase session token)
  - no JWT signing secret needs to live in this backend's env at all
  - a token Supabase has revoked (e.g. user signed out everywhere) is
    rejected immediately, instead of staying valid until its exp claim
If per-request latency to Supabase becomes a problem, this can be swapped
for local JWT verification using the project's JWT secret — but start here.

Business-email-only policy: the frontend also checks this right after
sign-in for a fast, friendly error message, but that check is easy to
bypass (it's just JS). The enforcement that actually matters is here —
every authenticated request re-validates the caller's email domain, so a
personal-email account can't reach any API route even if it somehow got a
valid Supabase session (e.g. signed up before this policy existed).
"""

import hashlib
import logging
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx
from fastapi import Depends, Header, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from security_config import require_production_https_url
from services.rate_limit_service import authenticated_rate_limits, enforce_rate_limits
from utils.business_email import is_business_email

logger = logging.getLogger(__name__)

API_KEY_PREFIX = "sfk_"  # "SecureFlow Key" -- lets a leaked key be recognized at a glance


def generate_api_key() -> tuple[str, str, str]:
    """Generates a new raw API key + what gets persisted for it.
    Returns (raw_key, key_prefix, key_hash). The raw key is returned to the
    caller exactly once (at creation) and is never stored anywhere -- only
    its SHA-256 hash is, so a database leak can't be used to authenticate."""
    raw = API_KEY_PREFIX + secrets.token_urlsafe(32)
    key_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return raw, raw[: len(API_KEY_PREFIX) + 6], key_hash


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

SUPABASE_URL = os.environ.get("SUPABASE_URL", "").rstrip("/")
SUPABASE_ANON_KEY = os.environ.get("SUPABASE_ANON_KEY", "")

if not SUPABASE_URL or not SUPABASE_ANON_KEY:
    logger.warning(
        "SUPABASE_URL / SUPABASE_ANON_KEY are not set — every authenticated "
        "request will fail until they're configured in .env."
    )

_bearer_scheme = HTTPBearer(auto_error=False)

_BUSINESS_EMAIL_ERROR = (
    "SecureFlow requires a business/company email address. "
    "Please sign in with your work account."
)


def _fetch_supabase_user(token: str) -> dict:
    """Shared by both dependencies below: verifies the token against
    Supabase and enforces the business-email policy. Raises HTTPException
    on any failure."""
    if not SUPABASE_URL or not SUPABASE_ANON_KEY:
        raise HTTPException(status_code=503, detail="Auth service is not configured")
    require_production_https_url(SUPABASE_URL, "SUPABASE_URL")

    try:
        response = httpx.get(
            f"{SUPABASE_URL}/auth/v1/user",
            headers={
                "Authorization": f"Bearer {token}",
                "apikey": SUPABASE_ANON_KEY,
            },
            timeout=5.0,
        )
    except httpx.HTTPError as exc:
        logger.error("Supabase auth check failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Auth service unavailable") from None

    if response.status_code != 200:
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    user = response.json()

    if not is_business_email(user.get("email")):
        logger.info("Rejected personal-email sign-in attempt")
        raise HTTPException(status_code=403, detail=_BUSINESS_EMAIL_ERROR)

    return user


@dataclass
class Principal:
    """Who's making this request, and — if it's an API key — what it's
    allowed to do.

    `scopes is None` means "unrestricted": either a human's Supabase
    session (dashboard users always have full access to their own data,
    same as before this existed) or a legacy per-user API key (issued
    before organization-scoped keys existed; kept unrestricted for
    backward compatibility). `scopes` being a set means this is an
    organization-scoped API key (`sfk_...` created under an organization)
    and it may ONLY do what's in that set — see the scope-aware
    dependencies below.
    `project_id` binds a legacy key to one project and must be enforced by
    a project-aware route.
    """

    user_id: str
    auth_method: str  # "session" | "legacy_api_key" | "org_api_key"
    organization_id: int | None = None
    scopes: set[str] | None = None
    api_key_hash: str | None = None
    project_id: int | None = None


def _enforce_principal_rate_limits(principal: Principal) -> Principal:
    enforce_rate_limits(
        authenticated_rate_limits(
            principal.user_id,
            api_key_hash=principal.api_key_hash,
            organization_id=principal.organization_id,
        )
    )
    return principal


def _resolve_principal(
    credentials: HTTPAuthorizationCredentials | None,
    x_api_key: str | None,
) -> Principal:
    if x_api_key:
        if not x_api_key.startswith(API_KEY_PREFIX):
            raise HTTPException(status_code=401, detail="Invalid or revoked API key")

        key_hash = hash_api_key(x_api_key)

        # Org-scoped keys (created via Settings → Integrations → API keys)
        # live in the isolated integrations service's own tables. Imported
        # here, not at module load, for the same reason as the legacy
        # lookup below: avoids a circular import at startup, and lets this
        # module keep working even in a deployment that never configured
        # the integrations service's database.
        try:
            from integrations import store as integrations_store

            org_key = integrations_store.find_api_key_by_hash(key_hash)
        except Exception:
            logger.debug("Org-scoped API key lookup unavailable", exc_info=True)
            org_key = None

        if org_key:
            if org_key.get("revoked_at"):
                raise HTTPException(status_code=401, detail="This API key has been revoked")
            expires_at = org_key.get("expires_at")
            if expires_at:
                if isinstance(expires_at, str):
                    try:
                        expires_at = datetime.fromisoformat(
                            expires_at.replace("Z", "+00:00")
                        )
                    except ValueError:
                        raise HTTPException(
                            status_code=401,
                            detail="Invalid or expired API key",
                        ) from None
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
                if expires_at <= datetime.now(timezone.utc):
                    raise HTTPException(status_code=401, detail="This API key has expired")
            try:
                integrations_store.touch_api_key(org_key["id"])
            except Exception:
                logger.debug("Could not update API key last_used_at", exc_info=True)
            return _enforce_principal_rate_limits(
                Principal(
                    user_id=org_key["created_by"],
                    auth_method="org_api_key",
                    organization_id=org_key["organization_id"],
                    scopes=set(org_key.get("scopes") or []),
                    api_key_hash=key_hash,
                )
            )

        # Fall back to the legacy per-user key. Unrestricted keys preserve
        # prior behavior; project-specific keys retain their project binding.
        from services.db_service import get_api_key_for_hash

        api_key = get_api_key_for_hash(key_hash)
        if not api_key:
            raise HTTPException(status_code=401, detail="Invalid or revoked API key")
        return _enforce_principal_rate_limits(
            Principal(
                user_id=api_key["user_id"],
                auth_method="legacy_api_key",
                scopes=None,
                api_key_hash=key_hash,
                project_id=api_key["project_id"],
            )
        )

    if credentials is None or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")

    user = _fetch_supabase_user(credentials.credentials)
    user_id = user.get("id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    return _enforce_principal_rate_limits(
        Principal(user_id=user_id, auth_method="session", scopes=None)
    )


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> Principal:
    """Use this instead of `get_current_user_id` when a route needs to know
    HOW the caller authenticated, or what an API key is scoped to do."""
    return _resolve_principal(credentials, x_api_key)


def require_scope(scope: str):
    """FastAPI dependency factory — use as
    `user_id: str = Depends(require_scope("scans:run"))` in place of
    `Depends(get_current_user_id)` on any route that should be reachable
    by a scoped, organization-issued API key (the CI/CD use case).

    Returns the caller's user id on success. An organization-scoped API key
    additionally needs `scope` (or the organization role's "*" wildcard) in
    its scopes. Project-restricted legacy keys are rejected here because
    this dependency cannot verify a route's project boundary; use
    `require_project_scope` on project-aware routes.

    Valid scope strings match integrations/app.py's VALID_SCOPES:
    projects:read, projects:write,
    scans:read, scans:run, findings:read, findings:write, reports:read,
    settings:manage, integrations:manage.
    """

    def dependency(
        credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> str:
        principal = _resolve_principal(credentials, x_api_key)
        if principal.scopes is not None and "*" not in principal.scopes and scope not in principal.scopes:
            raise HTTPException(
                status_code=403,
                detail=f"This API key is not scoped for '{scope}'",
            )
        if principal.project_id is not None:
            raise HTTPException(
                status_code=403,
                detail="This project-restricted API key requires a project-aware route",
            )
        return principal.user_id

    return dependency


def require_project_scope(scope: str):
    """Authenticate and check a scope while retaining the principal's
    project restriction for the route to enforce against its resource.

    Core projects have no organization ownership field, so organization API
    keys cannot safely use project-aware routes until that relationship exists.
    """

    def dependency(
        credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> Principal:
        principal = _resolve_principal(credentials, x_api_key)
        if principal.scopes is not None and "*" not in principal.scopes and scope not in principal.scopes:
            raise HTTPException(
                status_code=403,
                detail=f"This API key is not scoped for '{scope}'",
            )
        if principal.auth_method == "org_api_key":
            raise HTTPException(
                status_code=403,
                detail=(
                    "Organization API keys cannot access core project data "
                    "until project ownership can be verified."
                ),
            )
        return principal

    return dependency


def enforce_project_access(principal: Principal, project_id: int | None) -> int | None:
    """Return a project identifier constrained by the caller's ownership."""
    if principal.auth_method == "org_api_key":
        raise HTTPException(
            status_code=403,
            detail=(
                "Organization API keys cannot access core project data "
                "until project ownership can be verified."
            ),
        )
    if principal.project_id is None:
        return project_id
    if project_id is not None and project_id != principal.project_id:
        raise HTTPException(status_code=403, detail="API key is restricted to a different project")
    return principal.project_id


def get_or_create_project_for_principal(
    principal: Principal,
    name: str,
    source_type: str,
    repo_url: str | None = None,
) -> int:
    """Create projects for unrestricted callers or require an exact match
    for project-restricted keys."""
    from services.db_service import get_or_create_project, get_project

    if principal.auth_method == "org_api_key":
        raise HTTPException(
            status_code=403,
            detail=(
                "Organization API keys cannot access core project data "
                "until project ownership can be verified."
            ),
        )

    if principal.project_id is None:
        return get_or_create_project(principal.user_id, name, source_type, repo_url)

    project = get_project(principal.user_id, principal.project_id)
    if (
        project is None
        or project.get("name") != name
        or project.get("source_type") != source_type
        or project.get("repo_url") != repo_url
    ):
        raise HTTPException(status_code=403, detail="API key is restricted to a different project")
    return principal.project_id


def require_session(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> str:
    """Require a validated Supabase session, not an API key."""
    principal = _resolve_principal(credentials, x_api_key)
    if principal.auth_method != "session":
        raise HTTPException(status_code=403, detail="A user session is required")
    return principal.user_id


def get_current_user_id(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> str:
    """FastAPI dependency — use as `user_id: str = Depends(get_current_user_id)`
    on any route that requires an authenticated caller but doesn't need
    scope enforcement. Use a scope-aware dependency for API-key routes.
    Returns the caller's Supabase auth UUID (as a string) for a session or
    unrestricted legacy key. Raises HTTPException(401) for missing or
    invalid credentials, or
    HTTPException(403) if a Bearer-token account's email isn't a business
    email (the business-email policy does not apply to API keys, since
    those were already issued to a validated account). Organization keys
    and project-restricted legacy keys are rejected; use a scope-aware
    dependency so authorization context cannot be discarded."""
    principal = _resolve_principal(credentials, x_api_key)
    if principal.auth_method == "org_api_key" or principal.project_id is not None:
        raise HTTPException(
            status_code=403,
            detail="This API key requires an authorization-aware route",
        )
    return principal.user_id


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> dict:
    """Same as get_current_user_id but returns the full Supabase user object
    (id, email, user_metadata with name/avatar from whichever provider they
    used) — use this where a route needs more than just the id, e.g. /me."""
    if credentials is None or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Not authenticated")

    user = _fetch_supabase_user(credentials.credentials)
    user_id = user.get("id")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    enforce_rate_limits(authenticated_rate_limits(str(user_id)))
    return user
