from dotenv import find_dotenv, load_dotenv

# usecwd=True: plain load_dotenv() locates .env by inspecting the calling
# file on disk, which crashes (AssertionError) once main.py is compiled to a
# .so and no main.py exists. Searching from the working directory (/app)
# behaves the same for dev and works in the protected image.
load_dotenv(find_dotenv(usecwd=True))

import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from integrations import store as integrations_store
from integrations.app import app as integrations_app
from integrations.organization_delete import register_organization_delete
from p2.phase01.routes import router as p2_evidence_router
from p2.phase03.routes import router as p2_graph_router
from p2.phase04.routes import router as p2_reachability_router
from p2.phase05.routes import router as p2_depsentry_router
from p2.phase06.routes import router as p2_signals_router
from middleware.rate_limit import RateLimitMiddleware
from routes.api_keys import router as api_keys_router
from routes.attack_paths import router as attack_paths_router
from routes.binary import router as binary_router
from routes.compliance import router as compliance_router
from routes.container import router as container_router
from routes.dast import router as dast_router
from routes.executive import router as executive_router
from routes.findings import router as findings_router
from routes.gate import router as gate_router
from routes.license import router as license_router
from routes.projects import router as projects_router
from routes.reports import router as reports_router
from routes.sast import router as sast_router
from routes.sca import router as sca_router
from routes.secrets import router as secrets_router
from routes.supply_chain import router as supply_chain_router
from security_config import CORS_HEADERS, CORS_METHODS, cors_origins, trusted_hosts
from services.db_service import close_pool, init_db
from services.git_service import sweep_orphaned_scans

APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
IS_PRODUCTION = APP_ENV == "production"

# ---------------------------------------------------------
# Logging
# ---------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

# Keep third-party HTTP libraries quiet during normal operation.
# Real warnings/errors are still shown.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

logger = logging.getLogger("secureflow")


# ---------------------------------------------------------
# Application lifecycle
# ---------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()

    # Log the license state up front so a missing/expired license is obvious
    # in `docker compose logs` instead of only surfacing as 403s later.
    from services.license_service import get_license

    get_license()

    try:
        removed = sweep_orphaned_scans()

        if removed:
            logger.info(
                "Cleaned up %d leftover tmp_scans director%s.",
                removed,
                "y" if removed == 1 else "ies",
            )

    except Exception:
        # Cleanup should never prevent the API from starting.
        logger.warning(
            "Startup sweep of tmp_scans failed; "
            "leftover temporary directories may remain.",
            exc_info=True,
        )

    try:
        integrations_store.initialize()

    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "Integrations service tables were not initialized (%s). "
            "Check integrations/README.md for required environment variables.",
            type(exc).__name__,
        )

    logger.info("SecureFlow backend startup complete (APP_ENV=%s).", APP_ENV)

    yield

    logger.info("SecureFlow backend shutting down...")
    close_pool()


# ---------------------------------------------------------
# FastAPI application
# ---------------------------------------------------------
# Hardening-review item: /docs, /redoc and /openapi.json are not a
# confirmed VAPT finding, but they're unauthenticated by default and
# reveal the full route/schema surface. In production, turn them off;
# in dev/docker they still work exactly as before.

app = FastAPI(
    title="SecureFlow API",
    version="0.1.0",
    lifespan=lifespan,
    docs_url=None if IS_PRODUCTION else "/docs",
    redoc_url=None if IS_PRODUCTION else "/redoc",
    openapi_url=None if IS_PRODUCTION else "/openapi.json",
)

app.add_middleware(RateLimitMiddleware)

if IS_PRODUCTION and not os.getenv("TRUSTED_PROXY_CIDRS", "").strip():
    logger.warning(
        "TRUSTED_PROXY_CIDRS is empty; requests behind a reverse proxy will "
        "share the proxy IP rate-limit bucket."
    )


# ---------------------------------------------------------
# CORS and trusted hosts
# ---------------------------------------------------------
app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins(),
    allow_credentials=True,
    allow_methods=CORS_METHODS,
    allow_headers=CORS_HEADERS,
)

# Register trusted-host validation inside the security-header middleware so
# even rejected Host headers receive the same response hardening.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=trusted_hosts())


# ---------------------------------------------------------
# Security headers
# ---------------------------------------------------------
# Remediates the VAPT report's Missing Security Headers finding
# (CWE-693, CVSS 5.3, Medium) against http://localhost:3000/ — the
# report tested the frontend, but this API had the identical gap, so
# it's fixed at both layers (see secureflow/src/server.ts for the
# frontend side). Applied as top-level HTTP middleware so it wraps every
# response the ASGI stack produces, including the /integrations mounted
# sub-app below.
#
# HSTS is added only when the request actually arrived over HTTPS.

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    # X-Frame-Options is the VAPT-named header; frame-ancestors is the
    # modern CSP equivalent honored by current browsers. Sent together
    # for the widest coverage. 'self' matches how the app is actually
    # embedded (it isn't meant to be iframed cross-origin at all).
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Content-Security-Policy"] = "frame-ancestors 'self'"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    if request.url.scheme == "https":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000"
        )
    return response


# ---------------------------------------------------------
# API routes
# ---------------------------------------------------------

app.include_router(sast_router)
app.include_router(sca_router)
app.include_router(secrets_router)
app.include_router(binary_router)
app.include_router(reports_router)
app.include_router(container_router)
app.include_router(dast_router)
app.include_router(findings_router)
app.include_router(projects_router)
app.include_router(compliance_router)
app.include_router(api_keys_router)
app.include_router(gate_router)
app.include_router(attack_paths_router)
app.include_router(supply_chain_router)
app.include_router(license_router)
app.include_router(p2_evidence_router)
app.include_router(p2_graph_router)
app.include_router(p2_reachability_router)
app.include_router(p2_depsentry_router)
app.include_router(p2_signals_router)
app.include_router(executive_router)


# ---------------------------------------------------------
# Integrations
# ---------------------------------------------------------

register_organization_delete(integrations_app)
app.mount("/integrations", integrations_app)


# ---------------------------------------------------------
# Basic endpoints
# ---------------------------------------------------------

@app.get("/")
def home():
    return {
        "message": "SecureFlow Backend Running"
    }


@app.get("/health")
def health():
    return {
        "status": "ok"
    }
