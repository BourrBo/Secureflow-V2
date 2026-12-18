"""Shared host and browser-origin allowlists for the backend applications."""

from __future__ import annotations

import os
from urllib.parse import urlsplit

_DEVELOPMENT_HOSTS = ("localhost", "127.0.0.1", "192.168.1.4", "testserver")
_DEVELOPMENT_ORIGINS = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3001",
    "http://localhost:8080",
    "http://192.168.1.4:8080",
)

CORS_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
CORS_HEADERS = (
    "Authorization",
    "Content-Type",
    "X-API-Key",
    "ngrok-skip-browser-warning",
)


def _environment_values(name: str) -> list[str]:
    return [value.strip() for value in os.getenv(name, "").split(",") if value.strip()]


def _is_production() -> bool:
    return os.getenv("APP_ENV", "development").strip().lower() == "production"


def require_production_https_url(value: str, setting_name: str) -> str:
    if not _is_production():
        return value

    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError:
        raise RuntimeError(
            f"{setting_name} must be a valid HTTPS URL in production."
        ) from None

    if (
        parsed.scheme.lower() != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeError(
            f"{setting_name} must be an HTTPS URL without embedded credentials, "
            "query, or fragment in production."
        )
    return value


def trusted_hosts() -> list[str]:
    hosts = _environment_values("TRUSTED_HOSTS")
    if not hosts:
        if _is_production():
            raise RuntimeError(
                "TRUSTED_HOSTS must list the request hostnames in production."
            )
        return list(_DEVELOPMENT_HOSTS)
    if _is_production() and "*" in hosts:
        raise RuntimeError("TRUSTED_HOSTS must not contain '*' in production.")
    return hosts


def cors_origins() -> list[str]:
    configured = [
        *_environment_values("CORS_ALLOWED_ORIGINS"),
        *_environment_values("CORS_EXTRA_ORIGINS"),
    ]
    if _is_production():
        if not configured:
            raise RuntimeError(
                "Set CORS_ALLOWED_ORIGINS to explicit browser origins in production."
            )
        if "*" in configured:
            raise RuntimeError(
                "CORS_ALLOWED_ORIGINS must not contain '*' in production."
            )
        for origin in configured:
            try:
                parsed = urlsplit(origin)
                _ = parsed.port
            except ValueError:
                raise RuntimeError(
                    "CORS_ALLOWED_ORIGINS must contain valid HTTPS origins in production."
                ) from None
            if (
                parsed.scheme.lower() != "https"
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.path not in ("", "/")
                or parsed.query
                or parsed.fragment
            ):
                raise RuntimeError(
                    "CORS_ALLOWED_ORIGINS must contain valid HTTPS origins in production."
                )
        origins = configured
    else:
        origins = [*_DEVELOPMENT_ORIGINS, *configured]
    return list(dict.fromkeys(origins))
