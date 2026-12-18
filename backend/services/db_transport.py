"""PostgreSQL transport requirements shared by backend database clients."""

from __future__ import annotations

import os

import psycopg2


def postgres_connect_options(dsn: str) -> dict[str, str]:
    """Require encrypted, hostname-verified PostgreSQL in production."""
    if os.getenv("APP_ENV", "development").strip().lower() != "production":
        return {}

    try:
        configured_sslmode = psycopg2.extensions.parse_dsn(dsn).get("sslmode")
    except (psycopg2.ProgrammingError, TypeError):
        raise RuntimeError("The PostgreSQL connection configuration is invalid.") from None

    if configured_sslmode and configured_sslmode.lower() != "verify-full":
        raise RuntimeError(
            "Production PostgreSQL connections require sslmode=verify-full."
        )

    return {"sslmode": "verify-full"}
