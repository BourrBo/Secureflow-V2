"""PostgreSQL-backed, shared rate-limit counters."""

from __future__ import annotations

import hashlib
import logging
import os
import threading
from dataclasses import dataclass

import psycopg2
from fastapi import HTTPException

from services.db_service import get_db

logger = logging.getLogger(__name__)

RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))
RATE_LIMIT_IP_PER_WINDOW = int(os.getenv("RATE_LIMIT_IP_PER_WINDOW", "120"))
RATE_LIMIT_USER_PER_WINDOW = int(os.getenv("RATE_LIMIT_USER_PER_WINDOW", "300"))
RATE_LIMIT_API_KEY_PER_WINDOW = int(os.getenv("RATE_LIMIT_API_KEY_PER_WINDOW", "120"))
RATE_LIMIT_ORGANIZATION_PER_WINDOW = int(
    os.getenv("RATE_LIMIT_ORGANIZATION_PER_WINDOW", "1200")
)
_CLEANUP_INTERVAL = 1000
_cleanup_lock = threading.Lock()
_checks_since_cleanup = 0

if RATE_LIMIT_WINDOW_SECONDS <= 0 or any(
    limit <= 0
    for limit in (
        RATE_LIMIT_IP_PER_WINDOW,
        RATE_LIMIT_USER_PER_WINDOW,
        RATE_LIMIT_API_KEY_PER_WINDOW,
        RATE_LIMIT_ORGANIZATION_PER_WINDOW,
    )
):
    raise ValueError("Rate-limit window and quotas must be positive integers")


@dataclass(frozen=True)
class RateLimit:
    scope: str
    identifier: str
    maximum: int


def ip_rate_limit(ip_address: str) -> RateLimit:
    return RateLimit("ip", ip_address, RATE_LIMIT_IP_PER_WINDOW)


def authenticated_rate_limits(
    user_id: str,
    api_key_hash: str | None = None,
    organization_id: int | None = None,
) -> list[RateLimit]:
    limits = [
        RateLimit("user", user_id, RATE_LIMIT_USER_PER_WINDOW),
    ]
    if api_key_hash:
        limits.append(
            RateLimit("api_key", api_key_hash, RATE_LIMIT_API_KEY_PER_WINDOW)
        )
    if organization_id is not None:
        limits.append(
            RateLimit(
                "organization",
                str(organization_id),
                RATE_LIMIT_ORGANIZATION_PER_WINDOW,
            )
        )
    return limits


def organization_rate_limit(organization_id: int) -> RateLimit:
    return RateLimit(
        "organization",
        str(organization_id),
        RATE_LIMIT_ORGANIZATION_PER_WINDOW,
    )


def enforce_organization_rate_limit(organization_id: int) -> None:
    enforce_rate_limits([organization_rate_limit(organization_id)])


def _bucket_key(limit: RateLimit) -> str:
    identity_hash = hashlib.sha256(limit.identifier.encode("utf-8")).hexdigest()
    return f"{limit.scope}:{identity_hash}"


def _cleanup_due() -> bool:
    global _checks_since_cleanup
    with _cleanup_lock:
        _checks_since_cleanup += 1
        if _checks_since_cleanup < _CLEANUP_INTERVAL:
            return False
        _checks_since_cleanup = 0
        return True


def _consume_bucket(conn, limit: RateLimit) -> tuple[int, int]:
    """Atomically increments one DB-clock-aligned fixed-window counter."""
    with conn.cursor() as cur:
        cur.execute(
            """
            WITH current_window AS (
                SELECT to_timestamp(
                    floor(extract(epoch FROM clock_timestamp()) / %s) * %s
                ) AS window_start
            )
            INSERT INTO sf_rate_limit_buckets
                (bucket_key, window_start, request_count)
            SELECT %s, current_window.window_start, 1
            FROM current_window
            ON CONFLICT (bucket_key)
            DO UPDATE SET
                window_start = GREATEST(
                    sf_rate_limit_buckets.window_start,
                    EXCLUDED.window_start
                ),
                request_count = CASE
                    WHEN EXCLUDED.window_start > sf_rate_limit_buckets.window_start
                    THEN 1
                    ELSE sf_rate_limit_buckets.request_count + 1
                END
            RETURNING
                request_count,
                GREATEST(
                    1,
                    ceil(
                        extract(
                            epoch FROM window_start
                                + make_interval(secs => %s)
                                - clock_timestamp()
                        )
                    )::integer
                ) AS retry_after
            """,
            (
                RATE_LIMIT_WINDOW_SECONDS,
                RATE_LIMIT_WINDOW_SECONDS,
                _bucket_key(limit),
                RATE_LIMIT_WINDOW_SECONDS,
            ),
        )
        row = cur.fetchone()
        return int(row["request_count"]), int(row["retry_after"])


def enforce_rate_limits(limits: list[RateLimit]) -> None:
    """Consumes all applicable buckets and fails closed if Postgres is down."""
    exceeded: list[int] = []
    try:
        with get_db() as conn:
            for limit in limits:
                count, retry_after = _consume_bucket(conn, limit)
                if count > limit.maximum:
                    exceeded.append(retry_after)
            if _cleanup_due():
                with conn.cursor() as cur:
                    cur.execute(
                        """
                        DELETE FROM sf_rate_limit_buckets
                        WHERE window_start < now() - interval '1 day'
                        """
                    )
    except (psycopg2.Error, RuntimeError) as exc:
        logger.error(
            "Rate-limit counter storage is unavailable (%s)",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=503,
            detail="Rate limiting is temporarily unavailable",
            headers={"Retry-After": "1"},
        ) from exc

    if exceeded:
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(max(exceeded))},
        )
