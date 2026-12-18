"""
services/db_service.py

Phase 3 — Postgres (Supabase) persistence layer with per-user isolation.

Every function below takes `user_id` (the caller's Supabase auth UUID,
resolved by `services.auth_service.get_current_user_id`) and every query
filters on it explicitly. RLS is also enabled on all three tables in
Supabase as defense in depth, but this module connects with a direct
psycopg2 connection (not the Supabase client), so RLS is NOT what enforces
isolation here — the explicit `WHERE user_id = %s` on every query is the
actual isolation boundary. Do not add a query to this file that skips it.

Schema (already created in Supabase — see project's Supabase migrations):
    projects(id, user_id, name, source_type, repo_url, created_at)
    scans(id, user_id, project_id, scan_type, status, started_at,
          finished_at, error_message)
    findings(id, user_id, scan_id, project_id, <same fields as
             models.finding.Finding>, code_context jsonb)
"""

import json
import logging
import os
import re
import time
from contextlib import contextmanager
from datetime import datetime, timezone

import psycopg2
import psycopg2.extras
import psycopg2.pool

from services.db_transport import postgres_connect_options
from services.dedup_service import compute_identity
from services.false_positive_service import classify_false_positive
from services.kev_service import catalog_available, get_kev_entries
from services.risk_service import compute_risk
from utils.severity import normalize_severity

logger = logging.getLogger(__name__)

DATABASE_URL = os.environ.get("DATABASE_URL")

VALID_SCAN_TYPES = {"sast", "sca", "iac", "secrets", "container", "dast", "apk", "exe"}
# DAST scans use the full lifecycle (queued/cancelled/timed_out included);
# the other scan types still only ever use running/completed/failed. The
# `scans.status` CHECK constraint in Supabase was widened to match — see
# migration `dast_scan_states_and_telemetry_fields`.
VALID_SCAN_STATUS = {"queued", "running", "completed", "failed", "cancelled", "timed_out"}

# Finding lifecycle (models/finding.py). Enforced here at the application
# layer rather than a DB CHECK constraint, so adding a new state later
# doesn't require another migration.
#
# "False Positive" = a reviewer decided the scanner was wrong. It's persistent
# across rescans for free: a later detection of the same fingerprint is stored
# as a duplicate of this canonical row and inherits its status (see
# insert_findings), so the finding never comes back as "Open". It is excluded
# from compliance gaps, the CI gate and generated reports.
VALID_FINDING_STATUS = {"Open", "Triaged", "Fixed", "Accepted", "False Positive"}

# Statuses that mean "no longer an active gap".
RESOLVED_FINDING_STATUSES = ("Fixed", "Accepted", "False Positive")

# --- Connection pool + retry ------------------------------------------------
#
# A DAST scan can run for many minutes to hours, and during that window
# on_progress() writes to the DB every few seconds (see routes/dast.py).
# The old code called psycopg2.connect() fresh on every single one of those
# calls, which means every one of those calls also did a fresh DNS lookup
# for the Supabase pooler hostname. That's what actually happened on scan
# #15 (see server.log): a single transient DNS/network hiccup partway
# through an 8-minute scan hit insert_findings() at the very end, threw
# psycopg2.OperationalError, and then hit AGAIN inside the except-block's
# own call to finish_scan() — so the scan's results were lost AND the scan
# was left stuck on "running" forever instead of being marked "failed".
#
# Two changes fix this:
#   1. A small persistent connection pool, so most calls reuse an already-
#      established connection instead of re-resolving DNS and re-connecting
#      every time.
#   2. Retry-with-backoff around acquiring a connection, so a single
#      transient blip (the DNS lookup momentarily failing, a dropped idle
#      TCP connection, etc.) doesn't take down an entire scan's worth of
#      results.
_POOL: psycopg2.pool.ThreadedConnectionPool | None = None

_CONNECT_MAX_ATTEMPTS = 4
_CONNECT_BACKOFF_SECS = (1, 2, 5)  # delay before attempts 2, 3, 4

# TCP keepalives so a connection that's gone idle for a while (e.g. between
# progress writes during a long-running active scan) has dead/dropped
# sockets detected and recycled instead of silently hanging or erroring out
# the next time it's used.
_CONNECT_KWARGS = dict(
    cursor_factory=psycopg2.extras.RealDictCursor,
    connect_timeout=10,
    keepalives=1,
    keepalives_idle=30,
    keepalives_interval=10,
    keepalives_count=5,
)


def _get_pool() -> psycopg2.pool.ThreadedConnectionPool:
    global _POOL
    if _POOL is None:
        if not DATABASE_URL:
            raise RuntimeError(
                "DATABASE_URL is not set. Copy the Postgres connection string "
                "from Supabase (Project Settings -> Database -> Connection "
                "string -> URI, use the 'Session pooler' one for a long-running "
                "backend like this) into your .env as DATABASE_URL."
            )
        _POOL = psycopg2.pool.ThreadedConnectionPool(
            minconn=1,
            maxconn=8,
            dsn=DATABASE_URL,
            **postgres_connect_options(DATABASE_URL),
            **_CONNECT_KWARGS,
        )
    return _POOL


def close_pool():
    """Closes every pooled connection on graceful shutdown (SIGTERM from
    Docker/Railway, or a clean Ctrl+C). Not strictly required — the OS
    reclaims the sockets when the process exits either way — but it means
    Postgres sees a clean connection close instead of the client just
    disappearing, and avoids a few seconds of "still waiting on that
    connection" on the Supabase side after every restart. Safe to call even
    if the pool was never initialized (e.g. DATABASE_URL was never set)."""
    global _POOL
    if _POOL is not None:
        _POOL.closeall()
        _POOL = None
        logger.info("Closed DB connection pool.")


def _get_conn_with_retry():
    """Borrows a connection from the pool, retrying transient failures
    (DNS hiccups, connection resets, etc.) with backoff before giving up."""
    pool = _get_pool()
    last_exc: Exception | None = None
    for attempt in range(1, _CONNECT_MAX_ATTEMPTS + 1):
        try:
            conn = pool.getconn()
            # A pooled connection can go stale while sitting idle (the
            # remote end closed it, a NAT/firewall dropped it, etc.) —
            # a cheap SELECT 1 here confirms it's actually usable before
            # handing it back, and discards+retries if not.
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
            return conn
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            try:
                pool.putconn(conn, close=True)  # type: ignore[possibly-undefined]
            except Exception:
                logger.debug("Failed to discard a broken pooled DB connection", exc_info=True)
            if attempt < _CONNECT_MAX_ATTEMPTS:
                delay = _CONNECT_BACKOFF_SECS[min(attempt - 1, len(_CONNECT_BACKOFF_SECS) - 1)]
                logger.warning(
                    "DB connection attempt %d/%d failed (%s) — retrying in %ds",
                    attempt,
                    _CONNECT_MAX_ATTEMPTS,
                    type(exc).__name__,
                    delay,
                )
                time.sleep(delay)
    logger.error(
        "DB connection failed after %d attempts (%s)",
        _CONNECT_MAX_ATTEMPTS,
        type(last_exc).__name__,
    )
    raise RuntimeError("PostgreSQL connection failed; check server-side configuration.") from None


@contextmanager
def get_db():
    """Yields a psycopg2 connection with dict-like row access (RealDictCursor).
    Backed by a small persistent pool with connect-retry (see above) instead
    of opening a brand-new connection — and re-resolving DNS — on every call."""
    conn = _get_conn_with_retry()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        _get_pool().putconn(conn)


def init_db():
    """Verifies the DB is reachable, then sweeps any scan left in
    'running' or 'queued' status from a previous process — those statuses
    can only mean "the backend that started/queued this scan died or
    restarted before it finished" (a clean finish always transitions to a
    terminal status itself). 'queued' is included because DAST scans can
    now sit queued behind the ZAP lock (Priority 8) and would otherwise be
    orphaned the same way a mid-run scan would. Without this sweep, an
    orphaned scan (uvicorn --reload picking up a file change, a manual
    Ctrl+C, a crash) sits non-terminal forever, and the frontend polls it
    forever without ever getting a terminal status."""
    if not DATABASE_URL:
        return
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS sf_rate_limit_buckets (
                    bucket_key TEXT PRIMARY KEY,
                    window_start TIMESTAMPTZ NOT NULL,
                    request_count BIGINT NOT NULL CHECK (request_count > 0)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS gate_runs (
                    id BIGSERIAL PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    project_id BIGINT NOT NULL,
                    scan_id BIGINT,
                    fail_on TEXT NOT NULL,
                    passed BOOLEAN NOT NULL,
                    blocking_count INTEGER NOT NULL,
                    total_findings INTEGER NOT NULL,
                    commit_sha TEXT,
                    triggered_by TEXT,
                    pipeline TEXT,
                    dry_run BOOLEAN NOT NULL DEFAULT FALSE,
                    policy_version TEXT,
                    policy_scope TEXT,
                    policy_passed BOOLEAN,
                    evaluation_status TEXT,
                    blocked BOOLEAN NOT NULL DEFAULT FALSE,
                    unknown_count INTEGER NOT NULL DEFAULT 0,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
                )
                """
            )
            cur.execute("ALTER TABLE gate_runs ADD COLUMN IF NOT EXISTS pipeline TEXT")
            cur.execute("ALTER TABLE gate_runs ADD COLUMN IF NOT EXISTS dry_run BOOLEAN NOT NULL DEFAULT FALSE")
            cur.execute("ALTER TABLE gate_runs ADD COLUMN IF NOT EXISTS policy_version TEXT")
            cur.execute("ALTER TABLE gate_runs ADD COLUMN IF NOT EXISTS policy_scope TEXT")
            cur.execute("ALTER TABLE gate_runs ADD COLUMN IF NOT EXISTS policy_passed BOOLEAN")
            cur.execute("ALTER TABLE gate_runs ADD COLUMN IF NOT EXISTS evaluation_status TEXT")
            cur.execute("ALTER TABLE gate_runs ADD COLUMN IF NOT EXISTS blocked BOOLEAN NOT NULL DEFAULT FALSE")
            cur.execute("ALTER TABLE gate_runs ADD COLUMN IF NOT EXISTS unknown_count INTEGER NOT NULL DEFAULT 0")
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_sf_rate_limit_window_start
                ON sf_rate_limit_buckets (window_start)
                """
            )
            cur.execute(
                "ALTER TABLE sf_rate_limit_buckets ENABLE ROW LEVEL SECURITY"
            )
            cur.execute(
                """
                DELETE FROM sf_rate_limit_buckets
                WHERE window_start < now() - interval '1 day'
                """
            )
            cur.execute(
                """
                UPDATE scans
                SET status = 'failed',
                    finished_at = now(),
                    error_message = 'Backend restarted while this scan was in progress.'
                WHERE status IN ('running', 'queued')
                RETURNING id
                """
            )
            orphaned = cur.fetchall()
    if orphaned:
        logger.warning(
            "Marked %d scan(s) left running from a previous process as failed: %s",
            len(orphaned),
            [r["id"] for r in orphaned],
        )
    logger.info("Connected to Postgres successfully.")


def _now():
    return datetime.now(timezone.utc)


def derive_project_name_from_repo_url(repo_url: str) -> str:
    """'https://github.com/org/repo.git' -> 'repo'"""
    name = repo_url.rstrip("/").split("/")[-1]
    return re.sub(r"\.git$", "", name) or repo_url


def _row_to_finding_dict(row: dict) -> dict:
    d = dict(row)
    raw_ctx = d.get("code_context")
    if isinstance(raw_ctx, str):
        try:
            d["code_context"] = json.loads(raw_ctx) if raw_ctx else []
        except (TypeError, json.JSONDecodeError):
            d["code_context"] = []
    elif raw_ctx is None:
        d["code_context"] = []
    # if it's already a list/dict, psycopg2 decoded jsonb natively — leave it

    # DB column is `reference_links` -- REFERENCES is a reserved SQL
    # keyword and can't be used unquoted as a column name. The model and
    # every API consumer use `references`; remap at the boundary so nothing
    # downstream needs to know about the rename.
    if "reference_links" in d:
        d["references"] = d.pop("reference_links") or []
    return d


# ── Projects ────────────────────────────────────────────────────────

def get_or_create_project(
    user_id: str,
    name: str,
    source_type: str,
    repo_url: str | None = None,
) -> int:
    """Reuses an existing project *belonging to this user* when the same
    repo_url (git) or the same name (upload) has been scanned before,
    otherwise creates a new one owned by this user."""
    with get_db() as conn, conn.cursor() as cur:
        if source_type == "git" and repo_url:
            cur.execute(
                "SELECT id FROM projects WHERE user_id = %s AND repo_url = %s",
                (user_id, repo_url),
            )
        else:
            cur.execute(
                "SELECT id FROM projects WHERE user_id = %s AND name = %s AND source_type = %s",
                (user_id, name, source_type),
            )
        row = cur.fetchone()
        if row:
            return row["id"]

        cur.execute(
            "INSERT INTO projects (user_id, name, source_type, repo_url, created_at) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (user_id, name, source_type, repo_url, _now()),
        )
        return cur.fetchone()["id"]


def list_projects(user_id: str) -> list[dict]:
    """This user's projects, each annotated with scan_count, last_scan_at,
    and open_findings_count."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                p.*,
                COUNT(DISTINCT s.id)  AS scan_count,
                MAX(s.started_at)     AS last_scan_at,
                COUNT(f.id) FILTER (WHERE f.status IS DISTINCT FROM 'False Positive') AS open_findings_count,
                MAX(f.risk_score) FILTER (WHERE f.duplicate_of IS NULL AND f.status <> 'False Positive') AS max_risk_score,
                COUNT(f.id) FILTER (WHERE f.duplicate_of IS NULL AND f.status <> 'False Positive' AND f.kev_status = 'listed') AS kev_findings_count
            FROM projects p
            LEFT JOIN scans s    ON s.project_id = p.id AND s.user_id = %(uid)s
            LEFT JOIN findings f ON f.scan_id    = s.id AND f.user_id = %(uid)s
            WHERE p.user_id = %(uid)s
            GROUP BY p.id
            ORDER BY last_scan_at DESC NULLS LAST
            """,
            {"uid": user_id},
        )
        return [dict(r) for r in cur.fetchall()]


def get_project(user_id: str, project_id: int) -> dict | None:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM projects WHERE id = %s AND user_id = %s",
            (project_id, user_id),
        )
        row = cur.fetchone()
        return dict(row) if row else None


PROJECT_CONTEXT_FIELDS = {
    "environment", "internet_exposure", "business_criticality", "data_sensitivity", "owner_team",
}


def update_project_context(user_id: str, project_id: int, values: dict) -> dict | None:
    """Update explicitly declared project context, scoped to its owner."""
    unknown = set(values) - PROJECT_CONTEXT_FIELDS
    if unknown:
        raise ValueError(f"Unsupported project context fields: {', '.join(sorted(unknown))}")
    if not values:
        return get_project(user_id, project_id)
    assignments = ", ".join(f"{field} = %s" for field in values)
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            f"UPDATE projects SET {assignments} WHERE id = %s AND user_id = %s RETURNING *",
            (*values.values(), project_id, user_id),
        )
        row = cur.fetchone()
        if not row:
            return None
        context = dict(row)
        cur.execute(
            """SELECT id, severity, cvss, epss_score, kev_status
               FROM findings WHERE user_id = %s AND project_id = %s
                 AND duplicate_of IS NULL AND status <> 'False Positive'""",
            (user_id, project_id),
        )
        updates = []
        for finding in cur.fetchall():
            scored = compute_risk(dict(finding), context)
            updates.append((
                scored["risk_score"], scored["risk_score_version"],
                json.dumps(scored["risk_factors"]), finding["id"], user_id, project_id,
            ))
        if updates:
            psycopg2.extras.execute_batch(
                cur,
                """UPDATE findings SET risk_score = %s, risk_score_version = %s,
                       risk_factors = %s::jsonb
                   WHERE id = %s AND user_id = %s AND project_id = %s""",
                updates,
            )
        return context


def get_project_risk_context(user_id: str, project_id: int) -> dict:
    """Context signals explicitly provided for this caller-owned project."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT environment, internet_exposure, business_criticality, data_sensitivity
               FROM projects WHERE id = %s AND user_id = %s""",
            (project_id, user_id),
        )
        row = cur.fetchone()
        return dict(row) if row else {}


def save_sbom_document(user_id: str, project_id: int, scan_id: int, document: dict) -> None:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO sbom_documents (user_id, project_id, scan_id, format, document)
               SELECT %s, %s, %s, 'cyclonedx-1.7', %s::jsonb
               WHERE EXISTS (
                   SELECT 1 FROM scans AS s
                   JOIN projects AS p ON p.id = s.project_id AND p.user_id = s.user_id
                   WHERE s.id = %s AND s.project_id = %s AND s.user_id = %s
                   FOR KEY SHARE OF s, p
               )
               ON CONFLICT (user_id, scan_id, format) DO UPDATE SET
                   document = EXCLUDED.document, created_at = now()
               WHERE sbom_documents.project_id = EXCLUDED.project_id""",
            (user_id, project_id, scan_id, json.dumps(document), scan_id, project_id, user_id),
        )
        if cur.rowcount == 0:
            raise ValueError("Scan not found in the owner's project")


def get_latest_sbom(user_id: str, project_id: int) -> dict | None:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT b.id, b.project_id, b.scan_id, b.format, b.document, b.created_at
               FROM sbom_documents AS b
               JOIN scans AS s ON s.id = b.scan_id AND s.project_id = b.project_id
                              AND s.user_id::text = b.user_id
               JOIN projects AS p ON p.id = s.project_id AND p.user_id = s.user_id
               WHERE b.user_id = %s AND b.project_id = %s
               ORDER BY b.created_at DESC, b.id DESC LIMIT 1""",
            (user_id, project_id),
        )
        row = cur.fetchone()
        return dict(row) if row else None


def save_vex_statement(
    user_id: str, finding_id: int, status: str, justification: str | None, statement: str,
) -> dict:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, project_id, cve, title, installed_version, duplicate_of
               FROM findings WHERE id = %s AND user_id = %s FOR UPDATE""",
            (finding_id, user_id),
        )
        finding = cur.fetchone()
        if not finding:
            return {}
        if finding["duplicate_of"] is not None:
            raise ValueError("VEX statements must be attached to the canonical finding")
        if not finding["cve"] or finding["cve"] == "N/A":
            raise ValueError("VEX statements require a vulnerability identifier")
        cur.execute(
            """UPDATE finding_vex SET superseded_at = now()
               WHERE user_id = %s AND finding_id = %s AND superseded_at IS NULL""",
            (user_id, finding_id),
        )
        cur.execute(
            """INSERT INTO finding_vex
               (user_id, project_id, finding_id, cve, finding_title, installed_version,
                status, justification, statement, created_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               RETURNING id, project_id, finding_id, cve, finding_title, installed_version,
                         status, justification, statement, created_by, created_at""",
            (user_id, finding["project_id"], finding_id, finding["cve"], finding["title"],
             finding["installed_version"], status, justification, statement, user_id),
        )
        return dict(cur.fetchone())


def list_vex_statements(user_id: str, project_id: int) -> list[dict]:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT v.id, v.project_id, v.finding_id, v.cve, v.finding_title, v.installed_version,
                      v.status, v.justification, v.statement, v.created_by, v.created_at
               FROM finding_vex AS v
               JOIN findings AS f ON f.id = v.finding_id AND f.user_id::text = v.user_id
                                 AND f.project_id = v.project_id AND f.duplicate_of IS NULL
               WHERE v.user_id = %s AND v.project_id = %s AND v.superseded_at IS NULL
                 AND f.cve = v.cve AND f.title = v.finding_title
                 AND f.installed_version IS NOT DISTINCT FROM v.installed_version
               ORDER BY v.created_at DESC, v.id DESC""",
            (user_id, project_id),
        )
        return [dict(row) for row in cur.fetchall()]


def list_vex_history(user_id: str, finding_id: int) -> list[dict]:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """SELECT v.id, v.project_id, v.finding_id, v.cve, v.finding_title, v.installed_version,
                      v.status, v.justification, v.statement, v.created_by, v.created_at, v.superseded_at
               FROM finding_vex AS v
               JOIN findings AS f ON f.id = v.finding_id AND f.user_id::text = v.user_id
                                 AND f.project_id = v.project_id
               WHERE v.user_id = %s AND v.finding_id = %s
               ORDER BY v.created_at DESC, v.id DESC""",
            (user_id, finding_id),
        )
        return [dict(row) for row in cur.fetchall()]


def get_scans_for_project(user_id: str, project_id: int) -> list[dict]:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT s.*, COUNT(f.id) FILTER (WHERE f.status IS DISTINCT FROM 'False Positive') AS findings_count
            FROM scans s
            LEFT JOIN findings f ON f.scan_id = s.id AND f.user_id = %(uid)s
            WHERE s.project_id = %(pid)s AND s.user_id = %(uid)s
            GROUP BY s.id
            ORDER BY s.started_at DESC
            """,
            {"uid": user_id, "pid": project_id},
        )
        return [dict(r) for r in cur.fetchall()]


def delete_project(user_id: str, project_id: int) -> bool:
    """Cascades manually. Scoped to this user, so you cannot delete
    someone else's project by guessing an id."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id FROM scans WHERE project_id = %s AND user_id = %s",
            (project_id, user_id),
        )
        scan_ids = [r["id"] for r in cur.fetchall()]
        if scan_ids:
            cur.execute(
                "DELETE FROM findings WHERE scan_id = ANY(%s) AND user_id = %s",
                (scan_ids, user_id),
            )
            cur.execute(
                "DELETE FROM scans WHERE id = ANY(%s) AND user_id = %s",
                (scan_ids, user_id),
            )
        cur.execute(
            "DELETE FROM projects WHERE id = %s AND user_id = %s",
            (project_id, user_id),
        )
        return cur.rowcount > 0


# ── Scans ───────────────────────────────────────────────────────────

def create_scan(user_id: str, project_id: int, scan_type: str, initial_status: str = "running") -> int:
    if scan_type not in VALID_SCAN_TYPES:
        raise ValueError(f"Invalid scan_type: {scan_type}")
    if initial_status not in VALID_SCAN_STATUS:
        raise ValueError(f"Invalid status: {initial_status}")

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "INSERT INTO scans (user_id, project_id, scan_type, status, started_at) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (user_id, project_id, scan_type, initial_status, _now()),
        )
        return cur.fetchone()["id"]


def mark_scan_running(user_id: str, scan_id: int) -> None:
    """Transitions a 'queued' scan to 'running' once it actually acquires
    the ZAP lock and starts doing work (Priority 8 — DAST queue/busy)."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE scans SET status = 'running' WHERE id = %s AND user_id = %s",
            (scan_id, user_id),
        )


def request_scan_cancel(user_id: str, scan_id: int) -> bool:
    """Sets the cooperative cancellation flag on a running/queued scan.
    Returns False if no such scan exists for this user, or it's already
    in a terminal state (nothing to cancel)."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE scans SET cancel_requested = true "
            "WHERE id = %s AND user_id = %s AND status IN ('queued', 'running')",
            (scan_id, user_id),
        )
        return cur.rowcount > 0


def is_cancel_requested(user_id: str, scan_id: int) -> bool:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT cancel_requested FROM scans WHERE id = %s AND user_id = %s",
            (scan_id, user_id),
        )
        row = cur.fetchone()
        return bool(row and row["cancel_requested"])


def update_scan_telemetry(
    user_id: str,
    scan_id: int,
    ajax_spider_status: str | None = None,
    scanner_coverage: str | None = None,
) -> None:
    """Persists the non-silent-failure telemetry added for Priority 6/7:
    whether the AJAX spider actually ran, and how much of the active-scan
    rule set was successfully configured for this run."""
    if ajax_spider_status is None and scanner_coverage is None:
        return
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE scans SET "
            "ajax_spider_status = COALESCE(%s, ajax_spider_status), "
            "scanner_coverage = COALESCE(%s, scanner_coverage) "
            "WHERE id = %s AND user_id = %s",
            (ajax_spider_status, scanner_coverage, scan_id, user_id),
        )


def finish_scan(user_id: str, scan_id: int, status: str, error_message: str | None = None):
    if status not in VALID_SCAN_STATUS:
        raise ValueError(f"Invalid status: {status}")

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE scans SET status = %s, finished_at = %s, error_message = %s "
            "WHERE id = %s AND user_id = %s",
            (status, _now(), error_message, scan_id, user_id),
        )


def update_scan_progress(user_id: str, scan_id: int, phase: str, pct: int | None) -> None:
    """
    Called from the background DAST scan thread as it moves through
    spider/AJAX-spider/active-scan phases, so GET /api/dast/scan/{id} can
    report real progress instead of a spinner with no information behind
    it. Written to the scans row itself (not just an in-memory dict) so it
    survives being read from a different request than the one that's
    updating it, and stays inspectable in the DB if needed.
    """
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE scans SET progress_phase = %s, progress_pct = %s "
            "WHERE id = %s AND user_id = %s",
            (phase, pct, scan_id, user_id),
        )


def get_scan(user_id: str, scan_id: int) -> dict | None:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT * FROM scans WHERE id = %s AND user_id = %s",
            (scan_id, user_id),
        )
        row = cur.fetchone()
        return dict(row) if row else None


def list_scans(user_id: str, project_id: int | None = None) -> list[dict]:
    """This user's scans, with project name attached and a findings_count.
    Powers GET /api/reports."""
    query = """
        SELECT
            s.*,
            p.name AS project_name,
            p.repo_url AS repo_url,
            COUNT(f.id) FILTER (WHERE f.status IS DISTINCT FROM 'False Positive') AS findings_count
        FROM scans s
        JOIN projects p ON p.id = s.project_id
        LEFT JOIN findings f ON f.scan_id = s.id AND f.user_id = %(uid)s
        WHERE s.user_id = %(uid)s
          AND p.user_id = %(uid)s
    """
    params: dict = {"uid": user_id}
    if project_id is not None:
        query += " AND s.project_id = %(pid)s"
        params["pid"] = project_id
    query += " GROUP BY s.id, p.name, p.repo_url ORDER BY s.started_at DESC"

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(query, params)
        return [dict(r) for r in cur.fetchall()]


# ── Findings ────────────────────────────────────────────────────────

def _prefetch_canonical_findings(conn, user_id: str, project_id: int, fingerprints) -> dict:
    """ONE query (per 5,000 fingerprints) that replaces a per-finding lookup.

    Returns a cache for `_find_canonical_finding`: every fingerprint that was
    looked up is recorded, so a fingerprint absent from `by_fp` is *known* to have
    no canonical row. Against a remote database (Supabase) the per-finding
    round-trip was the dominant cost of a scan that produced thousands of findings.
    """
    wanted = sorted({fp for fp in fingerprints if fp})
    cache = {"fingerprints": set(wanted), "by_fp": {}, "by_pair": {}}
    for start in range(0, len(wanted), 5000):
        chunk = wanted[start:start + 5000]
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, status, owner, notes, fingerprint, unique_id_from_tool
                FROM findings
                WHERE user_id = %s AND project_id = %s
                  AND fingerprint = ANY(%s) AND duplicate_of IS NULL
                ORDER BY id
                """,
                (user_id, project_id, chunk),
            )
            for row in cur.fetchall():
                row = dict(row)
                slim = {k: row[k] for k in ("id", "status", "owner", "notes")}
                cache["by_fp"].setdefault(row["fingerprint"], slim)          # lowest id wins (ORDER BY id)
                if row.get("unique_id_from_tool"):
                    cache["by_pair"].setdefault((row["unique_id_from_tool"], row["fingerprint"]), slim)
    return cache


def _find_canonical_finding(
    conn,
    user_id: str,
    project_id: int,
    fingerprint: str,
    unique_id: str | None,
    cache: dict | None = None,
) -> dict | None:
    """Finds an existing CANONICAL finding (duplicate_of IS NULL) with the
    same identity in this project. A tool ID can be shared by multiple packages
    affected by one CVE. Require the package-scoped fingerprint when using it.
    Returns {id, status, owner, notes} if found, else None.

    Callers must treat the returned status/owner/notes as read-only -- they
    belong to the canonical finding and a reviewer's triage action on them
    must never be silently overwritten by a rescan.
    """
    if cache is not None and fingerprint in cache["fingerprints"]:
        if unique_id:
            row = cache["by_pair"].get((unique_id, fingerprint))
            if row:
                return dict(row)
        row = cache["by_fp"].get(fingerprint)
        return dict(row) if row else None

    with conn.cursor() as cur:
        if unique_id:
            cur.execute(
                """
                SELECT id, status, owner, notes FROM findings
                WHERE user_id = %s AND project_id = %s
                  AND unique_id_from_tool = %s AND fingerprint = %s AND duplicate_of IS NULL
                ORDER BY id LIMIT 1
                """,
                (user_id, project_id, unique_id, fingerprint),
            )
            row = cur.fetchone()
            if row:
                return dict(row)

        cur.execute(
            """
            SELECT id, status, owner, notes FROM findings
            WHERE user_id = %s AND project_id = %s
              AND fingerprint = %s AND duplicate_of IS NULL
            ORDER BY id LIMIT 1
            """,
            (user_id, project_id, fingerprint),
        )
        row = cur.fetchone()
        return dict(row) if row else None


AUTO_FALSE_POSITIVE_OWNER = "SecureFlow (auto)"


def _set_fields(finding, **values) -> None:
    """Set attributes on a dict or object finding (display-only; never fails a scan)."""
    for key, value in values.items():
        try:
            if isinstance(finding, dict):
                finding[key] = value
            else:
                setattr(finding, key, value)
        except (AttributeError, TypeError):     # frozen / slotted objects
            logger.debug("Could not set %s on finding", key)


def _carry_lifecycle(finding, canonical: dict) -> None:
    """Copy the canonical's current status/owner/notes (and its id as
    duplicate_of) onto the in-memory finding that the scan route returns."""
    _set_fields(
        finding,
        status=canonical["status"],
        owner=canonical["owner"],
        notes=canonical["notes"],
        duplicate_of=canonical["id"],
    )


def _is_false_positive(finding) -> bool:
    status = finding.get("status") if isinstance(finding, dict) else getattr(finding, "status", None)
    return status == "False Positive"


def drop_false_positives(findings: list) -> list:
    """What a scan route returns to the UI: the findings that are real.
    Anything the detector or a reviewer dismissed stays in the database (see
    the 'False positive' filter on the Findings page) but is not listed."""
    kept = [f for f in findings if not _is_false_positive(f)]
    if len(kept) != len(findings):
        logger.info("scan result: %d finding(s) dismissed as false positives", len(findings) - len(kept))
    return kept


def insert_findings(user_id: str, scan_id: int, project_id: int, findings: list) -> None:
    """`findings` is a list of models.finding.Finding instances (or objects
    with the same attributes/model_dump()).

    Cross-engine deduplication (services/dedup_service.py): every finding is
    identified by a stable fingerprint (scanner-specific fields, always
    scoped to project_id) and, for CVE-bearing scanners, a stronger
    unique_id_from_tool. Every detection is still inserted as its own row --
    a full audit trail of "detected again in scan #47" / "also flagged by
    the Container scan" -- but if a CANONICAL finding (duplicate_of IS NULL)
    already exists with the same identity in this project, the new row's
    duplicate_of points at it instead of the row becoming its own canonical
    finding. That's what actually lets a reviewer answer "is this a
    duplicate?" from a finding's detail view.

    Lifecycle fields (status/owner/notes) only ever live on the canonical
    row and are never set by a scan -- only PATCH /api/findings/{id} sets
    them (see update_finding below). A duplicate detection inherits the
    canonical's CURRENT status/owner/notes purely for display consistency;
    the canonical itself is refreshed with newer severity/CVSS/EPSS/priority
    values and last_seen_at, but its status/owner/notes are left exactly as
    a reviewer set them -- a rescan must never silently reopen something
    marked Fixed or Accepted.
    """
    if not findings:
        return

    new_rows = []
    canonical_refreshes = []
    fp_dismissals = []

    # One catalog lookup per scan, rather than one request per finding.
    raw_items = [f.model_dump() if hasattr(f, "model_dump") else f for f in findings]
    cve_ids = [str(item.get("cve") or "").upper() for item in raw_items
               if str(item.get("cve") or "").upper().startswith("CVE-")]
    kev_entries = get_kev_entries(cve_ids)
    kev_snapshot_available = catalog_available()
    risk_context = get_project_risk_context(user_id, project_id)

    with get_db() as conn:
        canonical_cache = _prefetch_canonical_findings(
            conn, user_id, project_id,
            (compute_identity(item, project_id)[0] for item in raw_items),
        )
        for f in findings:
            data = f.model_dump() if hasattr(f, "model_dump") else dict(f)
            cve_key = str(data.get("cve") or "").upper()
            kev_entry = kev_entries.get(cve_key)
            data.update({
                "kev_status": "listed" if kev_entry else ("not_listed" if kev_snapshot_available and cve_key.startswith("CVE-") else "unknown"),
                "kev_date_added": (kev_entry or {}).get("date_added"),
                "kev_due_date": (kev_entry or {}).get("due_date"),
                "kev_known_ransomware_use": (kev_entry or {}).get("known_ransomware_use"),
            })
            data.update(compute_risk(data, risk_context))
            _set_fields(f, **{key: value for key, value in data.items() if key in {
                "kev_status", "kev_date_added", "kev_due_date", "kev_known_ransomware_use",
                "risk_score", "risk_score_version", "risk_factors",
            }})
            fingerprint, unique_id = compute_identity(data, project_id)
            canonical = _find_canonical_finding(
                conn, user_id, project_id, fingerprint, unique_id, cache=canonical_cache,
            )
            severity = normalize_severity(data.get("severity"), scanner=data.get("scanner"))

            # Automatic false-positive detection: a parser may already have
            # decided (it classifies from the unmasked snippet); otherwise
            # try here. None = a real finding (or "can't tell", the default).
            fp_reason = data.get("false_positive_reason") or classify_false_positive(data)
            fp_notes = f"Auto-detected false positive: {fp_reason}" if fp_reason else None

            if canonical and fp_reason and canonical["status"] == "Open" \
                    and not canonical["owner"] and not canonical["notes"]:
                # A never-triaged Open finding from an earlier scan is now
                # recognised as a false positive: dismiss it too, so a re-scan
                # actually cleans up the existing list. A finding a human has
                # touched (status/owner/notes) is never changed by a scan.
                canonical = {**dict(canonical), "status": "False Positive",
                             "owner": AUTO_FALSE_POSITIVE_OWNER, "notes": fp_notes}
                fp_dismissals.append((AUTO_FALSE_POSITIVE_OWNER, fp_notes, user_id, canonical["id"]))

            duplicate_of = canonical["id"] if canonical else None

            if canonical:
                # The scan response the UI shows is this same list, not a DB
                # re-read. Without this a finding a reviewer marked "False
                # Positive" re-appeared as "Open" after every re-scan (and a
                # module-page PDF export put it back in the report).
                _carry_lifecycle(f, canonical)
            elif fp_reason:
                _set_fields(f, status="False Positive", owner=AUTO_FALSE_POSITIVE_OWNER,
                            notes=fp_notes, false_positive_reason=fp_reason)

            new_rows.append((
                user_id,
                scan_id,
                project_id,
                data["title"],
                severity,
                data.get("file"),
                data.get("line"),
                data.get("description"),
                data.get("rule"),
                data.get("cwe"),
                data.get("owasp"),
                data.get("scanner"),
                data.get("iso27001_control"),
                data.get("iso27001_control_name"),
                data.get("iso27001_description"),
                json.dumps(data.get("code_context") or []),
                data.get("installed_version"),
                data.get("fixed_version"),
                data.get("cvss"),
                data.get("ecosystem"),
                data.get("cve"),
                data.get("cvss_vector"),
                data.get("epss_score"),
                data.get("epss_percentile"),
                data.get("epss_risk_level"),
                data.get("kev_status"),
                data.get("kev_date_added"),
                data.get("kev_due_date"),
                data.get("kev_known_ransomware_use"),
                data.get("risk_score"),
                data.get("risk_score_version"),
                json.dumps(data.get("risk_factors") or {}),
                data.get("affected_location"),
                data.get("affected_path"),
                data.get("affected_parameter"),
                data.get("recommendation"),
                data.get("references") or [],
                data.get("additional_observations"),
                data.get("revalidation_status", "Open"),
                data.get("new_or_repeat", "New"),
                data.get("priority_score"),
                data.get("priority_basis"),
                data.get("priority_risk_level"),
                fingerprint,
                unique_id,
                duplicate_of,
                # status/owner/notes: a fresh canonical always starts "Open"
                # with no owner/notes; a duplicate detection inherits the
                # existing canonical's current values for display only.
                canonical["status"] if canonical else ("False Positive" if fp_reason else "Open"),
                canonical["owner"] if canonical else (AUTO_FALSE_POSITIVE_OWNER if fp_reason else None),
                canonical["notes"] if canonical else fp_notes,
            ))

            if canonical:
                canonical_refreshes.append((
                    severity,
                    data.get("cvss"),
                    data.get("cvss_vector"),
                    data.get("epss_score"),
                    data.get("epss_percentile"),
                    data.get("epss_risk_level"),
                    data.get("kev_status"),
                    data.get("kev_date_added"),
                    data.get("kev_due_date"),
                    data.get("kev_known_ransomware_use"),
                    data.get("risk_score"),
                    data.get("risk_score_version"),
                    json.dumps(data.get("risk_factors") or {}),
                    data.get("priority_score"),
                    data.get("priority_basis"),
                    data.get("priority_risk_level"),
                    user_id,
                    canonical["id"],
                ))

        with conn.cursor() as cur:
            psycopg2.extras.execute_batch(
                cur,
                """
                INSERT INTO findings (
                    user_id, scan_id, project_id, title, severity, file, line,
                    description, rule, cwe, owasp, scanner, iso27001_control,
                    iso27001_control_name, iso27001_description, code_context,
                    installed_version, fixed_version, cvss, ecosystem, cve,
                    cvss_vector, epss_score, epss_percentile, epss_risk_level,
                    kev_status, kev_date_added, kev_due_date, kev_known_ransomware_use,
                    risk_score, risk_score_version, risk_factors,
                    affected_location, affected_path, affected_parameter,
                    recommendation, reference_links, additional_observations,
                    revalidation_status, new_or_repeat, priority_score,
                    priority_basis, priority_risk_level, fingerprint,
                    unique_id_from_tool, duplicate_of, status, owner, notes
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s
                )
                """,
                new_rows,
                page_size=500,
            )
            logger.info(
                "insert_findings: scan %d -> %d rows (%d new canonical, %d duplicate detections)",
                scan_id,
                len(new_rows),
                len(new_rows) - len(canonical_refreshes),
                len(canonical_refreshes),
            )

            if canonical_refreshes:
                psycopg2.extras.execute_batch(
                    cur,
                    """
                    UPDATE findings
                    SET severity = %s, cvss = %s, cvss_vector = %s,
                        epss_score = %s, epss_percentile = %s, epss_risk_level = %s,
                        kev_status = %s, kev_date_added = %s, kev_due_date = %s,
                        kev_known_ransomware_use = %s, risk_score = %s,
                        risk_score_version = %s, risk_factors = %s::jsonb,
                        priority_score = %s, priority_basis = %s, priority_risk_level = %s,
                        last_seen_at = now()
                    WHERE user_id = %s AND id = %s
                    """,
                    canonical_refreshes,
                )

            if fp_dismissals:
                # The WHERE re-checks "still untouched" so a reviewer's edit
                # made while this scan runs is never overwritten.
                psycopg2.extras.execute_batch(
                    cur,
                    """
                    UPDATE findings
                    SET status = 'False Positive', owner = %s, notes = %s
                    WHERE user_id = %s AND id = %s
                      AND status = 'Open' AND owner IS NULL AND notes IS NULL
                    """,
                    fp_dismissals,
                )


def get_executive_summary(
    user_id: str,
    project_id: int | None = None,
) -> dict:
    """Evidence-backed summary fields shared with the executive dashboard.

    This intentionally does not calculate a new composite risk score or infer
    KEV, internet exposure, attack paths, or SLA states. Unsupported fields
    are represented by explicit availability=false metadata.
    """
    project_filter = ""
    params: dict = {"uid": user_id}
    if project_id is not None:
        project_filter = " AND s.project_id = %(project_id)s"
        params["project_id"] = project_id

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            f"""
            SELECT
              COUNT(*) FILTER (
                WHERE f.status NOT IN ('Fixed', 'Accepted')
                  AND f.severity = 'CRITICAL'
              ) AS critical_findings,
              COUNT(*) FILTER (
                WHERE f.status NOT IN ('Fixed', 'Accepted')
                  AND f.severity = 'HIGH'
              ) AS high_findings,
              COUNT(*) FILTER (
                WHERE f.status NOT IN ('Fixed', 'Accepted')
                  AND f.priority_score IS NOT NULL
              ) AS findings_with_priority_score,
              MAX(f.priority_score) AS highest_priority_score
            FROM findings f
            JOIN scans s ON s.id = f.scan_id
            JOIN projects p ON p.id = s.project_id
            WHERE f.user_id = %(uid)s
              AND f.duplicate_of IS NULL
              {project_filter}
            """,
            params,
        )
        counts = dict(cur.fetchone())

        cur.execute(
            f"""
            SELECT
              s.id,
              s.started_at,
              s.finished_at,
              s.status,
              COUNT(f.id) FILTER (WHERE f.severity = 'CRITICAL') AS critical,
              COUNT(f.id) FILTER (WHERE f.severity = 'HIGH') AS high,
              COUNT(f.id) FILTER (WHERE f.status IS DISTINCT FROM 'False Positive') AS findings
            FROM scans s
            LEFT JOIN findings f
              ON f.scan_id = s.id
             AND f.user_id = %(uid)s
             AND f.duplicate_of IS NULL
            WHERE s.user_id = %(uid)s
              {project_filter}
            GROUP BY s.id, s.started_at, s.finished_at, s.status
            ORDER BY s.started_at ASC
            """,
            params,
        )
        trend = [dict(row) for row in cur.fetchall()]

    return {
        "critical_findings": int(counts["critical_findings"] or 0),
        "high_findings": int(counts["high_findings"] or 0),
        "priority": {
            "available": int(counts["findings_with_priority_score"] or 0) > 0,
            "findings_with_score": int(counts["findings_with_priority_score"] or 0),
            "highest_score": (
                float(counts["highest_priority_score"])
                if counts["highest_priority_score"] is not None
                else None
            ),
        },
        "kev": {"available": False, "count": None, "findings": []},
        "internet_exposed_assets": {
            "available": False,
            "count": None,
            "assets": [],
        },
        "attack_paths": {
            "available": False,
            "paths": [],
            "reason": "No evidence-backed graph data is stored.",
        },
        "remediation_sla": {
            "available": False,
            "reason": "No finding due dates or SLA policy data are stored.",
        },
        "trend": trend,
    }


def list_findings(
    user_id: str,
    project_id: int | None = None,
    scan_id: int | None = None,
    severity: str | None = None,
    scanner: str | None = None,
    status: str | None = None,
    q: str | None = None,
    limit: int | None = None,
    offset: int = 0,
    include_duplicates: bool = False,
    exclude_statuses: list[str] | None = None,
    include_false_positives: bool = False,
) -> tuple[list[dict], int]:
    """This user's findings joined back to their scan/project, with optional
    filters and real pagination (limit + offset). Powers GET /api/findings.
    Returns (findings, total_count) -- total_count ignores `limit`/`offset`
    so the caller can show "showing X-Y of TOTAL" and page through the rest
    instead of only ever seeing the first `limit` rows.

    By default only CANONICAL findings are returned (duplicate_of IS NULL),
    each annotated with `duplicate_count` -- how many other detections
    (a later rescan, or a different scanner hitting the same fingerprint)
    point at it. Pass include_duplicates=True to see every row, including
    duplicates (used by list_duplicate_findings below).

    `q` is a free-text search matched server-side against the finding's id,
    title, project name, and scanner/module -- across the WHOLE result set,
    not just whatever page happens to be loaded. Previously the frontend
    only filtered the 25 rows already on the current page, so searching for
    a term that existed on a later page silently returned nothing."""
    base_query = """
        FROM findings f
        JOIN scans s    ON s.id = f.scan_id
        JOIN projects p ON p.id = s.project_id
        WHERE f.user_id = %(uid)s
    """
    params: dict = {"uid": user_id, "project_id": project_id}

    if not include_duplicates:
        base_query += " AND f.duplicate_of IS NULL"
    if project_id is not None:
        base_query += " AND s.project_id = %(project_id)s"
    if scan_id is not None:
        base_query += " AND f.scan_id = %(scan_id)s"
        params["scan_id"] = scan_id
    if severity is not None:
        base_query += " AND f.severity = %(severity)s"
        params["severity"] = severity.upper()
    if scanner is not None:
        base_query += " AND f.scanner = %(scanner)s"
        params["scanner"] = scanner
    if status is not None:
        base_query += " AND f.status = %(status)s"
        params["status"] = status
    if status is None and not include_false_positives:
        # False positives are not findings: hidden unless the caller filters
        # on status="False Positive" (the Findings page's "False positive"
        # filter) or asks for them explicitly.
        base_query += " AND f.status <> 'False Positive'"
    if exclude_statuses:
        # e.g. the CI gate / reports skip Fixed, Accepted and False Positive.
        base_query += " AND f.status <> ALL(%(exclude_statuses)s)"
        params["exclude_statuses"] = list(exclude_statuses)
    if q:
        base_query += """ AND (
            f.title ILIKE %(q)s
            OR p.name ILIKE %(q)s
            OR f.scanner ILIKE %(q)s
            OR s.scan_type ILIKE %(q)s
            OR CAST(f.id AS TEXT) ILIKE %(q)s
        )"""
        params["q"] = f"%{q.strip()}%"

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(f"SELECT COUNT(*) AS total {base_query}", params)
        total = cur.fetchone()["total"]

        select_query = (
            "SELECT f.*, s.scan_type AS scan_type, s.project_id AS project_id, "
            "p.name AS project_name, "
            "(SELECT COUNT(*) FROM findings d "
            "JOIN scans ds ON ds.id = d.scan_id "
            "WHERE d.duplicate_of = f.id "
            "AND (%(project_id)s IS NULL OR ds.project_id = %(project_id)s)) AS duplicate_count "
            f"{base_query} ORDER BY f.id DESC"
        )
        if limit is not None:
            select_query += " LIMIT %(limit)s OFFSET %(offset)s"
            params["limit"] = limit
            params["offset"] = offset

        cur.execute(select_query, params)
        return [_row_to_finding_dict(r) for r in cur.fetchall()], total


def get_finding(
    user_id: str,
    finding_id: int,
    project_id: int | None = None,
) -> dict | None:
    """A single finding (canonical or duplicate), with duplicate_count.
    Powers the finding detail view and PATCH's response."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT f.*, s.scan_type AS scan_type, s.project_id AS project_id,
                   p.name AS project_name,
                   (
                       SELECT COUNT(*)
                       FROM findings d
                       JOIN scans ds ON ds.id = d.scan_id
                       WHERE d.duplicate_of = f.id
                         AND (%s IS NULL OR ds.project_id = %s)
                   ) AS duplicate_count
            FROM findings f
            JOIN scans s ON s.id = f.scan_id
            JOIN projects p ON p.id = s.project_id
            WHERE f.id = %s AND f.user_id = %s
              AND (%s IS NULL OR s.project_id = %s)
            """,
            (project_id, project_id, finding_id, user_id, project_id, project_id),
        )
        row = cur.fetchone()
        return _row_to_finding_dict(row) if row else None


def list_duplicate_findings(
    user_id: str,
    finding_id: int,
    project_id: int | None = None,
) -> list[dict]:
    """Every other detection of the same underlying finding -- a later
    rescan, or a different scanner that hit the same fingerprint/unique_id.
    Powers GET /api/findings/{id}/duplicates ("also detected by...").
    Returns [] for a finding with no duplicates, or for a duplicate row
    itself (duplicates don't have their own duplicates)."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT f.*, s.scan_type AS scan_type, s.project_id AS project_id,
                   s.started_at AS scan_started_at
            FROM findings f
            JOIN scans s ON s.id = f.scan_id
            WHERE f.duplicate_of = %s AND f.user_id = %s
              AND (%s IS NULL OR s.project_id = %s)
            ORDER BY f.id DESC
            """,
            (finding_id, user_id, project_id, project_id),
        )
        return [_row_to_finding_dict(r) for r in cur.fetchall()]


def update_finding(
    user_id: str,
    finding_id: int,
    status: str | None = None,
    owner: str | None = None,
    notes: str | None = None,
    project_id: int | None = None,
) -> dict | None:
    """Applies a reviewer's triage action -- PATCH /api/findings/{id}.
    Only fields actually passed (not None) are changed. Raises ValueError
    if `status` isn't a recognized lifecycle state, or if the target
    finding is itself a duplicate (duplicate_of IS NOT NULL) -- lifecycle
    state only ever lives on the canonical finding, so the route should
    redirect the caller to duplicate_of instead of silently editing a
    row nobody's dashboard treats as authoritative.
    Returns the updated finding, or None if it doesn't exist / isn't
    owned by this user."""
    if status is not None and status not in VALID_FINDING_STATUS:
        raise ValueError(f"Invalid status: {status!r}. Must be one of {sorted(VALID_FINDING_STATUS)}.")

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT f.id, f.duplicate_of
            FROM findings f
            JOIN scans s ON s.id = f.scan_id
            WHERE f.id = %s AND f.user_id = %s
              AND (%s IS NULL OR s.project_id = %s)
            """,
            (finding_id, user_id, project_id, project_id),
        )
        row = cur.fetchone()
        if not row:
            return None
        if row["duplicate_of"] is not None:
            raise ValueError(
                f"Finding {finding_id} is a duplicate of finding {row['duplicate_of']}; "
                "update the canonical finding instead."
            )

        cur.execute(
            """
            UPDATE findings
            SET status = COALESCE(%s, status),
                owner  = COALESCE(%s, owner),
                notes  = COALESCE(%s, notes)
            WHERE id = %s AND user_id = %s
              AND (%s IS NULL OR scan_id IN (
                  SELECT id FROM scans WHERE project_id = %s AND user_id = %s
              ))
            """,
            (status, owner, notes, finding_id, user_id, project_id, project_id, user_id),
        )

    return get_finding(user_id, finding_id, project_id=project_id)


def delete_all_findings(user_id: str, project_id: int | None = None, scanner: str | None = None) -> int:
    """Deletes this user's findings rows (optionally scoped to a
    project/scanner), leaving scans/projects records intact."""
    query = "DELETE FROM findings WHERE user_id = %(uid)s"
    params: dict = {"uid": user_id}

    if project_id is not None:
        query += " AND scan_id IN (SELECT id FROM scans WHERE project_id = %(pid)s AND user_id = %(uid)s)"
        params["pid"] = project_id
    if scanner is not None:
        query += " AND scanner = %(scanner)s"
        params["scanner"] = scanner

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(query, params)
        return cur.rowcount


def delete_all_workspace_data(user_id: str) -> dict:
    """Destructive workspace reset for the authenticated user.

    Deletes all findings, scans, and projects owned by this user. Deletion is
    performed in dependency order so scan/project references are removed only
    after their child findings are gone. The function runs inside the normal
    ``get_db()`` transaction, so any database error rolls the whole reset back.

    Returns counts of deleted rows.
    """
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            "DELETE FROM findings WHERE user_id = %s",
            (user_id,),
        )
        findings_deleted = cur.rowcount

        cur.execute(
            "DELETE FROM scans WHERE user_id = %s",
            (user_id,),
        )
        scans_deleted = cur.rowcount

        cur.execute(
            "DELETE FROM projects WHERE user_id = %s",
            (user_id,),
        )
        projects_deleted = cur.rowcount

    return {
        "findings": findings_deleted,
        "scans": scans_deleted,
        "projects": projects_deleted,
    }


# ── Compliance ──────────────────────────────────────────────────────

def get_compliance_frameworks(user_id: str, project_id: int | None = None) -> list[dict]:
    """
    Powers GET /api/compliance's top-level score card(s). The frontend
    expects an array of {name, score, controls_passed, controls_total} —
    this used to just not exist (the route returned {"controls": [...]}, a
    per-violated-control breakdown, under a completely different shape than
    what the frontend's normalizeFramework()/complianceQuery() read, which
    look for a "frameworks" key). That mismatch — not any actual scoring
    logic — is why the compliance page always rendered its empty state
    regardless of how much real, correctly-mapped data existed underneath.

    "Compliant" here means: of the Annex A controls scanners can plausibly
    map a finding to (see mappings/iso27001.py — 25 of them, not the full
    93-control Annex A), how many currently have zero OPEN findings against
    them. Only canonical findings count (duplicate_of IS NULL) — the same
    real vulnerability caught by two scanners must not count twice — and a
    finding marked Fixed, Accepted or False Positive no longer represents an active gap, so
    it's excluded here too (it still shows up in get_compliance_summary's
    evidence view below).

    A project/user with zero completed scans is reported as "not assessed"
    (score: None) rather than defaulting to a hollow 100% — no scan
    evidence must never read as "compliant". This only covers what
    static/dependency/secret/IaC/DAST scanning can actually observe — it is
    not a substitute for a real ISO 27001 audit, and should be labeled as
    such wherever it's displayed.
    """
    from mappings.iso27001 import ANNEX_A_CONTROLS

    total_controls = len(ANNEX_A_CONTROLS)

    scope_query = "SELECT COUNT(*) AS n FROM scans WHERE user_id = %(uid)s AND status = 'completed'"
    params: dict = {"uid": user_id}
    if project_id is not None:
        scope_query += " AND project_id = %(project_id)s"
        params["project_id"] = project_id

    triggered_query = """
        SELECT DISTINCT f.iso27001_control
        FROM findings f
        JOIN scans s ON s.id = f.scan_id
        WHERE f.user_id = %(uid)s AND f.iso27001_control IS NOT NULL
          AND f.duplicate_of IS NULL
          AND f.status NOT IN ('Fixed', 'Accepted', 'False Positive')
    """
    if project_id is not None:
        triggered_query += " AND s.project_id = %(project_id)s"

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(scope_query, params)
        completed_scans = cur.fetchone()["n"]

        cur.execute(triggered_query, params)
        triggered = {r["iso27001_control"] for r in cur.fetchall()}

    if completed_scans == 0:
        return [
            {
                "name": "ISO/IEC 27001:2022",
                "controls_passed": 0,
                "controls_total": total_controls,
                "score": None,
                "assessed": False,
            }
        ]

    passed = max(0, total_controls - len(triggered))
    score = round(passed / total_controls * 100) if total_controls else 100

    return [
        {
            "name": "ISO/IEC 27001:2022",
            "controls_passed": passed,
            "controls_total": total_controls,
            "score": score,
            "assessed": True,
        }
    ]


def get_compliance_summary(user_id: str, project_id: int | None = None) -> list[dict]:
    """Groups this user's findings by ISO/IEC 27001:2022 Annex A control,
    with a severity breakdown per control. Powers GET /api/compliance.

    This is the evidence-trail view, so — unlike get_compliance_frameworks'
    score above — it deliberately does NOT filter out Fixed/Accepted
    findings: a control that had findings which are now Fixed is exactly
    the "supporting findings -> evidence" trail the compliance system is
    supposed to provide. It does still exclude duplicate_of IS NOT NULL
    rows, so the same real vulnerability flagged by two scanners is counted
    once, not twice."""
    query = """
        SELECT
            f.iso27001_control      AS control_id,
            f.iso27001_control_name AS control_name,
            f.iso27001_description  AS control_description,
            f.severity,
            f.status,
            COUNT(*) AS count
        FROM findings f
        JOIN scans s ON s.id = f.scan_id
        WHERE f.user_id = %(uid)s AND f.duplicate_of IS NULL
    """
    params: dict = {"uid": user_id}
    if project_id is not None:
        query += " AND s.project_id = %(pid)s"
        params["pid"] = project_id
    query += " GROUP BY f.iso27001_control, f.iso27001_control_name, f.iso27001_description, f.severity, f.status"

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(query, params)
        rows = cur.fetchall()

    controls: dict = {}
    for r in rows:
        cid = r["control_id"] or "unmapped"
        if cid not in controls:
            controls[cid] = {
                "control_id": cid,
                "control_name": r["control_name"],
                "control_description": r["control_description"],
                "total_findings": 0,
                "open_findings": 0,
                "by_severity": {},
            }
        controls[cid]["by_severity"][r["severity"]] = controls[cid]["by_severity"].get(r["severity"], 0) + r["count"]
        controls[cid]["total_findings"] += r["count"]
        if r["status"] not in RESOLVED_FINDING_STATUSES:
            controls[cid]["open_findings"] += r["count"]

    return sorted(controls.values(), key=lambda c: c["total_findings"], reverse=True)


# ── Dashboard trend ───────────────────────────────────────────────

def get_findings_trend(user_id: str, days: int = 7) -> list[dict]:
    """This user's findings count per day for the last N days, based on
    when their parent scan started. Powers the dashboard trend chart."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT
                to_char(s.started_at, 'YYYY-MM-DD') AS day,
                COUNT(f.id) FILTER (WHERE f.status IS DISTINCT FROM 'False Positive') AS findings_count
            FROM scans s
            LEFT JOIN findings f ON f.scan_id = s.id AND f.user_id = %(uid)s
            WHERE s.user_id = %(uid)s
              AND s.started_at >= now() - (%(days)s || ' days')::interval
            GROUP BY day
            ORDER BY day ASC
            """,
            {"uid": user_id, "days": days},
        )
        return [dict(r) for r in cur.fetchall()]

# ── API keys (CI/CD machine-to-machine auth) ────────────────────────
#
# A key is shown to the user exactly once, at creation time. Only its
# SHA-256 hash is ever persisted -- same principle as a password. The
# stored `key_prefix` (first 8 chars) lets the Settings UI show "which
# key is which" without ever displaying the full secret again.

def create_api_key(
    user_id: str,
    name: str,
    key_prefix: str,
    key_hash: str,
    project_id: int | None = None,
) -> dict:
    """Persists a newly generated key's hash (never the raw key itself --
    that's returned to the caller once by the route and discarded here)."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO api_keys (user_id, name, key_prefix, key_hash, project_id)
            VALUES (%(uid)s, %(name)s, %(prefix)s, %(hash)s, %(pid)s)
            RETURNING id, name, key_prefix, project_id, created_at, last_used_at, revoked_at
            """,
            {"uid": user_id, "name": name, "prefix": key_prefix, "hash": key_hash, "pid": project_id},
        )
        return dict(cur.fetchone())


def list_api_keys(user_id: str) -> list[dict]:
    """Never returns key_hash -- only the prefix, enough to identify a key
    without ever re-exposing the secret."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, name, key_prefix, project_id, created_at, last_used_at, revoked_at
            FROM api_keys
            WHERE user_id = %(uid)s
            ORDER BY created_at DESC
            """,
            {"uid": user_id},
        )
        return [dict(r) for r in cur.fetchall()]


def revoke_api_key(user_id: str, key_id: int) -> bool:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            UPDATE api_keys SET revoked_at = now()
            WHERE id = %(kid)s AND user_id = %(uid)s AND revoked_at IS NULL
            """,
            {"kid": key_id, "uid": user_id},
        )
        return cur.rowcount > 0


def get_api_key_for_hash(key_hash: str) -> dict | None:
    """Looks up an active key and returns its owner and project restriction.
    Also stamps last_used_at."""
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            UPDATE api_keys SET last_used_at = now()
            WHERE key_hash = %(hash)s AND revoked_at IS NULL
            RETURNING user_id, project_id
            """,
            {"hash": key_hash},
        )
        row = cur.fetchone()
        if not row:
            return None
        return {
            "user_id": str(row["user_id"]),
            "project_id": int(row["project_id"]) if row["project_id"] is not None else None,
        }


def get_user_id_for_api_key(key_hash: str) -> str | None:
    """Compatibility wrapper for callers that only need the key owner."""
    api_key = get_api_key_for_hash(key_hash)
    return api_key["user_id"] if api_key else None


# ── CI/CD gate ───────────────────────────────────────────────────────

def record_gate_run(
    user_id: str,
    project_id: int,
    fail_on: str,
    passed: bool,
    blocking_count: int,
    total_findings: int,
    scan_id: int | None = None,
    commit_sha: str | None = None,
    triggered_by: str | None = None,
    pipeline: str | None = None,
    dry_run: bool = False,
    policy_version: str | None = None,
    policy_scope: str | None = None,
    policy_passed: bool | None = None,
    evaluation_status: str | None = None,
    blocked: bool = False,
    unknown_count: int = 0,
) -> dict:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO gate_runs
                (user_id, project_id, scan_id, fail_on, passed, blocking_count,
                 total_findings, commit_sha, triggered_by, pipeline, dry_run,
                 policy_version, policy_scope, policy_passed, evaluation_status,
                 blocked, unknown_count)
            VALUES
                (%(uid)s, %(pid)s, %(sid)s, %(fail_on)s, %(passed)s, %(blocking)s,
                 %(total)s, %(sha)s, %(by)s, %(pipeline)s, %(dry_run)s,
                 %(policy_version)s, %(policy_scope)s, %(policy_passed)s,
                 %(evaluation_status)s, %(blocked)s, %(unknown_count)s)
            RETURNING id, project_id, scan_id, fail_on, passed, blocking_count,
                      total_findings, commit_sha, triggered_by, pipeline, dry_run,
                      policy_version, policy_scope, policy_passed, evaluation_status,
                      blocked, unknown_count, created_at
            """,
            {
                "uid": user_id,
                "pid": project_id,
                "sid": scan_id,
                "fail_on": fail_on,
                "passed": passed,
                "blocking": blocking_count,
                "total": total_findings,
                "sha": commit_sha,
                "by": triggered_by,
                "pipeline": pipeline,
                "dry_run": dry_run,
                "policy_version": policy_version,
                "policy_scope": policy_scope,
                "policy_passed": policy_passed,
                "evaluation_status": evaluation_status,
                "blocked": blocked,
                "unknown_count": unknown_count,
            },
        )
        return dict(cur.fetchone())


def list_gate_runs(user_id: str, project_id: int | None = None, limit: int = 50) -> list[dict]:
    query = """
        SELECT g.*, p.name AS project_name
        FROM gate_runs g
        JOIN projects p ON p.id = g.project_id
        WHERE g.user_id = %(uid)s
    """
    params: dict = {"uid": user_id, "limit": limit}
    if project_id is not None:
        query += " AND g.project_id = %(pid)s"
        params["pid"] = project_id
    query += " ORDER BY g.created_at DESC LIMIT %(limit)s"

    with get_db() as conn, conn.cursor() as cur:
        cur.execute(query, params)
        return [dict(r) for r in cur.fetchall()]
