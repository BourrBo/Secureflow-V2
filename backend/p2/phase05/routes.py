import hashlib
import hmac
import os
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import BoundedSemaphore

from fastapi import APIRouter, HTTPException
from pydantic import AwareDatetime, TypeAdapter, ValidationError

from p2.advisory_identity import DEPSENTRY_ECOSYSTEMS, advisory_inventory
from p2.phase01.routes import Digest, RecordId, Session, require_document
from p2.phase05.depsentry import compare_snapshot

router = APIRouter(
    prefix="/api/p2/v1/projects/{project_id}/scans/{scan_id}/sboms",
    tags=["p2-depsentry"],
)
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024
MAX_SNAPSHOT_AGE = timedelta(days=7)
_snapshot_slots = BoundedSemaphore(2)


def approved_snapshot(path: Path) -> tuple[bytes, str, datetime]:
    expected = os.getenv("P2_DEPSENTRY_SNAPSHOT_SHA256", "").lower()
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("A reviewed advisory snapshot SHA-256 is required")
    issued = TypeAdapter(AwareDatetime).validate_python(
        os.getenv("P2_DEPSENTRY_SNAPSHOT_ISSUED_AT")
    )
    now = datetime.now(UTC)
    if not now - MAX_SNAPSHOT_AGE <= issued <= now:
        raise ValueError("The advisory snapshot is outside its freshness window")
    with path.open("rb") as stream:
        data = stream.read(MAX_SNAPSHOT_BYTES + 1)
    if not data or len(data) > MAX_SNAPSHOT_BYTES:
        raise ValueError("The advisory snapshot is missing or exceeds the size budget")
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected):
        raise ValueError("The advisory snapshot digest does not match")
    return data, expected, issued


@router.get("/{digest}/depsentry")
def compare(project_id: RecordId, scan_id: RecordId, digest: Digest, user_id: Session):
    if os.getenv("P2_DEPSENTRY_ENABLED", "").lower() != "true":
        raise HTTPException(404, "Depsentry is disabled")
    document = require_document(user_id, project_id, scan_id, digest)
    snapshot = os.getenv("P2_DEPSENTRY_SNAPSHOT")
    if not snapshot:
        raise HTTPException(503, "Depsentry snapshot is unavailable")
    if not _snapshot_slots.acquire(blocking=False):
        raise HTTPException(
            429, "Depsentry comparison is busy", headers={"Retry-After": "1"}
        )
    try:
        path = Path(snapshot)
        data, snapshot_digest, issued = approved_snapshot(path)
        inventory = advisory_inventory(
            document.bom, set(DEPSENTRY_ECOSYSTEMS.values()), keep_purl_spelling=True
        )
        return {
            "schema_version": "1.0",
            "snapshot_sha256": snapshot_digest,
            "snapshot_issued_at": issued,
            **compare_snapshot(
                path,
                sorted(inventory.purls),
                verified_bytes=data,
                inventory_gaps=inventory.gaps,
            ),
        }
    except (OSError, ValueError, ValidationError, sqlite3.Error) as exc:
        raise HTTPException(503, "Depsentry snapshot is unavailable") from exc
    finally:
        _snapshot_slots.release()
