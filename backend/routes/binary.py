"""
routes/binary.py

    POST /api/apk/scan-local   — static analysis of an uploaded Android .apk
    POST /api/exe/scan-local   — static analysis of an uploaded Windows PE (.exe/.dll/...)

Both return List[Finding] (same shared shape as SAST/SCA/IaC/Secrets), with
scanner="apk" / scanner="exe". Analysis is STATIC ONLY: the uploaded file is
parsed as data in an isolated subprocess and is never executed.
"""

import logging

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from models.finding import Finding
from parsers.binary_parser import normalize_binary_findings
from scanners.binary_isolated import BinaryScanError, run_isolated
from services.entitlements import require_module
from services.binary_upload_service import (
    BinaryStorageError,
    InvalidBinaryUpload,
    cleanup_binary_upload,
    save_binary_upload,
)
from services.db_service import (
    create_scan,
    finish_scan,
    get_or_create_project,
    insert_findings,
)
from services.scan_concurrency import scan_semaphore

router = APIRouter()
logger = logging.getLogger(__name__)


def _scan_binary(kind: str, file: UploadFile, user_id: str) -> list[dict]:
    project_id = get_or_create_project(
        user_id,
        name=file.filename or f"{kind}-upload",
        source_type="upload",
    )
    scan_id = create_scan(user_id, project_id, kind)

    temp_dir = None
    scan_semaphore.acquire()
    try:
        stored_path, temp_dir = save_binary_upload(file, kind)
        result = run_isolated(kind, stored_path)
        findings = normalize_binary_findings(
            result["findings"], scanner=kind, sha256=(result.get("meta") or {}).get("sha256")
        )
        insert_findings(user_id, scan_id, project_id, findings)
        finish_scan(user_id, scan_id, "completed")
        return findings

    except (InvalidBinaryUpload, BinaryScanError) as e:
        # User-fixable problems (wrong file / corrupt file / too big): 400, not 500.
        logger.warning("%s scan rejected for %s: %s", kind.upper(), file.filename, e)
        finish_scan(user_id, scan_id, "failed")
        raise HTTPException(status_code=400, detail=str(e)) from e
    except BinaryStorageError as e:
        # Server-side problem (no disk space): 507, so it is not mistaken for a bad file.
        logger.error("%s scan could not store %s: %s", kind.upper(), file.filename, e)
        finish_scan(user_id, scan_id, "failed")
        raise HTTPException(status_code=507, detail=str(e)) from e
    except Exception as e:
        logger.exception("%s scan failed for %s", kind.upper(), file.filename)
        finish_scan(user_id, scan_id, "failed")
        raise HTTPException(status_code=500, detail=str(e)) from e
    finally:
        scan_semaphore.release()
        cleanup_binary_upload(temp_dir)


@router.post("/api/apk/scan-local", response_model=list[Finding])
def scan_apk_local(
    file: UploadFile = File(...),
    user_id: str = Depends(require_module("apk")),
):
    return _scan_binary("apk", file, user_id)


@router.post("/api/exe/scan-local", response_model=list[Finding])
def scan_exe_local(
    file: UploadFile = File(...),
    user_id: str = Depends(require_module("exe")),
):
    return _scan_binary("exe", file, user_id)
