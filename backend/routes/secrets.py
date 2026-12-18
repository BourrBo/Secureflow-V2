"""
routes/secrets.py
FastAPI router for the secret-detection module.

Exposes:
    POST /api/secrets/scan         — scan a public GitHub repo (clones it first)
    POST /api/secrets/scan-local   — scan an uploaded .zip (extracts it first)

Both return List[Finding] — the same shared shape used by SAST/SCA/IaC —
with scanner="secrets", so the frontend can filter/merge findings from all
four scanners identically.
"""

import logging

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from models.finding import Finding
from models.scan_request import ScanRequest
from parsers.secrets_parser import normalize_secret_findings
from secret_detection.scanner import scan_directory_for_secrets
from services.auth_service import (
    Principal,
    get_or_create_project_for_principal,
)
from services.entitlements import require_module_principal
from services.db_service import (
    create_scan,
    derive_project_name_from_repo_url,
    finish_scan,
    drop_false_positives,
    insert_findings,
)
from services.git_service import cleanup_repo, clone_repo
from services.scan_concurrency import scan_semaphore
from services.upload_service import cleanup_upload, save_and_extract_zip

router = APIRouter()

logger = logging.getLogger(__name__)


@router.post(
    "/api/secrets/scan",
    response_model=list[Finding]
)
def scan_secrets(
    request: ScanRequest,
    principal: Principal = Depends(require_module_principal("secrets")),
):
    repo_path = None
    user_id = principal.user_id

    project_id = get_or_create_project_for_principal(
        principal,
        name=derive_project_name_from_repo_url(request.repo_url),
        source_type="git",
        repo_url=request.repo_url,
    )
    scan_id = create_scan(user_id, project_id, "secrets")

    scan_semaphore.acquire()
    try:
        repo_path = clone_repo(request.repo_url)
        result = scan_directory_for_secrets(repo_path)
        findings = normalize_secret_findings(result, base_dir=repo_path)
        insert_findings(user_id, scan_id, project_id, findings)
        finish_scan(user_id, scan_id, "completed")
        return drop_false_positives(findings)
    except Exception as exc:  # noqa: BLE001
        # must still mark the scan failed and return a clean 500.
        logger.error("Secrets scan failed (%s)", type(exc).__name__)
        finish_scan(user_id, scan_id, "failed")
        raise HTTPException(status_code=500, detail="Scan failed.") from None
    finally:
        scan_semaphore.release()
        if repo_path:
            cleanup_repo(repo_path)


@router.post(
    "/api/secrets/scan-local",
    response_model=list[Finding]
)
def scan_secrets_local(
    file: UploadFile = File(...),
    principal: Principal = Depends(require_module_principal("secrets")),
):
    extract_path = None
    user_id = principal.user_id

    project_id = get_or_create_project_for_principal(
        principal,
        name=file.filename or "local-upload",
        source_type="upload",
    )
    scan_id = create_scan(user_id, project_id, "secrets")

    scan_semaphore.acquire()
    try:
        extract_path = save_and_extract_zip(file)
        result = scan_directory_for_secrets(extract_path)
        findings = normalize_secret_findings(result, base_dir=extract_path)
        insert_findings(user_id, scan_id, project_id, findings)
        finish_scan(user_id, scan_id, "completed")
        return drop_false_positives(findings)
    except Exception as exc:  # noqa: BLE001
        # must still mark the scan failed and return a clean 500.
        logger.error("Secrets local scan failed (%s)", type(exc).__name__)
        finish_scan(user_id, scan_id, "failed")
        raise HTTPException(status_code=500, detail="Scan failed.") from None
    finally:
        scan_semaphore.release()
        if extract_path:
            cleanup_upload(extract_path)
