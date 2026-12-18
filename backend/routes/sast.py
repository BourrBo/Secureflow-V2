import logging

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from models.finding import Finding
from models.scan_request import ScanRequest
from parsers.iac_parser import normalize_iac_findings
from parsers.semgrep_parser import normalize_findings
from scanners.errors import ScanTimeoutError
from scanners.iac_scanner import run_iac_scan
from scanners.semgrep_runner import run_semgrep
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


# ─────────────────────────────────────────────────────────────────────
# SAST — GitHub URL
# ─────────────────────────────────────────────────────────────────────

@router.post(
    "/api/sast/scan",
    response_model=list[Finding],
)
def scan_sast(
    request: ScanRequest,
    principal: Principal = Depends(require_module_principal("sast")),
):
    repo_path = None
    user_id = principal.user_id

    project_id = get_or_create_project_for_principal(
        principal,
        name=derive_project_name_from_repo_url(request.repo_url),
        source_type="git",
        repo_url=request.repo_url,
    )

    scan_id = create_scan(
        user_id,
        project_id,
        "sast",
    )

    scan_semaphore.acquire()
    try:
        repo_path = clone_repo(request.repo_url)

        # SAST = source-code security analysis only.
        semgrep_results = run_semgrep(repo_path)
        findings = normalize_findings(semgrep_results, base_dir=repo_path)

        insert_findings(
            user_id,
            scan_id,
            project_id,
            findings,
        )

        finish_scan(
            user_id,
            scan_id,
            "completed",
        )

        return drop_false_positives(findings)

    except Exception as exc:  # noqa: BLE001
        timed_out = isinstance(exc, ScanTimeoutError)
        logger.error("SAST scan failed (%s)", type(exc).__name__)

        finish_scan(
            user_id,
            scan_id,
            "failed",
        )

        raise HTTPException(
            status_code=504 if timed_out else 500,
            detail=str(exc) if timed_out else "Scan failed.",
        ) from None

    finally:
        scan_semaphore.release()
        if repo_path:
            cleanup_repo(repo_path)


# ─────────────────────────────────────────────────────────────────────
# SAST — local ZIP
# ─────────────────────────────────────────────────────────────────────

@router.post(
    "/api/sast/scan-local",
    response_model=list[Finding],
)
def scan_sast_local(
    file: UploadFile = File(...),
    principal: Principal = Depends(require_module_principal("sast")),
):
    extract_path = None
    user_id = principal.user_id

    project_id = get_or_create_project_for_principal(
        principal,
        name=file.filename or "local-upload",
        source_type="upload",
    )

    scan_id = create_scan(
        user_id,
        project_id,
        "sast",
    )

    scan_semaphore.acquire()
    try:
        extract_path = save_and_extract_zip(file)

        # SAST = Semgrep only.
        semgrep_results = run_semgrep(extract_path)
        findings = normalize_findings(semgrep_results, base_dir=extract_path)

        insert_findings(
            user_id,
            scan_id,
            project_id,
            findings,
        )

        finish_scan(
            user_id,
            scan_id,
            "completed",
        )

        return drop_false_positives(findings)

    except Exception as exc:  # noqa: BLE001
        timed_out = isinstance(exc, ScanTimeoutError)
        logger.error("Local SAST scan failed (%s)", type(exc).__name__)

        finish_scan(
            user_id,
            scan_id,
            "failed",
        )

        raise HTTPException(
            status_code=504 if timed_out else 500,
            detail=str(exc) if timed_out else "Scan failed.",
        ) from None

    finally:
        scan_semaphore.release()
        if extract_path:
            cleanup_upload(extract_path)


# ─────────────────────────────────────────────────────────────────────
# IaC — GitHub URL
# ─────────────────────────────────────────────────────────────────────

@router.post(
    "/api/iac/scan",
    response_model=list[Finding],
)
def scan_iac(
    request: ScanRequest,
    principal: Principal = Depends(require_module_principal("iac")),
):
    repo_path = None
    user_id = principal.user_id

    project_id = get_or_create_project_for_principal(
        principal,
        name=derive_project_name_from_repo_url(request.repo_url),
        source_type="git",
        repo_url=request.repo_url,
    )

    scan_id = create_scan(
        user_id,
        project_id,
        "iac",
    )

    scan_semaphore.acquire()
    try:
        repo_path = clone_repo(request.repo_url)

        raw_results = run_iac_scan(repo_path)
        findings = normalize_iac_findings(raw_results, base_dir=repo_path)

        insert_findings(
            user_id,
            scan_id,
            project_id,
            findings,
        )

        finish_scan(
            user_id,
            scan_id,
            "completed",
        )

        return drop_false_positives(findings)

    except Exception as exc:  # noqa: BLE001
        timed_out = isinstance(exc, ScanTimeoutError)
        logger.exception("IaC scan failed (%s)", type(exc).__name__)

        finish_scan(
            user_id,
            scan_id,
            "failed",
        )

        raise HTTPException(
            status_code=504 if timed_out else 500,
            detail=str(exc) if timed_out else "Scan failed.",
        ) from None

    finally:
        scan_semaphore.release()
        if repo_path:
            cleanup_repo(repo_path)


# ─────────────────────────────────────────────────────────────────────
# IaC — local ZIP
# ─────────────────────────────────────────────────────────────────────

@router.post(
    "/api/iac/scan-local",
    response_model=list[Finding],
)
def scan_iac_local(
    file: UploadFile = File(...),
    principal: Principal = Depends(require_module_principal("iac")),
):
    extract_path = None
    user_id = principal.user_id

    project_id = get_or_create_project_for_principal(
        principal,
        name=file.filename or "local-upload",
        source_type="upload",
    )

    scan_id = create_scan(
        user_id,
        project_id,
        "iac",
    )

    scan_semaphore.acquire()
    try:
        extract_path = save_and_extract_zip(file)

        raw_results = run_iac_scan(extract_path)
        findings = normalize_iac_findings(raw_results, base_dir=extract_path)

        insert_findings(
            user_id,
            scan_id,
            project_id,
            findings,
        )

        finish_scan(
            user_id,
            scan_id,
            "completed",
        )

        return drop_false_positives(findings)

    except Exception as exc:  # noqa: BLE001
        timed_out = isinstance(exc, ScanTimeoutError)
        logger.exception("Local IaC scan failed (%s)", type(exc).__name__)

        finish_scan(
            user_id,
            scan_id,
            "failed",
        )

        raise HTTPException(
            status_code=504 if timed_out else 500,
            detail=str(exc) if timed_out else "Scan failed.",
        ) from None

    finally:
        scan_semaphore.release()
        if extract_path:
            cleanup_upload(extract_path)