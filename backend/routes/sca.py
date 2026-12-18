import logging

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile

from models.finding import Finding
from models.scan_request import ScanRequest
from p2.phase01.capture import capture_trivy_document, evidence_enabled
from parsers.trivy_parser import normalize_trivy_findings
from scanners.trivy_runner import run_trivy
from services.auth_service import (
    Principal,
    get_or_create_project_for_principal,
)
from services.entitlements import require_module_principal
from services.db_service import (
    create_scan,
    derive_project_name_from_repo_url,
    drop_false_positives,
    finish_scan,
    insert_findings,
    save_sbom_document,
)
from services.git_service import cleanup_repo, clone_repo
from services.sbom_service import build_cyclonedx_sbom
from services.scan_concurrency import scan_semaphore
from services.upload_service import cleanup_upload, save_and_extract_zip

router = APIRouter()

logger = logging.getLogger(__name__)


# ─────────────────────────────────────────────────────────────────────
# SCA — GitHub URL
# ─────────────────────────────────────────────────────────────────────

@router.post(
    "/api/sca/scan",
    response_model=list[Finding],
)
def scan_sca(
    request: ScanRequest,
    principal: Principal = Depends(require_module_principal("sca")),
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
        "sca",
    )

    scan_semaphore.acquire()
    try:
        repo_path = clone_repo(request.repo_url)

        # SCA = Trivy dependency/filesystem vulnerability scan.
        trivy_results = run_trivy(repo_path, include_packages=True) if evidence_enabled() else run_trivy(repo_path)
        findings = normalize_trivy_findings(trivy_results, base_dir=repo_path)

        insert_findings(
            user_id,
            scan_id,
            project_id,
            findings,
        )

        try:
            sbom = build_cyclonedx_sbom(
                trivy_results,
                derive_project_name_from_repo_url(request.repo_url),
                project_id,
                "sca",
                scan_id=scan_id,
                source_root=repo_path,
            )
            save_sbom_document(user_id, project_id, scan_id, sbom)
        except Exception:
            logger.exception("Could not save CycloneDX SBOM for SCA scan #%s", scan_id)

        finish_scan(
            user_id,
            scan_id,
            "completed",
        )

        capture_trivy_document(user_id, project_id, scan_id, trivy_results)
        return drop_false_positives(findings)

    except Exception as exc:  # noqa: BLE001
        logger.error("SCA scan failed (%s)", type(exc).__name__)

        finish_scan(
            user_id,
            scan_id,
            "failed",
        )

        raise HTTPException(
            status_code=500,
            detail="Scan failed.",
        ) from None

    finally:
        scan_semaphore.release()
        if repo_path:
            cleanup_repo(repo_path)


# ─────────────────────────────────────────────────────────────────────
# SCA — local ZIP
# ─────────────────────────────────────────────────────────────────────

@router.post(
    "/api/sca/scan-local",
    response_model=list[Finding],
)
def scan_sca_local(
    file: UploadFile = File(...),
    principal: Principal = Depends(require_module_principal("sca")),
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
        "sca",
    )

    scan_semaphore.acquire()
    try:
        extract_path = save_and_extract_zip(file)

        # SCA = Trivy dependency/filesystem vulnerability scan.
        trivy_results = run_trivy(extract_path, include_packages=True) if evidence_enabled() else run_trivy(extract_path)
        findings = normalize_trivy_findings(trivy_results, base_dir=extract_path)

        insert_findings(
            user_id,
            scan_id,
            project_id,
            findings,
        )

        try:
            sbom = build_cyclonedx_sbom(
                trivy_results,
                file.filename or "local-upload",
                project_id,
                "sca",
                scan_id=scan_id,
                source_root=extract_path,
            )
            save_sbom_document(user_id, project_id, scan_id, sbom)
        except Exception:
            logger.exception("Could not save CycloneDX SBOM for SCA scan #%s", scan_id)

        finish_scan(
            user_id,
            scan_id,
            "completed",
        )

        capture_trivy_document(user_id, project_id, scan_id, trivy_results)
        return drop_false_positives(findings)

    except Exception as exc:  # noqa: BLE001
        logger.error("Local SCA scan failed (%s)", type(exc).__name__)

        finish_scan(
            user_id,
            scan_id,
            "failed",
        )

        raise HTTPException(
            status_code=500,
            detail="Scan failed.",
        ) from None

    finally:
        scan_semaphore.release()
        if extract_path:
            cleanup_upload(extract_path)
