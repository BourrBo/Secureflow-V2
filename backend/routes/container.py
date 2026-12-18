import logging

from fastapi import APIRouter, Depends, HTTPException

from models.container_request import ContainerScanRequest
from models.finding import Finding
from p2.phase01.capture import capture_container_evidence, pinned_container_scan
from parsers.container_parser import normalize_container_findings
from scanners.container_runner import run_container_scan
from services.auth_service import (
    Principal,
    get_or_create_project_for_principal,
)
from services.entitlements import require_module_principal
from services.db_service import (
    create_scan,
    drop_false_positives,
    finish_scan,
    insert_findings,
    save_sbom_document,
)
from services.sbom_service import build_cyclonedx_sbom
from services.scan_concurrency import scan_semaphore

router = APIRouter()

logger = logging.getLogger(__name__)


@router.post(
    "/api/container/scan",
    response_model=list[Finding],
)
def scan_container(
    request: ContainerScanRequest,
    principal: Principal = Depends(require_module_principal("container")),
):
    """
    Scan a container image with Trivy and persist the results, following
    the same project/scan/findings pattern used by the SAST/SCA/IaC routes.

    Example Request:
    {
        "image_name": "nginx:latest"
    }
    """

    user_id = principal.user_id
    project_id = get_or_create_project_for_principal(
        principal,
        name=request.image_name,
        source_type="upload",
    )
    scan_id = create_scan(user_id, project_id, "container")

    scan_semaphore.acquire()
    try:
        raw_results, digest_pinned = pinned_container_scan(request.image_name, run_container_scan)

        findings = normalize_container_findings(raw_results)

        insert_findings(user_id, scan_id, project_id, findings)
        try:
            sbom = build_cyclonedx_sbom(
                raw_results, request.image_name, project_id, "container", scan_id=scan_id
            )
            save_sbom_document(user_id, project_id, scan_id, sbom)
        except Exception:
            logger.exception("Could not save CycloneDX SBOM for container scan #%s", scan_id)
        finish_scan(user_id, scan_id, "completed")
        capture_container_evidence(user_id, project_id, scan_id, raw_results, digest_pinned)

        return drop_false_positives(findings)

    except Exception as exc:  # noqa: BLE001
        logger.error("Container scan failed (%s)", type(exc).__name__)

        finish_scan(user_id, scan_id, "failed")

        raise HTTPException(
            status_code=500,
            detail="Scan failed.",
        ) from None

    finally:
        scan_semaphore.release()
