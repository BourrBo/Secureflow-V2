import json
import logging
import os
import shutil
import subprocess

import httpx
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import HTTPException
from psycopg2 import Error as DatabaseError

from p2.phase01.evidence import digest_pinned_reference, from_trivy_report
from p2.phase01.finding_links import match_inventory_findings
from p2.phase01.store import (
    record_capture_state,
    save_document,
    scanned_finding_identifiers,
)

logger = logging.getLogger(__name__)


def evidence_enabled() -> bool:
    return os.getenv("P2_CONTEXT_ENABLED", "").lower() == "true"


def capture_trivy_document(
    user_id: str,
    project_id: int,
    scan_id: int,
    report: dict,
    *,
    requested_image: str | None = None,
) -> None:
    if not evidence_enabled():
        return
    try:
        version = (report.get("Trivy") or {}).get("Version")
        if not version:
            executable = shutil.which("trivy")
            if not executable:
                raise ValueError("Trivy is unavailable")
            version_output = subprocess.run(
                [executable, "--version", "--format", "json"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=5,
                check=True,
            )
            version = json.loads(version_output.stdout)["Version"]
        scanner = (
            "container" if report.get("ArtifactType") == "container_image" else "trivy"
        )
        findings = scanned_finding_identifiers(user_id, project_id, scan_id, scanner)
        document = from_trivy_report(
            report,
            version,
            inventory_requested=True,
            finding_ids=match_inventory_findings(report, findings),
            requested_image=requested_image,
        )
        state = next(
            item["value"]
            for item in document.bom["metadata"]["properties"]
            if item["name"] == "secureflow:inventory:state"
        )
        save_document(user_id, project_id, scan_id, document, capture_state=state)
    except (
        AttributeError,
        OSError,
        TypeError,
        ValueError,
        KeyError,
        StopIteration,
        DatabaseError,
        subprocess.SubprocessError,
    ) as exc:
        logger.warning(
            "P2 evidence capture skipped for scan %s (%s)", scan_id, type(exc).__name__
        )
        try:
            record_capture_state(user_id, project_id, scan_id, "failed")
        except DatabaseError:
            logger.warning("P2 capture status unavailable for scan %s", scan_id)


def selected_registry_digest(
    reference_prefix: str, tag: str, tags: list[dict]
) -> str | None:
    candidates = [
        f"{reference_prefix}@{item['digest']}"
        for item in tags
        if item.get("tag") == tag and item.get("digest")
    ]
    try:
        return digest_pinned_reference(f"{reference_prefix}:{tag}", candidates)
    except ValueError:
        return None


def resolve_registry_digest(
    reference_prefix: str, tag: str, selected: dict, fetch_tags
) -> str | None:
    repository = selected.get("repository")
    if (
        not evidence_enabled()
        or not repository
        or reference_prefix != selected.get("reference_prefix")
    ):
        return None
    try:
        return selected_registry_digest(reference_prefix, tag, fetch_tags(repository))
    except (
        HTTPException,
        httpx.HTTPError,
        BotoCoreError,
        ClientError,
        ValueError,
    ) as exc:
        logger.warning("P2 registry digest lookup unavailable (%s)", type(exc).__name__)
        return None


def pinned_container_scan(
    image_name: str,
    scan,
    *,
    env: dict[str, str] | None = None,
    resolved: str | None = None,
):
    if evidence_enabled() and ("@" in image_name or resolved):
        pinned = digest_pinned_reference(image_name, [resolved] if resolved else [])
        return scan(pinned, env=env, include_packages=True), True
    return scan(image_name, env=env), False


def capture_container_evidence(
    user_id: str, project_id: int, scan_id: int, report: dict, digest_pinned: bool
) -> None:
    if digest_pinned:
        capture_trivy_document(user_id, project_id, scan_id, report)
    elif evidence_enabled():
        try:
            record_capture_state(user_id, project_id, scan_id, "unavailable")
        except DatabaseError:
            logger.warning("P2 capture status unavailable for scan %s", scan_id)
