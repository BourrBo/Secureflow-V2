from dataclasses import dataclass, replace
from datetime import datetime

from p2.phase00.contracts import Reachability
from p2.phase04.finding_context import assess_finding
from p2.phase04.native_evidence import NativeSource
from p2.phase04.reachability import NEGATIVE, assess
from p2.phase04.receipts import AssessmentReceipt, AssessmentSource, FindingScope
from p2.phase04.store import recorded_image_digest


@dataclass(frozen=True)
class AssessmentEvidence:
    source: str
    analysis_state: str
    analysis_kind: str | None = None
    observed_at: datetime | None = None


def _matches_finding(
    receipt: AssessmentReceipt, scope: FindingScope, finding: dict
) -> bool:
    if receipt.subject is not None and receipt.subject != (
        finding.get("title"),
        finding.get("installed_version"),
        finding.get("cve"),
    ):
        return False
    if (
        receipt.finding_fingerprint is not None
        and receipt.finding_fingerprint != finding.get("fingerprint")
    ):
        return False
    if receipt.endpoint_id is not None and receipt.endpoint_id != finding.get(
        "endpoint_id"
    ):
        return False
    if receipt.image_digest is not None:
        return bool(
            receipt.sbom_digest
            and receipt.image_digest
            == recorded_image_digest(
                scope.user_id,
                scope.project_id,
                scope.scan_id,
                scope.finding_id,
                receipt.sbom_digest,
            )
        )
    return True


def assessment_details(
    finding: dict, user_id: str, project_id: int, source: AssessmentSource | None
) -> tuple[Reachability | None, str, AssessmentEvidence]:
    result = assess_finding(finding, user_id, project_id, finding["id"])
    mode = (
        "inconclusive"
        if result is None or result.status in {"UNKNOWN", "NOT_SUPPORTED"}
        else "passive"
    )
    passive = AssessmentEvidence(
        "stored_finding",
        "missing" if result else "unsupported",
        observed_at=finding.get("scan_finished_at"),
    )
    if not result or not source or not finding.get("scan_id"):
        return result, mode, passive
    scope = FindingScope(
        user_id, project_id, finding["scan_id"], finding["id"], result.scanner
    )
    receipt = source.for_finding(scope)
    if receipt is None:
        state = (
            source.issue_for_finding(scope)
            if isinstance(source, NativeSource)
            else "missing"
        )
        return result, mode, replace(passive, analysis_state=state)
    observation = receipt.observation_for(scope)
    if observation is None or not _matches_finding(receipt, scope, finding):
        return result, mode, replace(passive, analysis_state="ineligible")
    assessment = assess(
        tenant=user_id,
        project=project_id,
        finding=finding["id"],
        scanner=result.scanner,
        language=receipt.language,
        observation=observation,
    )
    if assessment.status in NEGATIVE:
        assessment = assessment.model_copy(
            update={
                "limitations": (
                    "The result applies to the completed supported analysis scope.",
                )
            }
        )
    if assessment.status in {"UNKNOWN", "NOT_SUPPORTED"}:
        mode = "inconclusive"
    elif receipt.evidence_kind in {"authorized_review", "customer_review"}:
        mode = "validated"
    elif assessment.status == "DECLARED_PUBLIC":
        mode = "declared"
    else:
        mode = "evidence_backed"
    evidence = AssessmentEvidence(
        "operator_pinned_feed"
        if isinstance(source, NativeSource)
        else "approved_provider",
        "completed",
        receipt.evidence_kind,
        receipt.observed_at,
    )
    return assessment, mode, evidence


def resolve_assessment(
    finding: dict, user_id: str, project_id: int, source: AssessmentSource | None
):
    result, mode, _ = assessment_details(finding, user_id, project_id, source)
    return result, mode
