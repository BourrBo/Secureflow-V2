"""Read scoped assessment receipts from an injected trusted producer."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from p2.phase00.contracts import Scanner
from p2.phase04.reachability import NEGATIVE, OSV_SCANNER_VERSION, Observation

RECEIPT_TYPES = {
    "sast": {
        "SOURCE_TO_SINK": "scanner_flow",
        "NO_PATH_IN_SUPPORTED_ANALYSIS": "scanner_flow",
    },
    "sca": {
        "REFERENCED": "scanner_reference",
        "REACHABLE": "call_analysis",
        "NOT_REACHED_BY_ANALYSIS": "call_analysis",
    },
    "iac": {
        "DECLARED_PUBLIC": "evaluated_configuration",
        "CONNECTED_BY_CONFIG": "evaluated_configuration",
        "PRIVATE_BY_CONFIG": "evaluated_configuration",
    },
    "secrets": {"MASKED": "redaction_record", "CUSTOMER_VALIDATED": "customer_review"},
    "dast": {
        "REPRODUCED": "authorized_review",
        "NOT_REPRODUCED_IN_TEST": "authorized_review",
    },
    "container": {
        "DEPLOYED_AS": "deployment_record",
        "RUNTIME_EVIDENCE_AVAILABLE": "runtime_record",
    },
}


@dataclass(frozen=True)
class FindingScope:
    user_id: str
    project_id: int
    scan_id: int
    finding_id: int
    scanner: Scanner


@dataclass(frozen=True)
class AssessmentReceipt:
    scope: FindingScope
    evidence_kind: str
    observation: Observation
    full_scope: bool = False
    authorization_ref: str = ""
    language: str | None = None
    subject: tuple[str, str, str] | None = None
    finding_fingerprint: str | None = None
    observed_at: datetime | None = None
    expires_at: datetime | None = None
    endpoint_id: str | None = None
    image_digest: str | None = None
    sbom_digest: str | None = None
    expires_at_fraction_tail: str = ""

    def observation_for(self, requested: FindingScope) -> Observation | None:
        observation = self.observation
        required = RECEIPT_TYPES[requested.scanner].get(observation.status)
        now = datetime.now(UTC)
        if (
            self.scope != requested
            or not required
            or required != self.evidence_kind
            or not observation.completed
            or not (observation.engine or "").strip()
            or not (observation.engine_version or "").strip()
            or not observation.evidence_ref
            or not observation.evidence_ref.strip()
            or (observation.status in NEGATIVE and not self.full_scope)
            or (requested.scanner == "dast" and not self.authorization_ref.strip())
            or (
                self.observed_at is not None
                and (
                    self.observed_at.utcoffset() is None
                    or not now - timedelta(days=1) <= self.observed_at <= now
                )
            )
            or (
                self.expires_at is not None
                and (
                    self.expires_at.utcoffset() is None
                    or (self.expires_at, self.expires_at_fraction_tail) <= (now, "")
                )
            )
            or (
                self.evidence_kind == "call_analysis"
                and (observation.engine, observation.engine_version, self.language)
                != ("OSV-Scanner", OSV_SCANNER_VERSION, "go")
            )
        ):
            return None
        return observation


class AssessmentSource(Protocol):
    def for_finding(self, scope: FindingScope) -> AssessmentReceipt | None: ...


def assessment_source() -> AssessmentSource | None:
    from p2.phase04.native_evidence import configured_source

    return configured_source()
