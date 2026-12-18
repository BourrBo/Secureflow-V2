"""Read completed evidence from the operator-configured digest-pinned feed."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256

from pydantic import AwareDatetime, BaseModel, Field, ValidationError

from p2.phase00.contracts import Scanner
from p2.phase00.evidence_feed import verified_feed
from p2.phase04.osv_artifacts import read_go_observation
from p2.phase04.reachability import Observation
from p2.phase04.receipts import RECEIPT_TYPES, AssessmentReceipt, FindingScope


class NativeRecord(BaseModel):
    user_id: str
    project_id: int = Field(gt=0, strict=True)
    scan_id: int = Field(gt=0, strict=True)
    finding_id: int = Field(gt=0, strict=True)
    scanner: Scanner
    kind: str
    engine: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9 ._+-]{0,63}$")
    version: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}$")
    observation_ref: str = Field(min_length=1, max_length=500)
    observed_at: AwareDatetime
    completed: bool = Field(strict=True)
    full_scope: bool = Field(False, strict=True)
    authorization_ref: str = Field(default="", max_length=500)
    status: str = "UNKNOWN"
    language: str | None = Field(default=None, pattern=r"^[a-z0-9+#.-]{1,40}$")
    module: str = ""
    package_version: str = ""
    advisory: str = ""
    report: dict | None = None
    finding_fingerprint: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    endpoint_id: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    image_digest: str | None = Field(default=None, pattern=r"^sha256:[a-f0-9]{64}$")
    sbom_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")


@dataclass
class NativeSource:
    receipts: dict[FindingScope, AssessmentReceipt]
    issues: dict[FindingScope, str]

    def for_finding(self, scope: FindingScope) -> AssessmentReceipt | None:
        return self.receipts.get(scope)

    def issue_for_finding(self, scope: FindingScope) -> str:
        return self.issues.get(scope, "missing")


def _attestation_eligible(record: NativeRecord) -> bool:
    if (
        not record.finding_fingerprint
        or RECEIPT_TYPES[record.scanner].get(record.status) != record.kind
    ):
        return False
    payload = record.report or {}
    if record.kind == "scanner_flow":
        if record.engine.casefold() != "semgrep" or payload.get("mode") != "taint":
            return False
        if record.status == "SOURCE_TO_SINK":
            source = payload.get("source_ref")
            sink = payload.get("sink_ref")
            return (
                payload.get("trace_complete") is True
                and isinstance(source, str)
                and bool(source.strip())
                and isinstance(sink, str)
                and bool(sink.strip())
            )
        return (
            payload.get("analysis_complete") is True
            and payload.get("outcome") == "no_path"
        )
    if record.kind == "evaluated_configuration":
        return (
            record.engine.casefold() == "checkov"
            and payload.get("evaluation_complete") is True
            and payload.get("resource_supported") is True
            and payload.get("unresolved_inputs") is False
            and payload.get("conflicting") is False
            and payload.get("classification") == record.status
        )
    if record.kind == "customer_review":
        return bool(record.authorization_ref.strip())
    if record.kind == "authorized_review":
        return bool(record.authorization_ref.strip() and record.endpoint_id)
    if record.kind in {"deployment_record", "runtime_record"}:
        return bool(record.image_digest and record.sbom_digest)
    return True


def configured_source() -> NativeSource | None:
    age = timedelta(days=1)
    try:
        feed = verified_feed("P2_REACHABILITY_FEED", "reachability", max_age=age)
        if feed is None:
            return None
        records = [NativeRecord.model_validate(record) for record in feed.records]
    except (ValueError, OSError, RecursionError, ValidationError):
        return None

    earliest = datetime.now(UTC) - age
    receipts = {}
    issues = {}
    seen = set()
    for record in records:
        scope = FindingScope(
            record.user_id,
            record.project_id,
            record.scan_id,
            record.finding_id,
            record.scanner,
        )
        if scope in seen:
            receipts.pop(scope, None)
            issues[scope] = "conflicting"
            continue
        seen.add(scope)
        if not earliest <= record.observed_at <= feed.issued_at:
            issues[scope] = "stale"
            continue
        if not record.completed:
            issues[scope] = "incomplete"
            continue
        if not record.observation_ref.strip():
            issues[scope] = "ineligible"
            continue
        selector = sha256(record.observation_ref.encode()).hexdigest()
        reference = f"sha256:{feed.digest}#sha256:{selector}"
        language, subject = record.language, None
        if record.kind == "call_analysis":
            if record.language not in {None, "go"}:
                issues[scope] = "unsupported"
                continue
            if not (
                record.scanner == "sca"
                and record.engine == "OSV-Scanner"
                and record.module
                and record.package_version
                and record.advisory
            ):
                issues[scope] = "ineligible"
                continue
            language = "go"
            subject = (record.module, record.package_version, record.advisory)
            observation = read_go_observation(
                record.report or {},
                module=record.module,
                version=record.package_version,
                advisory=record.advisory,
                engine_version=record.version,
                evidence_ref=reference,
                completed=record.completed,
                full_scope=record.full_scope,
            )
            if observation.status == "UNKNOWN":
                issues[scope] = "inconclusive"
                continue
        else:
            if not _attestation_eligible(record):
                issues[scope] = "ineligible"
                continue
            observation = Observation(
                record.status,
                record.engine,
                record.version,
                reference,
                record.completed,
            )
        receipts[scope] = AssessmentReceipt(
            scope=scope,
            evidence_kind=record.kind,
            observation=observation,
            full_scope=record.full_scope,
            authorization_ref=record.authorization_ref,
            language=language,
            subject=subject,
            finding_fingerprint=record.finding_fingerprint,
            observed_at=record.observed_at,
            expires_at=feed.expires_at,
            expires_at_fraction_tail=feed.expires_at_fraction_tail,
            endpoint_id=record.endpoint_id,
            image_digest=record.image_digest,
            sbom_digest=record.sbom_digest,
        )
    return NativeSource(receipts, issues)
