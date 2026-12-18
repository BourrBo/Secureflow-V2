from dataclasses import dataclass
from typing import Protocol

from p2.phase00.contracts import REACHABILITY_STATUSES, Reachability, Scanner

OSV_SCANNER_VERSION = "2.7.1"
SCANNER_NAMES: dict[str, Scanner] = {
    "semgrep": "sast",
    "trivy": "sca",
    "checkov": "iac",
    "secrets": "secrets",
    "dast": "dast",
    "zap": "dast",
    "container": "container",
}
NEGATIVE = {
    "NO_PATH_IN_SUPPORTED_ANALYSIS",
    "NOT_REACHED_BY_ANALYSIS",
    "NOT_REPRODUCED_IN_TEST",
}


@dataclass(frozen=True)
class Observation:
    status: str
    engine: str
    engine_version: str | None
    evidence_ref: str | None
    completed: bool
    limitations: tuple[str, ...] = ()


class StaticAnalysisRunner(Protocol):
    def collect(self, finding_id: int, language: str) -> Observation | None: ...


def assess(
    *,
    tenant: str,
    project: int,
    finding: int,
    scanner: Scanner,
    language: str | None = None,
    observation: Observation | None = None,
) -> Reachability:
    status = "UNKNOWN"
    limitations = ("No completed analysis is available.",)
    evidence_ref = None
    if observation:
        if (
            observation.status == "NOT_SUPPORTED"
            and "NOT_SUPPORTED" in REACHABILITY_STATUSES[scanner]
        ):
            status = "NOT_SUPPORTED"
            limitations = observation.limitations or (
                "The scanner mode is unsupported.",
            )
        elif not observation.completed:
            limitations = observation.limitations or ("The analysis did not complete.",)
        elif (
            observation.status in {"UNKNOWN", "NEEDS_REVIEW"}
            and observation.status in REACHABILITY_STATUSES[scanner]
        ):
            status = observation.status
            evidence_ref = (
                observation.evidence_ref if status == "NEEDS_REVIEW" else None
            )
            limitations = observation.limitations or ("The evidence needs review.",)
        elif (
            observation.status in REACHABILITY_STATUSES[scanner]
            and observation.evidence_ref
            and (observation.status not in NEGATIVE or not observation.limitations)
        ):
            status = observation.status
            evidence_ref = observation.evidence_ref
            limitations = observation.limitations
    return Reachability(
        tenant_id=tenant,
        project_id=project,
        finding_id=finding,
        scanner=scanner,
        status=status,
        engine=observation.engine if observation else None,
        engine_version=observation.engine_version if observation else None,
        language=language,
        evidence_ref=evidence_ref,
        limitations=limitations,
    )


def osv_go_assessment(
    tenant: str, project: int, finding: int, language: str, runner: StaticAnalysisRunner
) -> Reachability:
    if language.lower() != "go":
        observation = Observation(
            "NOT_SUPPORTED", "OSV-Scanner", OSV_SCANNER_VERSION, None, True
        )
    else:
        observation = runner.collect(finding, language)
        if observation and (
            observation.engine != "OSV-Scanner"
            or observation.engine_version != OSV_SCANNER_VERSION
        ):
            observation = Observation(
                "UNKNOWN",
                observation.engine,
                observation.engine_version,
                None,
                False,
                ("Result did not come from the configured OSV-Scanner version.",),
            )
    return assess(
        tenant=tenant,
        project=project,
        finding=finding,
        scanner="sca",
        language=language,
        observation=observation,
    )
