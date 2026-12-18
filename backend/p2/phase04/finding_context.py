"""Read only the context recorded by the existing SecureFlow scanner adapters."""

from p2.phase00.contracts import Reachability
from p2.phase04.reachability import SCANNER_NAMES, Observation, assess

PACKAGE_FINDINGS = {"sca": "PRESENT", "container": "IMAGE_COMPONENT_PRESENT"}
MISSING_VALUES = {"", "-", "n/a", "none", "unknown"}


def _recorded(value: object) -> bool:
    return isinstance(value, str) and value.strip().casefold() not in MISSING_VALUES


def assess_finding(
    finding: dict, user_id: str, project_id: int, finding_id: int
) -> Reachability | None:
    engine = finding.get("scanner")
    scanner = SCANNER_NAMES.get(engine)
    if scanner is None:
        return None

    status = "UNKNOWN"
    explanation = {
        "sast": "The stored Semgrep finding does not contain a source-to-sink trace.",
        "sca": "The stored finding does not identify an installed package version.",
        "iac": "The stored Checkov finding does not retain evaluated exposure or connectivity.",
        "secrets": "The stored finding does not identify a detector rule and location.",
        "dast": "The scanner alert is available for review. Independent validation is pending.",
        "container": "The stored finding does not identify an installed image component version.",
    }[scanner]
    if (
        scanner in PACKAGE_FINDINGS
        and _recorded(finding.get("title"))
        and _recorded(finding.get("installed_version"))
    ):
        status = PACKAGE_FINDINGS[scanner]
        explanation = "The scanner reported this version. Function-level or runtime reachability is unknown."
    elif (
        scanner == "secrets"
        and _recorded(finding.get("rule"))
        and _recorded(finding.get("file"))
    ):
        status = "PRESENT"
        explanation = (
            "An existing detector match was recorded. Credential validity is unknown."
        )
    elif scanner == "dast" and _recorded(finding.get("rule")):
        status = "NEEDS_REVIEW"

    return assess(
        tenant=user_id,
        project=project_id,
        finding=finding_id,
        scanner=scanner,
        observation=Observation(
            status,
            engine,
            None,
            f"finding:{finding_id}" if status != "UNKNOWN" else None,
            True,
            (explanation,),
        ),
    )
