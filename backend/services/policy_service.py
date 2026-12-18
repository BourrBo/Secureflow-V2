"""Evidence-backed policy evaluation for the CI/CD gate.

CURRENT_POLICY_VERSION is a ruleset revision only. Policy documents and
approvals are not stored or versioned by this service.
"""

from __future__ import annotations

import math
from typing import Any

CURRENT_POLICY_VERSION = "1.0.0"
POLICY_VERSIONING_LIMITATION = (
    "policy_version identifies the evaluator ruleset only; policy documents "
    "and approval history are not persisted or versioned."
)

SUPPORTED_POLICY_SCOPES = {"default", "project", "repository"}
UNSUPPORTED_POLICY_SCOPES = {"organization", "environment"}

RULE_IDS = {
    "severity": "severity-threshold",
    "risk": "risk-score-threshold",
    "kev": "kev-finding",
    "exposure": "critical-public-exposure",
    "secret": "exposed-secret",
    "manual": "manual-review",
}

_EXCEPTION_LIMITATION = (
    "No trusted exception-approval storage is configured; caller-supplied exception ignored."
)
_MANUAL_APPROVAL_LIMITATION = (
    "Manual review is required, but trusted approval storage is unavailable; "
    "request-supplied approval is ignored."
)


def _explicit_bool(finding: dict[str, Any], names: tuple[str, ...]) -> bool | None:
    for name in names:
        value = finding.get(name)
        if isinstance(value, bool):
            return value
        if isinstance(value, dict):
            for key in ("known_exploited", "publicly_exposed", "internet_exposed"):
                nested_value = value.get(key)
                if isinstance(nested_value, bool):
                    return nested_value
    return None


def _kev_value(finding: dict[str, Any]) -> bool | None:
    return _explicit_bool(finding, ("is_kev", "known_exploited", "cisa_kev", "kev"))


def _exposure_value(finding: dict[str, Any]) -> bool | None:
    return _explicit_bool(
        finding,
        ("publicly_exposed", "internet_exposed", "internet_exposure", "exposure"),
    )


def _numeric_score(finding: dict[str, Any]) -> float | None:
    score = finding.get("priority_score")
    if score is None or isinstance(score, bool):
        return None
    try:
        value = float(score)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(value) or not 0 <= value <= 100:
        return None
    return value


def resolve_policy(
    *,
    project_id: int,
    repository: str | None,
    organization_id: int | None,
    environment: str | None,
    policy_payload: dict[str, Any] | None,
    policy_list: list[dict[str, Any]] | None,
    fail_on: str,
) -> tuple[dict[str, Any], str]:
    if organization_id is not None:
        raise ValueError(
            "Organization policy scope is unsupported: no authoritative "
            "project-to-organization relationship exists."
        )
    if environment is not None:
        raise ValueError("Environment policy scope is unsupported: no environment data model exists.")

    policy = {
        "scope": "default",
        "scope_id": None,
        "risk_threshold": 70.0,
        "fail_on_secrets": True,
        "fail_on_kev": True,
        "fail_on_public_exposure": True,
        "require_manual_review": False,
        "exceptions": [],
    }

    candidates = list(policy_list or [])
    if policy_payload:
        candidates.append(policy_payload)

    precedence = {"default": 0, "repository": 10, "project": 20}
    matched: list[tuple[int, dict[str, Any]]] = [(-1, policy)]

    for candidate in candidates:
        scope = str(candidate.get("scope", "default")).lower()
        if scope in UNSUPPORTED_POLICY_SCOPES:
            if scope == "organization":
                raise ValueError(
                    "Organization policy scope is unsupported: no authoritative "
                    "project-to-organization relationship exists."
                )
            raise ValueError("Environment policy scope is unsupported: no environment data model exists.")
        if scope not in SUPPORTED_POLICY_SCOPES:
            raise ValueError(f"Unsupported policy scope: {scope}")

        scope_id = candidate.get("scope_id")
        applies = (
            scope == "default"
            or (scope == "project" and str(scope_id) == str(project_id))
            or (scope == "repository" and bool(repository and scope_id == repository))
        )
        if applies:
            matched.append((precedence[scope], candidate))

    highest_precedence = max(item[0] for item in matched)
    winning = next(item for item in matched if item[0] == highest_precedence)
    policy.update(winning[1])
    policy["scope"] = winning[1].get("scope", "default")
    policy["scope_id"] = winning[1].get("scope_id")

    try:
        threshold = float(policy["risk_threshold"])
    except (TypeError, ValueError):
        raise ValueError("risk_threshold must be a number from 0 to 100.") from None
    if not math.isfinite(threshold) or not 0 <= threshold <= 100:
        raise ValueError("risk_threshold must be a number from 0 to 100.")
    policy["risk_threshold"] = threshold
    return policy, winning[1].get("scope", "default")


def evaluate_policy(
    *,
    findings: list[dict[str, Any]],
    policy: dict[str, Any],
    fail_on_severities: set[str],
    secret_scans_available: bool,
) -> dict[str, Any]:
    matched_rules: list[dict[str, Any]] = []
    blocking_findings: list[dict[str, Any]] = []
    unknown_conditions: list[dict[str, Any]] = []
    reasons: list[str] = []
    requested_exceptions = policy.get("exceptions")
    exceptions_ignored = []
    if isinstance(requested_exceptions, list):
        exceptions_ignored = [
            {
                "rule_id": item.get("rule_id") if isinstance(item, dict) else None,
                "finding_id": item.get("finding_id") if isinstance(item, dict) else None,
                "reason": _EXCEPTION_LIMITATION,
            }
            for item in requested_exceptions
        ]
    elif requested_exceptions:
        exceptions_ignored = [{"reason": _EXCEPTION_LIMITATION}]

    if exceptions_ignored:
        reasons.append(_EXCEPTION_LIMITATION)

    active_findings = [
        finding for finding in findings
        if str(finding.get("status") or "Open") not in {"Fixed", "Accepted"}
    ]

    def add_blocking(rule_id: str, finding: dict[str, Any], reason: str) -> None:
        matched_rules.append({
            "rule_id": rule_id,
            "policy_version": CURRENT_POLICY_VERSION,
            "finding_id": finding.get("id"),
            "status": "blocking",
            "reason": reason,
        })
        blocking_findings.append({
            "id": finding.get("id"),
            "title": finding.get("title"),
            "severity": finding.get("severity"),
            "scanner": finding.get("scanner"),
            "file": finding.get("file") or finding.get("file_path"),
            "rule_id": rule_id,
            "reason": reason,
        })
        reasons.append(reason)

    def add_unknown(rule_id: str, reason: str, finding: dict[str, Any] | None = None) -> None:
        condition = {
            "rule_id": rule_id,
            "finding_id": finding.get("id") if finding else None,
            "reason": reason,
        }
        unknown_conditions.append(condition)
        matched_rules.append({
            "rule_id": rule_id,
            "policy_version": CURRENT_POLICY_VERSION,
            "finding_id": condition["finding_id"],
            "status": "unknown",
            "reason": reason,
        })
        reasons.append(reason)

    for finding in active_findings:
        severity = str(finding.get("severity") or "").upper()
        if severity in fail_on_severities:
            add_blocking(
                RULE_IDS["severity"],
                finding,
                f"Severity {severity} is in the configured fail_on threshold.",
            )

    kev_findings = [finding for finding in active_findings if finding.get("cve")]
    kev_values = [_kev_value(finding) for finding in kev_findings]
    kev_complete = bool(kev_findings) and all(value is not None for value in kev_values)
    kev_evidence = {
        "rule_id": RULE_IDS["kev"],
        "available": kev_complete,
        "complete": kev_complete,
        "status": (
            "not_applicable" if not kev_findings
            else "available" if kev_complete
            else "incomplete"
        ),
        "applicable_findings": len(kev_findings),
        "findings_with_data": sum(value is not None for value in kev_values),
        "reason": (
            "No active CVE findings require KEV evaluation." if not kev_findings
            else "KEV evidence is present for every applicable finding." if kev_complete
            else "KEV evidence is missing for one or more active CVE findings."
        ),
    }
    evidence = [kev_evidence]
    if policy.get("fail_on_kev", True):
        for finding, value in zip(kev_findings, kev_values):
            if value is True:
                add_blocking(RULE_IDS["kev"], finding, "Finding is explicitly identified as known-exploited (KEV).")
            elif value is None:
                add_unknown(RULE_IDS["kev"], "KEV status is unavailable for this CVE finding.", finding)

    exposure_findings = [
        finding for finding in active_findings
        if str(finding.get("severity") or "").upper() == "CRITICAL"
    ]
    exposure_values = [_exposure_value(finding) for finding in exposure_findings]
    exposure_complete = bool(exposure_findings) and all(value is not None for value in exposure_values)
    evidence.append({
        "rule_id": RULE_IDS["exposure"],
        "available": exposure_complete,
        "complete": exposure_complete,
        "status": (
            "not_applicable" if not exposure_findings
            else "available" if exposure_complete
            else "incomplete"
        ),
        "applicable_findings": len(exposure_findings),
        "findings_with_data": sum(value is not None for value in exposure_values),
        "reason": (
            "No active critical findings require exposure evaluation." if not exposure_findings
            else "Exposure evidence is present for every active critical finding." if exposure_complete
            else "Exposure evidence is missing for one or more active critical findings."
        ),
    })
    if policy.get("fail_on_public_exposure", True):
        for finding, value in zip(exposure_findings, exposure_values):
            if value is True:
                add_blocking(
                    RULE_IDS["exposure"],
                    finding,
                    "Critical finding is explicitly associated with a publicly exposed asset.",
                )
            elif value is None:
                add_unknown(
                    RULE_IDS["exposure"],
                    "Public-exposure status is unavailable for this critical finding.",
                    finding,
                )

    risk_threshold = float(policy["risk_threshold"])
    risk_values = [_numeric_score(finding) for finding in active_findings]
    risk_complete = bool(active_findings) and all(value is not None for value in risk_values)
    evidence.append({
        "rule_id": RULE_IDS["risk"],
        "available": risk_complete,
        "complete": risk_complete,
        "status": (
            "not_applicable" if not active_findings
            else "available" if risk_complete
            else "incomplete"
        ),
        "evaluated_findings": len(active_findings),
        "scored_findings": sum(value is not None for value in risk_values),
        "threshold": risk_threshold,
        "reason": (
            "No active findings require risk-score evaluation." if not active_findings
            else f"Existing priority_score is present for every active finding (threshold {risk_threshold:g})."
            if risk_complete
            else "Existing priority_score is missing or invalid for one or more active findings."
        ),
    })
    for finding, value in zip(active_findings, risk_values):
        if value is not None and value >= risk_threshold:
            add_blocking(
                RULE_IDS["risk"],
                finding,
                f"Existing priority_score {value:g} meets or exceeds configured threshold {risk_threshold:g}.",
            )
        elif value is None:
            add_unknown(RULE_IDS["risk"], "Existing priority_score is unavailable for this finding.", finding)

    evidence.append({
        "rule_id": RULE_IDS["secret"],
        "available": secret_scans_available,
        "complete": secret_scans_available,
        "status": "available" if secret_scans_available else "unavailable",
        "reason": (
            "A successfully completed secrets scan exists for this project."
            if secret_scans_available
            else "No successfully completed secrets scan is available for this evaluation."
        ),
    })
    if policy.get("fail_on_secrets", True):
        if not secret_scans_available:
            add_unknown(
                RULE_IDS["secret"],
                "Secret-scan coverage is unavailable; absence of secret findings cannot be established.",
            )
        for finding in active_findings:
            if str(finding.get("scanner") or "").lower() == "secrets":
                add_blocking(RULE_IDS["secret"], finding, "Exposed secret finding detected.")

    manual_required = bool(policy.get("require_manual_review", False))
    evidence.append({
        "rule_id": RULE_IDS["manual"],
        "available": False,
        "required": manual_required,
        "reason": (
            _MANUAL_APPROVAL_LIMITATION if manual_required
            else "Manual review is not required by the selected policy."
        ),
    })
    if manual_required:
        add_unknown(RULE_IDS["manual"], _MANUAL_APPROVAL_LIMITATION)

    policy_passed = (
        False if any(rule["status"] == "blocking" for rule in matched_rules)
        else None if unknown_conditions
        else True
    )
    evaluation_status = (
        "fail" if policy_passed is False
        else "unknown" if policy_passed is None
        else "pass"
    )
    if policy_passed is True:
        reasons.append("No blocking policy rules matched.")

    return {
        "evaluation_status": evaluation_status,
        "policy_passed": policy_passed,
        "matched_rules": matched_rules,
        "evidence": evidence,
        "blocking_findings": blocking_findings,
        "unknown_conditions": unknown_conditions,
        "reasons": list(dict.fromkeys(reasons)),
        "exceptions_applied": [],
        "exceptions_ignored": exceptions_ignored,
        "policy_versioning_limitation": POLICY_VERSIONING_LIMITATION,
    }
