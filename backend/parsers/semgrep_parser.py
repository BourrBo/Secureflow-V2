import logging
import os

from config.scan_filters import meets_min_confidence
from mappings.iso27001 import get_iso_control
from mappings.remediation import recommendation_for, references_for
from services.priority_service import compute_cwe_priority
from utils.code_context import get_code_context as _read_context
from utils.code_context import looks_like_secret_finding, redact_context
from services.false_positive_service import classify_false_positive
from utils.severity import normalize_severity

logger = logging.getLogger(__name__)


def get_code_context(filepath: str, start_line: int, end_line: int, context: int = 2):
    """Read a few lines of real source around the finding, for display in the UI.

    Kept for backward compatibility: takes a full path. New code should call
    utils.code_context.get_code_context(base_dir, rel_path, ...) -- Semgrep
    reports paths relative to the scan root, which this wrapper cannot know.
    """
    return _read_context(
        os.path.dirname(filepath) or ".", os.path.basename(filepath),
        start_line, end_line, context=context,
    )


def _recommendation(result: dict, cwe: str) -> str:
    """Semgrep's own autofix (when a rule ships one) beats generic text."""
    extra = result.get("extra", {})
    fix = extra.get("fix") or extra.get("fix_regex", {}).get("replacement")
    if fix:
        return f"Suggested fix from the scanning rule: replace with `{str(fix)[:300]}`."
    return recommendation_for(cwe, "semgrep")


def _references(metadata: dict, cwe: str, owasp: str) -> list[str]:
    refs = [r for r in (metadata.get("references") or []) if isinstance(r, str) and r.startswith("http")]
    for r in references_for(cwe, owasp):
        if r not in refs:
            refs.append(r)
    return refs[:5]


def normalize_findings(data, base_dir: str | None = None):
    """`base_dir` is the directory Semgrep was run against (the clone / ZIP
    extraction). Semgrep returns paths relative to it, so it is required to
    read the vulnerable source lines; without it code_context stays empty."""
    findings = []

    for result in data["results"]:
        metadata = result["extra"].get("metadata", {})

        # Semgrep gives CWE as a list like ["CWE-89: SQL Injection"], take the first
        cwe_list = metadata.get("cwe", [])
        cwe = cwe_list[0].split(":")[0] if cwe_list else "CWE-000"

        # OWASP comes as a list like ["A03:2021 - Injection"]
        owasp_list = metadata.get("owasp", [])
        owasp = owasp_list[0].split(" ")[0] if owasp_list else "A05:2021"

        confidence = metadata.get("confidence")
        # False-positive control: optional minimum rule-confidence
        # (SAST_MIN_CONFIDENCE). Unknown confidence is always kept.
        if not meets_min_confidence(confidence):
            continue

        start_line = result["start"]["line"]
        end_line = result["end"]["line"]

        iso = get_iso_control(cwe=cwe, scanner="semgrep")
        severity = normalize_severity(result["extra"]["severity"], scanner="semgrep")

        # Semgrep registry rules often carry a confidence rating in
        # metadata; use it when present to sharpen the priority score.
        priority = compute_cwe_priority(severity=severity, cwe=cwe, confidence=confidence)

        # Read the snippet UNMASKED first: the false-positive detector needs the
        # real line (is this the AWS docs sample key?). Secret-type findings are
        # masked below, before anything is stored.
        raw_context = _read_context(base_dir, result["path"], start_line, end_line)

        finding = {
            "title": result["check_id"].split(".")[-1],
            "severity": severity,
            "file": result["path"],
            "line": start_line,
            "description": result["extra"]["message"],
            "rule": result["check_id"],
            "cwe": cwe,
            "owasp": owasp,
            "scanner": "semgrep",
            # SAST findings are pattern matches, not published vulnerabilities —
            # there is no CVE to key an EPSS score off, so this is legitimately N/A.
            "cve": "N/A",
            "epss_score": "N/A",
            "epss_percentile": "N/A",
            "epss_risk_level": "LOW",
            "iso27001_control": iso["id"],
            "iso27001_control_name": iso["name"],
            "iso27001_description": iso["description"],
            "code_context": raw_context,
            "recommendation": _recommendation(result, cwe),
            "references": _references(metadata, cwe, owasp),
            **priority,
        }

        # Automatic false-positive detection (services/false_positive_service.py).
        # insert_findings stores a flagged finding as status "False Positive".
        reason = classify_false_positive(finding, raw_context)
        if reason:
            finding["false_positive_reason"] = reason

        # Semgrep ships secret-detection rules too ("detected-aws-access-key-id-value"):
        # their snippet IS the credential, so mask it like the secrets scanner does.
        if looks_like_secret_finding(result.get("check_id"), cwe):
            finding["code_context"] = redact_context(raw_context)

        findings.append(finding)

    return findings