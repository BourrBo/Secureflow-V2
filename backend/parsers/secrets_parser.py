"""
parsers/secrets_parser.py
Converts the secret-detection scanner's internal SecretFinding objects into
the shared `Finding` shape used across SAST/SCA/IaC, so the frontend can
treat all four scanners uniformly via the `scanner` field.
"""

from mappings.iso27001 import get_iso_control
from mappings.remediation import recommendation_for, references_for
from secret_detection.scanner import ScanResult
from services.priority_service import compute_cwe_priority
from services.false_positive_service import classify_false_positive
from utils.code_context import context_from_lines, read_lines, redact_context
from utils.severity import normalize_severity

# Secret detection findings don't map to a single CWE — leave the mapping
# loose but still meaningful where it clearly applies.
_CWE_BY_RULE = {
    "aws-access-key": "CWE-798",
    "aws-secret-key": "CWE-798",
    "github-token": "CWE-798",
    "gitlab-token": "CWE-798",
    "slack-token": "CWE-798",
    "slack-webhook": "CWE-798",
    "google-api-key": "CWE-798",
    "stripe-key": "CWE-798",
    "openai-key": "CWE-798",
    "private-key-block": "CWE-798",
    "jwt": "CWE-798",
    "generic-api-key-assignment": "CWE-798",
    "db-connection-string": "CWE-798",
    "npm-token": "CWE-798",
}


def normalize_secret_findings(result: ScanResult, base_dir: str | None = None):
    findings = []
    lines_cache: dict[str, list[str] | None] = {}      # read each source file once, not once per finding

    for f in result.findings:
        cwe = _CWE_BY_RULE.get(f.rule_id, "CWE-798")
        iso = get_iso_control(cwe=cwe, scanner="secrets")
        severity = normalize_severity(f.severity.value, scanner="secrets")
        # Entropy-based matches are inherently less certain than a known
        # pattern (an AWS key regex) -- feed that into the priority score
        # as a confidence signal rather than treating every hit the same.
        confidence = "LOW" if f.rule_id == "entropy-generic" else "HIGH"
        priority = compute_cwe_priority(severity=severity, cwe=cwe, confidence=confidence)

        # Unmasked snippet for the false-positive detector (is it the AWS docs
        # sample key? a placeholder?); only the masked copy is ever stored.
        if f.file_path not in lines_cache:
            lines_cache[f.file_path] = read_lines(base_dir, f.file_path)
        source_lines = lines_cache[f.file_path]
        raw_context = context_from_lines(source_lines, f.line, f.line) if source_lines else []

        finding = {
            "title": f.rule_id,
            "severity": severity,
            "file": f.file_path,
            "line": f.line,
            "description": f.description + f" (matched: {f.match})",
            "rule": f.rule_id,
            "cwe": cwe,  # CWE-798: Use of Hard-coded Credentials
            "owasp": "A02:2021",  # Cryptographic Failures — closest OWASP Top 10 bucket for exposed secrets
            "scanner": "secrets",
            # redact=True: never put the live credential back into the DB / PDF
            # (the match text above is already masked; the surrounding source
            # line is masked the same way here).
            "code_context": redact_context(raw_context),
            "recommendation": recommendation_for(cwe, "secrets"),
            "references": references_for(cwe, "A02:2021"),
            "iso27001_control": iso["id"],
            "iso27001_control_name": iso["name"],
            "iso27001_description": iso["description"],
            **priority,
        }

        reason = classify_false_positive(finding, raw_context)
        if reason:
            finding["false_positive_reason"] = reason

        findings.append(finding)

    return findings
