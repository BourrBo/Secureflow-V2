"""
utils/iac_severity.py

Open-source Checkov does not emit a severity: the field is null unless a
Prisma Cloud / Bridgecrew API key is configured. Without this module the
shared normaliser maps every null to MEDIUM, so every IaC finding looked
identical.

When Checkov gives no severity, rank the finding from what the policy is
about (its check name). This is a heuristic, first match wins, ordered
CRITICAL -> HIGH -> LOW, with MEDIUM as the default. A real severity from
Checkov (API-key setups) is always used as-is.
"""

from utils.severity import normalize_severity

_RULES: list[tuple[str, tuple[str, ...]]] = [
    ("CRITICAL", (
        "hard-coded", "hardcoded", "access key", "secret key",
        "full admin", "administrative privileges",
        "ingress from 0.0.0.0/0 to port 22", "ingress from 0.0.0.0/0 to port 3389",
    )),
    ("HIGH", (
        "publicly accessible", "public access", "public read", "public write",
        "0.0.0.0/0", "0.0.0.0:0", "all ports", "wildcard", "write-all", "privilege escalation",
        "write access without constraints", "permissions management",
        "not encrypted", "encrypted at rest", "encryption", "kms", "customer managed key",
        "https", "tls", "ssl", "plaintext", "unencrypted",
        "authentication", "mfa", "root user", "iam polic", "iam role",
        "imdsv1", "metadata service",
    )),
    ("LOW", (
        "tag", "logging", "log ", "logs", "versioning", "monitoring", "retention",
        "lifecycle", "notification", "replication", "multi-az", "backup",
        "description", "flow log", "readme", "default vpc",
        "default security group", "default namespace", "naming",
    )),
]


def infer_iac_severity(check: dict) -> str:
    """Severity for one Checkov failed_check dict."""
    raw = check.get("severity")
    if raw:
        return normalize_severity(raw, scanner="checkov")

    name = (check.get("check_name") or "").lower()
    for level, needles in _RULES:
        if any(n in name for n in needles):
            return level
    return "MEDIUM"
