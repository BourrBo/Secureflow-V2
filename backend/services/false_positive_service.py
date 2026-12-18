"""
services/false_positive_service.py

Automatic false-positive detection.

A scanner reports "possible hard-coded AWS key" for the sample key printed in
AWS's own documentation, "hard-coded password" for `password = var.password`,
a "vulnerability" inside a comment. Those are noise, and a report full of
noise hides the real issues. This module looks at each finding as it is
normalized and, ONLY when it is confident, returns a human-readable reason it
is a false positive. insert_findings() then stores the finding with status
"False Positive" (owner "SecureFlow (auto)", reason in notes), which hides it
from the findings list, severity counts, compliance gaps, the CI gate, SARIF
and PDF reports -- yet keeps it in the database so a reviewer can open the
"False positive" filter, read the reason, and reopen it if the detector was
wrong.

DESIGN RULES (why this is deliberately conservative)
  * High precision over recall. Hiding a real vulnerability is far worse than
    showing a harmless one, so every rule needs positive evidence in the
    flagged line itself -- never "looks unimportant".
  * Credential rules apply only to findings that are actually about hard-coded
    credentials (CWE-798/259/321 or a clearly credential-named rule), and only
    inspect the finding's own line. A rule such as `keyvault-ensure-secret-expires`
    is about a Key Vault setting, not a leaked secret, and is never touched.
  * Every dismissal carries its reason; nothing is silently dropped.

Switches (env): FALSE_POSITIVE_AUTO (default true), FALSE_POSITIVE_DISABLE
(comma list of rule ids below).
"""

from __future__ import annotations

import os
import re

from config.scan_filters import looks_like_placeholder

# Public documentation / tutorial credentials. They are printed in vendor docs,
# are not valid anywhere and cannot grant access to anything.
_DOC_EXAMPLE_CREDENTIALS = (
    "IOSFODNN7EXAM",                                   # AWS docs access key ids (AKIA/ASIA/AIDA/AROA...IOSFODNN7EXAMPLE)
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCY",                  # AWS docs secret access key
    "AKIAI44QH8DHBEXAMPLE",                            # older AWS docs access key id
    "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY",        # older AWS docs secret key
)

_CREDENTIAL_CWES = {"CWE-798", "CWE-259", "CWE-321"}
# Rule-name evidence that a rule is about a LITERAL credential. Deliberately
# specific: a bare "password"/"secret" in a rule name (password-policy,
# keyvault-ensure-secret-expires) is a configuration check, not a leaked
# credential, and must never be dismissed by the value rules below.
_CREDENTIAL_RULE = re.compile(
    r"""(?ix)
    hard[-_ ]?coded | static-credentials | ckv_secret |
    detected-.*(key|secret|token|password|credential|private) |
    (access|secret|api|private)[-_]key |
    generic-(api-key|secret)
    """
)

# right-hand side that is a reference, not a literal
_REFERENCE_RHS = re.compile(
    r"""(?ix)^(
        (var|local|data|module|each|self|secrets|vault|env|config|settings)\. |
        \$\{ | \{\{ | %\( | \$[A-Z_][A-Z0-9_]*$ |
        os\.environ | os\.getenv | process\.env | System\.getenv | getenv\( | ENV\[ |
        aws_secretsmanager | aws_ssm | data\.aws_
    )"""
)
_INTERPOLATION_ONLY = re.compile(r"^\$\{[^}]+\}$|^\{\{[^}]+\}\}$")

_LINE_ASSIGNMENT = re.compile(r"""^\s*(?:export\s+|set\s+)?["']?[\w.\-\[\]]+["']?\s*(?:=|:)\s*(?P<rhs>.+?)\s*[,;]?\s*$""")

_COMMENT_PREFIXES = {
    ".py": ("#",), ".sh": ("#",), ".bash": ("#",), ".rb": ("#",), ".yml": ("#",), ".yaml": ("#",),
    ".toml": ("#",), ".ini": ("#", ";"), ".cfg": ("#",), ".conf": ("#",), ".dockerfile": ("#",),
    ".tf": ("#", "//", "/*", "*"), ".tfvars": ("#", "//"), ".hcl": ("#", "//"),
    ".js": ("//", "/*", "*"), ".jsx": ("//", "/*", "*"), ".ts": ("//", "/*", "*"), ".tsx": ("//", "/*", "*"),
    ".java": ("//", "/*", "*"), ".go": ("//", "/*", "*"), ".c": ("//", "/*", "*"), ".h": ("//", "/*", "*"),
    ".cpp": ("//", "/*", "*"), ".cs": ("//", "/*", "*"), ".rs": ("//", "/*", "*"), ".kt": ("//", "/*", "*"),
    ".php": ("//", "#", "/*", "*"), ".swift": ("//", "/*", "*"), ".scala": ("//", "/*", "*"),
    ".sql": ("--",), ".lua": ("--",),
    ".html": ("<!--",), ".xml": ("<!--",), ".md": (), 
}


def _enabled(rule_id: str) -> bool:
    if os.environ.get("FALSE_POSITIVE_AUTO", "true").strip().lower() not in ("1", "true", "yes", "on"):
        return False
    disabled = {r.strip() for r in os.environ.get("FALSE_POSITIVE_DISABLE", "").split(",") if r.strip()}
    return rule_id not in disabled


def is_hardcoded_credential_finding(rule: str | None, cwe: str | None) -> bool:
    """True only for findings that are about a literal credential in code --
    deliberately narrower than utils.code_context.looks_like_secret_finding,
    which decides what to MASK (masking too much is harmless; dismissing too
    much is not)."""
    if (cwe or "").upper() in _CREDENTIAL_CWES:
        return True
    return bool(_CREDENTIAL_RULE.search(rule or ""))


def _primary_line(finding: dict, rows: list[dict]) -> str | None:
    """The source line the finding is actually about (its own line number)."""
    line = finding.get("line")
    if isinstance(line, int) and line > 0:
        for row in rows:
            if row.get("ln") == line:
                return str(row.get("code", ""))
    highlighted = [r for r in rows if r.get("highlight")]
    return str(highlighted[0].get("code", "")) if highlighted else None


def _rhs(line: str) -> str | None:
    m = _LINE_ASSIGNMENT.match(line)
    if not m:
        return None
    rhs = m.group("rhs").strip()
    # drop a trailing comment that isn't inside quotes
    rhs = re.split(r"\s+(?:#|//)\s", rhs, maxsplit=1)[0].strip()
    return rhs


def _unquote(value: str) -> tuple[str, bool]:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'`":
        return value[1:-1], True
    return value, False


def _check_credential_rules(line: str) -> str | None:
    for known in _DOC_EXAMPLE_CREDENTIALS:
        if known in line and _enabled("doc-example-credential"):
            return ("Matches a publicly documented example credential (such as the sample key in the AWS "
                    "documentation). It is not a live secret and cannot grant access.")

    rhs = _rhs(line)
    if rhs is None:
        return None
    value, quoted = _unquote(rhs)

    # `password = var.password` (bare reference) or `password = "${var.password}"`
    # (a string that is only an interpolation). A quoted "var.x" is a literal string.
    is_reference = (not quoted and bool(_REFERENCE_RHS.match(value))) or (quoted and bool(_INTERPOLATION_ONLY.match(value)))
    if is_reference:
        if _enabled("secret-from-reference"):
            return ("The value is read from a variable or secret store at runtime (not a hard-coded literal), "
                    "so no credential is stored in this file.")

    if quoted and value and looks_like_placeholder(value) and _enabled("placeholder-secret-value"):
        return ("The flagged value is a placeholder (for example changeme / your_api_key / ${VAR}), "
                "not a real secret.")
    return None


def _comment_only(finding: dict, rows: list[dict]) -> bool:
    flagged = [r for r in rows if r.get("highlight")]
    if len(flagged) != 1:
        return False
    ext = os.path.splitext(str(finding.get("file") or ""))[1].lower()
    prefixes = _COMMENT_PREFIXES.get(ext)
    if not prefixes:
        return False
    code = str(flagged[0].get("code", "")).lstrip()
    return bool(code) and code.startswith(prefixes)


def classify_false_positive(finding: dict, raw_context: list[dict] | None = None) -> str | None:
    """Return the reason this finding is a false positive, or None when it is
    not (or when we can't tell -- the default).

    `raw_context` must be the UNMASKED snippet: parsers mask secrets in the
    stored snippet, so they classify first, from the raw lines, then mask."""
    explicit = finding.get("false_positive_reason")
    if explicit:
        return str(explicit)
    if not _enabled("__any__"):
        return None

    rows = raw_context if raw_context is not None else (finding.get("code_context") or [])
    if not rows:
        return None

    primary = _primary_line(finding, rows)
    if primary is None:
        return None

    scanner = str(finding.get("scanner") or "").lower()
    if scanner in ("trivy", "container", "dast"):
        return None            # no source line to reason about; VEX is passed in explicitly by the parser

    if is_hardcoded_credential_finding(finding.get("rule"), finding.get("cwe")):
        return _check_credential_rules(primary)

    if _comment_only(finding, rows) and _enabled("comment-only-match"):
        return "The match is inside a code comment, which is never executed."
    return None
