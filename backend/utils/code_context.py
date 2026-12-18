"""
utils/code_context.py

One shared way to pull the real source lines around a finding, used by the
Semgrep, Checkov and secret-detection parsers.

Why this exists: scanners report paths RELATIVE to the directory they were
run in (Semgrep runs with cwd=scan_root and scans ".", Checkov reports
"/terraform/x.tf", the secrets scanner reports paths relative to its root).
The old Semgrep parser opened that relative path from the API process's own
working directory, so the file was never found and `code_context` silently
came back empty. Every caller here passes the scan root explicitly.

Must be called BEFORE the cloned / extracted scan directory is cleaned up
(the routes already normalize findings inside the scan's try-block).
"""

from __future__ import annotations

import logging
import os
import re

logger = logging.getLogger(__name__)

# Longest single source line we keep -- minified JS / bundled lockfiles can
# have 100k-char lines that would bloat the DB row and the PDF.
MAX_LINE_CHARS = 300
# Most lines one finding may carry (a Checkov resource block can span 100+).
MAX_SNIPPET_LINES = 15

_SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)
    (?P<key>[\w.\-]*(?:secret|token|passw(?:or)?d|pwd|api[_-]?key|private[_-]?key|credential|auth)[\w.\-]*)
    (?P<sep>\s*[:=]\s*)
    (?P<quote>["']?)(?P<value>[^\s"',;]{4,})(?P=quote)
    """
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{24,}")
# Well-known credential shapes that are shorter than the generic token rule
# (an AWS access key id is exactly 20 chars).
_KNOWN_CREDENTIAL = re.compile(
    r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bxox[abprs]-[A-Za-z0-9-]{10,}\b"
    r"|\bsk-[A-Za-z0-9_-]{20,}\b"
    r"|\bAIza[0-9A-Za-z_-]{30,}\b"
)
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


_SECRET_RULE_HINTS = (
    "secret", "credential", "access-key", "access_key", "api-key", "api_key",
    "apikey", "token", "password", "passwd", "private-key", "private_key", "hardcoded", "hard-coded",
)


def looks_like_secret_finding(rule: str | None, cwe: str | None, title: str | None = None) -> bool:
    """True when a finding (from ANY scanner, e.g. Semgrep's secret rules) is
    about a hard-coded credential, so its code snippet must be masked too."""
    if (cwe or "").upper() in ("CWE-798", "CWE-259", "CWE-321", "CWE-312", "CWE-522"):
        return True
    hay = f"{rule or ''} {title or ''}".lower()
    return any(h in hay for h in _SECRET_RULE_HINTS)


def redact_line(line: str) -> str:
    """Mask anything that looks like a secret value. Used for every snippet
    of a SECRETS finding so the report/API never re-exposes the credential
    the scanner just found (the match itself is already redacted)."""
    if _PRIVATE_KEY.search(line):
        return _PRIVATE_KEY.sub("-----BEGIN PRIVATE KEY----- [REDACTED]", line)

    def _mask_assignment(m: re.Match) -> str:
        v = m.group("value")
        return f"{m.group('key')}{m.group('sep')}{m.group('quote')}{v[:2]}{'*' * 6}{m.group('quote')}"

    line = _KNOWN_CREDENTIAL.sub(lambda m: m.group(0)[:4] + "*" * 6, line)
    line = _SECRET_ASSIGNMENT.sub(_mask_assignment, line)
    return _LONG_TOKEN.sub(lambda m: m.group(0)[:4] + "*" * 6, line)


def _safe_join(base_dir: str, rel_path: str) -> str | None:
    """base_dir + rel_path, or None if it would escape base_dir (a hostile
    repo can contain symlinks / '..' paths -- never follow them out)."""
    if not base_dir or not rel_path:
        return None
    rel = rel_path.replace("\\", "/").lstrip("/")
    root = os.path.realpath(base_dir)
    full = os.path.realpath(os.path.join(root, rel))
    if full != root and not full.startswith(root + os.sep):
        logger.warning("Refusing code_context outside scan root: %r", rel_path)
        return None
    return full


def read_lines(base_dir: str | None, rel_path: str, max_bytes: int | None = None) -> list[str] | None:
    """All lines of a file under base_dir, or None if it can't / shouldn't be
    read (missing, escapes the scan root, or bigger than max_bytes). Callers
    that look at many findings in the same file (lockfiles) read it once."""
    full = _safe_join(base_dir or "", rel_path)
    if not full or not os.path.isfile(full):
        return None
    try:
        if max_bytes is not None and os.path.getsize(full) > max_bytes:
            return None
        with open(full, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read().splitlines()
    except OSError as exc:
        logger.debug("Could not read source context from %s: %s", full, exc)
        return None


def context_from_lines(
    lines: list[str],
    start_line: int,
    end_line: int | None = None,
    context: int = 2,
    redact: bool = False,
) -> list[dict]:
    """Slice already-read lines into [{"ln", "code", "highlight"}]."""
    if not start_line or start_line < 1 or start_line > len(lines):
        return []
    end_line = max(end_line or start_line, start_line)

    # Cap very tall findings (whole Terraform resource blocks) but always
    # keep the first flagged line.
    capped_end = min(end_line, start_line + MAX_SNIPPET_LINES - 1)
    first = max(1, start_line - context)
    last = min(len(lines), capped_end + context)

    out = []
    for n in range(first, last + 1):
        code = lines[n - 1]
        if redact:
            code = redact_line(code)
        if len(code) > MAX_LINE_CHARS:
            code = code[:MAX_LINE_CHARS] + " …"
        out.append({"ln": n, "code": code, "highlight": start_line <= n <= capped_end})
    return out


def get_code_context(
    base_dir: str | None,
    rel_path: str,
    start_line: int,
    end_line: int | None = None,
    context: int = 2,
    redact: bool = False,
) -> list[dict]:
    """Source lines [start-context, end+context] as
    [{"ln", "code", "highlight"}], or [] if the file can't be read.
    `highlight` is True for the lines that actually triggered the finding."""
    if not start_line or start_line < 1:
        return []
    lines = read_lines(base_dir, rel_path)
    if lines is None:
        return []
    return context_from_lines(lines, start_line, end_line, context=context, redact=redact)


def redact_context(rows: list[dict]) -> list[dict]:
    """Mask the credentials in an already-built snippet (see redact_line).
    Parsers classify false positives from the RAW snippet first, then store
    this masked copy."""
    return [{**r, "code": redact_line(str(r.get("code", "")))} for r in rows]
