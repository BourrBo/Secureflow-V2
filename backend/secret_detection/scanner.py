"""
scanner.py
Core secret-detection engine. Walks a directory tree and, per file, runs
(1) keyword-gated vendor/pattern rules over the whole file at once and
(2) context-anchored entropy analysis, returning a structured findings list.
Pure local computation - no external API calls.

Performance notes (a 1,500-file JS repo scans in ~1-2 s):
  * rules are skipped for a file unless one of their keywords occurs in it;
  * regexes run once over the file text (not per line) and line numbers are
    resolved lazily by bisect;
  * oversized files, minified bundles, lockfiles, locale/test/doc files are
    skipped or restricted to the high-precision rules (see rules.py);
  * results are capped (per file / per scan) and a wall-clock budget stops runaway scans.
Tunables (env): SECRETS_MAX_FILE_BYTES, SECRETS_MAX_FINDINGS, SECRETS_MAX_SCAN_SECONDS,
SECRETS_SKIP_LOW_SIGNAL_PATHS - see config/scan_filters.py.
"""

import logging
import os
import time
from bisect import bisect_right
from dataclasses import dataclass, field

from config.scan_filters import (
    is_placeholder_secret,
    secrets_max_file_bytes,
    secrets_max_findings,
    secrets_max_scan_seconds,
    secrets_skip_low_signal_paths,
)

from .entropy import find_assigned_secrets, shannon_entropy
from .rules import (
    ALLOWLIST_MARKER,
    DEFAULT_IGNORE_PATTERNS,
    LOW_SIGNAL_PATH,
    SECRET_RULES,
    SecretRule,
    Severity,
)

logger = logging.getLogger(__name__)

_MAX_FINDINGS_PER_FILE = 50
_MINIFIED_AVG_LINE_CHARS = 300      # avg line length above this = minified / generated blob


@dataclass
class SecretFinding:
    id: str                  # unique id for this finding (frontend uses this for ignore/resolve actions)
    rule_id: str              # e.g. "aws-access-key" or "entropy-generic"
    description: str
    severity: Severity
    file_path: str             # relative path from project root
    line: int                   # 1-indexed line number
    match: str                  # the matched secret, partially redacted
    detection_method: str        # "pattern" | "entropy"


@dataclass
class ScanResult:
    scanned_files: int
    findings: list[SecretFinding] = field(default_factory=list)
    duration_ms: int = 0
    skipped_files: int = 0
    truncated: bool = False      # True when a file/finding/time cap stopped the scan early


def _redact(value: str) -> str:
    """Redacts a matched secret for safe display, keeping first/last 4 chars."""
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"


def _should_ignore(rel_path: str, ignore_patterns: list) -> bool:
    return any(pattern.search(rel_path) for pattern in ignore_patterns)


def _is_likely_binary(chunk: bytes) -> bool:
    """Heuristic to skip binary files quickly without a full read."""
    return b"\x00" in chunk[:4096]


def _walk_files(root_dir: str, ignore_patterns: list) -> list[str]:
    matched_files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        # prune ignored directories in-place so os.walk doesn't descend into them
        pruned = []
        for d in dirnames:
            rel = os.path.relpath(os.path.join(dirpath, d), root_dir).replace(os.sep, "/") + "/"
            if not _should_ignore(rel, ignore_patterns):
                pruned.append(d)
        dirnames[:] = pruned

        for filename in filenames:
            full_path = os.path.join(dirpath, filename)
            rel_path = os.path.relpath(full_path, root_dir).replace(os.sep, "/")
            if _should_ignore(rel_path, ignore_patterns):
                continue
            matched_files.append(full_path)
    return matched_files


class _Lines:
    """Lazy offset -> 1-based line number resolver for one file."""

    def __init__(self, content: str):
        self._content = content
        self._starts: list[int] | None = None

    def number(self, offset: int) -> int:
        if self._starts is None:
            starts = [0]
            find = self._content.find
            pos = find("\n")
            while pos != -1:
                starts.append(pos + 1)
                pos = find("\n", pos + 1)
            self._starts = starts
        return bisect_right(self._starts, offset)


def _allowlisted_lines(content: str) -> set[int]:
    if ALLOWLIST_MARKER not in content:
        return set()
    return {i for i, line in enumerate(content.split("\n"), start=1) if ALLOWLIST_MARKER in line}


def _scan_content(
    content: str,
    rel_path: str,
    rules: list[SecretRule],
    enable_entropy_scan: bool,
    entropy_threshold: float,
    low_signal: bool,
) -> list[tuple[int, str, str, Severity, str, str]]:
    """Return [(line, rule_id, description, severity, redacted_match, method)] for one file."""
    lowered = content.lower()
    newline_count = content.count("\n")
    minified = (len(content) / (newline_count + 1)) > _MINIFIED_AVG_LINE_CHARS
    restrict_noisy = low_signal or minified

    lines = _Lines(content)
    allowed = _allowlisted_lines(content)
    hits: list[tuple[int, str, str, Severity, str, str]] = []
    seen: set[tuple[str, int, str]] = set()
    pattern_lines: set[int] = set()
    vendor_lines: set[int] = set()

    for rule in rules:
        if restrict_noisy and rule.precision != "high":
            continue
        if rule.keywords and not any(k in lowered for k in rule.keywords):
            continue
        for match in rule.regex.finditer(content):
            secret = match.group(rule.secret_group) if rule.secret_group else match.group(0)
            if not secret:
                continue
            # False-positive control: obvious placeholders such as `api_key = "changeme"` / `${SECRET}`.
            if is_placeholder_secret(match.group(0)) or is_placeholder_secret(secret):
                continue
            if rule.min_entropy and shannon_entropy(secret) < rule.min_entropy:
                continue
            if rule.validator and not rule.validator(secret):
                continue
            line_no = lines.number(match.start(rule.secret_group) if rule.secret_group else match.start())
            if line_no in allowed:
                continue
            if rule.precision != "high" and line_no in vendor_lines:
                continue          # a vendor rule already reported this credential on this line
            redacted = _redact(secret)
            key = (rule.id, line_no, redacted)
            if key in seen:
                continue
            seen.add(key)
            pattern_lines.add(line_no)
            if rule.precision == "high":
                vendor_lines.add(line_no)
            hits.append((line_no, rule.id, rule.description, rule.severity, redacted, "pattern"))
            if len(hits) >= _MAX_FINDINGS_PER_FILE:
                return hits

    if enable_entropy_scan and not restrict_noisy:
        for offset, value, entropy in find_assigned_secrets(content, entropy_threshold):
            if is_placeholder_secret(value):
                continue
            line_no = lines.number(offset)
            if line_no in allowed or line_no in pattern_lines:
                continue
            key = ("entropy-generic", line_no, value[:8])
            if key in seen:
                continue
            seen.add(key)
            hits.append((
                line_no,
                "entropy-generic",
                f"High-entropy value ({entropy} bits/char) assigned to a secret-like key - possible undetected secret",
                Severity.LOW,
                _redact(value),
                "entropy",
            ))
            if len(hits) >= _MAX_FINDINGS_PER_FILE:
                break
    return hits


def scan_directory_for_secrets(
    root_dir: str,
    ignore_patterns: list | None = None,
    extra_rules: list[SecretRule] | None = None,
    enable_entropy_scan: bool = True,
    entropy_threshold: float = 3.5,
) -> ScanResult:
    start = time.monotonic()
    ignore_patterns = ignore_patterns or DEFAULT_IGNORE_PATTERNS
    rules = SECRET_RULES + (extra_rules or [])
    max_bytes = secrets_max_file_bytes()
    max_findings = secrets_max_findings()
    deadline = start + secrets_max_scan_seconds()
    skip_low_signal = secrets_skip_low_signal_paths()

    files = _walk_files(root_dir, ignore_patterns)
    findings: list[SecretFinding] = []
    scanned_files = 0
    skipped_files = 0
    truncated = False
    finding_counter = 0

    for file_path in files:
        if time.monotonic() > deadline:
            truncated = True
            logger.warning("Secret scan time budget reached after %d/%d files", scanned_files, len(files))
            break
        try:
            if os.path.getsize(file_path) > max_bytes:
                skipped_files += 1
                continue
            with open(file_path, "rb") as f:
                raw = f.read()
        except (OSError, PermissionError):
            continue

        if _is_likely_binary(raw):
            skipped_files += 1
            continue
        content = raw.decode("utf-8", errors="replace")

        rel_path = os.path.relpath(file_path, root_dir).replace(os.sep, "/")
        scanned_files += 1
        low_signal = skip_low_signal and bool(LOW_SIGNAL_PATH.search(rel_path))

        for line_no, rule_id, description, severity, redacted, method in _scan_content(
            content, rel_path, rules, enable_entropy_scan, entropy_threshold, low_signal
        ):
            finding_counter += 1
            findings.append(
                SecretFinding(
                    id=f"f-{finding_counter}",
                    rule_id=rule_id,
                    description=description,
                    severity=severity,
                    file_path=rel_path,
                    line=line_no,
                    match=redacted,
                    detection_method=method,
                )
            )
        if len(findings) >= max_findings:
            truncated = True
            logger.warning("Secret scan stopped at the %d-finding cap", max_findings)
            break

    duration_ms = int((time.monotonic() - start) * 1000)
    return ScanResult(
        scanned_files=scanned_files,
        findings=findings,
        duration_ms=duration_ms,
        skipped_files=skipped_files,
        truncated=truncated,
    )
