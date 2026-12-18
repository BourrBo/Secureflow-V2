"""
config/scan_filters.py

Every false-positive / noise control in one place, all driven by environment
variables so an operator can tune them per deployment (via .env.docker)
without a code change. Defaults are conservative: out of the box only
obviously-non-first-party paths and obvious placeholder secrets are
filtered; nothing that could hide a real finding is on by default.

  SAST_EXCLUDE_PATHS    comma list passed to `semgrep --exclude`
                        (default: node_modules, vendor, dist, build, *.min.js, .git, third_party)
  SAST_EXCLUDE_TESTS    "true" -> also skip test/ tests/ __tests__ *.test.* *.spec.*  (default false)
  SAST_MIN_CONFIDENCE   LOW | MEDIUM | HIGH -- drop Semgrep findings whose rule
                        confidence is below this. Findings with no stated
                        confidence are always kept.                       (default LOW = keep all)
  SAST_CONFIGS          comma list of Semgrep rule packs (default: p/default, p/security-audit,
                        p/owasp-top-ten + javascript/typescript/nodejs/python/java/php packs).
                        Set to "auto" to use Semgrep's small auto ruleset (sends metrics).
  SAST_JOBS             parallel Semgrep workers (default: min(CPU count, 4))
  SAST_RULE_TIMEOUT     seconds a single rule may spend on one file (default 10; Semgrep's is 5)
  SCA_INCLUDE_DEV_DEPS  "true" -> Trivy also reports vulnerable devDependencies (npm/yarn/gradle)  (default true)
  SCA_IGNORE_UNFIXED    "true" -> Trivy --ignore-unfixed: hide CVEs with no
                        available patch                                    (default false)
  SECRETS_SKIP_PLACEHOLDERS "true" -> don't report obvious placeholders
                        (changeme, your_api_key, ${VAR}, xxxx...)          (default true)
  SECRETS_MAX_FILE_BYTES     skip files larger than this (generated bundles, dumps)  (default 1000000)
  SECRETS_MAX_FINDINGS       stop after this many findings (a flood = noise)         (default 2000)
  SECRETS_MAX_SCAN_SECONDS   wall-clock budget for the scanner itself                (default 240)
  SECRETS_SKIP_LOW_SIGNAL_PATHS "true" -> in tests/fixtures/locale/doc files only the
                        high-precision vendor rules run (AWS/GitHub/private keys ...) (default true)
  FALSE_POSITIVE_AUTO   "true" -> findings the detector (services/false_positive_service.py)
                        is confident are false positives are marked "False Positive"
                        automatically and hidden from lists/counts/reports  (default true)
  FALSE_POSITIVE_DISABLE comma list of detector rule ids to switch off, e.g.
                        "comment-only-match,secret-from-reference"
"""

import os
import re

_DEFAULT_EXCLUDES = "node_modules,vendor,dist,build,*.min.js,.git,third_party"
_TEST_EXCLUDES = ["test", "tests", "__tests__", "*.test.*", "*.spec.*"]

_CONFIDENCE_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


_DEFAULT_SAST_CONFIGS = (
    "p/default,p/security-audit,p/owasp-top-ten,"
    "p/javascript,p/typescript,p/nodejs,p/python,p/java,p/php"
)


def sast_rule_configs() -> list[str]:
    raw = os.environ.get("SAST_CONFIGS", _DEFAULT_SAST_CONFIGS)
    return [c.strip() for c in raw.split(",") if c.strip()] or ["auto"]


def sast_jobs() -> int:
    default = min(os.cpu_count() or 1, 4)
    return min(_int_env("SAST_JOBS", default), 8)


def sast_rule_timeout() -> int:
    return _int_env("SAST_RULE_TIMEOUT", 10)


def sca_include_dev_deps() -> bool:
    return _flag("SCA_INCLUDE_DEV_DEPS", True)


def semgrep_exclude_patterns() -> list[str]:
    raw = os.environ.get("SAST_EXCLUDE_PATHS", _DEFAULT_EXCLUDES)
    patterns = [p.strip() for p in raw.split(",") if p.strip()]
    if _flag("SAST_EXCLUDE_TESTS", False):
        patterns += _TEST_EXCLUDES
    return patterns


def meets_min_confidence(confidence: str | None) -> bool:
    """True if a finding with this rule-confidence should be kept."""
    minimum = _CONFIDENCE_RANK.get(os.environ.get("SAST_MIN_CONFIDENCE", "LOW").strip().upper(), 1)
    if not confidence:
        return True                      # unknown confidence is never a reason to drop
    return _CONFIDENCE_RANK.get(str(confidence).strip().upper(), 3) >= minimum


def trivy_ignore_unfixed() -> bool:
    return _flag("SCA_IGNORE_UNFIXED", False)


_PLACEHOLDER = re.compile(
    r"""(?ix)
    (change[_\-]?me|your[_\-]?(api|secret|token|key|password)|<[^>]*(key|token|secret|password)[^>]*>|
     \$\{[^}]+\}|\{\{[^}]+\}\}|%\([^)]+\)s|placeholder|example|sample|dummy|fake|redacted|
     x{6,}|\*{4,}|0{8,}|1234567890|todo|insert[_\-]?here|replace[_\-]?me)
    """
)


def looks_like_placeholder(text: str) -> bool:
    """Pure check: does this value look like a placeholder (changeme, ${VAR}, xxxx...)?"""
    return bool(_PLACEHOLDER.search(text or ""))


def is_placeholder_secret(text: str) -> bool:
    if not _flag("SECRETS_SKIP_PLACEHOLDERS", True):
        return False
    return looks_like_placeholder(text)


def _int_env(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default
    return value if value > 0 else default


def secrets_max_file_bytes() -> int:
    return _int_env("SECRETS_MAX_FILE_BYTES", 1_000_000)


def secrets_max_findings() -> int:
    return _int_env("SECRETS_MAX_FINDINGS", 2000)


def secrets_max_scan_seconds() -> int:
    return _int_env("SECRETS_MAX_SCAN_SECONDS", 240)


def secrets_skip_low_signal_paths() -> bool:
    return _flag("SECRETS_SKIP_LOW_SIGNAL_PATHS", True)
