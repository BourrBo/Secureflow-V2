# scanners/semgrep_runner.py

import json
import logging
import os
import subprocess

from config.scan_filters import (
    sast_jobs,
    sast_rule_timeout,
    sast_rule_configs,
    semgrep_exclude_patterns,
)
from scanners.errors import ScanTimeoutError, scan_timeout_secs
from services.process_environment import scanner_process_environment

logger = logging.getLogger(__name__)


# Fallback ruleset if the explicit packs cannot be loaded (e.g. a pack name
# the registry no longer serves). "auto" needs Semgrep metrics on.
_FALLBACK_CONFIG = ["auto"]


# Extensions used only for the sanity check.
# This does NOT control what Semgrep itself scans.
_SOURCE_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".php",
    ".java",
    ".c",
    ".h",
    ".cpp",
    ".cc",
    ".cxx",
    ".cs",
    ".go",
    ".rb",
    ".rs",
    ".swift",
    ".kt",
    ".kts",
    ".scala",
    ".sh",
    ".yaml",
    ".yml",
    ".json",
    ".tf",
}


# Directories we do not count as application source code
_IGNORED_DIRS = {
    ".git",
    "node_modules",
    "venv",
    ".venv",
    "__pycache__",
}


def _count_source_files(repo_path: str) -> int:
    """
    Count likely source files inside the scan target.

    This is only used as a sanity check to detect cases where
    source files exist but Semgrep reports scanning nothing.
    """

    count = 0

    # Keep this sanity check consistent with what we told Semgrep to
    # --exclude, otherwise a repo whose only sources sit under an excluded
    # directory would trip the "found source but scanned 0" error below.
    ignored_dirs = _IGNORED_DIRS | {
        p for p in semgrep_exclude_patterns() if not any(c in p for c in "*?[")
    }

    for root, dirs, files in os.walk(repo_path):

        # Prevent walking into directories we intentionally ignore
        dirs[:] = [
            directory
            for directory in dirs
            if directory not in ignored_dirs
        ]

        for filename in files:

            extension = os.path.splitext(filename)[1].lower()

            if extension in _SOURCE_EXTENSIONS:
                count += 1

    return count


def _get_semgrep_errors(data: dict) -> str:
    """
    Extract readable error messages from Semgrep JSON output.
    """

    errors = data.get("errors", [])

    if not errors:
        return ""

    messages = []

    for error in errors[:5]:

        if isinstance(error, dict):

            message = (
                error.get("message")
                or error.get("short_msg")
                or str(error)
            )

        else:
            message = str(error)

        messages.append(message)

    return "; ".join(messages)



def _run(scan_root: str, configs: list[str], timeout_secs: int):
    """One Semgrep invocation. Runs from inside the target and scans ".".

    --no-git-ignore: uploaded/extracted ZIP projects are not Git repos.
    --x-ignore-semgrepignore-files: Semgrep's built-in .semgrepignore silently
      skips test/ and tests/ folders, contradicting SAST_EXCLUDE_TESTS=false
      (the documented default). Exclusions are now controlled only by
      SAST_EXCLUDE_PATHS / SAST_EXCLUDE_TESTS.
    --metrics=off: explicit rule packs do not need telemetry ("auto" does).
    --timeout: per-rule, per-file cap, so one slow rule can't stall the scan.
    """
    command = ["semgrep", "scan", "--no-git-ignore", "--json",
               "--timeout", str(sast_rule_timeout()),
               "--jobs", str(sast_jobs())]
    if configs == _FALLBACK_CONFIG:
        # Conservative path: no experimental (--x-*) flags, so it keeps
        # working even if a future Semgrep release renames or drops them.
        command += ["--config=auto"]
    else:
        command += ["--x-ignore-semgrepignore-files", "--metrics=off"]
        for config in configs:
            command += ["--config", config]
    for pattern in semgrep_exclude_patterns():
        command += ["--exclude", pattern]
    command.append(".")

    try:
        return subprocess.run(
            command,
            cwd=scan_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,
            timeout=timeout_secs,
            env=scanner_process_environment(),
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanTimeoutError(
            f"Semgrep did not finish within {timeout_secs}s and was stopped. "
            "Try a smaller repository or raise SCAN_TIMEOUT_SECONDS."
        ) from exc
    except FileNotFoundError as exc:
        raise RuntimeError(
            "Semgrep executable was not found. "
            "Make sure Semgrep is installed in the active Python environment."
        ) from exc


def run_semgrep(repo_path: str):
    """
    Run Semgrep against a repository or extracted ZIP directory.

    Semgrep is executed from inside the target directory and scans "."
    instead of receiving a potentially problematic absolute Windows path.

    --no-git-ignore is used so uploaded/extracted ZIP projects are not
    incorrectly limited to files tracked by Git.
    """

    # Convert to an absolute normalized path
    scan_root = os.path.abspath(repo_path)

    # Validate the target before calling Semgrep
    if not os.path.exists(scan_root):
        raise RuntimeError(
            f"Semgrep scan target does not exist: {scan_root}"
        )

    if not os.path.isdir(scan_root):
        raise RuntimeError(
            f"Semgrep scan target is not a directory: {scan_root}"
        )

    source_file_count = _count_source_files(scan_root)

    logger.info(
        "SAST scan started: source_files=%d",
        source_file_count,
    )

    configs = sast_rule_configs()
    timeout_secs = scan_timeout_secs()
    result = _run(scan_root, configs, timeout_secs)

    # An unknown/removed rule pack makes Semgrep exit non-zero with no
    # results. Retry once with the small built-in "auto" ruleset so a scan
    # never fails just because of the broader pack list.
    if (
        configs != _FALLBACK_CONFIG
        and result.returncode not in (0, 1)
        and not result.stdout.strip()
    ):
        logger.warning(
            "Semgrep failed with packs %s (exit %s); retrying with --config=auto. stderr=%s",
            configs,
            result.returncode,
            result.stderr.strip()[:500],
        )
        configs = _FALLBACK_CONFIG
        result = _run(scan_root, configs, timeout_secs)

    # Semgrep must produce JSON output
    if not result.stdout.strip():

        stderr = result.stderr.strip() or "<no stderr>"

        raise RuntimeError(
            f"Semgrep produced no JSON output. "
            f"Exit code: {result.returncode}. "
            f"stderr: {stderr}"
        )


    # Parse Semgrep JSON
    try:

        data = json.loads(result.stdout)

    except json.JSONDecodeError as exc:

        raise RuntimeError(
            f"Failed to parse Semgrep JSON output: {exc}. "
            f"stderr={result.stderr.strip() or '<no stderr>'}"
        ) from exc


    # Get Semgrep-reported errors
    error_summary = _get_semgrep_errors(data)


    # Only show Semgrep stderr when something actually fails.
    # Semgrep normally writes its successful scan summary to stderr,
    # so logging it on every successful scan creates unnecessary noise.
    if result.returncode != 0:

        if result.stderr.strip():

            logger.error(
                "Semgrep error: %s",
                result.stderr.strip()[:3000],
            )

        raise RuntimeError(
            f"Semgrep failed with exit code {result.returncode}."
            + (
                f" Semgrep errors: {error_summary}"
                if error_summary
                else ""
            )
        )


    # Get files Semgrep reports as scanned
    scanned = []

    if isinstance(data.get("paths"), dict):
        scanned = data.get("paths", {}).get("scanned", [])


    findings = data.get("results", [])


    # Safety check:
    # Source code exists but Semgrep scanned nothing.
    if source_file_count > 0 and len(scanned) == 0:

        logger.error(
            "SAST scan failed: %d source files found but Semgrep scanned 0.",
            source_file_count,
        )

        raise RuntimeError(
            f"Semgrep found {source_file_count} source file(s) in the scan target "
            f"but scanned 0 of them. "
            f"Rule packs: {', '.join(configs)}"
            + (
                f". Semgrep errors: {error_summary}"
                if error_summary
                else ""
            )
        )


    # Clean successful scan log
    logger.info(
        "SAST scan completed: scanned=%d, findings=%d",
        len(scanned),
        len(findings),
    )


    return data