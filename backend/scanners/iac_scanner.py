import json
import shutil
import subprocess
import sys
from pathlib import Path

from scanners.errors import ScanTimeoutError, scan_timeout_secs
from services.process_environment import scanner_process_environment

# Frameworks Checkov must NOT run for the IaC module:
#   secrets      - slow (reads every file) and already covered by the
#                  dedicated secret-detection module
#   sca_package / sca_image / sast - need a Prisma/Bridgecrew API key and
#                  duplicate the SCA / SAST modules
# On a ~1,500-file repo this took the scan from 600s+ (timeout) to ~10s,
# with identical Terraform / Dockerfile / Actions / OpenAPI findings.
_SKIP_FRAMEWORKS = ["secrets", "sca_package", "sca_image", "sast"]


def run_iac_scan(repo_path: str) -> dict:
    """
    Runs Checkov on the given path and returns raw JSON results.
    Checkov exits with code 1 when it finds issues, so exit codes 0 and 1
    are both success; stdout is parsed directly.
    """
    checkov_cmd = shutil.which("checkov")
    if not checkov_cmd:
        scripts_dir = Path(sys.executable).parent / "Scripts"
        windows_checkov = scripts_dir / "checkov.exe"
        if windows_checkov.is_file():
            checkov_cmd = str(windows_checkov)
        else:
            raise FileNotFoundError(
                "Checkov executable not found. Install Checkov in the current venv and retry."
            )

    timeout_secs = scan_timeout_secs()

    try:
        result = subprocess.run(
            [
                checkov_cmd,
                "--directory", repo_path,
                "--output", "json",
                "--quiet",
                "--compact",        # removes code block from output, keeps it lean
                "--skip-download",  # no external-check / guideline downloads
                "--skip-framework", *_SKIP_FRAMEWORKS,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,  # returncode is checked manually below
            timeout=timeout_secs,
            env=scanner_process_environment(),
        )
    except subprocess.TimeoutExpired as exc:
        # ScanTimeoutError lets the route return 504 with this message
        # instead of a generic 500 "Scan failed."
        raise ScanTimeoutError(
            f"Checkov did not finish within {timeout_secs}s and was stopped. "
            "Try a smaller repository or a narrower path."
        ) from exc

    if result.returncode not in (0, 1):
        raise RuntimeError(
            f"Checkov failed: returncode={result.returncode}, stderr={result.stderr.strip()[-2000:]}"
        )

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Unable to parse Checkov JSON output: {exc}. "
            f"stdout={result.stdout.strip()[:500]} stderr={result.stderr.strip()[-1000:]}"
        ) from exc
