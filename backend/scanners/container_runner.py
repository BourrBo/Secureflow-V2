import json
import shutil
import subprocess

from services.process_environment import scanner_process_environment

# Longer than the other scanners' 600s — this scan can include pulling the
# image itself over the network before Trivy even starts analyzing layers,
# so it needs more headroom than a local filesystem/dependency scan does.
_TIMEOUT_SECS = 900


def _failure_diagnostic(stderr: str, returncode: int) -> str:
    lowered = stderr.lower()
    if "429" in lowered or "too many requests" in lowered or "toomanyrequests" in lowered:
        reason = "registry rate limit"
    elif any(term in lowered for term in ("unauthorized", "authentication required", "denied", "invalid credentials")):
        reason = "registry authentication failure"
    elif any(term in lowered for term in ("manifest unknown", "image not found", "not found")):
        reason = "image not found"
    elif any(term in lowered for term in ("timeout", "timed out")):
        reason = "network timeout"
    elif any(term in lowered for term in ("x509", "certificate", "tls")):
        reason = "TLS certificate failure"
    elif any(term in lowered for term in ("connection refused", "no such host", "network is unreachable")):
        reason = "registry connection failure"
    else:
        reason = "scanner reported an error"
    return f"Trivy scan failed: {reason} (exit code {returncode})."


def run_container_scan(
    image_name: str, env: dict[str, str] | None = None, *, include_packages: bool = False
):
    """
    Scan a container image using Trivy.
    Example:
        nginx:latest
        python:3.13
        redis:7

    ``env``, when provided, contains only short-lived registry credentials
    (e.g. TRIVY_USERNAME/PASSWORD for Docker Hub/GHCR, or AWS_* for ECR).
    Application secrets are never inherited by this subprocess.
    """

    trivy_path = shutil.which("trivy")

    if trivy_path is None:
        raise RuntimeError("Trivy is not installed or not found in PATH.")

    command = [
        trivy_path,
        "image",
        "--scanners",
        "vuln",
        "--skip-version-check",
        "--format",
        "json",
        image_name
    ]

    if include_packages:
        command.insert(-1, "--list-all-pkgs")

    subprocess_env = scanner_process_environment(env)

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            check=False,  # returncode is checked manually below, with our own error message
            timeout=_TIMEOUT_SECS,
            env=subprocess_env,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"Trivy scan timed out after {_TIMEOUT_SECS}s. This may indicate "
            "a slow image pull or an unusually large image."
        ) from None

    if result.returncode != 0:
        raise RuntimeError(_failure_diagnostic(result.stderr, result.returncode))

    return json.loads(result.stdout)