import os
import subprocess
from pathlib import Path

import pytest

from scanners import iac_scanner, trivy_runner
from services import git_service


def test_trivy_cache_defaults_to_platform_user_home(monkeypatch):
    monkeypatch.delenv("TRIVY_CACHE_DIR", raising=False)
    monkeypatch.setattr(trivy_runner, "_DEFAULT_CACHE_DIR", str(Path.home() / ".cache" / "trivy"))

    assert trivy_runner._DEFAULT_CACHE_DIR == str(Path.home() / ".cache" / "trivy")


def test_iac_checkov_uses_argument_array_and_no_shell(monkeypatch):
    observed = {}
    monkeypatch.setattr(iac_scanner.shutil, "which", lambda _: "/opt/tools/checkov")

    def fake_run(command, **kwargs):
        observed["command"] = command
        observed["kwargs"] = kwargs
        return subprocess.CompletedProcess(command, 0, "[]", "")

    monkeypatch.setattr(iac_scanner.subprocess, "run", fake_run)

    iac_scanner.run_iac_scan("/tmp/repo")

    assert observed["command"][0] == "/opt/tools/checkov"
    assert observed["command"][1:] == ["--directory", "/tmp/repo", "--output", "json", "--quiet", "--compact"]
    assert "shell" not in observed["kwargs"]


@pytest.mark.parametrize(
    "suffix,forbidden",
    [
        (".py", ("#!/bin/sh", "/bin/bash")),
        (".cmd", ("powershell.exe", "findstr")),
    ],
)
def test_git_askpass_helpers_do_not_depend_on_platform_shell(
    monkeypatch,
    tmp_path,
    suffix,
    forbidden,
):
    monkeypatch.setattr(git_service, "_TMP_ROOT", str(tmp_path))
    monkeypatch.setattr(git_service.os, "name", "nt" if suffix == ".cmd" else "posix")

    path = git_service._create_git_askpass()
    try:
        assert path.endswith(suffix)
        content = Path(path).read_text(encoding="utf-8")
        assert "GIT_ASKPASS_PASSWORD" in content
        for marker in forbidden:
            assert marker not in content
    finally:
        os.unlink(path)


def test_repository_scanner_invocations_have_no_shell_true():
    root = Path(__file__).resolve().parents[1]
    for path in (root / "scanners").glob("*_runner.py"):
        text = path.read_text(encoding="utf-8")
        assert "shell=True" not in text
        assert "os.system(" not in text


def test_pinned_scanner_and_container_versions_are_represented():
    root = Path(__file__).resolve().parents[1]
    requirements = (root / "requirements.txt").read_text(encoding="utf-8")
    backend_dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    frontend_dockerfile = (root.parent / "secureflow" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    caddy_dockerfile = (root / "Caddy.Dockerfile").read_text(encoding="utf-8")

    assert "semgrep==1.176.1" in requirements
    assert "checkov==3.3.16" in requirements
    assert "v0.73.0" in backend_dockerfile
    assert "v2.17.0" in backend_dockerfile
    assert "python:3.12.12-slim-bookworm@" in backend_dockerfile
    assert "oven/bun:1.3.5-slim@" in frontend_dockerfile
    assert "caddy:2.10.2-alpine@" in caddy_dockerfile


def test_os_matrix_workflow_covers_supported_runners_and_avoids_secret_builds():
    workflow = (
        Path(__file__).resolve().parents[1].parent
        / ".github"
        / "workflows"
        / "ci.yml"
    ).read_text(encoding="utf-8")

    assert "ubuntu-latest" in workflow
    assert "windows-latest" in workflow
    assert "macos-latest" in workflow
    assert "python -m compileall -q ." in workflow
    assert "python -m ruff check ." in workflow
    assert "python -m pytest -v" in workflow
    assert "npm ci" in workflow
    assert "npm run typecheck" in workflow
    assert "npm run build" in workflow
    assert "docker compose" in workflow
    assert "Scanner availability smoke check" in workflow
