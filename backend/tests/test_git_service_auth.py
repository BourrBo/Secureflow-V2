import os
import subprocess
from urllib.parse import urlsplit

import pytest

from services import git_service
from utils.ssrf_guard import ValidatedTarget


def _validated_target(url):
    parsed = urlsplit(url)
    return ValidatedTarget(
        url=url,
        scheme="https",
        hostname=parsed.hostname,
        port=parsed.port or 443,
        address="93.184.216.34",
    )


def test_authenticated_clone_does_not_put_token_in_git_arguments(monkeypatch):
    observed = {}

    monkeypatch.setattr(git_service, "resolve_git_clone_target", _validated_target)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.test:8080")

    def fake_run(command, **kwargs):
        observed["command"] = command
        observed["env"] = kwargs["env"]
        observed["askpass"] = kwargs["env"]["GIT_ASKPASS"]
        with open(observed["askpass"], encoding="utf-8") as script:
            observed["script"] = script.read()

    monkeypatch.setattr(git_service.subprocess, "run", fake_run)

    repo_path = git_service.clone_repo(
        "https://github.com/example/private-repo.git",
        auth_token="test-token-not-a-real-credential",
        auth_provider="github",
    )
    try:
        assert all("test-token-not-a-real-credential" not in arg for arg in observed["command"])
        assert observed["command"].count("http.sslVerify=true") == 1
        assert "http.followRedirects=false" in observed["command"]
        assert "http.proxy=" in observed["command"]
        assert (
            "http.curloptResolve=github.com:443:93.184.216.34"
            in observed["command"]
        )
        assert "HTTPS_PROXY" not in observed["env"]
        assert observed["env"]["GIT_CONFIG_NOSYSTEM"] == "1"
        assert observed["env"]["GIT_CONFIG_GLOBAL"] == os.devnull
        assert "test-token-not-a-real-credential" not in observed["script"]
        assert observed["env"]["GIT_ASKPASS_PASSWORD"] == "test-token-not-a-real-credential"
        assert observed["env"]["GIT_ASKPASS_USERNAME"] == "x-access-token"
        assert "GIT_ASKPASS_PASSWORD" not in observed["command"]
        assert not os.path.exists(observed["askpass"])
    finally:
        git_service.cleanup_repo(repo_path)


def test_clone_pins_ipv6_resolution_with_curlopt_syntax(monkeypatch):
    observed = {}
    target = ValidatedTarget(
        url="https://git.example.test/org/repo.git",
        scheme="https",
        hostname="git.example.test",
        port=443,
        address="2606:4700:4700::1111",
    )
    monkeypatch.setattr(git_service, "resolve_git_clone_target", lambda _url: target)
    monkeypatch.setattr(
        git_service.subprocess,
        "run",
        lambda command, **_kwargs: observed.update(command=command),
    )

    repo_path = git_service.clone_repo(target.url)
    try:
        assert (
            "http.curloptResolve=git.example.test:443:[2606:4700:4700::1111]"
            in observed["command"]
        )
    finally:
        git_service.cleanup_repo(repo_path)


@pytest.mark.parametrize(
    "provider,username",
    [
        ("github", "x-access-token"),
        ("gitlab", "oauth2"),
        ("bitbucket", "x-token-auth"),
    ],
)
def test_authenticated_clone_preserves_provider_usernames(monkeypatch, provider, username):
    monkeypatch.setattr(git_service, "resolve_git_clone_target", _validated_target)
    observed = {}

    def fake_run(command, **kwargs):
        observed["env"] = kwargs["env"]
        observed["command"] = command

    monkeypatch.setattr(git_service.subprocess, "run", fake_run)
    repo_path = git_service.clone_repo(
        "https://example.com/private/repo.git",
        auth_token="token",
        auth_provider=provider,
    )
    try:
        assert observed["env"]["GIT_ASKPASS_USERNAME"] == username
    finally:
        git_service.cleanup_repo(repo_path)


@pytest.mark.parametrize(
    "failure,expected_exception",
    [
        (OSError("git executable unavailable"), OSError),
        (subprocess.TimeoutExpired("git", 300), RuntimeError),
        (subprocess.CalledProcessError(128, ["git", "clone"], stderr="fatal: denied"), RuntimeError),
    ],
)
def test_authenticated_clone_failure_cleans_askpass_and_clone_directory(
    monkeypatch,
    tmp_path,
    failure,
    expected_exception,
):
    monkeypatch.setattr(git_service, "_TMP_ROOT", str(tmp_path))
    monkeypatch.setattr(git_service, "resolve_git_clone_target", _validated_target)
    monkeypatch.setattr(git_service, "_CLEANUP_RETRY_DELAY_SECS", 0)
    observed = {}

    def fake_run(command, **kwargs):
        observed["askpass"] = kwargs["env"]["GIT_ASKPASS"]
        observed["clone_directory"] = command[-1]
        raise failure

    monkeypatch.setattr(git_service.subprocess, "run", fake_run)

    with pytest.raises(expected_exception):
        git_service.clone_repo(
            "https://github.com/example/repo.git",
            auth_token="test-token",
            auth_provider="github",
        )

    assert list(tmp_path.iterdir()) == []
    assert not os.path.exists(observed["askpass"])
    assert not os.path.exists(observed["clone_directory"])


def test_windows_askpass_helper_uses_environment_values(monkeypatch, tmp_path):
    monkeypatch.setattr(git_service, "_TMP_ROOT", str(tmp_path))
    monkeypatch.setattr(git_service.os, "name", "nt")

    path = git_service._create_git_askpass()
    try:
        with open(path, encoding="utf-8") as file:
            script = file.read()
        assert path.endswith(".cmd")
        assert "GIT_ASKPASS_USERNAME" in script
        assert "GIT_ASKPASS_PASSWORD" in script
        assert "findstr" not in script
        assert "powershell.exe" not in script
    finally:
        os.unlink(path)


def test_startup_sweep_removes_old_workspaces_and_git_helpers(monkeypatch, tmp_path):
    monkeypatch.setattr(git_service, "_TMP_ROOT", str(tmp_path))
    workspace = tmp_path / "tmp-upload-orphan"
    workspace.mkdir()
    helper = tmp_path / "tmp-git-askpass-orphan.sh"
    helper.write_text("helper", encoding="utf-8")
    unrelated = tmp_path / "keep.txt"
    unrelated.write_text("keep", encoding="utf-8")
    os.utime(workspace, (1, 1))
    os.utime(helper, (1, 1))

    removed_directories = git_service.sweep_orphaned_scans(max_age_hours=1)

    assert removed_directories == 1
    assert not workspace.exists()
    assert not helper.exists()
    assert unrelated.exists()
