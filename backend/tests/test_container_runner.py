import subprocess

import pytest

from scanners import container_runner


def test_container_scan_hides_raw_stderr_and_registry_details(monkeypatch):
    image = "private.example.com/customer/private-image:latest"
    secret = "sensitive-access-token"
    stderr = (
        f"unauthorized: user token {secret} cannot access {image}; "
        "https://private.example.com/v2/customer/private-image"
    )
    monkeypatch.setattr(container_runner.shutil, "which", lambda _: "trivy")
    monkeypatch.setattr(
        container_runner.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 1, "", stderr),
    )

    with pytest.raises(RuntimeError) as exc_info:
        container_runner.run_container_scan(image)

    diagnostic = str(exc_info.value)
    assert "registry authentication failure" in diagnostic
    assert "exit code 1" in diagnostic
    assert secret not in diagnostic
    assert image not in diagnostic
    assert "private.example.com" not in diagnostic
    assert stderr not in diagnostic


def test_container_scan_timeout_does_not_expose_image_reference(monkeypatch):
    image = "private.example.com/customer/private-image:latest"
    monkeypatch.setattr(container_runner.shutil, "which", lambda _: "trivy")

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], container_runner._TIMEOUT_SECS)

    monkeypatch.setattr(container_runner.subprocess, "run", timeout)

    with pytest.raises(RuntimeError) as exc_info:
        container_runner.run_container_scan(image)

    assert "timed out" in str(exc_info.value)
    assert image not in str(exc_info.value)


def test_container_scan_passes_only_runtime_environment_and_explicit_credentials(monkeypatch):
    observed = {}
    monkeypatch.setenv("DATABASE_URL", "postgres-secret")
    monkeypatch.setenv("SECRET_STORE_KEYRING", '{"root":"secret"}')
    monkeypatch.setattr(container_runner.shutil, "which", lambda _: "trivy")

    def fake_run(command, **kwargs):
        observed.update(kwargs["env"])
        return subprocess.CompletedProcess(command, 0, "{}", "")

    monkeypatch.setattr(container_runner.subprocess, "run", fake_run)

    container_runner.run_container_scan(
        "nginx:latest",
        env={"TRIVY_PASSWORD": "short-lived-registry-token"},
    )

    assert observed["TRIVY_PASSWORD"] == "short-lived-registry-token"
    assert "DATABASE_URL" not in observed
    assert "SECRET_STORE_KEYRING" not in observed
