from services.process_environment import scanner_process_environment


def test_scanner_environment_excludes_application_secrets(monkeypatch):
    monkeypatch.setenv("PATH", "scanner-path")
    monkeypatch.setenv("HOME", "scan-home")
    monkeypatch.setenv("DATABASE_URL", "postgres-secret")
    monkeypatch.setenv("SUPABASE_SERVICE_ROLE_KEY", "supabase-secret")
    monkeypatch.setenv("SECRET_STORE_KEYRING", '{"root":"secret"}')
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "application-aws-secret")

    environment = scanner_process_environment()

    assert environment["PATH"] == "scanner-path"
    assert environment["HOME"] == "scan-home"
    assert "DATABASE_URL" not in environment
    assert "SUPABASE_SERVICE_ROLE_KEY" not in environment
    assert "SECRET_STORE_KEYRING" not in environment
    assert "AWS_SECRET_ACCESS_KEY" not in environment


def test_scanner_environment_allows_only_explicit_short_lived_credentials(monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "application-aws-secret")

    environment = scanner_process_environment(
        {"TRIVY_PASSWORD": "registry-token", "AWS_ACCESS_KEY_ID": "registry-key"}
    )

    assert environment["TRIVY_PASSWORD"] == "registry-token"
    assert environment["AWS_ACCESS_KEY_ID"] == "registry-key"
    assert "AWS_SECRET_ACCESS_KEY" not in environment


def test_scanner_environment_omits_authenticated_proxy_credentials(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy-user:proxy-password@proxy.example:8080")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:8080")

    environment = scanner_process_environment()

    assert "HTTP_PROXY" not in environment
    assert environment["HTTPS_PROXY"] == "http://proxy.example:8080"
