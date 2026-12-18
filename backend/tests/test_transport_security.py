from pathlib import Path

import pytest

from integrations import bitbucket, github, gitlab, store
from security_config import cors_origins, require_production_https_url
from services import db_service
from services.db_transport import postgres_connect_options
from utils.ssrf_guard import SSRFValidationError, validate_git_clone_url

ROOT = Path(__file__).resolve().parents[2]


def test_postgres_tls_is_unchanged_in_development(monkeypatch):
    monkeypatch.setenv("APP_ENV", "development")

    assert postgres_connect_options("postgresql://db.example.test/app") == {}


def test_production_postgres_requires_full_certificate_and_hostname_verification(
    monkeypatch,
):
    monkeypatch.setenv("APP_ENV", "production")

    assert postgres_connect_options("postgresql://db.example.test/app") == {
        "sslmode": "verify-full"
    }
    assert postgres_connect_options(
        "postgresql://db.example.test/app?sslmode=verify-full"
    ) == {"sslmode": "verify-full"}


def test_core_database_pool_passes_verified_tls_options(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setattr(
        db_service, "DATABASE_URL", "postgresql://db.example.test/app"
    )
    monkeypatch.setattr(db_service, "_POOL", None)
    observed = {}

    def create_pool(**kwargs):
        observed.update(kwargs)
        return object()

    monkeypatch.setattr(
        db_service.psycopg2.pool, "ThreadedConnectionPool", create_pool
    )

    db_service._get_pool()

    assert observed["sslmode"] == "verify-full"


def test_integrations_database_connection_passes_verified_tls_options(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv(
        "INTEGRATIONS_DATABASE_URL", "postgresql://db.example.test/integrations"
    )
    observed = {}

    class Connection:
        def commit(self):
            pass

        def rollback(self):
            pass

        def close(self):
            pass

    def connect(dsn, **kwargs):
        observed["dsn"] = dsn
        observed.update(kwargs)
        return Connection()

    monkeypatch.setattr(store.psycopg2, "connect", connect)

    with store.db():
        pass

    assert observed["sslmode"] == "verify-full"


@pytest.mark.parametrize(
    "sslmode",
    ["disable", "allow", "prefer", "require", "verify-ca"],
)
def test_production_postgres_rejects_weaker_ssl_modes(monkeypatch, sslmode):
    monkeypatch.setenv("APP_ENV", "production")
    dsn = f"postgresql://dbuser:dbpassword@db.example.test/app?sslmode={sslmode}"

    with pytest.raises(RuntimeError, match="sslmode=verify-full") as error:
        postgres_connect_options(dsn)

    assert "dbpassword" not in str(error.value)


def test_invalid_production_database_dsn_error_does_not_echo_input(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    dsn = "invalid://dbuser:dbpassword@private.example.test"

    with pytest.raises(RuntimeError, match="configuration is invalid") as error:
        postgres_connect_options(dsn)

    assert "dbpassword" not in str(error.value)
    assert "private.example.test" not in str(error.value)


def test_production_https_url_validation_rejects_plaintext_and_embedded_secrets(
    monkeypatch,
):
    monkeypatch.setenv("APP_ENV", "production")

    with pytest.raises(RuntimeError, match="HTTPS URL"):
        require_production_https_url("http://auth.example.test", "SUPABASE_URL")
    with pytest.raises(RuntimeError, match="embedded credentials"):
        require_production_https_url(
            "https://user:secret@auth.example.test", "SUPABASE_URL"
        )
    with pytest.raises(RuntimeError, match="query"):
        require_production_https_url(
            "https://auth.example.test?token=secret", "SUPABASE_URL"
        )


def test_production_gitlab_rejects_insecure_base_url(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("GITLAB_URL", "http://gitlab.example.test")

    with pytest.raises(RuntimeError, match="GITLAB_URL"):
        gitlab._instance_url()


def test_production_integrations_frontend_rejects_plaintext(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv(
        "INTEGRATIONS_FRONTEND_URL",
        "http://dashboard.example.test",
    )

    with pytest.raises(RuntimeError, match="HTTPS URL"):
        require_production_https_url(
            "http://dashboard.example.test",
            "INTEGRATIONS_FRONTEND_URL",
        )


@pytest.mark.parametrize(
    ("module", "settings"),
    [
        (github, ("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "GITHUB_REDIRECT_URI")),
        (
            bitbucket,
            (
                "BITBUCKET_CLIENT_ID",
                "BITBUCKET_CLIENT_SECRET",
                "BITBUCKET_REDIRECT_URI",
            ),
        ),
        (gitlab, ("GITLAB_CLIENT_ID", "GITLAB_CLIENT_SECRET", "GITLAB_REDIRECT_URI")),
    ],
)
def test_production_oauth_redirects_require_https(monkeypatch, module, settings):
    monkeypatch.setenv("APP_ENV", "production")
    for name in settings[:2]:
        monkeypatch.setenv(name, "configured")
    monkeypatch.setenv(settings[2], "http://dashboard.example.test/callback")

    with pytest.raises(RuntimeError, match="HTTPS URL"):
        module._oauth_settings()


def test_production_cors_rejects_http_origins(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "http://dashboard.example.test")
    monkeypatch.delenv("CORS_EXTRA_ORIGINS", raising=False)

    with pytest.raises(RuntimeError, match="valid HTTPS origins"):
        cors_origins()


@pytest.mark.parametrize(
    "repo_url",
    [
        "https://user:secret@example.test/org/repo.git",
        "https://example.test/org/repo.git?access_token=secret",
    ],
)
def test_git_clone_rejects_credentials_and_query_values(repo_url):
    with pytest.raises(SSRFValidationError):
        validate_git_clone_url(repo_url)


def test_dast_target_rejects_embedded_credentials():
    from utils.ssrf_guard import validate_dast_target

    with pytest.raises(SSRFValidationError, match="embedded credentials"):
        validate_dast_target("https://user:secret@example.test/app")


def test_caddy_template_uses_https_site_and_redacts_request_uri():
    template = (ROOT / "Caddyfile.example").read_text(encoding="utf-8")

    assert "\napi.secureflow.company.com {" in template
    assert "reverse_proxy backend:8000" in template
    assert (
        'Strict-Transport-Security "max-age=63072000; includeSubDomains"'
        in template
    )
    assert "request>uri delete" in template
    assert "roll_keep_for 720h" in template


def test_external_http_clients_keep_certificate_verification_enabled():
    backend = ROOT / "backend"
    insecure_markers = (
        "verify=false",
        "verify = false",
        "rejectUnauthorized: false",
        "rejectUnauthorized=false",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "InsecureSkipVerify",
        "CERT_NONE",
        "check_hostname = false",
    )

    for path in backend.rglob("*"):
        if "tests" in path.parts:
            continue
        if path.suffix not in (".py", ".toml", ".yml", ".yaml", ".txt", ".example"):
            continue
        text = path.read_text(encoding="utf-8", errors="ignore").lower()
        for marker in insecure_markers:
            assert marker not in text, f"Insecure TLS verification marker in {path}"


def test_frontend_production_urls_reject_credentials_query_and_fragment():
    helper = (
        ROOT / "secureflow" / "src" / "lib" / "transport.ts"
    ).read_text(encoding="utf-8")

    assert 'parsed.protocol !== "https:"' in helper
    assert "parsed.username" in helper
    assert "parsed.password" in helper
    assert "parsed.search" in helper
    assert "parsed.hash" in helper
