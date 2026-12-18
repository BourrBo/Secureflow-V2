import pytest
from fastapi.testclient import TestClient
from starlette.middleware.cors import CORSMiddleware

from integrations.app import app as integrations_app
from main import app as main_app
from security_config import cors_origins, trusted_hosts


def _cors_options(app):
    middleware = next(
        entry for entry in app.user_middleware if entry.cls is CORSMiddleware
    )
    return middleware.kwargs


def test_main_and_integrations_share_explicit_cors_configuration():
    main_cors = _cors_options(main_app)
    integrations_cors = _cors_options(integrations_app)

    assert main_cors["allow_origins"] == integrations_cors["allow_origins"]
    assert main_cors["allow_methods"] == integrations_cors["allow_methods"]
    assert main_cors["allow_headers"] == integrations_cors["allow_headers"]
    assert "*" not in main_cors["allow_origins"]
    assert "*" not in main_cors["allow_methods"]
    assert "*" not in main_cors["allow_headers"]


@pytest.mark.parametrize(
    "app",
    [main_app, integrations_app],
    ids=["main", "integrations"],
)
def test_cors_preflight_allows_configured_development_origin(app):
    response = TestClient(app).options(
        "/health",
        headers={
            "Origin": "http://localhost:3000",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization,content-type",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:3000"


def test_production_cors_requires_explicit_non_wildcard_origins(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.delenv("CORS_EXTRA_ORIGINS", raising=False)

    with pytest.raises(RuntimeError, match="CORS_ALLOWED_ORIGINS"):
        cors_origins()

    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://dashboard.example.test")
    assert cors_origins() == ["https://dashboard.example.test"]

    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "*")
    with pytest.raises(RuntimeError, match="must not contain"):
        cors_origins()


def test_production_trusted_hosts_require_explicit_non_wildcard_hosts(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("TRUSTED_HOSTS", raising=False)

    with pytest.raises(RuntimeError, match="TRUSTED_HOSTS"):
        trusted_hosts()

    monkeypatch.setenv("TRUSTED_HOSTS", "api.example.test")
    assert trusted_hosts() == ["api.example.test"]

    monkeypatch.setenv("TRUSTED_HOSTS", "*")
    with pytest.raises(RuntimeError, match="must not contain"):
        trusted_hosts()


def test_main_app_rejects_untrusted_host():
    response = TestClient(main_app).get(
        "/health",
        headers={"Host": "untrusted.example.test"},
    )

    assert response.status_code == 400
    assert response.headers["x-content-type-options"] == "nosniff"


def test_main_app_security_headers_and_https_only_hsts():
    expected_headers = {
        "x-content-type-options": "nosniff",
        "x-frame-options": "SAMEORIGIN",
        "content-security-policy": "frame-ancestors 'self'",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), microphone=(), geolocation=()",
        "x-permitted-cross-domain-policies": "none",
    }

    http_response = TestClient(main_app).get("/health")
    for header, value in expected_headers.items():
        assert http_response.headers[header] == value
    assert "strict-transport-security" not in http_response.headers

    https_response = TestClient(main_app, base_url="https://testserver").get(
        "/health"
    )
    assert https_response.headers["strict-transport-security"] == "max-age=31536000"
