import socket

import pytest

from routes import dast as dast_routes
from services.auth_service import Principal
from services.pinned_target_proxy import PinnedTargetProxy
from utils.ssrf_guard import (
    DASTAuthorizationError,
    DASTAuthorizationNotConfigured,
    SSRFValidationError,
    ValidatedTarget,
    resolve_dast_target,
    resolve_git_clone_target,
)


def _dns_result(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sockaddr = (address, 443, 0, 0) if family == socket.AF_INET6 else (address, 443)
    return [(family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr)]


def test_dast_requires_an_exact_admin_authorized_origin(monkeypatch):
    lookups = []
    monkeypatch.setattr(
        "utils.ssrf_guard.socket.getaddrinfo",
        lambda host, port, **kwargs: lookups.append((host, port))
        or _dns_result("93.184.216.34"),
    )

    with pytest.raises(DASTAuthorizationNotConfigured):
        resolve_dast_target("https://app.example.test")
    with pytest.raises(DASTAuthorizationError):
        resolve_dast_target(
            "https://other.example.test",
            authorized_origins="https://app.example.test",
        )

    assert lookups == []


def test_dast_returns_the_public_ip_to_pin_after_origin_authorization(monkeypatch):
    monkeypatch.setattr(
        "utils.ssrf_guard.socket.getaddrinfo",
        lambda host, port, **kwargs: _dns_result("93.184.216.34"),
    )

    target = resolve_dast_target(
        "https://APP.example.test:443/login",
        authorized_origins="https://app.example.test",
    )

    assert target.hostname == "app.example.test"
    assert target.port == 443
    assert target.address == "93.184.216.34"
    assert target.url == "https://app.example.test:443/login"


@pytest.mark.parametrize(
    "address",
    [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "192.0.2.1",
        "224.0.0.1",
        "0.0.0.0",
        "::1",
        "fe80::1",
        "fc00::1",
        "2001:db8::1",
    ],
)
def test_dast_rejects_non_global_literal_addresses(address):
    bracketed = f"[{address}]" if ":" in address else address
    url = f"https://{bracketed}"

    with pytest.raises(SSRFValidationError):
        resolve_dast_target(url, authorized_origins=url)


def test_dast_rejects_a_hostname_with_any_non_public_dns_answer(monkeypatch):
    monkeypatch.setattr(
        "utils.ssrf_guard.socket.getaddrinfo",
        lambda *_args, **_kwargs: (
            _dns_result("93.184.216.34") + _dns_result("127.0.0.1")
        ),
    )

    with pytest.raises(SSRFValidationError, match="non-public"):
        resolve_dast_target(
            "https://app.example.test",
            authorized_origins="https://app.example.test",
        )


@pytest.mark.parametrize(
    "address",
    [
        "10.1.2.3",
        "127.0.0.1",
        "169.254.169.254",
        "192.0.2.1",
        "224.0.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
    ],
)
def test_git_clone_rejects_non_global_literal_addresses(address):
    bracketed = f"[{address}]" if ":" in address else address

    with pytest.raises(SSRFValidationError):
        resolve_git_clone_target(f"https://{bracketed}/org/repo.git")


def test_git_clone_resolves_to_public_address_for_connection_pinning(monkeypatch):
    monkeypatch.setattr(
        "utils.ssrf_guard.socket.getaddrinfo",
        lambda *_args, **_kwargs: _dns_result("93.184.216.34"),
    )

    target = resolve_git_clone_target("https://git.example.test/org/repo.git")

    assert target.hostname == "git.example.test"
    assert target.address == "93.184.216.34"


def test_pinned_proxy_connects_to_resolved_ip_and_only_authorized_origin(monkeypatch):
    target = ValidatedTarget(
        url="https://app.example.test/",
        scheme="https",
        hostname="app.example.test",
        port=443,
        address="93.184.216.34",
    )
    proxy = PinnedTargetProxy(target)
    observed = {}
    marker = object()

    def connect(address, timeout):
        observed["address"] = address
        observed["timeout"] = timeout
        return marker

    monkeypatch.setattr("services.pinned_target_proxy.socket.create_connection", connect)

    assert proxy._connect_pinned(443) is marker
    assert observed["address"] == ("93.184.216.34", 443)
    assert observed["timeout"] == 30
    assert proxy._parse_authority("app.example.test:443", 443) == (
        "app.example.test",
        443,
    )
    with pytest.raises(SSRFValidationError):
        proxy._parse_authority("other.example.test:443", 443)
    with pytest.raises(SSRFValidationError):
        proxy._connect_pinned(8443)


def test_pinned_proxy_http_connection_uses_resolved_ip(monkeypatch):
    target = ValidatedTarget(
        url="http://app.example.test/",
        scheme="http",
        hostname="app.example.test",
        port=80,
        address="93.184.216.34",
    )
    proxy = PinnedTargetProxy(target)
    observed = {}
    marker = object()

    def connection(host, port, timeout):
        observed.update(host=host, port=port, timeout=timeout)
        return marker

    monkeypatch.setattr(
        "services.pinned_target_proxy.http.client.HTTPConnection", connection
    )

    assert proxy._http_connection(80) is marker
    assert observed == {"host": "93.184.216.34", "port": 80, "timeout": 30}
    with pytest.raises(SSRFValidationError):
        proxy._http_connection(8080)


def test_dast_rejects_unauthorized_target_before_creating_scan(monkeypatch):
    monkeypatch.setenv("DAST_AUTHORIZED_ORIGINS", "https://approved.example.test")
    monkeypatch.setattr(
        dast_routes,
        "create_scan",
        lambda *_args, **_kwargs: pytest.fail("unauthorized targets must not create scans"),
    )

    with pytest.raises(dast_routes.HTTPException) as exc_info:
        dast_routes.scan_dast(
            dast_routes.DastScanRequest(target_url="https://other.example.test"),
            principal=Principal("user-1", "session"),
        )

    assert exc_info.value.status_code == 403
