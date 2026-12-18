from __future__ import annotations

import asyncio
from contextlib import contextmanager

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from integrations import store as integrations_store
from main import app as main_app
from middleware import rate_limit as rate_limit_middleware
from middleware.rate_limit import RateLimitMiddleware
from services import auth_service, db_service, rate_limit_service


@pytest.fixture
def rate_limit_buckets(monkeypatch):
    buckets: dict[str, int] = {}

    @contextmanager
    def fake_db():
        yield object()

    def consume_bucket(_conn, limit):
        key = rate_limit_service._bucket_key(limit)
        buckets[key] = buckets.get(key, 0) + 1
        return buckets[key], 17

    monkeypatch.setattr(rate_limit_service, "get_db", fake_db)
    monkeypatch.setattr(rate_limit_service, "_consume_bucket", consume_bucket)
    return buckets


def _request(app, path, body=b"", *, peer="198.51.100.10", headers=()):
    chunks = [body[:3], body[3:]] if len(body) > 3 else [body]
    incoming = iter(
        [
            {
                "type": "http.request",
                "body": chunk,
                "more_body": index < len(chunks) - 1,
            }
            for index, chunk in enumerate(chunks)
        ]
    )
    sent = []

    async def receive():
        try:
            return next(incoming)
        except StopIteration:
            return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": list(headers),
        "client": (peer, 12345),
        "server": ("testserver", 80),
    }
    asyncio.run(app(scope, receive, send))
    start = next(message for message in sent if message["type"] == "http.response.start")
    response_body = b"".join(
        message.get("body", b"")
        for message in sent
        if message["type"] == "http.response.body"
    )
    response_headers = {
        key.lower(): value for key, value in start.get("headers", [])
    }
    return start["status"], response_headers, response_body


def _test_app(*, request_limit=4, upload_limit=8, trusted_proxies=""):
    app = FastAPI()

    @app.post("/echo")
    async def echo(request: Request):
        return {"size": len(await request.body())}

    @app.post("/api/sast/scan-local")
    async def upload(request: Request):
        return {"size": len(await request.body())}

    app.add_middleware(
        RateLimitMiddleware,
        request_body_limit_bytes=request_limit,
        upload_body_limit_bytes=upload_limit,
        trusted_proxy_cidrs=trusted_proxies,
    )
    return app


def test_ip_limit_returns_429_and_retry_after(monkeypatch, rate_limit_buckets):
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_IP_PER_WINDOW", 1)
    app = _test_app()

    first_status, _, _ = _request(app, "/echo", peer="198.51.100.10")
    second_status, headers, body = _request(app, "/echo", peer="198.51.100.10")

    assert first_status == 200
    assert second_status == 429
    assert headers[b"retry-after"] == b"17"
    assert b"Rate limit exceeded" in body


def test_rate_limit_storage_failure_fails_closed(monkeypatch):
    def unavailable_db():
        raise RuntimeError("database is not configured")

    monkeypatch.setattr(rate_limit_service, "get_db", unavailable_db)

    with pytest.raises(HTTPException) as exc_info:
        rate_limit_service.enforce_rate_limits(
            [rate_limit_service.ip_rate_limit("198.51.100.10")]
        )

    assert exc_info.value.status_code == 503
    assert exc_info.value.headers["Retry-After"] == "1"


@pytest.mark.parametrize(
    ("path", "body", "expected_status"),
    [
        ("/echo", b"1234", 200),
        ("/echo", b"12345", 413),
        ("/api/sast/scan-local", b"12345678", 200),
        ("/api/sast/scan-local", b"123456789", 413),
    ],
)
def test_request_and_upload_size_boundaries(
    path, body, expected_status, rate_limit_buckets
):
    status, _, _ = _request(_test_app(), path, body)

    assert status == expected_status


def test_chunked_request_body_limit_cannot_be_bypassed(rate_limit_buckets):
    app = _test_app()
    status, _, _ = _request(app, "/echo", b"12345")

    assert status == 413


def test_oversized_content_length_is_rejected_before_body_read(rate_limit_buckets):
    status, _, _ = _request(
        _test_app(),
        "/echo",
        headers=[(b"content-length", b"5")],
    )

    assert status == 413


def test_forwarded_header_is_ignored_from_untrusted_peer(
    monkeypatch, rate_limit_buckets
):
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_IP_PER_WINDOW", 1)
    app = _test_app()

    first_status, _, _ = _request(
        app,
        "/echo",
        peer="198.51.100.10",
        headers=[(b"x-forwarded-for", b"203.0.113.1")],
    )
    second_status, _, _ = _request(
        app,
        "/echo",
        peer="198.51.100.10",
        headers=[(b"x-forwarded-for", b"203.0.113.2")],
    )

    assert first_status == 200
    assert second_status == 429


def test_trusted_proxy_chain_uses_nearest_untrusted_client(
    monkeypatch, rate_limit_buckets
):
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_IP_PER_WINDOW", 1)
    app = _test_app(trusted_proxies="192.0.2.0/24")

    first_status, _, _ = _request(
        app,
        "/echo",
        peer="192.0.2.10",
        headers=[(b"x-forwarded-for", b"203.0.113.1, 203.0.113.9")],
    )
    second_status, _, _ = _request(
        app,
        "/echo",
        peer="192.0.2.10",
        headers=[(b"x-forwarded-for", b"203.0.113.2, 203.0.113.9")],
    )

    assert first_status == 200
    assert second_status == 429


def test_user_and_api_key_limits_are_independent(rate_limit_buckets, monkeypatch):
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_USER_PER_WINDOW", 1)
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_API_KEY_PER_WINDOW", 10)
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_ORGANIZATION_PER_WINDOW", 10)
    monkeypatch.setattr(
        auth_service, "enforce_rate_limits", rate_limit_service.enforce_rate_limits
    )

    auth_service._enforce_principal_rate_limits(
        auth_service.Principal("user-a", "legacy_api_key", api_key_hash="key-a")
    )
    auth_service._enforce_principal_rate_limits(
        auth_service.Principal("user-b", "legacy_api_key", api_key_hash="key-b")
    )

    with pytest.raises(HTTPException) as exc_info:
        auth_service._enforce_principal_rate_limits(
            auth_service.Principal("user-a", "legacy_api_key", api_key_hash="key-c")
        )
    assert exc_info.value.status_code == 429


def test_api_key_and_organization_quotas_are_scoped_independently(
    rate_limit_buckets, monkeypatch
):
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_USER_PER_WINDOW", 10)
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_API_KEY_PER_WINDOW", 1)
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_ORGANIZATION_PER_WINDOW", 10)
    monkeypatch.setattr(
        auth_service, "enforce_rate_limits", rate_limit_service.enforce_rate_limits
    )

    auth_service._enforce_principal_rate_limits(
        auth_service.Principal(
            "user-a", "org_api_key", organization_id=10, api_key_hash="key-a"
        )
    )
    auth_service._enforce_principal_rate_limits(
        auth_service.Principal(
            "user-a", "org_api_key", organization_id=10, api_key_hash="key-b"
        )
    )
    with pytest.raises(HTTPException) as exc_info:
        auth_service._enforce_principal_rate_limits(
            auth_service.Principal(
                "user-a", "org_api_key", organization_id=10, api_key_hash="key-a"
            )
        )
    assert exc_info.value.status_code == 429


def test_organization_quota_is_shared_only_by_its_members(
    rate_limit_buckets, monkeypatch
):
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_USER_PER_WINDOW", 10)
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_API_KEY_PER_WINDOW", 10)
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_ORGANIZATION_PER_WINDOW", 1)
    monkeypatch.setattr(
        auth_service, "enforce_rate_limits", rate_limit_service.enforce_rate_limits
    )

    auth_service._enforce_principal_rate_limits(
        auth_service.Principal(
            "user-a", "org_api_key", organization_id=10, api_key_hash="key-a"
        )
    )
    auth_service._enforce_principal_rate_limits(
        auth_service.Principal(
            "user-b", "org_api_key", organization_id=11, api_key_hash="key-b"
        )
    )

    with pytest.raises(HTTPException) as exc_info:
        auth_service._enforce_principal_rate_limits(
            auth_service.Principal(
                "user-c", "org_api_key", organization_id=10, api_key_hash="key-c"
            )
        )
    assert exc_info.value.status_code == 429


def test_org_api_key_resolution_applies_user_key_and_org_buckets(
    rate_limit_buckets, monkeypatch
):
    monkeypatch.setattr(
        integrations_store,
        "find_api_key_by_hash",
        lambda _key_hash: {
            "id": 7,
            "created_by": "owner-user",
            "organization_id": 42,
            "scopes": ["scans:run"],
        },
    )
    monkeypatch.setattr(integrations_store, "touch_api_key", lambda _key_id: None)
    monkeypatch.setattr(
        auth_service, "enforce_rate_limits", rate_limit_service.enforce_rate_limits
    )

    principal = auth_service._resolve_principal(None, "sfk_test-key")

    assert principal.user_id == "owner-user"
    assert principal.organization_id == 42
    assert principal.api_key_hash == auth_service.hash_api_key("sfk_test-key")
    assert len(rate_limit_buckets) == 3


def test_main_rate_limit_is_inside_cors_and_trusted_host_layers():
    middleware_classes = [entry.cls for entry in main_app.user_middleware]

    assert middleware_classes.index(RateLimitMiddleware) > middleware_classes.index(
        CORSMiddleware
    )
    assert middleware_classes.index(RateLimitMiddleware) > middleware_classes.index(
        TrustedHostMiddleware
    )


def test_main_ip_limit_covers_mounted_integrations_and_preserves_cors(
    monkeypatch, rate_limit_buckets
):
    monkeypatch.setattr(rate_limit_service, "RATE_LIMIT_IP_PER_WINDOW", 1)
    monkeypatch.setattr(
        rate_limit_middleware,
        "enforce_rate_limits",
        rate_limit_service.enforce_rate_limits,
    )
    client = TestClient(main_app)

    unauthorized = client.get("/integrations/organizations")
    limited = client.get("/", headers={"Origin": "http://localhost:3000"})

    assert unauthorized.status_code == 401
    assert limited.status_code == 429
    assert limited.headers["retry-after"] == "17"
    assert limited.headers["access-control-allow-origin"] == "http://localhost:3000"


def test_database_initialization_creates_rls_protected_counter_table(
    monkeypatch,
):
    statements = []

    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, statement, _params=None):
            statements.append(" ".join(statement.split()))

        def fetchall(self):
            return []

    class Connection:
        def cursor(self):
            return Cursor()

    @contextmanager
    def fake_db():
        yield Connection()

    monkeypatch.setattr(db_service, "DATABASE_URL", "postgresql://test")
    monkeypatch.setattr(db_service, "get_db", fake_db)

    db_service.init_db()

    assert any("CREATE TABLE IF NOT EXISTS sf_rate_limit_buckets" in sql for sql in statements)
    assert any("bucket_key TEXT PRIMARY KEY" in sql for sql in statements)
    assert any("ENABLE ROW LEVEL SECURITY" in sql for sql in statements)
    assert any("DELETE FROM sf_rate_limit_buckets" in sql for sql in statements)
