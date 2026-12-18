import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi import HTTPException

import integrations.app as enterprise_app
from integrations import store
from integrations import store as integrations_store
from integrations.permissions import require_role_permission
from services import auth_service


@pytest.mark.parametrize(
    ("role", "permission"),
    [
        ("viewer", "integrations:manage"),
        ("security", "members:manage"),
        ("viewer", "scans:run"),
        ("security", "settings:manage"),
    ],
)
def test_unauthorized_organization_roles_are_denied(role, permission):
    with pytest.raises(HTTPException) as exc:
        require_role_permission(role, permission)
    assert exc.value.status_code == 403


@pytest.mark.parametrize("role", ["owner", "admin"])
def test_privileged_organization_roles_are_allowed(role):
    require_role_permission(role, "integrations:manage")
    require_role_permission(role, "members:manage")


def test_expired_organization_api_key_is_rejected(monkeypatch):
    monkeypatch.setattr(
        integrations_store,
        "find_api_key_by_hash",
        lambda _hash: {
            "id": 1,
            "created_by": "user-1",
            "organization_id": 42,
            "scopes": ["scans:run"],
            "revoked_at": None,
            "expires_at": datetime.now(timezone.utc) - timedelta(seconds=1),
        },
    )
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)

    with pytest.raises(HTTPException) as exc:
        auth_service._resolve_principal(None, "sfk_expired")
    assert exc.value.status_code == 401
    assert "expired" in exc.value.detail.lower()


def test_revoked_organization_api_key_is_rejected(monkeypatch):
    monkeypatch.setattr(
        integrations_store,
        "find_api_key_by_hash",
        lambda _hash: {
            "id": 1,
            "created_by": "user-1",
            "organization_id": 42,
            "scopes": ["scans:run"],
            "revoked_at": datetime.now(timezone.utc),
            "expires_at": None,
        },
    )
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)

    with pytest.raises(HTTPException) as exc:
        auth_service._resolve_principal(None, "sfk_revoked")
    assert exc.value.status_code == 401
    assert "revoked" in exc.value.detail.lower()


@pytest.mark.parametrize(
    "expires_at",
    [
        datetime.now(timezone.utc) - timedelta(minutes=1),
        datetime.now(timezone.utc),
    ],
)
def test_api_key_creation_rejects_past_or_current_expiration(monkeypatch, expires_at):
    monkeypatch.setattr(enterprise_app, "_assert", lambda *_args: None)
    monkeypatch.setattr(enterprise_app, "generate_api_key", lambda: ("sfk_secret", "sfk_secret", "hash"))

    with pytest.raises(HTTPException) as exc:
        enterprise_app.create_key(
            42,
            enterprise_app.ApiKeyCreate(
                name="expired-key",
                scopes=["scans:run"],
                expires_at=expires_at,
            ),
            "user-1",
        )
    assert exc.value.status_code == 400


def test_cross_tenant_integration_lookup_is_bound_to_organization(monkeypatch):
    statements = []

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, statement, params):
            statements.append((statement, params))

        def fetchone(self):
            return None

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

    @contextmanager
    def fake_db():
        yield FakeConnection()

    monkeypatch.setattr(store, "db", fake_db)

    assert store.get_active_integration(42, 7, "github") is None
    statement, params = statements[0]
    assert "organization_id=%s" in statement
    assert params == (7, 42, ["github"])


def test_owner_role_is_derived_from_authoritative_organization_record(monkeypatch):
    statements = []

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, statement, params):
            statements.append((statement, params))

        def fetchone(self):
            return {"role": "owner"}

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

    @contextmanager
    def fake_db():
        yield FakeConnection()

    monkeypatch.setattr(store, "db", fake_db)

    assert store.role_for(42, "owner-user") == "owner"
    statement, params = statements[0]
    assert "o.owner_user_id = %s" in statement
    assert params == ("owner-user", "owner-user", 42, "owner-user")


def test_organization_list_includes_owner_even_if_membership_role_was_changed(
    monkeypatch,
):
    statements = []

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, statement, params):
            statements.append((statement, params))

        def fetchall(self):
            return [{"id": 42, "name": "Security", "role": "owner"}]

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

    @contextmanager
    def fake_db():
        yield FakeConnection()

    monkeypatch.setattr(store, "db", fake_db)

    assert store.list_organizations_for_user("owner-user") == [
        {"id": 42, "name": "Security", "role": "owner"}
    ]
    statement, params = statements[0]
    assert "o.owner_user_id = %s" in statement
    assert "LEFT JOIN sf_organization_members" in statement
    assert params == ("owner-user", "owner-user", "owner-user")


def test_member_upsert_sql_cannot_change_the_organization_owner(monkeypatch):
    statements = []

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def execute(self, statement, params):
            statements.append((statement, params))

        def fetchone(self):
            return None

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

    @contextmanager
    def fake_db():
        yield FakeConnection()

    monkeypatch.setattr(store, "db", fake_db)

    assert store.add_member(42, "owner-user", "admin") is None
    statement, params = statements[0]
    assert "owner_user_id = %s" in statement
    assert "owner_user_id = EXCLUDED.user_id" in statement
    assert params == (42, "owner-user", "admin", 42, "owner-user")


def test_owner_membership_change_returns_conflict(monkeypatch):
    monkeypatch.setattr(enterprise_app, "_assert", lambda *_args: None)
    monkeypatch.setattr(enterprise_app.store, "add_member", lambda *_args: None)
    monkeypatch.setattr(
        enterprise_app.store,
        "record_audit_event",
        lambda **_kwargs: pytest.fail("rejected owner changes must not be audited as success"),
    )

    with pytest.raises(HTTPException) as exc_info:
        enterprise_app.upsert_member(
            42,
            enterprise_app.MemberUpsert(user_id="owner-user", role="admin"),
            "admin-user",
        )

    assert exc_info.value.status_code == 409


@pytest.mark.parametrize("provider", ["github", "gitlab"])
def test_oauth_credentials_are_encrypted_and_not_returned(monkeypatch, provider):
    from cryptography.fernet import Fernet

    key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv("SECRET_STORE_KEYRING", json.dumps({"test-key": key}))
    monkeypatch.setenv("SECRET_STORE_ACTIVE_KEY_ID", "test-key")
    monkeypatch.delenv("INTEGRATIONS_ENCRYPTION_KEY", raising=False)
    monkeypatch.setattr(enterprise_app, "_oauth_result", lambda _provider, integration, error=None: integration)
    monkeypatch.setattr(enterprise_app.store, "consume_oauth_state", lambda _hash: {
        "organization_id": 42,
        "user_id": "user-1",
    })
    monkeypatch.setattr(enterprise_app.store, "record_audit_event", lambda **_kwargs: None)
    stored = {}

    def put_integration(_org, _provider, name, encrypted_credentials, metadata, created_by):
        stored["encrypted"] = encrypted_credentials
        return {"id": 9, "provider": _provider, "name": name, "metadata": metadata}

    monkeypatch.setattr(enterprise_app.store, "put_integration", put_integration)

    if provider == "github":
        monkeypatch.setattr(enterprise_app.github, "exchange_code", lambda _code: {"access_token": "github-secret"})
        monkeypatch.setattr(enterprise_app.github, "authenticated_user", lambda _token: {"login": "github-user"})
        response = enterprise_app.github_callback("code", "state")
    else:
        monkeypatch.setattr(enterprise_app.gitlab, "exchange_code", lambda _code: {"access_token": "gitlab-secret"})
        monkeypatch.setattr(enterprise_app.gitlab, "authenticated_user", lambda _token: {"username": "gitlab-user"})
        response = enterprise_app.gitlab_callback("code", "state")

    assert "github-secret" not in stored["encrypted"]
    assert "gitlab-secret" not in stored["encrypted"]
    assert "github-secret" not in json.dumps(response)
    assert "gitlab-secret" not in json.dumps(response)


def test_sensitive_operations_record_audit_events(monkeypatch):
    events = []
    monkeypatch.setattr(enterprise_app.store, "create_organization", lambda name, user: {"id": 42, "name": name})
    monkeypatch.setattr(
        enterprise_app.store,
        "record_audit_event",
        lambda **event: events.append(event),
    )

    enterprise_app.create_organization(
        enterprise_app.OrganizationCreate(name="Security Team"),
        "user-1",
    )

    assert events == [{
        "organization_id": 42,
        "actor_user_id": "user-1",
        "action": "organization.created",
        "target_type": "organization",
        "target_id": 42,
    }]


def test_audit_event_metadata_never_persists_secret_keys(monkeypatch):
    statements = []

    class FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, statement, params):
            statements.append((statement, params))

    class FakeConnection:
        def cursor(self):
            return FakeCursor()

    @contextmanager
    def fake_db():
        yield FakeConnection()

    monkeypatch.setattr(store, "db", fake_db)
    store.record_audit_event(
        organization_id=42,
        actor_user_id="user-1",
        action="integration.connected",
        target_type="integration",
        target_id=9,
        metadata={"provider": "github", "token": "secret-token", "password": "secret-password"},
    )

    metadata = json.loads(statements[0][1][-1])
    assert "token" not in metadata
    assert "password" not in metadata
    assert metadata["provider"] == "github"


def test_revoked_integration_cannot_be_used(monkeypatch):
    monkeypatch.setattr(store, "get_active_integration", lambda *_args: None)
    with pytest.raises(HTTPException) as exc:
        enterprise_app._github_token(42, 7)
    assert exc.value.status_code == 404


def test_bitbucket_workflow_contract_is_present():
    text = Path(enterprise_app.__file__).read_text(encoding="utf-8")
    assert "def bitbucket_authorize" in text
    assert "def bitbucket_callback" in text
    assert "def bitbucket_repositories" in text
    assert "def select_bitbucket_repository" in text
    assert "def scan_bitbucket_repository" in text
