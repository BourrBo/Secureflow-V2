import pytest
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from integrations import security as integrations_security
from integrations import store as integrations_store
from routes import api_keys as api_keys_routes
from routes import findings as findings_routes
from routes import gate as gate_routes
from routes import projects as projects_routes
from services import auth_service, db_service
from services.auth_service import get_current_user_id


def _client(*routers):
    app = FastAPI()
    for router in routers:
        app.include_router(router)
    return TestClient(app)


def _org_key(monkeypatch, scopes):
    monkeypatch.setattr(
        integrations_store,
        "find_api_key_by_hash",
        lambda _key_hash: {
            "id": 7,
            "created_by": "owner-user",
            "organization_id": 42,
            "scopes": scopes,
        },
    )
    monkeypatch.setattr(integrations_store, "touch_api_key", lambda _key_id: None)
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)


def _legacy_key(monkeypatch, project_id):
    monkeypatch.setattr(integrations_store, "find_api_key_by_hash", lambda _key_hash: None)
    monkeypatch.setattr(
        db_service,
        "get_api_key_for_hash",
        lambda _key_hash: {"user_id": "owner-user", "project_id": project_id},
    )
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)


def test_organization_key_cannot_bypass_scope_via_user_id_dependency(monkeypatch):
    _org_key(monkeypatch, ["projects:read"])
    app = FastAPI()

    @app.get("/user-id-only")
    def user_id_only(user_id: str = Depends(get_current_user_id)):
        return {"user_id": user_id}

    response = TestClient(app).get(
        "/user-id-only",
        headers={"X-API-Key": "sfk_scope-bypass-regression"},
    )

    assert response.status_code == 403


def test_organization_key_requires_findings_scope(monkeypatch):
    _org_key(monkeypatch, ["projects:read"])
    response = _client(findings_routes.router).get(
        "/api/findings",
        headers={"X-API-Key": "sfk_scope-regression"},
    )

    assert response.status_code == 403


def test_organization_key_with_findings_scope_cannot_read_unmapped_core_findings(monkeypatch):
    _org_key(monkeypatch, ["findings:read"])
    monkeypatch.setattr(
        findings_routes,
        "list_findings",
        lambda *_args, **_kwargs: pytest.fail("unmapped organization data must not be queried"),
    )

    response = _client(findings_routes.router).get(
        "/api/findings",
        headers={"X-API-Key": "sfk_findings-read"},
    )

    assert response.status_code == 403
    assert "ownership can be verified" in response.json()["detail"]


def test_organization_key_cannot_read_projects_across_tenants_without_mapping(monkeypatch):
    _org_key(monkeypatch, ["projects:read"])
    monkeypatch.setattr(
        projects_routes,
        "list_projects",
        lambda *_args: pytest.fail("unmapped organization projects must not be queried"),
    )
    monkeypatch.setattr(
        projects_routes,
        "get_project",
        lambda *_args: pytest.fail("unmapped organization projects must not be queried"),
    )
    client = _client(projects_routes.router)
    headers = {"X-API-Key": "sfk_org-cross-tenant"}

    list_response = client.get("/api/projects", headers=headers)
    project_response = client.get("/api/projects/91", headers=headers)

    assert list_response.status_code == 403
    assert project_response.status_code == 403
    assert "ownership can be verified" in project_response.json()["detail"]


def test_findings_read_scope_does_not_authorize_mutations(monkeypatch):
    _org_key(monkeypatch, ["findings:read"])

    response = _client(findings_routes.router).patch(
        "/api/findings/10",
        json={"status": "Fixed"},
        headers={"X-API-Key": "sfk_findings-read"},
    )

    assert response.status_code == 403


def test_project_restricted_key_cannot_access_another_project(monkeypatch):
    _legacy_key(monkeypatch, project_id=10)
    monkeypatch.setattr(
        projects_routes,
        "get_project",
        lambda user_id, project_id: (
            {"id": project_id, "user_id": user_id, "name": f"project-{project_id}"}
            if project_id == 10
            else None
        ),
    )
    client = _client(projects_routes.router)
    headers = {"X-API-Key": "sfk_project-restricted"}

    allowed = client.get("/api/projects/10", headers=headers)
    denied = client.get("/api/projects/11", headers=headers)

    assert allowed.status_code == 200
    assert denied.status_code == 403


def test_project_restricted_key_cannot_gate_a_scan_from_another_project(monkeypatch):
    _legacy_key(monkeypatch, project_id=10)
    monkeypatch.setattr(
        gate_routes,
        "get_scan",
        lambda _user_id, _scan_id: {"id": 22, "project_id": 11},
    )

    response = _client(gate_routes.router).post(
        "/api/gate/evaluate",
        json={"project_id": 10, "scan_id": 22},
        headers={"X-API-Key": "sfk_project-restricted"},
    )

    assert response.status_code == 403


def test_project_restricted_key_is_bound_to_matching_scan_project(monkeypatch):
    _legacy_key(monkeypatch, project_id=10)
    monkeypatch.setattr(
        db_service,
        "get_project",
        lambda _user_id, project_id: {
            "id": 10,
            "name": "allowed-repo",
            "source_type": "git",
            "repo_url": "https://example.com/allowed-repo.git",
        },
    )

    principal = auth_service.Principal(
        "owner-user",
        "legacy_api_key",
        project_id=10,
    )
    project_id = auth_service.get_or_create_project_for_principal(
        principal,
        name="allowed-repo",
        source_type="git",
        repo_url="https://example.com/allowed-repo.git",
    )
    assert project_id == 10

    with pytest.raises(HTTPException) as exc_info:
        auth_service.get_or_create_project_for_principal(
            principal,
            name="other-repo",
            source_type="git",
            repo_url="https://example.com/other-repo.git",
        )
    assert exc_info.value.status_code == 403


@pytest.mark.parametrize(
    ("method", "path", "payload"),
    [
        ("POST", "/api/keys", {"name": "nested"}),
        ("GET", "/api/keys", None),
        ("DELETE", "/api/keys/12", None),
    ],
)
def test_api_key_cannot_create_or_manage_legacy_api_keys(
    monkeypatch,
    method,
    path,
    payload,
):
    _legacy_key(monkeypatch, project_id=None)

    def forbidden_operation(*_args, **_kwargs):
        raise AssertionError("API-key management operation must not run")

    monkeypatch.setattr(api_keys_routes, "create_api_key", forbidden_operation)
    monkeypatch.setattr(api_keys_routes, "list_api_keys", forbidden_operation)
    monkeypatch.setattr(api_keys_routes, "revoke_api_key", forbidden_operation)
    response = _client(api_keys_routes.router).request(
        method,
        path,
        json=payload,
        headers={"X-API-Key": "sfk_existing-key"},
    )

    assert response.status_code == 403


def test_user_session_can_create_legacy_api_key(monkeypatch):
    monkeypatch.setattr(
        auth_service,
        "_fetch_supabase_user",
        lambda _token: {"id": "session-user", "email": "user@example.com"},
    )
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)
    monkeypatch.setattr(
        api_keys_routes,
        "generate_api_key",
        lambda: ("sfk_once", "sfk_once", "hash"),
    )
    monkeypatch.setattr(
        api_keys_routes,
        "create_api_key",
        lambda user_id, **kwargs: {"id": 12, "user_id": user_id, **kwargs},
    )

    response = _client(api_keys_routes.router).post(
        "/api/keys",
        json={"name": "pipeline"},
        headers={"Authorization": "Bearer valid-session"},
    )

    assert response.status_code == 200
    assert response.json()["key"] == "sfk_once"
    assert response.json()["user_id"] == "session-user"


def test_session_cannot_create_project_key_for_unowned_project(monkeypatch):
    monkeypatch.setattr(
        auth_service,
        "_fetch_supabase_user",
        lambda _token: {"id": "session-user", "email": "user@example.com"},
    )
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)
    monkeypatch.setattr(api_keys_routes, "get_project", lambda _user_id, _project_id: None)

    response = _client(api_keys_routes.router).post(
        "/api/keys",
        json={"name": "project key", "project_id": 91},
        headers={"Authorization": "Bearer valid-session"},
    )

    assert response.status_code == 404


def test_user_session_authentication_is_preserved(monkeypatch):
    monkeypatch.setattr(
        auth_service,
        "_fetch_supabase_user",
        lambda _token: {"id": "session-user", "email": "user@example.com"},
    )
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)
    app = FastAPI()

    @app.get("/user-id")
    def user_id(user_id: str = Depends(get_current_user_id)):
        return {"user_id": user_id}

    response = TestClient(app).get(
        "/user-id",
        headers={"Authorization": "Bearer valid-session"},
    )

    assert response.status_code == 200
    assert response.json() == {"user_id": "session-user"}


def test_invalid_session_returns_401(monkeypatch):
    def reject_session(_token):
        raise HTTPException(status_code=401, detail="Invalid or expired session")

    monkeypatch.setattr(auth_service, "_fetch_supabase_user", reject_session)
    app = FastAPI()

    @app.get("/user-id")
    def user_id(user_id: str = Depends(get_current_user_id)):
        return {"user_id": user_id}

    response = TestClient(app).get(
        "/user-id",
        headers={"Authorization": "Bearer invalid-session"},
    )

    assert response.status_code == 401


def test_invalid_api_key_returns_401(monkeypatch):
    monkeypatch.setattr(integrations_store, "find_api_key_by_hash", lambda _key_hash: None)
    monkeypatch.setattr(db_service, "get_api_key_for_hash", lambda _key_hash: None)
    app = FastAPI()

    @app.get("/user-id")
    def user_id(user_id: str = Depends(get_current_user_id)):
        return {"user_id": user_id}

    response = TestClient(app).get(
        "/user-id",
        headers={"X-API-Key": "sfk_invalid"},
    )

    assert response.status_code == 401


@pytest.mark.parametrize(
    ("email", "expected_status"),
    [
        ("user@gmail.com", 403),
        ("user@company.example", 200),
    ],
)
def test_integrations_session_enforces_business_email_policy(monkeypatch, email, expected_status):
    class FakeResponse:
        status_code = 200

        def json(self):
            return {"id": "session-user", "email": email}

    monkeypatch.setattr(integrations_security, "SUPABASE_URL", "https://auth.example.test")
    monkeypatch.setattr(integrations_security, "SUPABASE_ANON_KEY", "test-anon-key")
    monkeypatch.setattr(integrations_security, "require_production_https_url", lambda *_args: None)
    monkeypatch.setattr(integrations_security.httpx, "get", lambda *_args, **_kwargs: FakeResponse())
    monkeypatch.setattr(integrations_security, "enforce_rate_limits", lambda _limits: None)
    app = FastAPI()

    @app.get("/integrations-auth")
    def integrations_auth(user_id: str = Depends(integrations_security.current_user_id)):
        return {"user_id": user_id}

    response = TestClient(app).get(
        "/integrations-auth",
        headers={"Authorization": "Bearer valid-session"},
    )

    assert response.status_code == expected_status
    if expected_status == 200:
        assert response.json() == {"user_id": "session-user"}
    else:
        assert "business/company email" in response.json()["detail"]
