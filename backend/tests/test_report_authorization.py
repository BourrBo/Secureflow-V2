import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from integrations import store as integrations_store
from routes import reports as reports_routes
from services import auth_service, db_service


def _client():
    app = FastAPI()
    app.include_router(reports_routes.router)
    return TestClient(app)


def _org_key(monkeypatch):
    monkeypatch.setattr(
        integrations_store,
        "find_api_key_by_hash",
        lambda _key_hash: {
            "id": 7,
            "created_by": "owner-user",
            "organization_id": 42,
            "scopes": ["reports:read"],
        },
    )
    monkeypatch.setattr(integrations_store, "touch_api_key", lambda _key_id: None)
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)


def _project_key(monkeypatch, project_id):
    monkeypatch.setattr(integrations_store, "find_api_key_by_hash", lambda _key_hash: None)
    monkeypatch.setattr(
        db_service,
        "get_api_key_for_hash",
        lambda _key_hash: {"user_id": "project-owner", "project_id": project_id},
    )
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/reports"),
        ("GET", "/api/reports/81/pdf"),
        ("GET", "/api/reports/81/sarif"),
        ("GET", "/api/reports/81/json"),
    ],
)
def test_organization_key_cannot_download_reports_without_tenant_project_link(
    monkeypatch,
    method,
    path,
):
    _org_key(monkeypatch)

    def should_not_read_data(*_args, **_kwargs):
        raise AssertionError("report data must not be queried for an unlinked tenant")

    monkeypatch.setattr(reports_routes, "get_scan", should_not_read_data)
    monkeypatch.setattr(reports_routes, "list_scans", should_not_read_data)

    response = _client().request(method, path, headers={"X-API-Key": "sfk_org-report"})

    assert response.status_code == 403


@pytest.mark.parametrize(
    "path",
    [
        "/api/reports/81/pdf",
        "/api/reports/81/sarif",
        "/api/reports/81/json",
    ],
)
def test_project_restricted_key_cannot_download_another_projects_report(monkeypatch, path):
    _project_key(monkeypatch, project_id=10)
    monkeypatch.setattr(
        reports_routes,
        "get_scan",
        lambda _user_id, scan_id: {"id": scan_id, "project_id": 11},
    )
    monkeypatch.setattr(
        reports_routes,
        "list_findings",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("findings must not be queried before project authorization")
        ),
    )

    response = _client().get(path, headers={"X-API-Key": "sfk_project-report"})

    assert response.status_code == 403


def test_report_download_hides_scans_not_owned_by_authenticated_user(monkeypatch):
    monkeypatch.setattr(auth_service, "_fetch_supabase_user", lambda _token: {"id": "user-a"})
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)
    monkeypatch.setattr(reports_routes, "get_scan", lambda user_id, _scan_id: None)

    response = _client().get(
        "/api/reports/81/json",
        headers={"Authorization": "Bearer valid-session"},
    )

    assert response.status_code == 404


def test_report_download_requires_an_owned_project(monkeypatch):
    monkeypatch.setattr(auth_service, "_fetch_supabase_user", lambda _token: {"id": "user-a"})
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)
    monkeypatch.setattr(
        reports_routes,
        "get_scan",
        lambda user_id, scan_id: {"id": scan_id, "user_id": user_id, "project_id": 12},
    )
    monkeypatch.setattr(reports_routes, "get_project", lambda *_args: None)
    monkeypatch.setattr(
        reports_routes,
        "list_findings",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("findings must not be queried for an unowned project")
        ),
    )

    response = _client().get(
        "/api/reports/81/json",
        headers={"Authorization": "Bearer valid-session"},
    )

    assert response.status_code == 404


def test_organization_key_cannot_generate_an_unlinked_tenant_report(monkeypatch):
    _org_key(monkeypatch)
    monkeypatch.setattr(
        reports_routes,
        "generate_pdf_report",
        lambda **_kwargs: (_ for _ in ()).throw(
            AssertionError("PDF generation must not run for an unlinked tenant")
        ),
    )

    response = _client().post(
        "/api/reports/pdf",
        json={"findings": [], "project_id": 12},
        headers={"X-API-Key": "sfk_org-report"},
    )

    assert response.status_code == 403


def test_report_list_requires_an_owned_requested_project(monkeypatch):
    monkeypatch.setattr(auth_service, "_fetch_supabase_user", lambda _token: {"id": "user-a"})
    monkeypatch.setattr(auth_service, "_enforce_principal_rate_limits", lambda principal: principal)
    monkeypatch.setattr(reports_routes, "get_project", lambda *_args: None)
    monkeypatch.setattr(
        reports_routes,
        "list_scans",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("reports must not be listed for an unowned project")
        ),
    )

    response = _client().get(
        "/api/reports?project_id=12",
        headers={"Authorization": "Bearer valid-session"},
    )

    assert response.status_code == 404
