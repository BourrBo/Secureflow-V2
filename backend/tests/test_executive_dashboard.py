import pytest
from fastapi import HTTPException

from routes import executive
from services.auth_service import Principal


def test_executive_summary_enforces_project_scope(monkeypatch):
    monkeypatch.setattr(executive, "enforce_project_access", lambda _principal, project_id: project_id)
    monkeypatch.setattr(
        executive,
        "get_executive_summary",
        lambda *_args, **_kwargs: {
            "critical_findings": 2,
            "high_findings": 3,
            "priority": {"available": True, "findings_with_score": 5, "highest_score": 80},
            "kev": {"available": False, "count": None, "findings": []},
            "internet_exposed_assets": {"available": False, "count": None, "assets": []},
            "attack_paths": {"available": False, "paths": []},
            "remediation_sla": {"available": False},
            "trend": [],
        },
    )
    monkeypatch.setattr(executive.integrations_store, "role_for", lambda *_args: "security")
    monkeypatch.setattr(executive.integrations_store, "role_for", lambda *_args: "security")

    principal = Principal(user_id="user-1", auth_method="session", scopes=None)
    result = executive.executive_summary(
        project_id=10,
        organization_id=42,
        principal=principal,
    )

    assert result["scope"] == {"project_id": 10, "organization_id": 42}
    assert result["critical_findings"] == 2
    assert result["kev"]["available"] is False
    assert "no organization mapping" in result["organization_filter"].lower()


def test_executive_summary_rejects_cross_tenant_organization(monkeypatch):
    monkeypatch.setattr(executive, "enforce_project_access", lambda _principal, project_id: project_id)
    monkeypatch.setattr(executive.integrations_store, "role_for", lambda *_args: None)

    principal = Principal(user_id="other-user", auth_method="session", scopes=None)

    with pytest.raises(HTTPException) as exc:
        executive.executive_summary(
            project_id=None,
            organization_id=42,
            principal=principal,
        )
    assert exc.value.status_code == 403


def test_executive_summary_project_access_denial(monkeypatch):
    def deny(_principal, _project_id):
        raise HTTPException(status_code=403, detail="Project not accessible")

    monkeypatch.setattr(executive, "enforce_project_access", deny)

    principal = Principal(user_id="user-1", auth_method="session", scopes=None)
    with pytest.raises(HTTPException) as exc:
        executive.executive_summary(
            project_id=999,
            organization_id=None,
            principal=principal,
        )
    assert exc.value.status_code == 403
