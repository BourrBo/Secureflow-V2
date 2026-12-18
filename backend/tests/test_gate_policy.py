from fastapi import FastAPI
from fastapi.testclient import TestClient

from integrations import store as integrations_store
from routes import gate as gate_routes
from services import auth_service, db_service
from services.policy_service import evaluate_policy, resolve_policy


def _legacy_key(monkeypatch):
    monkeypatch.setattr(integrations_store, "find_api_key_by_hash", lambda _key_hash: None)
    monkeypatch.setattr(
        db_service,
        "get_api_key_for_hash",
        lambda _key_hash: {"user_id": "owner-user", "project_id": 10},
    )
    monkeypatch.setattr(
        auth_service,
        "_enforce_principal_rate_limits",
        lambda principal: principal,
    )


def _client():
    app = FastAPI()
    app.include_router(gate_routes.router)
    return TestClient(app)


def test_project_policy_has_precedence_over_repository():
    policy, scope = resolve_policy(
        project_id=10,
        repository="https://example.com/repo.git",
        organization_id=None,
        environment=None,
        policy_payload=None,
        policy_list=[
            {"scope": "repository", "scope_id": "https://example.com/repo.git", "risk_threshold": 80},
            {"scope": "project", "scope_id": 10, "risk_threshold": 55},
        ],
        fail_on="critical,high",
    )

    assert scope == "project"
    assert policy["risk_threshold"] == 55


def test_supplied_default_policy_overrides_builtin_defaults():
    policy, scope = resolve_policy(
        project_id=10,
        repository=None,
        organization_id=None,
        environment=None,
        policy_payload={"scope": "default", "risk_threshold": 45},
        policy_list=None,
        fail_on="critical,high",
    )

    assert scope == "default"
    assert policy["risk_threshold"] == 45


def test_policy_exception_request_does_not_suppress_matching_rule():
    finding = {"id": 7, "title": "High issue", "severity": "HIGH", "scanner": "semgrep", "status": "Open"}
    result = evaluate_policy(
        findings=[finding],
        policy={
            "risk_threshold": 70,
            "fail_on_kev": True,
            "fail_on_public_exposure": True,
            "fail_on_secrets": True,
            "require_manual_review": False,
            "exceptions": [{
                "rule_id": "severity-threshold",
                "finding_id": 7,
                "reason": "Accepted for the release",
                "approved_by": "security@example.com",
            }],
        },
        fail_on_severities={"HIGH"},
        secret_scans_available=False,
    )

    assert result["evaluation_status"] == "fail"
    assert result["policy_passed"] is False
    assert result["matched_rules"][0]["status"] == "blocking"
    assert result["exceptions_applied"] == []
    assert result["exceptions_ignored"][0]["reason"] == (
        "No trusted exception-approval storage is configured; caller-supplied exception ignored."
    )


def test_missing_kev_exposure_risk_and_secret_data_is_not_treated_as_safe(monkeypatch):
    result = evaluate_policy(
        findings=[{
            "id": 1,
            "title": "Unknown issue",
            "severity": "CRITICAL",
            "scanner": "semgrep",
            "status": "Open",
            "cve": "CVE-2026-0001",
        }],
        policy={
            "risk_threshold": 70,
            "fail_on_kev": True,
            "fail_on_public_exposure": True,
            "fail_on_secrets": True,
            "require_manual_review": False,
            "exceptions": [],
        },
        fail_on_severities=set(),
        secret_scans_available=False,
    )

    assert result["evaluation_status"] == "unknown"
    assert result["policy_passed"] is None
    unavailable = {item["rule_id"]: item["available"] for item in result["evidence"]}
    assert unavailable["kev-finding"] is False
    assert unavailable["critical-public-exposure"] is False
    assert unavailable["exposed-secret"] is False
    assert unavailable["risk-score-threshold"] is False
    assert len(result["unknown_conditions"]) == 4


def test_manual_review_fails_closed_even_with_caller_exception():
    policy = {
        "risk_threshold": 70,
        "fail_on_kev": True,
        "fail_on_public_exposure": True,
        "fail_on_secrets": True,
        "require_manual_review": True,
        "exceptions": [{
            "rule_id": "manual-review",
            "reason": "Emergency release approved",
            "approved_by": "director@example.com",
        }],
    }
    blocked = evaluate_policy(
        findings=[],
        policy={**policy, "exceptions": []},
        fail_on_severities=set(),
        secret_scans_available=False,
    )
    excepted = evaluate_policy(
        findings=[],
        policy=policy,
        fail_on_severities=set(),
        secret_scans_available=False,
    )

    assert blocked["evaluation_status"] == "unknown"
    assert blocked["policy_passed"] is None
    assert any("trusted approval" in reason for reason in blocked["reasons"])
    assert excepted["evaluation_status"] == "unknown"
    assert excepted["exceptions_applied"] == []
    assert excepted["matched_rules"][0]["status"] == "unknown"


def test_risk_score_requires_complete_coverage():
    result = evaluate_policy(
        findings=[
            {"id": 1, "severity": "LOW", "priority_score": 15},
            {"id": 2, "severity": "LOW", "priority_score": None},
        ],
        policy={
            "risk_threshold": 70,
            "fail_on_kev": False,
            "fail_on_public_exposure": False,
            "fail_on_secrets": False,
            "require_manual_review": False,
        },
        fail_on_severities=set(),
        secret_scans_available=True,
    )

    risk_evidence = next(item for item in result["evidence"] if item["rule_id"] == "risk-score-threshold")
    assert risk_evidence["complete"] is False
    assert risk_evidence["scored_findings"] == 1
    assert risk_evidence["evaluated_findings"] == 2
    assert result["evaluation_status"] == "unknown"


def test_explicit_kev_and_exposure_fields_are_checked_for_each_applicable_finding():
    result = evaluate_policy(
        findings=[
            {"id": 1, "severity": "CRITICAL", "cve": "CVE-2026-0001", "is_kev": False,
             "publicly_exposed": False, "priority_score": 10},
            {"id": 2, "severity": "CRITICAL", "cve": "CVE-2026-0002", "priority_score": 10},
        ],
        policy={
            "risk_threshold": 70,
            "fail_on_kev": True,
            "fail_on_public_exposure": True,
            "fail_on_secrets": False,
            "require_manual_review": False,
        },
        fail_on_severities=set(),
        secret_scans_available=True,
    )

    assert result["evaluation_status"] == "unknown"
    assert any(item["rule_id"] == "kev-finding" for item in result["unknown_conditions"])
    assert any(item["rule_id"] == "critical-public-exposure" for item in result["unknown_conditions"])


def test_environment_policy_scope_is_unsupported():
    import pytest

    with pytest.raises(ValueError):
        resolve_policy(
            project_id=10,
            repository=None,
            organization_id=None,
            environment="production",
            policy_payload=None,
            policy_list=[],
            fail_on="critical,high",
        )


def test_dry_run_matches_policy_but_does_not_block(monkeypatch):
    _legacy_key(monkeypatch)
    monkeypatch.setattr(
        gate_routes,
        "get_project",
        lambda _user_id, project_id: {
            "id": project_id,
            "repo_url": "https://example.com/repo.git",
        },
    )
    monkeypatch.setattr(
        gate_routes,
        "list_findings",
        lambda *_args, **_kwargs: (
            [{"id": 9, "title": "Risky", "severity": "MEDIUM", "scanner": "semgrep", "priority_score": 75}],
            1,
        ),
    )
    monkeypatch.setattr(gate_routes, "get_scans_for_project", lambda *_args: [])
    monkeypatch.setattr(gate_routes, "get_scan", lambda *_args: None)
    captured = {}
    monkeypatch.setattr(
        gate_routes,
        "record_gate_run",
        lambda *_args, **kwargs: captured.update(kwargs) or {
            "id": 1,
            "project_id": 10,
            "scan_id": None,
            "fail_on": "critical,high",
            "passed": False,
            "blocking_count": kwargs["blocking_count"],
            "total_findings": 1,
            "commit_sha": "abc123",
            "triggered_by": "ci",
            "pipeline": "github-actions",
            "dry_run": True,
            "policy_passed": False,
            "evaluation_status": "fail",
            "blocked": False,
            "policy_version": "1.0.0",
            "policy_scope": "default",
            "created_at": "2026-12-05T08:04:02Z",
        },
    )

    response = _client().post(
        "/api/gate/evaluate",
        headers={"X-API-Key": "sfk_dry-run"},
        json={
            "project_id": 10,
            "fail_on": "critical",
            "dry_run": True,
            "commit_sha": "abc123",
            "pipeline": "github-actions",
            "policy": {"scope": "project", "scope_id": 10, "risk_threshold": 70},
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["dry_run"] is True
    assert body["blocked"] is False
    assert body["passed"] is True
    assert body["policy_passed"] is False
    assert body["would_block"] is True
    assert body["evaluation_status"] == "fail"
    assert body["blocking_count"] == 2
    assert body["policy_version"] == "1.0.0"
    assert body["pipeline"] == "github-actions"
    assert any(rule["rule_id"] == "risk-score-threshold" for rule in body["matched_rules"])
    assert captured["dry_run"] is True
    assert captured["policy_version"] == "1.0.0"


def test_request_cannot_authorize_manual_review_or_exception(monkeypatch):
    _legacy_key(monkeypatch)
    monkeypatch.setattr(
        gate_routes,
        "get_project",
        lambda _user_id, project_id: {"id": project_id, "repo_url": "https://example.com/repo.git"},
    )
    monkeypatch.setattr(gate_routes, "list_findings", lambda *_args, **_kwargs: ([], 0))
    monkeypatch.setattr(gate_routes, "get_scans_for_project", lambda *_args: [
        {"scan_type": "secrets", "status": "completed"},
    ])
    monkeypatch.setattr(gate_routes, "record_gate_run", lambda *_args, **kwargs: {
        "id": 1,
        "project_id": 10,
        "scan_id": None,
        "fail_on": "critical,high",
        "passed": kwargs["passed"],
        "blocking_count": kwargs["blocking_count"],
        "total_findings": 0,
        "commit_sha": None,
        "triggered_by": "api",
        "pipeline": None,
        "dry_run": False,
        "policy_passed": kwargs["policy_passed"],
        "evaluation_status": kwargs["evaluation_status"],
        "blocked": kwargs["blocked"],
        "unknown_count": kwargs["unknown_count"],
        "policy_version": "1.0.0",
        "policy_scope": "project",
        "created_at": "2026-12-05T08:04:02Z",
    })

    response = _client().post(
        "/api/gate/evaluate",
        headers={"X-API-Key": "sfk_untrusted-approval"},
        json={
            "project_id": 10,
            "manual_review_approved": True,
            "policy": {
                "scope": "project",
                "scope_id": 10,
                "require_manual_review": True,
                "exceptions": [{
                    "rule_id": "manual-review",
                    "reason": "caller supplied",
                    "approved_by": "caller@example.com",
                }],
            },
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["blocked"] is True
    assert body["policy_passed"] is None
    assert body["evaluation_status"] == "unknown"
    assert body["exceptions_applied"] == []
    assert any("trusted approval" in reason for reason in body["reasons"])


def test_failed_secret_scan_is_not_coverage(monkeypatch):
    monkeypatch.setattr(gate_routes, "get_scans_for_project", lambda *_args: [
        {"scan_type": "secrets", "status": "completed"},
    ])
    completed = gate_routes._secret_scan_available(
        gate_routes.Principal("owner-user", "session"),
        10,
        None,
    )
    assert completed is True

    monkeypatch.setattr(gate_routes, "get_scans_for_project", lambda *_args: [
        {"scan_type": "secrets", "status": "failed"},
        {"scan_type": "secrets", "status": "running"},
    ])

    evidence = gate_routes._secret_scan_available(
        gate_routes.Principal("owner-user", "session"),
        10,
        None,
    )

    assert evidence is False


def test_enforcement_blocks_when_required_security_evidence_is_unavailable(monkeypatch):
    _legacy_key(monkeypatch)
    monkeypatch.setattr(
        gate_routes,
        "get_project",
        lambda _user_id, project_id: {"id": project_id, "repo_url": "https://example.com/repo.git"},
    )
    monkeypatch.setattr(
        gate_routes,
        "list_findings",
        lambda *_args, **_kwargs: (
            [{"id": 13, "title": "Critical CVE", "severity": "CRITICAL", "cve": "CVE-2026-0013"}],
            1,
        ),
    )
    monkeypatch.setattr(gate_routes, "get_scans_for_project", lambda *_args: [])
    monkeypatch.setattr(
        gate_routes,
        "record_gate_run",
        lambda *_args, **kwargs: {
            "id": 2,
            "project_id": 10,
            "scan_id": None,
            "created_at": "2026-12-05T08:04:02Z",
            **kwargs,
        },
    )

    response = _client().post(
        "/api/gate/evaluate",
        headers={"X-API-Key": "sfk_unknown-evidence"},
        json={"project_id": 10, "fail_on": "LOW"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["evaluation_status"] == "unknown"
    assert body["policy_passed"] is None
    assert body["blocked"] is True
    assert body["passed"] is False
    assert body["unknown_count"] >= 4
    assert {item["status"] for item in body["evidence"] if item["rule_id"] in {
        "kev-finding",
        "critical-public-exposure",
        "risk-score-threshold",
        "exposed-secret",
    }} >= {"incomplete", "unavailable"}


def test_organization_scope_is_explicitly_unsupported():
    import pytest

    with pytest.raises(ValueError, match="no authoritative project-to-organization relationship"):
        resolve_policy(
            project_id=10,
            repository=None,
            organization_id=42,
            environment=None,
            policy_payload={"scope": "organization", "scope_id": 42},
            policy_list=[],
            fail_on="critical,high",
        )


def test_repository_scope_uses_stored_project_repository_not_request_override(monkeypatch):
    _legacy_key(monkeypatch)
    monkeypatch.setattr(
        gate_routes,
        "get_project",
        lambda _user_id, project_id: {"id": project_id, "repo_url": "https://trusted.example/repo.git"},
    )
    monkeypatch.setattr(gate_routes, "list_findings", lambda *_args, **_kwargs: ([], 0))
    monkeypatch.setattr(gate_routes, "get_scans_for_project", lambda *_args: [
        {"scan_type": "secrets", "status": "completed"},
    ])
    monkeypatch.setattr(gate_routes, "record_gate_run", lambda *_args, **kwargs: {
        "id": 1, "project_id": 10, "scan_id": None, "fail_on": "critical,high",
        "passed": kwargs["passed"], "blocking_count": kwargs["blocking_count"],
        "total_findings": 0, "commit_sha": None, "triggered_by": "api",
        "pipeline": None, "dry_run": False, "policy_passed": kwargs["policy_passed"],
        "evaluation_status": kwargs["evaluation_status"], "blocked": kwargs["blocked"],
        "unknown_count": kwargs["unknown_count"], "policy_version": "1.0.0",
        "policy_scope": kwargs["policy_scope"], "created_at": "2026-12-05T08:04:02Z",
    })

    response = _client().post(
        "/api/gate/evaluate",
        headers={"X-API-Key": "sfk_repository-scope"},
        json={
            "project_id": 10,
            "repository": "https://attacker.example/repo.git",
            "policies": [{
                "scope": "repository",
                "scope_id": "https://attacker.example/repo.git",
                "risk_threshold": 1,
            }],
        },
    )

    assert response.status_code == 200
    assert response.json()["policy_scope"] == "default"


def test_cross_project_gate_access_remains_forbidden(monkeypatch):
    _legacy_key(monkeypatch)
    monkeypatch.setattr(gate_routes, "get_scan", lambda *_args: {"id": 22, "project_id": 11})

    response = _client().post(
        "/api/gate/evaluate",
        headers={"X-API-Key": "sfk_project-restricted"},
        json={"project_id": 10, "scan_id": 22},
    )

    assert response.status_code == 403
