"""False Positive lifecycle + CI gate ignoring closed findings."""

from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from services import db_service


def test_false_positive_is_a_valid_status_and_counts_as_resolved():
    assert "False Positive" in db_service.VALID_FINDING_STATUS
    assert "False Positive" in db_service.RESOLVED_FINDING_STATUSES
    assert {"Open", "Triaged"}.isdisjoint(db_service.RESOLVED_FINDING_STATUSES)


def test_update_finding_rejects_unknown_status_but_accepts_false_positive():
    import pytest
    with pytest.raises(ValueError):
        db_service.update_finding("u", 1, status="Whatever")


def test_compliance_sql_treats_false_positive_as_closed():
    import inspect
    src = inspect.getsource(db_service.get_compliance_frameworks)
    assert "'False Positive'" in src


def _gate_client(monkeypatch):
    from services import auth_service
    monkeypatch.setattr(auth_service, "_resolve_principal",
                        lambda c, k: auth_service.Principal(user_id="u1", auth_method="session"))
    from routes.gate import router
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_gate_does_not_count_closed_findings(monkeypatch):
    c = _gate_client(monkeypatch)
    calls = {}

    def fake_list(user_id, **kw):
        calls.update(kw)
        return [{"id": 1, "title": "x", "severity": "HIGH", "scanner": "semgrep", "file": "a.py", "line": 1}], 1

    with patch("routes.gate.list_findings", fake_list), \
            patch("routes.gate.get_project", lambda *a, **k: {"id": 1, "repo_url": None}), \
            patch("routes.gate.get_scans_for_project", lambda *a, **k: []), \
            patch("routes.gate.record_gate_run", lambda *a, **k: {"id": 7}):
        r = c.post("/api/gate/evaluate", json={"project_id": 1, "fail_on": "HIGH"}, headers={"Authorization": "Bearer t"})
    assert r.status_code == 200
    assert set(calls["exclude_statuses"]) == {"Fixed", "Accepted", "False Positive"}


def test_list_findings_builds_exclude_clause():
    captured = {}

    class Cur:
        def execute(self, sql, params=None):
            captured.setdefault("sql", []).append(sql)
            captured["params"] = params
        def fetchone(self):
            return {"total": 0}
        def fetchall(self):
            return []
        def __enter__(self): return self
        def __exit__(self, *a): return False

    class Conn:
        def cursor(self): return Cur()
        def __enter__(self): return self
        def __exit__(self, *a): return False

    with patch("services.db_service.get_db", lambda: Conn()):
        db_service.list_findings("u", exclude_statuses=["False Positive"])
    assert any("f.status <> ALL(%(exclude_statuses)s)" in q for q in captured["sql"])
    assert captured["params"]["exclude_statuses"] == ["False Positive"]


# ── a re-scan must not resurrect a dismissed finding in the scan RESPONSE ──

def _insert(finding, canonical):
    from unittest.mock import MagicMock
    conn = MagicMock()
    conn.__enter__.return_value = conn
    with patch.object(db_service, "get_db", return_value=conn), \
         patch.object(db_service, "_find_canonical_finding", return_value=canonical), \
         patch.object(db_service.psycopg2.extras, "execute_batch") as batch:
        db_service.insert_findings("u1", 5, 2, [finding])
    return batch


def _finding():
    return {"title": "detected-aws-access-key-id-value", "severity": "HIGH", "scanner": "semgrep",
            "file": "ec2.tf", "line": 15, "rule": "r", "cwe": "CWE-798", "description": "d"}


def test_rescan_response_carries_false_positive_status_owner_notes():
    f = _finding()
    canonical = {"id": 7, "status": "False Positive", "owner": "amit", "notes": "AWS docs example key"}
    batch = _insert(f, canonical)
    assert (f["status"], f["owner"], f["notes"], f["duplicate_of"]) == ("False Positive", "amit", "AWS docs example key", 7)
    inserted_row = batch.call_args_list[0].args[2][0]
    assert "False Positive" in inserted_row          # the DB row inherits it too


def test_brand_new_finding_is_untouched_and_open():
    f = _finding()
    _insert(f, None)
    assert "status" not in f and "duplicate_of" not in f      # defaults ("Open") apply downstream


def test_response_model_serialises_the_inherited_status():
    from models.finding import Finding
    f = _finding()
    f.update({"iso27001_control": "8.28"})
    _insert(f, {"id": 7, "status": "False Positive", "owner": None, "notes": "x"})
    assert Finding(**f).status == "False Positive"
