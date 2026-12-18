"""Parsers now receive the scan root and return the real source lines,
recommendations and references."""

import hashlib

from parsers.iac_parser import normalize_iac_findings
from parsers.secrets_parser import normalize_secret_findings
from parsers.semgrep_parser import normalize_findings
from secret_detection.rules import Severity
from secret_detection.scanner import ScanResult, SecretFinding

AWS_ACCESS_KEY_ID = "AKIA" + hashlib.sha256(b"secureflow parser test AWS access key").hexdigest()[:16].upper()
AWS_SECRET_ACCESS_KEY = hashlib.sha256(b"secureflow parser test AWS secret key").hexdigest()[:40]


def _semgrep_result(path, line, confidence="HIGH", fix=None, cwe=None):
    meta = {"confidence": confidence, "references": ["https://example.org/ref", "javascript:alert(1)"]}
    if cwe:
        meta["cwe"] = [cwe]
    extra = {"message": "msg", "severity": "WARNING", "metadata": meta}
    if fix:
        extra["fix"] = fix
    return {"check_id": "a.b.rule-x", "path": path, "start": {"line": line}, "end": {"line": line}, "extra": extra}


def test_semgrep_finding_gets_real_code_from_scan_root(tmp_path, monkeypatch):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "db.py").write_text("a\nb\nquery = 'SELECT ' + user\nd\n", encoding="utf-8")
    monkeypatch.chdir("/")
    out = normalize_findings({"results": [_semgrep_result("app/db.py", 3, cwe="CWE-89: SQL Injection")]}, base_dir=str(tmp_path))
    f = out[0]
    assert f["line"] == 3
    hl = [r for r in f["code_context"] if r["highlight"]]
    assert hl and hl[0]["code"] == "query = 'SELECT ' + user"
    assert "parameterized" in f["recommendation"].lower()
    assert "https://example.org/ref" in f["references"]
    assert not any(r.startswith("javascript:") for r in f["references"])      # only http(s) links
    assert "https://cwe.mitre.org/data/definitions/89.html" in f["references"]


def test_semgrep_without_base_dir_degrades_to_empty_snippet_not_crash():
    out = normalize_findings({"results": [_semgrep_result("app/db.py", 3)]})
    assert out[0]["code_context"] == []
    assert out[0]["line"] == 3


def test_semgrep_autofix_becomes_recommendation():
    out = normalize_findings({"results": [_semgrep_result("a.py", 1, fix="safe_call()")]})
    assert "safe_call()" in out[0]["recommendation"]


def test_min_confidence_filter(monkeypatch):
    data = {"results": [_semgrep_result("a.py", 1, "LOW"), _semgrep_result("a.py", 2, "HIGH"), _semgrep_result("a.py", 3, None)]}
    monkeypatch.delenv("SAST_MIN_CONFIDENCE", raising=False)
    assert len(normalize_findings(data)) == 3                      # default keeps everything
    monkeypatch.setenv("SAST_MIN_CONFIDENCE", "MEDIUM")
    kept = normalize_findings(data)
    assert [f["line"] for f in kept] == [2, 3]                     # LOW dropped; unknown confidence kept


def test_checkov_finding_has_line_range_snippet_and_guideline(tmp_path):
    (tmp_path / "terraform").mkdir()
    (tmp_path / "terraform" / "kv.tf").write_text("\n".join(f"tf{i}" for i in range(1, 15)), encoding="utf-8")
    data = {"results": {"failed_checks": [{
        "check_id": "CKV_AZURE_114", "check_name": "Ensure Key Vault Secret has content type",
        "repo_file_path": "/terraform/kv.tf", "file_line_range": [5, 7],
        "check_result": {"result": "FAILED"}, "guideline": "https://docs.prismacloud.io/x",
    }]}}
    f = normalize_iac_findings(data, base_dir=str(tmp_path))[0]
    assert f["line"] == 5
    assert [r["ln"] for r in f["code_context"] if r["highlight"]] == [5, 6, 7]
    assert "https://docs.prismacloud.io/x" in f["references"]
    assert "CKV_AZURE_114" in f["recommendation"]


def test_secret_finding_snippet_never_contains_the_secret(tmp_path):
    (tmp_path / "cfg.py").write_text(f'x = 1\nAWS_SECRET = "{AWS_SECRET_ACCESS_KEY}"\n', encoding="utf-8")
    res = ScanResult(scanned_files=1, findings=[SecretFinding(
        id="f-1", rule_id="aws-secret-key", description="AWS secret", severity=Severity.CRITICAL,
        file_path="cfg.py", line=2, match=f"{AWS_SECRET_ACCESS_KEY[:4]}****{AWS_SECRET_ACCESS_KEY[-4:]}",
        detection_method="pattern")])
    f = normalize_secret_findings(res, base_dir=str(tmp_path))[0]
    code = " ".join(r["code"] for r in f["code_context"])
    assert AWS_SECRET_ACCESS_KEY not in code
    assert f["code_context"] and f["recommendation"]


def test_semgrep_secret_rule_snippet_is_masked_but_normal_rule_is_not(tmp_path):
    (tmp_path / "ec2.tf").write_text(f"a\nexport AWS_ACCESS_KEY_ID={AWS_ACCESS_KEY_ID}\nc\n", encoding="utf-8")
    (tmp_path / "db.py").write_text("a\nq = 'SELECT ' + user\nc\n", encoding="utf-8")
    secret = _semgrep_result("ec2.tf", 2, cwe="CWE-798: Hard-coded Credentials")
    secret["check_id"] = "terraform.detected-aws-access-key-id-value"
    normal = _semgrep_result("db.py", 2, cwe="CWE-89: SQLi")
    a, b = normalize_findings({"results": [secret, normal]}, base_dir=str(tmp_path))
    assert AWS_ACCESS_KEY_ID not in " ".join(r["code"] for r in a["code_context"])
    assert "SELECT" in " ".join(r["code"] for r in b["code_context"])
