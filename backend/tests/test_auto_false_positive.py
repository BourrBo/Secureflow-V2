"""Automatic false-positive detection: what is dismissed, what is NOT, and
that dismissed findings are hidden everywhere. Cases mirror the real terragoat
SAST report (AWS docs sample keys, Key Vault config rules, ...)."""

import hashlib
from unittest.mock import MagicMock, patch

import pytest

from parsers.secrets_parser import normalize_secret_findings
from parsers.semgrep_parser import normalize_findings
from parsers.trivy_parser import normalize_trivy_findings
from secret_detection.rules import Severity
from secret_detection.scanner import ScanResult, SecretFinding
from services import db_service
from services.false_positive_service import classify_false_positive

AWS_DOCS_ACCESS_KEY_ID = "AKIA" + "IOSFODNN7EXAMAAA"
AWS_DOCS_ACCESS_KEY_ID_EXAMPLE = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_REAL_ACCESS_KEY_ID = "AKIA" + hashlib.sha256(b"secureflow false positive test key").hexdigest()[:16].upper()
AWS_DOCS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMPLEKEY"
AWS_DOCS_SECRET_ACCESS_KEY_ALT = "wJalrXUtnFEMI/" + "K7MDENG/bPxRfiCYEXAMAAAKEY"


def _sg(path, line, check_id, cwe=None, end=None):
    meta = {}
    if cwe:
        meta["cwe"] = [cwe]
    return {"check_id": check_id, "path": path, "start": {"line": line}, "end": {"line": end or line},
            "extra": {"message": "m", "severity": "ERROR", "metadata": meta}}


def _scan(tmp_path, filename, source, line, check_id, cwe=None, end=None):
    f = tmp_path / filename
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(source, encoding="utf-8")
    return normalize_findings({"results": [_sg(filename, line, check_id, cwe, end)]}, base_dir=str(tmp_path))[0]


# ── dismissed: the three false positives in the uploaded SAST report ──────────

def test_aws_docs_sample_access_key_is_dismissed_and_stored_masked(tmp_path):
    f = _scan(tmp_path, "terraform/aws/ec2.tf",
              f"sudo systemctl enable apache2\nexport AWS_ACCESS_KEY_ID={AWS_DOCS_ACCESS_KEY_ID}\nexport X=1\n",
              2, "terraform.detected-aws-access-key-id-value", "CWE-798: Hard-coded Credentials")
    assert "documented example credential" in f["false_positive_reason"]
    assert AWS_DOCS_ACCESS_KEY_ID not in " ".join(r["code"] for r in f["code_context"])     # still masked


def test_aws_docs_sample_secret_key_is_dismissed(tmp_path):
    f = _scan(tmp_path, "ec2.tf", f"a\nexport AWS_SECRET_ACCESS_KEY={AWS_DOCS_SECRET_ACCESS_KEY_ALT}\nb\n",
              2, "terraform.detected-aws-secret-access-key", "CWE-798: x")
    assert f.get("false_positive_reason")


def test_provider_static_credentials_with_docs_key_is_dismissed(tmp_path):
    f = _scan(tmp_path, "providers.tf",
              f'access_key = "{AWS_DOCS_ACCESS_KEY_ID_EXAMPLE}"\n'
              f'secret_key = "{AWS_DOCS_SECRET_ACCESS_KEY}"\n}}\n',
              2, "terraform.aws-provider-static-credentials", "CWE-798: x")
    assert f.get("false_positive_reason")


# ── NOT dismissed: precision matters more than recall ─────────────────────────

def test_a_real_looking_key_is_never_dismissed(tmp_path):
    f = _scan(tmp_path, "ec2.tf", f"export AWS_ACCESS_KEY_ID={AWS_REAL_ACCESS_KEY_ID}\n", 1,
              "terraform.detected-aws-access-key-id-value", "CWE-798: x")
    assert "false_positive_reason" not in f


def test_keyvault_secret_config_rules_are_not_credential_findings(tmp_path):
    f = _scan(tmp_path, "key_vault.tf", 'resource "azurerm_key_vault_secret" "secret" {\n  name = "x"\n}\n', 1,
              "terraform.azure.keyvault-ensure-secret-expires")
    assert "false_positive_reason" not in f


def test_misconfiguration_rule_whose_block_contains_docs_keys_is_not_dismissed(tmp_path):
    f = _scan(tmp_path, "lambda.tf",
              f'environment {{\n  variables = {{\n    access_key = "{AWS_DOCS_ACCESS_KEY_ID_EXAMPLE}"\n  }}\n}}\n', 1,
              "terraform.aws-lambda-environment-unencrypted", "CWE-320: x", end=5)
    assert "false_positive_reason" not in f


def test_password_policy_rule_with_a_variable_is_not_dismissed(tmp_path):
    f = _scan(tmp_path, "iam.tf", "minimum_password_length = var.min_len\n", 1,
              "terraform.aws-iam-password-policy-min-length", "CWE-521: x")
    assert "false_positive_reason" not in f


def test_commented_out_real_secret_is_still_reported(tmp_path):
    f = _scan(tmp_path, "app.py", '# password = "Sup3rS3cret!x9"\n', 1, "python.hardcoded-password", "CWE-798: x")
    assert "false_positive_reason" not in f


def test_hardcoded_literal_password_is_reported(tmp_path):
    f = _scan(tmp_path, "app.py", 'password = "Sup3rS3cret!x9"\n', 1, "python.hardcoded-password", "CWE-798: x")
    assert "false_positive_reason" not in f


# ── other dismissals ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("line", ["password = var.password", 'password = "${var.password}"',
                                  "password = os.environ['DB_PASSWORD']", "password = process.env.DB_PASSWORD"])
def test_credential_read_from_a_variable_or_env_is_dismissed(tmp_path, line):
    f = _scan(tmp_path, "main.tf", line + "\n", 1, "generic.hardcoded-password", "CWE-798: x")
    assert "not a hard-coded literal" in f["false_positive_reason"]


@pytest.mark.parametrize("value", ["changeme", "your_api_key_here", "<your-token>", "xxxxxxxxxxxx"])
def test_placeholder_literal_is_dismissed(tmp_path, value):
    f = _scan(tmp_path, "cfg.py", f'api_key = "{value}"\n', 1, "generic.detected-generic-api-key", "CWE-798: x")
    assert "placeholder" in f["false_positive_reason"]


def test_quoted_var_dot_string_is_a_literal_not_a_reference(tmp_path):
    f = _scan(tmp_path, "cfg.py", 'password = "var.Passw0rd!xyz"\n', 1, "python.hardcoded-password", "CWE-798: x")
    assert "false_positive_reason" not in f


def test_match_inside_a_comment_is_dismissed_but_real_code_is_not(tmp_path):
    c = _scan(tmp_path, "a.py", "x = 1\n# eval(user_input)\ny = 2\n", 2, "python.eval-detected", "CWE-95: x")
    r = _scan(tmp_path, "b.py", "x = 1\neval(user_input)\ny = 2\n", 2, "python.eval-detected", "CWE-95: x")
    assert "comment" in c["false_positive_reason"]
    assert "false_positive_reason" not in r


def test_multiline_finding_with_comment_lines_is_not_dismissed(tmp_path):
    f = _scan(tmp_path, "a.tf", "# note\nresource \"x\" \"y\" {\n}\n", 1, "terraform.some-rule", "CWE-1: x", end=3)
    assert "false_positive_reason" not in f


def test_unknown_file_type_is_never_treated_as_a_comment(tmp_path):
    f = _scan(tmp_path, "notes.xyz", "# eval(user_input)\n", 1, "generic.eval", "CWE-95: x")
    assert "false_positive_reason" not in f


# ── switches ──────────────────────────────────────────────────────────────────

def test_kill_switch_and_per_rule_disable(tmp_path, monkeypatch):
    src = f"export AWS_ACCESS_KEY_ID={AWS_DOCS_ACCESS_KEY_ID}\n"
    monkeypatch.setenv("FALSE_POSITIVE_AUTO", "false")
    assert "false_positive_reason" not in _scan(tmp_path, "a.tf", src, 1, "detected-aws-access-key-id-value", "CWE-798: x")
    monkeypatch.setenv("FALSE_POSITIVE_AUTO", "true")
    monkeypatch.setenv("FALSE_POSITIVE_DISABLE", "doc-example-credential")
    assert "false_positive_reason" not in _scan(tmp_path, "b.tf", src, 1, "detected-aws-access-key-id-value", "CWE-798: x")


# ── other scanners ────────────────────────────────────────────────────────────

def test_secrets_scanner_finding_with_docs_key_is_dismissed_and_masked(tmp_path):
    (tmp_path / "cfg.py").write_text(f'x = 1\nKEY = "{AWS_DOCS_ACCESS_KEY_ID_EXAMPLE}"\n', encoding="utf-8")
    res = ScanResult(scanned_files=1, findings=[SecretFinding(
        id="1", rule_id="aws-access-key", description="AWS key", severity=Severity.CRITICAL,
        file_path="cfg.py", line=2, match="AKIA****", detection_method="pattern")])
    f = normalize_secret_findings(res, base_dir=str(tmp_path))[0]
    assert f.get("false_positive_reason")
    assert AWS_DOCS_ACCESS_KEY_ID_EXAMPLE not in " ".join(r["code"] for r in f["code_context"])


def test_trivy_vex_not_affected_is_dismissed():
    base = {"VulnerabilityID": "CVE-1", "PkgName": "zod", "InstalledVersion": "1", "Severity": "HIGH"}
    data = {"Results": [{"Target": "package-lock.json", "Type": "npm",
                         "Vulnerabilities": [{**base, "Status": "not_affected"}, {**base, "VulnerabilityID": "CVE-2", "Status": "fixed"}]}]}
    with patch("parsers.trivy_parser.get_epss_scores", return_value={}):
        a, b = normalize_trivy_findings(data)
    assert "not_affected" in a["false_positive_reason"] and "false_positive_reason" not in b


def test_classify_with_no_snippet_says_nothing():
    assert classify_false_positive({"rule": "x", "cwe": "CWE-798", "file": "a.py", "line": 1}) is None


# ── storage + visibility ──────────────────────────────────────────────────────

def _insert(finding, canonical):
    conn = MagicMock()
    conn.__enter__.return_value = conn
    with patch.object(db_service, "get_db", return_value=conn), \
         patch.object(db_service, "_find_canonical_finding", return_value=canonical), \
         patch.object(db_service.psycopg2.extras, "execute_batch") as batch:
        db_service.insert_findings("u1", 5, 2, [finding])
    return batch


def _f(**kw):
    base = {"title": "detected-aws-access-key-id-value", "severity": "HIGH", "scanner": "semgrep", "file": "ec2.tf",
            "line": 2, "rule": "r", "cwe": "CWE-798", "description": "d",
            "false_positive_reason": "Matches a publicly documented example credential."}
    base.update(kw)
    return base


def test_new_false_positive_is_stored_dismissed_with_reason_and_dropped_from_the_response():
    f = _f()
    batch = _insert(f, None)
    row = batch.call_args_list[0].args[2][0]
    assert "False Positive" in row and "SecureFlow (auto)" in row
    assert any("Auto-detected false positive: Matches a publicly" in str(c) for c in row)
    assert f["status"] == "False Positive"
    assert db_service.drop_false_positives([f, {"title": "real", "status": "Open"}]) == [{"title": "real", "status": "Open"}]


def test_untouched_open_canonical_is_dismissed_on_rescan_so_existing_lists_clean_up():
    f = _f()
    batch = _insert(f, {"id": 3, "status": "Open", "owner": None, "notes": None})
    sqls = [c.args[1] for c in batch.call_args_list if len(c.args) > 1 and isinstance(c.args[1], str)]
    assert any("SET status = 'False Positive'" in s and "status = 'Open' AND owner IS NULL AND notes IS NULL" in s for s in sqls)
    assert f["status"] == "False Positive" and f["duplicate_of"] == 3


def test_a_finding_a_human_has_touched_is_never_changed_by_the_detector():
    f = _f()
    batch = _insert(f, {"id": 3, "status": "Triaged", "owner": "amit", "notes": "fixing"})
    sqls = [c.args[1] for c in batch.call_args_list if len(c.args) > 1 and isinstance(c.args[1], str)]
    assert not any("SET status = 'False Positive'" in s for s in sqls)
    assert f["status"] == "Triaged"


class _Cur:
    def __init__(self, sink): self.sink = sink
    def execute(self, sql, params=None): self.sink.append(sql)
    def fetchone(self): return {"total": 0}
    def fetchall(self): return []
    def __enter__(self): return self
    def __exit__(self, *a): return False


class _Conn:
    def __init__(self, sink): self.sink = sink
    def cursor(self): return _Cur(self.sink)
    def __enter__(self): return self
    def __exit__(self, *a): return False


def _sql_for(**kw):
    sink = []
    with patch.object(db_service, "get_db", lambda: _Conn(sink)):
        db_service.list_findings("u", **kw)
    return " ".join(sink)


def test_findings_list_hides_false_positives_by_default():
    assert "f.status <> 'False Positive'" in _sql_for()


def test_false_positive_filter_and_explicit_flag_show_them():
    assert "f.status <> 'False Positive'" not in _sql_for(status="False Positive")
    assert "f.status <> 'False Positive'" not in _sql_for(include_false_positives=True)


def test_counts_in_projects_scans_and_trend_exclude_false_positives():
    import inspect
    src = inspect.getsource(db_service)
    assert "COUNT(f.id) FILTER (WHERE f.status IS DISTINCT FROM 'False Positive')" in src
    assert "COUNT(f.id)\n" not in src and "COUNT(f.id) AS" not in src
