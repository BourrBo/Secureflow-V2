"""utils/code_context.py -- the helper that fixes 'line number / vulnerable
code missing from the report'. Real temp files, no external tools."""

import hashlib
import os

from utils.code_context import MAX_LINE_CHARS, get_code_context, redact_line

AWS_ACCESS_KEY_ID = "AKIA" + hashlib.sha256(b"secureflow code context test key").hexdigest()[:16].upper()


def _repo(tmp_path):
    (tmp_path / "terraform" / "azure").mkdir(parents=True)
    f = tmp_path / "terraform" / "azure" / "key_vault.tf"
    f.write_text("\n".join(f"line {i}" for i in range(1, 21)), encoding="utf-8")
    return str(tmp_path)


def test_relative_path_is_resolved_against_scan_root_not_process_cwd(tmp_path, monkeypatch):
    base = _repo(tmp_path)
    monkeypatch.chdir("/")        # the old bug: relative path opened from the API's cwd
    rows = get_code_context(base, "terraform/azure/key_vault.tf", 10, 10, context=1)
    assert [r["ln"] for r in rows] == [9, 10, 11]
    assert [r["highlight"] for r in rows] == [False, True, False]


def test_checkov_style_leading_slash_path(tmp_path):
    base = _repo(tmp_path)
    rows = get_code_context(base, "/terraform/azure/key_vault.tf", 3, 4, context=0)
    assert [r["code"] for r in rows] == ["line 3", "line 4"]


def test_windows_backslash_path(tmp_path):
    base = _repo(tmp_path)
    assert get_code_context(base, "terraform\\azure\\key_vault.tf", 1, 1, context=0)[0]["code"] == "line 1"


def test_path_traversal_is_refused(tmp_path):
    base = _repo(tmp_path)
    secret = tmp_path.parent / "outside_secret.txt"
    secret.write_text("TOP SECRET", encoding="utf-8")
    assert get_code_context(base, "../outside_secret.txt", 1, 1) == []


def test_symlink_escaping_scan_root_is_refused(tmp_path):
    base = _repo(tmp_path)
    outside = tmp_path.parent / "outside2.txt"
    outside.write_text("TOP SECRET", encoding="utf-8")
    os.symlink(outside, os.path.join(base, "link.txt"))
    assert get_code_context(base, "link.txt", 1, 1) == []


def test_missing_file_or_bad_line_returns_empty(tmp_path):
    base = _repo(tmp_path)
    assert get_code_context(base, "nope.py", 1, 1) == []
    assert get_code_context(base, "terraform/azure/key_vault.tf", 0, 0) == []
    assert get_code_context(base, "terraform/azure/key_vault.tf", 999, 999) == []
    assert get_code_context(None, "x.py", 1, 1) == []


def test_huge_lines_and_tall_blocks_are_capped(tmp_path):
    f = tmp_path / "big.js"
    f.write_text("x" * 5000 + "\n" + "\n".join(f"l{i}" for i in range(100)), encoding="utf-8")
    rows = get_code_context(str(tmp_path), "big.js", 1, 90, context=0)
    assert len(rows[0]["code"]) <= MAX_LINE_CHARS + 2
    assert len(rows) <= 15


def test_secret_lines_are_redacted():
    assert "supersecretvalue" not in redact_line('password = "supersecretvalue"')
    key_with_suffix = AWS_ACCESS_KEY_ID + "12345"
    assert key_with_suffix not in redact_line(f"key: {key_with_suffix}")
    assert "BEGIN" in redact_line("-----BEGIN RSA PRIVATE KEY-----") and "REDACTED" in redact_line("-----BEGIN RSA PRIVATE KEY-----")


def test_redact_flag_applies_to_snippet(tmp_path):
    f = tmp_path / "cfg.py"
    f.write_text('API_TOKEN = "abcd1234efgh5678ijkl9012mnop"\n', encoding="utf-8")
    rows = get_code_context(str(tmp_path), "cfg.py", 1, 1, redact=True)
    assert "abcd1234efgh5678ijkl9012mnop" not in rows[0]["code"]


def test_aws_access_key_id_is_masked_even_though_it_is_only_20_chars():
    out = redact_line(f"export AWS_ACCESS_KEY_ID={AWS_ACCESS_KEY_ID}")
    assert AWS_ACCESS_KEY_ID not in out and "AKIA" in out


def test_other_well_known_credential_shapes_are_masked():
    for secret in ("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "xoxb-1234567890-abcdefghij", "sk-abcdefghijklmnopqrstuvwxyz"):
        assert secret not in redact_line(f"token: {secret}")


def test_secret_finding_detection_for_any_scanner():
    from utils.code_context import looks_like_secret_finding as f
    assert f("terraform.lang.detected-aws-access-key-id-value", "CWE-000")
    assert f("some.rule", "CWE-798")
    assert f("aws-provider-static-credentials", None)
    assert not f("python.sql-injection", "CWE-89")
