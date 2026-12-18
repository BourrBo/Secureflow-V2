import hashlib
import os
import tempfile

from config.scan_filters import (
    is_placeholder_secret,
    meets_min_confidence,
    semgrep_exclude_patterns,
    trivy_ignore_unfixed,
)
from secret_detection.scanner import scan_directory_for_secrets

AWS_ACCESS_KEY_ID = "AKIA" + hashlib.sha256(b"secureflow scan filter test key").hexdigest()[:16].upper()


def test_default_excludes_cover_vendored_and_minified(monkeypatch):
    monkeypatch.delenv("SAST_EXCLUDE_PATHS", raising=False)
    monkeypatch.delenv("SAST_EXCLUDE_TESTS", raising=False)
    p = semgrep_exclude_patterns()
    assert "node_modules" in p and "*.min.js" in p and "tests" not in p     # tests are opt-in


def test_exclude_tests_is_opt_in(monkeypatch):
    monkeypatch.setenv("SAST_EXCLUDE_TESTS", "true")
    assert {"tests", "__tests__", "*.spec.*"} <= set(semgrep_exclude_patterns())


def test_custom_exclude_list(monkeypatch):
    monkeypatch.setenv("SAST_EXCLUDE_PATHS", "legacy, generated")
    monkeypatch.delenv("SAST_EXCLUDE_TESTS", raising=False)
    assert semgrep_exclude_patterns() == ["legacy", "generated"]


def test_confidence_threshold(monkeypatch):
    monkeypatch.setenv("SAST_MIN_CONFIDENCE", "HIGH")
    assert meets_min_confidence("HIGH") and not meets_min_confidence("MEDIUM") and meets_min_confidence(None)


def test_trivy_flag(monkeypatch):
    monkeypatch.delenv("SCA_IGNORE_UNFIXED", raising=False)
    assert trivy_ignore_unfixed() is False
    monkeypatch.setenv("SCA_IGNORE_UNFIXED", "true")
    assert trivy_ignore_unfixed() is True


def test_placeholder_detection(monkeypatch):
    monkeypatch.delenv("SECRETS_SKIP_PLACEHOLDERS", raising=False)
    for v in ("changeme", "YOUR_API_KEY", "${SECRET_KEY}", "<your-token>", "xxxxxxxxxxxx", "example-key"):
        assert is_placeholder_secret(v), v
    assert not is_placeholder_secret(AWS_ACCESS_KEY_ID)
    monkeypatch.setenv("SECRETS_SKIP_PLACEHOLDERS", "false")
    assert not is_placeholder_secret("changeme")


def test_secret_scanner_skips_placeholders_but_keeps_real_secret(monkeypatch):
    monkeypatch.delenv("SECRETS_SKIP_PLACEHOLDERS", raising=False)
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, ".env.example"), "w") as fh:
            fh.write('API_KEY="changeme"\nDB="${DATABASE_URL}"\n')
        with open(os.path.join(d, "real.py"), "w") as fh:
            fh.write(f'AWS_KEY = "{AWS_ACCESS_KEY_ID}"\n')
        res = scan_directory_for_secrets(d)
    files = {f.file_path for f in res.findings}
    assert "real.py" in files
    assert ".env.example" not in files
