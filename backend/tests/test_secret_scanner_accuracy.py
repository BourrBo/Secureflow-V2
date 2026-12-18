"""Secret scanner accuracy + speed regressions (Juice Shop: 26,611 findings / 1 hour -> 9 / seconds)."""

import hashlib
import time

import pytest

from secret_detection.scanner import scan_directory_for_secrets
from services import db_service

RANDOM_40 = hashlib.sha256(b"secureflow test AWS secret").hexdigest()[:40]
RANDOM_16 = "Xk93Lm2Qa8Zp7Rt1"
AWS_ACCESS_KEY_ID = "AKIA" + hashlib.sha256(b"secureflow test AWS access key").hexdigest()[:16].upper()


@pytest.fixture(autouse=True)
def _defaults(monkeypatch):
    for name in ("SECRETS_SKIP_PLACEHOLDERS", "SECRETS_MAX_FILE_BYTES", "SECRETS_MAX_FINDINGS",
                 "SECRETS_MAX_SCAN_SECONDS", "SECRETS_SKIP_LOW_SIGNAL_PATHS"):
        monkeypatch.delenv(name, raising=False)


def _scan(tmp_path, files: dict[str, str], **kw):
    for rel, body in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    return scan_directory_for_secrets(str(tmp_path), **kw)


def _rules(result):
    return {(f.file_path, f.rule_id) for f in result.findings}


def test_git_sha_and_integrity_hashes_are_not_secrets(tmp_path):
    res = _scan(tmp_path, {
        ".github/workflows/ci.yml": "uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 #v7\n",
        "package-lock.json.bak": '"integrity": "sha512-YQ+BmxuTgd6UXZW3+ICGfyqRyHXVlD5GtQr5+qjiNW7bF0cqrzX500HVXPBOvgXb5YnzDd+h0zqyv61KUD7+Sg==",\n',
        "app.ts": 'const sha = "3d3c42e5aac5ba805825da76410c181273ba90b1"\n',
    })
    assert res.findings == []


def test_aws_secret_key_requires_variable_name_context(tmp_path):
    res = _scan(tmp_path, {
        "a.py": f'AWS_SECRET_ACCESS_KEY = "{RANDOM_40}"\n',
        "b.py": f'x = "{RANDOM_40}"\n',
    })
    assert ("a.py", "aws-secret-key") in _rules(res)
    assert not any(f.file_path == "b.py" for f in res.findings)


def test_generic_assignment_ignores_identifiers_keeps_real_values(tmp_path):
    res = _scan(tmp_path, {
        "src/a.ts": "const o = { password: hashedpassword, token: getToken }\n",
        "src/b.ts": f"const o = {{ password: '{RANDOM_16}' }}\n",
    })
    assert ("src/b.ts", "generic-api-key-assignment") in _rules(res)
    assert not any(f.file_path == "src/a.ts" for f in res.findings)


def test_test_and_locale_files_only_get_high_precision_rules(tmp_path):
    jwt = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
           "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
    body = f"password: '{RANDOM_16}'\ntoken = '{jwt}'\nk = '{AWS_ACCESS_KEY_ID}'\n"
    res = _scan(tmp_path, {"test/a.spec.ts": body, "src/assets/i18n/de.json": f'{{"password": "{RANDOM_16}"}}'})
    assert _rules(res) == {("test/a.spec.ts", "aws-access-key")}


def test_low_signal_filter_can_be_turned_off(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETS_SKIP_LOW_SIGNAL_PATHS", "false")
    res = _scan(tmp_path, {"test/a.spec.ts": f"password: '{RANDOM_16}'\n"})
    assert ("test/a.spec.ts", "generic-api-key-assignment") in _rules(res)


def test_entropy_only_fires_on_secret_like_keys(tmp_path):
    res = _scan(tmp_path, {
        "cfg.py": 'SECRET_SIGNING_KEY = "q8Zr3LmX9vB2nT7yHc4WpD6sKfJ1aGe5"\n',
        "ok.py": 'description = "q8Zr3LmX9vB2nT7yHc4WpD6sKfJ1aGe5"\n'
                 'BeeTokenAddress = "0x36435796Ca9be2bf150CE0dECc2D8Fab5C4d6E13"\n'
                 'credentialID = "VfPGsco9UbQv4890ndfO6Go1PCtZ9yEFGWyseVvk4-Y"\n'
                 'auth_token_name = "some_long_snake_case_identifier_value"\n',
    })
    assert ("cfg.py", "entropy-generic") in _rules(res)
    assert not any(f.file_path == "ok.py" for f in res.findings)


def test_hardcoded_crypto_secret_is_detected(tmp_path):
    res = _scan(tmp_path, {"lib/sec.ts": "export const hmac = (d) => crypto.createHmac('sha256', 'pa4qacea4VK9t9nGv7yZtwmj').update(d)\n"})
    assert ("lib/sec.ts", "hardcoded-crypto-secret") in _rules(res)


def test_private_key_and_vendor_token_found_even_when_minified(tmp_path):
    blob = ("var a=" + "x" * 400 + ";") * 20 + f'k="{AWS_ACCESS_KEY_ID}";' + "password:'" + RANDOM_16 + "'"
    res = _scan(tmp_path, {"static/app.js": blob})
    assert _rules(res) == {("static/app.js", "aws-access-key")}


def test_lockfiles_minified_assets_and_oversize_files_are_skipped(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETS_MAX_FILE_BYTES", "2000")
    res = _scan(tmp_path, {
        "yarn.lock": f'k "{AWS_ACCESS_KEY_ID}"\n',
        "dist/x.js": f'k="{AWS_ACCESS_KEY_ID}"\n',
        "a.min.js": f'k="{AWS_ACCESS_KEY_ID}"\n',
        "big.txt": f'k="{AWS_ACCESS_KEY_ID}"\n' + "z" * 5000,
    })
    assert res.findings == [] and res.skipped_files >= 1


def test_allowlist_marker_and_placeholders(tmp_path):
    res = _scan(tmp_path, {"a.py": f'k = "{AWS_ACCESS_KEY_ID}"  # secureflow:allow\napi_key = "changeme"\n'})
    assert res.findings == []


def test_finding_cap_truncates(tmp_path, monkeypatch):
    monkeypatch.setenv("SECRETS_MAX_FINDINGS", "3")
    files = {f"f{i}.py": f'k = "{AWS_ACCESS_KEY_ID}"\n' for i in range(20)}
    res = _scan(tmp_path, files)
    assert res.truncated and 3 <= len(res.findings) < 20


def test_large_noisy_repo_scans_fast(tmp_path):
    noisy = "\n".join(f'"integrity": "sha512-{i:04d}YQ+BmxuTgd6UXZW3+ICGfyqRyHXVlD5GtQr5+qjiNW7bF0cqrz==",' for i in range(200))
    files = {f"mod{i}/data.json": "{" + noisy + "}" for i in range(400)}
    start = time.monotonic()
    res = _scan(tmp_path, files)
    assert time.monotonic() - start < 20
    assert res.findings == []


# ---------------------------------------------------------------- database batching
class _Cur:
    def __init__(self, rows):
        self.rows, self.executed = rows, []

    def __enter__(self): return self
    def __exit__(self, *a): return False
    def execute(self, sql, params=None): self.executed.append((sql, params))
    def fetchall(self): return self.rows
    def fetchone(self): raise AssertionError("per-finding query must not run for a prefetched fingerprint")


class _Conn:
    def __init__(self, rows):
        self.cur = _Cur(rows)
    def cursor(self): return self.cur


def test_prefetch_replaces_per_finding_lookups():
    rows = [
        {"id": 5, "status": "Open", "owner": None, "notes": None, "fingerprint": "fp1", "unique_id_from_tool": None},
        {"id": 9, "status": "Fixed", "owner": "me", "notes": "n", "fingerprint": "fp1", "unique_id_from_tool": None},
    ]
    conn = _Conn(rows)
    cache = db_service._prefetch_canonical_findings(conn, "u", 1, ["fp1", "fp2", "fp1"])
    assert len(conn.cur.executed) == 1                     # one query for all fingerprints
    hit = db_service._find_canonical_finding(conn, "u", 1, "fp1", None, cache=cache)
    assert hit["id"] == 5                                   # lowest id wins, like ORDER BY id LIMIT 1
    assert db_service._find_canonical_finding(conn, "u", 1, "fp2", None, cache=cache) is None
    assert len(conn.cur.executed) == 1                      # lookups were served from the cache
