"""
Tests for the APK / EXE static analyzers, parser, upload intake, and routes.
Nothing here executes a binary.
"""
import hashlib
import io
import os
import random
import shutil
import sys
import zipfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tests import pe_builder as pb  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
AWS_ACCESS_KEY_ID = "AKIA" + hashlib.sha256(b"secureflow binary test key").hexdigest()[:16].upper()
APK_FIXTURE = os.path.join(FIXTURES, "TestActivity.apk")


def _rules(result):
    return {f["rule"] for f in result["findings"]}


def _by_rule(result, rule):
    return [f for f in result["findings"] if f["rule"] == rule]


def _write(tmp_path, name, data):
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


# ───────────────────────────── PE analyzer ─────────────────────────────────

class TestPeAnalyzer:
    def analyze(self, tmp_path, data):
        from scanners.exe_scanner import analyze_pe
        return analyze_pe(_write(tmp_path, "t.exe", data))

    def test_hardened_binary_has_no_mitigation_findings(self, tmp_path):
        # DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT | GUARD_CF
        r = self.analyze(tmp_path, pb.build_pe(dll_chars=0x0040 | 0x0020 | 0x0100 | 0x4000, signed=True))
        rules = _rules(r)
        assert not rules & {"exe-no-aslr", "exe-no-dep", "exe-no-cfg", "exe-no-high-entropy-aslr", "exe-unsigned"}

    def test_missing_mitigations_and_unsigned_are_flagged(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe(dll_chars=0))
        assert {"exe-no-aslr", "exe-no-dep", "exe-no-cfg", "exe-unsigned"} <= _rules(r)
        assert _by_rule(r, "exe-no-aslr")[0]["severity"] == "MEDIUM"

    def test_signature_directory_presence_clears_unsigned(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe(signed=True))
        assert "exe-unsigned" not in _rules(r)

    def test_packer_section_name_detected(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe(sections=[("UPX0", b"\x00" * 64, pb.SCN_CODE_EXEC_READ)]))
        f = _by_rule(r, "exe-packed")
        assert f and "UPX" in f[0]["title"] and f[0]["confidence"] == "LOW"

    def test_high_entropy_section_detected(self, tmp_path):
        rnd = random.Random(1234)
        blob = bytes(rnd.getrandbits(8) for _ in range(8192))
        r = self.analyze(tmp_path, pb.build_pe(sections=[(".text", b"\xC3" * 32, pb.SCN_CODE_EXEC_READ),
                                                          (".blob", blob, pb.SCN_DATA_R)]))
        assert "exe-high-entropy" in _rules(r)

    def test_low_entropy_section_not_flagged(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe(sections=[(".text", b"\x90" * 8192, pb.SCN_CODE_EXEC_READ)]))
        assert "exe-high-entropy" not in _rules(r)

    def test_writable_executable_section_detected(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe(sections=[(".text", b"\xC3" * 16, pb.SCN_RWX)]))
        assert "exe-writable-executable-section" in _rules(r)

    def test_entry_point_outside_sections(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe(entry_in_first_section=False))
        assert "exe-entrypoint-outside-sections" in _rules(r)

    def test_process_injection_imports(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe(imports={"kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "ExitProcess"]}))
        f = _by_rule(r, "exe-cap-process-injection")
        assert f and f[0]["severity"] == "HIGH"
        assert "indicator" in f[0]["description"].lower()  # must not claim it is malware

    def test_single_benign_api_does_not_trigger_capability(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe(imports={"kernel32.dll": ["WriteProcessMemory", "ExitProcess"]}))
        assert "exe-cap-process-injection" not in _rules(r)

    def test_unsafe_functions_grouped_by_severity(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe(imports={"msvcrt.dll": ["gets", "strcpy", "strncpy", "printf"]}))
        assert _by_rule(r, "exe-unsafe-functions-high")[0]["affected_path"] == "gets"
        assert "strcpy" in _by_rule(r, "exe-unsafe-functions-medium")[0]["affected_path"]
        assert "strncpy" in _by_rule(r, "exe-unsafe-functions-low")[0]["affected_path"]

    def test_hardcoded_secret_in_strings(self, tmp_path):
        data = f"config: {AWS_ACCESS_KEY_ID}\x00".encode() + b"\x00" * 64
        r = self.analyze(tmp_path, pb.build_pe(sections=[(".rdata", data, pb.SCN_DATA_R), (".text", b"\xC3" * 16, pb.SCN_CODE_EXEC_READ)]))
        assert "aws-access-key" in _rules(r)

    def test_long_identifier_is_not_reported_as_aws_secret(self, tmp_path):
        ident = b"AccessibilityManagerAccessibilityBeanXX\x00"  # 40 chars, no digits
        r = self.analyze(tmp_path, pb.build_pe(sections=[(".rdata", ident * 5, pb.SCN_DATA_R), (".text", b"\xC3" * 16, pb.SCN_CODE_EXEC_READ)]))
        assert "aws-secret-key" not in _rules(r)

    def test_cleartext_url_and_ip_endpoint(self, tmp_path):
        data = b"http://update.evil-example.test/payload.bin\x00connect 45.33.32.156:4444\x00" + b"1.1.0.14\x00"
        r = self.analyze(tmp_path, pb.build_pe(sections=[(".rdata", data, pb.SCN_DATA_R), (".text", b"\xC3" * 16, pb.SCN_CODE_EXEC_READ)]))
        assert "exe-cleartext-urls" in _rules(r)
        ips = _by_rule(r, "exe-hardcoded-ips")
        assert ips and "45.33.32.156:4444" in ips[0]["affected_path"]
        assert "1.1.0.14" not in ips[0]["affected_path"]  # version string must not look like an IP

    def test_encoded_powershell_detected(self, tmp_path):
        data = b"powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdA==\x00"
        r = self.analyze(tmp_path, pb.build_pe(sections=[(".rdata", data, pb.SCN_DATA_R), (".text", b"\xC3" * 16, pb.SCN_CODE_EXEC_READ)]))
        assert any(f["rule"].startswith("exe-suspicious-command") for f in r["findings"])

    def test_not_a_pe_is_rejected(self, tmp_path):
        from scanners.exe_scanner import analyze_pe
        with pytest.raises(ValueError):
            analyze_pe(_write(tmp_path, "x.exe", b"\x7fELF" + b"\x00" * 100))
        with pytest.raises(ValueError):
            analyze_pe(_write(tmp_path, "y.exe", b"MZ" + b"\x00" * 200))

    def test_meta_has_sha256(self, tmp_path):
        r = self.analyze(tmp_path, pb.build_pe())
        assert len(r["meta"]["sha256"]) == 64 and r["meta"]["is_64bit"] is True


# ───────────────────────────── APK analyzer ────────────────────────────────

@pytest.mark.skipif(not os.path.exists(APK_FIXTURE), reason="APK fixture missing")
class TestApkAnalyzer:
    def test_fixture_manifest_and_signing_findings(self):
        from scanners.apk_scanner import analyze_apk
        r = analyze_apk(APK_FIXTURE)
        rules = _rules(r)
        assert {"apk-debuggable", "apk-debug-certificate", "apk-min-sdk-old", "apk-target-sdk-old"} <= rules
        assert _by_rule(r, "apk-debuggable")[0]["severity"] == "HIGH"
        assert r["meta"]["package"] == "tests.androguard"

    def test_dex_class_names_do_not_produce_secret_findings(self):
        from scanners.apk_scanner import analyze_apk
        r = analyze_apk(APK_FIXTURE)
        assert "aws-secret-key" not in _rules(r)

    def test_secret_in_assets_is_found(self, tmp_path):
        from scanners.apk_scanner import analyze_apk
        dst = tmp_path / "with_secret.apk"
        shutil.copy(APK_FIXTURE, dst)
        with zipfile.ZipFile(dst, "a") as z:
            z.writestr("assets/config.json", f'{{"aws_access_key": "{AWS_ACCESS_KEY_ID}"}}\n')
        r = analyze_apk(str(dst))
        hits = _by_rule(r, "aws-access-key")
        assert hits and hits[0]["file"] == "assets/config.json"

    def test_non_apk_zip_rejected(self, tmp_path):
        from scanners.apk_scanner import analyze_apk
        p = tmp_path / "x.apk"
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("hello.txt", "hi")
        with pytest.raises(ValueError, match="AndroidManifest"):
            analyze_apk(str(p))

    def test_not_a_zip_rejected(self, tmp_path):
        from scanners.apk_scanner import analyze_apk
        with pytest.raises(ValueError):
            analyze_apk(_write(tmp_path, "x.apk", b"not a zip at all"))


class TestApkManifestLogic:
    """Exercises exported-component logic with a hand-written manifest (no APK needed)."""

    def _fake_apk(self, manifest_xml, target_sdk=33, attrs=None, perms=()):
        from lxml import etree
        root = etree.fromstring(manifest_xml.encode())

        class Fake:
            def get_package(self): return "com.example"
            def get_attribute_value(self, tag, name): return (attrs or {}).get(name)
            def get_permissions(self): return list(perms)
            def get_android_manifest_xml(self): return root
        return Fake()

    NS = 'xmlns:android="http://schemas.android.com/apk/res/android"'

    def test_exported_components_and_launcher_exclusion(self):
        from scanners.apk_scanner import _manifest_findings
        xml = f"""<manifest {self.NS}><application>
          <activity android:name=".Main" android:exported="true"><intent-filter>
            <action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>
          <activity android:name=".Deep" android:exported="true"/>
          <service android:name="com.example.Svc" android:exported="true"/>
          <service android:name=".Guarded" android:exported="true" android:permission="com.example.PERM"/>
          <receiver android:name=".Rcv" android:exported="false"/>
          <provider android:name=".Prov" android:exported="true"/>
        </application></manifest>"""
        out = _manifest_findings(self._fake_apk(xml, attrs={"allowBackup": "false"}), 24, 33)
        by = {f["rule"]: f for f in out}
        names = {(f["rule"], f["affected_path"]) for f in out}
        assert ("apk-exported-activity", "com.example.Deep") in names
        assert ("apk-exported-activity", "com.example.Main") not in names      # launcher
        assert ("apk-exported-service", "com.example.Svc") in names
        assert ("apk-exported-service", "com.example.Guarded") not in names      # permission-protected
        assert not any(p == "com.example.Rcv" for _, p in names)                 # not exported
        assert by["apk-exported-provider"]["severity"] == "HIGH"

    def test_intent_filter_implies_export_when_attr_missing(self):
        from scanners.apk_scanner import _manifest_findings
        xml = f"""<manifest {self.NS}><application>
          <receiver android:name=".Boot"><intent-filter><action android:name="x.Y"/></intent-filter></receiver>
        </application></manifest>"""
        out = _manifest_findings(self._fake_apk(xml, attrs={"allowBackup": "false"}), 24, 30)
        assert any(f["rule"] == "apk-exported-receiver" for f in out)

    def test_debuggable_backup_cleartext_testonly(self):
        from scanners.apk_scanner import _manifest_findings
        xml = f"<manifest {self.NS}><application/></manifest>"
        attrs = {"debuggable": "true", "usesCleartextTraffic": "true", "testOnly": "true"}
        rules = {f["rule"] for f in _manifest_findings(self._fake_apk(xml, attrs=attrs), 26, 34)}
        # allowBackup unset => defaults to true
        assert {"apk-debuggable", "apk-cleartext-traffic", "apk-test-only", "apk-allow-backup"} <= rules

    def test_dangerous_permissions_severity(self):
        from scanners.apk_scanner import _manifest_findings
        xml = f"<manifest {self.NS}><application/></manifest>"
        attrs = {"allowBackup": "false"}
        high = _manifest_findings(self._fake_apk(xml, attrs=attrs, perms=["android.permission.READ_SMS"]), 26, 34)
        low = _manifest_findings(self._fake_apk(xml, attrs=attrs, perms=["android.permission.CAMERA"]), 26, 34)
        assert next(f for f in high if f["rule"] == "apk-dangerous-permissions")["severity"] == "MEDIUM"
        assert next(f for f in low if f["rule"] == "apk-dangerous-permissions")["severity"] == "LOW"

    def test_modern_clean_manifest_has_no_findings(self):
        from scanners.apk_scanner import _manifest_findings
        xml = f"<manifest {self.NS}><application/></manifest>"
        assert _manifest_findings(self._fake_apk(xml, attrs={"allowBackup": "false"}), 26, 34) == []


# ───────────────────────────── Parser / identity ───────────────────────────

class TestParserAndDedup:
    def raw(self, **kw):
        base = dict(rule="apk-exported-service", title="Exported service without permission", severity="MEDIUM",
                    description="d", cwe="CWE-926", owasp="A01:2021", iso="8.3", file="AndroidManifest.xml",
                    affected_path="com.example.A", recommendation="r", confidence="HIGH", line=0)
        base.update(kw)
        return base

    def test_normalized_findings_validate_against_finding_model(self):
        from models.finding import Finding
        from parsers.binary_parser import normalize_binary_findings
        out = normalize_binary_findings([self.raw(), self.raw(rule="x", confidence="LOW", affected_path="p")], "apk", sha256="ab" * 32)
        for d in out:
            f = Finding(**d)
            assert f.scanner == "apk" and f.iso27001_control == "8.3" and f.priority_score is not None
        assert "SHA-256" in out[0]["additional_observations"]
        assert "Heuristic" in out[1]["additional_observations"]

    def test_exact_duplicates_collapsed_but_distinct_components_kept(self):
        from parsers.binary_parser import normalize_binary_findings
        out = normalize_binary_findings([self.raw(), self.raw(), self.raw(affected_path="com.example.B")], "apk")
        assert len(out) == 2

    def test_dedup_fingerprint_distinguishes_components(self):
        from parsers.binary_parser import normalize_binary_findings
        from services.dedup_service import compute_fingerprint
        a, b = normalize_binary_findings([self.raw(), self.raw(affected_path="com.example.B")], "apk")
        assert compute_fingerprint(a, 1) != compute_fingerprint(b, 1)
        assert compute_fingerprint(a, 1) == compute_fingerprint(dict(a), 1)

    def test_unknown_iso_id_falls_back_to_scanner_default(self):
        from parsers.binary_parser import normalize_binary_findings
        out = normalize_binary_findings([self.raw(iso="99.99")], "exe")
        assert out[0]["iso27001_control"] == "8.7"


# ───────────────────────────── Upload intake ───────────────────────────────

class _Up:
    def __init__(self, name, data):
        self.filename = name
        self.file = io.BytesIO(data)


class TestUploadIntake:
    def test_valid_apk_and_exe_saved_with_server_chosen_name(self):
        from services.binary_upload_service import cleanup_binary_upload, save_binary_upload
        p, d = save_binary_upload(_Up("../../evil name.apk", b"PK\x03\x04rest"), "apk")
        try:
            assert os.path.basename(p) == "sample.apk" and os.path.isfile(p)
            assert not os.access(p, os.X_OK)
        finally:
            cleanup_binary_upload(d)
        assert not os.path.exists(d)
        p, d = save_binary_upload(_Up("Setup.EXE", b"MZ\x90\x00"), "exe")
        cleanup_binary_upload(d)

    @pytest.mark.parametrize("name,data,kind", [
        ("a.zip", b"PK\x03\x04", "apk"),          # wrong extension
        ("a.apk", b"MZ\x00\x00", "apk"),          # wrong magic
        ("a.exe", b"\x7fELF", "exe"),             # wrong magic
        ("a.txt", b"MZ", "exe"),                  # wrong extension
        ("a.apk", b"", "apk"),                    # empty
    ])
    def test_rejections(self, name, data, kind):
        from services.binary_upload_service import InvalidBinaryUpload, save_binary_upload
        before = set(os.listdir(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tmp_scans")))
        with pytest.raises(InvalidBinaryUpload):
            save_binary_upload(_Up(name, data), kind)
        after = set(os.listdir(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tmp_scans")))
        assert before == after  # nothing left behind

    def test_size_limit_enforced_while_streaming(self, monkeypatch):
        import services.binary_upload_service as svc
        monkeypatch.setitem(svc._MAX_MB, "exe", 1)
        with pytest.raises(svc.InvalidBinaryUpload, match="limit"):
            svc.save_binary_upload(_Up("big.exe", b"MZ" + b"\x00" * (2 * 1024 * 1024)), "exe")

    def test_cleanup_refuses_paths_outside_tmp_root(self, tmp_path):
        from services.binary_upload_service import cleanup_binary_upload
        victim = tmp_path / "keep"
        victim.mkdir()
        cleanup_binary_upload(str(victim))
        assert victim.exists()


# ───────────────────────────── Isolation runner ────────────────────────────

class TestIsolatedRunner:
    def test_runs_in_subprocess_and_returns_findings(self, tmp_path):
        from scanners.binary_isolated import run_isolated
        r = run_isolated("exe", _write(tmp_path, "a.exe", pb.build_pe(dll_chars=0)))
        assert "exe-no-aslr" in _rules(r)

    def test_invalid_file_raises_binary_scan_error(self, tmp_path):
        from scanners.binary_isolated import BinaryScanError, run_isolated
        with pytest.raises(BinaryScanError, match="Windows PE"):
            run_isolated("exe", _write(tmp_path, "a.exe", b"MZ" + b"\x00" * 10 + b"junk"))

    def test_timeout_kills_child(self, tmp_path, monkeypatch):
        import scanners.binary_isolated as iso
        monkeypatch.setattr(iso, "_TIMEOUT_SECONDS", 0)
        with pytest.raises(iso.BinaryScanError, match="limit"):
            iso.run_isolated("exe", _write(tmp_path, "a.exe", pb.build_pe()))

    def test_crashing_analyzer_is_contained(self, tmp_path, monkeypatch):
        import scanners.binary_isolated as iso
        monkeypatch.setitem(iso._MODULES, "exe", "scanners.does_not_exist")
        with pytest.raises(iso.BinaryScanError, match="crashed"):
            iso.run_isolated("exe", _write(tmp_path, "a.exe", pb.build_pe()))


# ───────────────────────────── HTTP routes ─────────────────────────────────

@pytest.fixture
def client(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    import routes.binary as rb

    calls = {"scans": [], "finished": [], "inserted": []}
    monkeypatch.setattr(rb, "get_or_create_project", lambda uid, name, source_type, **k: 7)
    monkeypatch.setattr(rb, "create_scan", lambda uid, pid, kind: calls["scans"].append(kind) or 42)
    monkeypatch.setattr(rb, "finish_scan", lambda uid, sid, status: calls["finished"].append(status))
    monkeypatch.setattr(rb, "insert_findings", lambda uid, sid, pid, f: calls["inserted"].append(len(f)))

    app = FastAPI()
    app.include_router(rb.router)
    for route in rb.router.routes:
        for dep in route.dependant.dependencies:
            app.dependency_overrides[dep.call] = lambda: "user-1"
    c = TestClient(app)
    c.calls = calls
    return c


class TestRoutes:
    def test_exe_scan_returns_findings_and_persists(self, client):
        data = pb.build_pe(dll_chars=0, imports={"kernel32.dll": ["VirtualAllocEx", "WriteProcessMemory"]})
        res = client.post("/api/exe/scan-local", files={"file": ("sample.exe", data, "application/octet-stream")})
        assert res.status_code == 200, res.text
        body = res.json()
        assert all(f["scanner"] == "exe" for f in body)
        assert {"exe-no-aslr", "exe-cap-process-injection"} <= {f["rule"] for f in body}
        assert client.calls["scans"] == ["exe"] and client.calls["finished"] == ["completed"]
        assert client.calls["inserted"] == [len(body)]

    @pytest.mark.skipif(not os.path.exists(APK_FIXTURE), reason="APK fixture missing")
    def test_apk_scan_returns_findings(self, client):
        with open(APK_FIXTURE, "rb") as f:
            res = client.post("/api/apk/scan-local", files={"file": ("app.apk", f.read(), "application/vnd.android.package-archive")})
        assert res.status_code == 200, res.text
        assert "apk-debuggable" in {f["rule"] for f in res.json()}
        assert client.calls["finished"] == ["completed"]

    def test_wrong_file_type_is_400_and_scan_marked_failed(self, client):
        res = client.post("/api/apk/scan-local", files={"file": ("evil.exe", b"MZ....", "application/octet-stream")})
        assert res.status_code == 400
        assert client.calls["finished"] == ["failed"]

    def test_corrupt_pe_is_400_not_500(self, client):
        res = client.post("/api/exe/scan-local", files={"file": ("bad.exe", b"MZ" + b"\x00" * 50, "application/octet-stream")})
        assert res.status_code == 400
        assert "PE" in res.json()["detail"]

    def test_temp_dirs_cleaned_up_after_requests(self, client):
        root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tmp_scans")
        before = set(os.listdir(root))
        client.post("/api/exe/scan-local", files={"file": ("a.exe", pb.build_pe(), "application/octet-stream")})
        client.post("/api/exe/scan-local", files={"file": ("a.exe", b"MZ", "application/octet-stream")})
        assert set(os.listdir(root)) == before
