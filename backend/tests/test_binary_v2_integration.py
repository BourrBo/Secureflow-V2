"""
SecureFlow V2 integration of the APK / EXE modules: signed-licence gating (`require_module`),
module list, and the shared Finding enrichment. Real FastAPI TestClient and real analyzers;
only authentication and the database writes are stubbed.
"""
import base64
import json
import os
import sys
from datetime import date, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from services import license_service  # noqa: E402
from services.license_service import ALL_MODULES, canonical_payload  # noqa: E402
from tests import pe_builder as pb  # noqa: E402

APK_FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures", "TestActivity.apk")
H = {"Authorization": "Bearer x"}


def _sign(key, modules):
    payload = {
        "license_id": "t-1", "customer": "Acme", "issued_at": date.today().isoformat(),
        "expires_at": (date.today() + timedelta(days=30)).isoformat(), "modules": list(modules),
    }
    return {"payload": payload, "signature": base64.b64encode(key.sign(canonical_payload(payload))).decode()}


@pytest.fixture
def env(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    lic = tmp_path / "license.json"
    monkeypatch.setenv("SECUREFLOW_LICENSE_PUBKEY", base64.b64encode(pub).decode())
    monkeypatch.setenv("SECUREFLOW_LICENSE_FILE", str(lic))
    monkeypatch.setenv("SECUREFLOW_LICENSE_MODE", "enforce")
    from services import auth_service

    monkeypatch.setattr(auth_service, "_resolve_principal",
                        lambda c, k: auth_service.Principal(user_id="user-1", auth_method="session"))
    license_service._cache.update(key=None, state=None)

    import routes.binary as rb

    saved = []
    monkeypatch.setattr(rb, "get_or_create_project", lambda uid, name, source_type, **k: 7)
    monkeypatch.setattr(rb, "create_scan", lambda uid, pid, kind: 42)
    monkeypatch.setattr(rb, "finish_scan", lambda uid, sid, status: None)
    monkeypatch.setattr(rb, "insert_findings", lambda uid, sid, pid, f: saved.append(f))
    app = FastAPI()
    app.include_router(rb.router)
    c = TestClient(app)
    c.key, c.lic, c.saved = key, lic, saved
    return c


def _license(c, modules):
    c.lic.write_text(json.dumps(_sign(c.key, modules)))
    license_service._cache.update(key=None, state=None)


def _post_apk(c):
    with open(APK_FIXTURE, "rb") as f:
        return c.post("/api/apk/scan-local", headers=H, files={"file": ("a.apk", f.read())})


def _post_exe(c):
    return c.post("/api/exe/scan-local", headers=H, files={"file": ("a.exe", pb.build_pe(dll_chars=0))})


class TestModules:
    def test_apk_and_exe_are_licensable_modules(self):
        assert "apk" in ALL_MODULES and "exe" in ALL_MODULES

    def test_scan_type_registered(self):
        from services.db_service import VALID_SCAN_TYPES
        assert {"apk", "exe"} <= VALID_SCAN_TYPES


class TestLicenceGate:
    def test_no_licence_in_enforce_mode_blocks_both(self, env):
        for r in (_post_apk(env), _post_exe(env)):
            assert r.status_code == 403 and r.json()["detail"]["code"] == "module_not_licensed"
        assert env.saved == []

    def test_sast_only_licence_does_not_unlock_binary_modules(self, env):
        _license(env, ["sast", "sca", "iac", "secrets", "container", "dast"])  # a pre-existing 6-module licence
        r = _post_apk(env)
        assert r.status_code == 403 and r.json()["detail"]["module"] == "apk"
        assert _post_exe(env).json()["detail"]["module"] == "exe"

    def test_apk_licence_unlocks_apk_only(self, env):
        _license(env, ["apk"])
        r = _post_apk(env)
        assert r.status_code == 200 and r.json()
        assert _post_exe(env).status_code == 403

    def test_exe_licence_unlocks_exe_only(self, env):
        _license(env, ["exe"])
        r = _post_exe(env)
        assert r.status_code == 200 and any(f["rule"] == "exe-no-aslr" for f in r.json())
        assert _post_apk(env).status_code == 403

    def test_wildcard_licence_unlocks_both(self, env):
        _license(env, ["*"])
        assert _post_apk(env).status_code == 200 and _post_exe(env).status_code == 200

    def test_licence_off_mode_allows_everything(self, env, monkeypatch):
        monkeypatch.setenv("SECUREFLOW_LICENSE_MODE", "off")
        license_service._cache.update(key=None, state=None)
        assert _post_apk(env).status_code == 200

    def test_unauthenticated_is_401_not_403(self, env, monkeypatch):
        from fastapi import HTTPException
        from services import auth_service

        def deny(c, k):
            raise HTTPException(status_code=401, detail="no")

        monkeypatch.setattr(auth_service, "_resolve_principal", deny)
        with open(APK_FIXTURE, "rb") as f:
            r = env.post("/api/apk/scan-local", files={"file": ("a.apk", f.read())})
        assert r.status_code == 401


class TestFindingsShape:
    def test_findings_carry_references_and_validate(self, env):
        _license(env, ["*"])
        r = _post_apk(env)
        assert r.status_code == 200
        stored = env.saved[0]
        assert stored and all(f["scanner"] == "apk" for f in stored)
        assert all(isinstance(f.get("references"), list) for f in stored)
        assert any(f["references"] for f in stored)  # CWE/OWASP links, like the other V2 parsers

    def test_license_can_be_issued_for_all_modules(self):
        # scripts/issue_license.py --modules all expands to ALL_MODULES
        assert set(ALL_MODULES) >= {"sast", "sca", "iac", "secrets", "container", "dast", "apk", "exe"}
