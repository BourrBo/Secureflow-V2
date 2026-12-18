"""Signed license verification + the require_module gate (real Ed25519 keys,
real FastAPI TestClient; only the auth lookup is stubbed)."""

import base64
import json
from datetime import date, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from services import license_service
from services.entitlements import require_module
from services.license_service import canonical_payload, get_license, verify_license_document


def _keypair():
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return k, base64.b64encode(pub).decode()


def _sign(key, modules=("sast",), days=30, **extra):
    payload = {
        "license_id": "t-1", "customer": "Acme", "issued_at": date.today().isoformat(),
        "expires_at": (date.today() + timedelta(days=days)).isoformat(), "modules": list(modules), **extra,
    }
    return {"payload": payload, "signature": base64.b64encode(key.sign(canonical_payload(payload))).decode()}


def test_valid_license_allows_only_listed_modules():
    key, _ = _keypair()
    st = verify_license_document(_sign(key, ["sast", "iac"]), key.public_key())
    assert st.valid and st.allows("sast") and st.allows("iac")
    assert not st.allows("dast") and not st.allows("sca")


def test_wildcard_license():
    key, _ = _keypair()
    st = verify_license_document(_sign(key, ["*"]), key.public_key())
    assert all(st.allows(m) for m in ("sast", "sca", "iac", "secrets", "container", "dast"))


def test_tampering_with_modules_breaks_signature():
    key, _ = _keypair()
    doc = _sign(key, ["sast"])
    doc["payload"]["modules"] = ["sast", "dast"]                 # customer edits the file
    st = verify_license_document(doc, key.public_key())
    assert not st.valid and not st.allows("dast") and "invalid" in st.error.lower()


def test_tampering_with_expiry_breaks_signature():
    key, _ = _keypair()
    doc = _sign(key, ["sast"], days=-5)
    doc["payload"]["expires_at"] = "2099-01-01"
    assert not verify_license_document(doc, key.public_key()).valid


def test_license_signed_by_someone_else_is_rejected():
    mine, _ = _keypair()
    attacker, _ = _keypair()
    assert not verify_license_document(_sign(attacker), mine.public_key()).valid


def test_expired_license_is_rejected_with_clear_message():
    key, _ = _keypair()
    st = verify_license_document(_sign(key, days=-1), key.public_key())
    assert not st.valid and "expired" in st.error.lower() and not st.allows("sast")


def test_garbage_document_does_not_crash():
    key, _ = _keypair()
    for doc in ({}, {"payload": 1}, {"payload": {}, "signature": "!!!"}, {"signature": "x"}):
        assert not verify_license_document(doc, key.public_key()).valid


@pytest.fixture
def client(tmp_path, monkeypatch):
    key, pub_b64 = _keypair()
    lic = tmp_path / "license.json"
    monkeypatch.setenv("SECUREFLOW_LICENSE_PUBKEY", pub_b64)
    monkeypatch.setenv("SECUREFLOW_LICENSE_FILE", str(lic))
    # stub only authentication: every request is "user-1" with unrestricted scopes
    from services import auth_service
    monkeypatch.setattr(auth_service, "_resolve_principal",
                        lambda c, k: auth_service.Principal(user_id="user-1", auth_method="session"))
    license_service._cache.update(key=None, state=None)

    app = FastAPI()

    @app.post("/scan/sast")
    def sast(user_id: str = Depends(require_module("sast"))):
        return {"ok": user_id}

    @app.post("/scan/dast")
    def dast(user_id: str = Depends(require_module("dast", scope=None))):
        return {"ok": user_id}

    from routes.license import router
    app.include_router(router)
    return TestClient(app), key, lic


def test_off_mode_enables_everything_like_before(client, monkeypatch):
    c, _, _ = client
    monkeypatch.delenv("SECUREFLOW_LICENSE_MODE", raising=False)
    assert c.post("/scan/sast", headers={"Authorization": "Bearer x"}).status_code == 200
    assert c.post("/scan/dast", headers={"Authorization": "Bearer x"}).status_code == 200


def test_enforce_without_license_file_blocks_everything(client, monkeypatch):
    c, _, _ = client
    monkeypatch.setenv("SECUREFLOW_LICENSE_MODE", "enforce")
    r = c.post("/scan/sast", headers={"Authorization": "Bearer x"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "module_not_licensed"


def test_enforce_sast_only_license(client, monkeypatch):
    c, key, lic = client
    monkeypatch.setenv("SECUREFLOW_LICENSE_MODE", "enforce")
    lic.write_text(json.dumps(_sign(key, ["sast"])))
    h = {"Authorization": "Bearer x"}
    assert c.post("/scan/sast", headers=h).status_code == 200
    r = c.post("/scan/dast", headers=h)
    assert r.status_code == 403 and r.json()["detail"]["module"] == "dast"
    info = c.get("/api/license", headers=h).json()
    assert info["modules"] == ["sast"] and info["valid"] and info["customer"] == "Acme"


def test_renewed_license_is_picked_up_without_restart(client, monkeypatch):
    c, key, lic = client
    monkeypatch.setenv("SECUREFLOW_LICENSE_MODE", "enforce")
    h = {"Authorization": "Bearer x"}
    lic.write_text(json.dumps(_sign(key, ["sast"])))
    assert c.post("/scan/dast", headers=h).status_code == 403
    import os, time
    lic.write_text(json.dumps(_sign(key, ["sast", "dast"])))
    os.utime(lic, (time.time() + 5, time.time() + 5))             # force a distinct mtime
    assert c.post("/scan/dast", headers=h).status_code == 200


def test_unauthenticated_request_is_still_401_not_403(client, monkeypatch):
    c, key, lic = client
    from services import auth_service
    from fastapi import HTTPException

    def deny(c_, k_):
        raise HTTPException(status_code=401, detail="Not authenticated")
    monkeypatch.setattr(auth_service, "_resolve_principal", deny)
    monkeypatch.setenv("SECUREFLOW_LICENSE_MODE", "enforce")
    lic.write_text(json.dumps(_sign(key, ["sast"])))
    assert c.post("/scan/sast").status_code == 401


# ── delivered (protected) build: env vars must not be able to switch it off ──

def test_protected_build_ignores_env_override_and_env_pubkey(tmp_path, monkeypatch):
    real_key, real_pub = _keypair()
    attacker_key, attacker_pub = _keypair()

    class Flags:                    # what Dockerfile.protected generates
        ENFORCE = True
        PUBKEY = real_pub

    monkeypatch.setattr(license_service, "_bf", Flags)
    monkeypatch.setenv("SECUREFLOW_LICENSE_MODE", "off")            # customer tries to disable
    monkeypatch.setenv("SECUREFLOW_LICENSE_PUBKEY", attacker_pub)   # ...or swap in their own key
    lic = tmp_path / "license.json"
    monkeypatch.setenv("SECUREFLOW_LICENSE_FILE", str(lic))
    license_service._cache.update(key=None, state=None)

    assert license_service._mode() == "enforce"
    assert not get_license().allows("sast")                          # no license file -> nothing

    lic.write_text(json.dumps(_sign(attacker_key, ["*"])))           # self-signed 'all modules'
    license_service._cache.update(key=None, state=None)
    assert not get_license().allows("sast")

    lic.write_text(json.dumps(_sign(real_key, ["sast"])))            # genuine one
    license_service._cache.update(key=None, state=None)
    st = get_license()
    assert st.allows("sast") and not st.allows("dast")
