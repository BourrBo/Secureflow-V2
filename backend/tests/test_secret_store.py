import json

import pytest
from cryptography.fernet import Fernet

from services.secret_store import (
    FernetSecretStore,
    SecretStoreConfigurationError,
    SecretStoreError,
    get_secret_store,
)


def _key() -> str:
    return Fernet.generate_key().decode("ascii")


def _context(organization_id: int = 12, provider: str = "github") -> dict[str, str]:
    return {
        "tenant_id": f"organization:{organization_id}",
        "purpose": f"integration:{provider}",
    }


def test_secret_store_binds_ciphertext_to_tenant_and_purpose():
    store = FernetSecretStore({"key-1": _key()}, "key-1")
    ciphertext = store.encrypt("provider-token", **_context())

    assert store.decrypt(ciphertext, **_context()) == "provider-token"
    with pytest.raises(SecretStoreError):
        store.decrypt(ciphertext, **_context(organization_id=13))
    with pytest.raises(SecretStoreError):
        store.decrypt(ciphertext, **_context(provider="gitlab"))


def test_secret_store_detects_ciphertext_tampering():
    store = FernetSecretStore({"key-1": _key()}, "key-1")
    ciphertext = store.encrypt("provider-token", **_context())
    prefix, version, key_id, token = ciphertext.split(":", 3)
    changed = "A" if token[-8] != "A" else "B"
    tampered = f"{prefix}:{version}:{key_id}:{token[:-8]}{changed}{token[-7:]}"

    with pytest.raises(SecretStoreError):
        store.decrypt(tampered, **_context())


def test_secret_store_rotates_keys_without_losing_old_ciphertext():
    old_key = _key()
    new_key = _key()
    old_store = FernetSecretStore({"key-old": old_key}, "key-old")
    ciphertext = old_store.encrypt("provider-token", **_context())
    rotated_store = FernetSecretStore(
        {"key-old": old_key, "key-new": new_key},
        "key-new",
    )

    assert rotated_store.needs_reencryption(ciphertext)
    rewrapped = rotated_store.reencrypt(ciphertext, **_context())
    assert rewrapped.startswith("sfsec:v1:key-new:")
    assert rotated_store.decrypt(rewrapped, **_context()) == "provider-token"

    store_without_old_key = FernetSecretStore({"key-new": new_key}, "key-new")
    with pytest.raises(SecretStoreConfigurationError):
        store_without_old_key.decrypt(ciphertext, **_context())


def test_secret_store_rewraps_legacy_fernet_ciphertext_with_context():
    legacy_key = _key()
    new_key = _key()
    legacy_ciphertext = Fernet(legacy_key.encode("ascii")).encrypt(b"legacy-token").decode("ascii")
    store = FernetSecretStore(
        {"key-new": new_key},
        "key-new",
        legacy_key=legacy_key,
    )

    assert store.needs_reencryption(legacy_ciphertext)
    assert store.decrypt(legacy_ciphertext, **_context()) == "legacy-token"
    rewrapped = store.reencrypt(legacy_ciphertext, **_context())
    assert rewrapped.startswith("sfsec:v1:key-new:")
    assert store.decrypt(rewrapped, **_context()) == "legacy-token"
    with pytest.raises(SecretStoreError):
        store.decrypt(
            legacy_ciphertext,
            tenant_id="user:12",
            purpose="integration:github",
        )


def test_secret_store_does_not_fall_back_to_plaintext():
    store = FernetSecretStore({"key-1": _key()}, "key-1")
    with pytest.raises(SecretStoreError):
        store.decrypt("plain-provider-token", **_context())


def test_secret_store_requires_persistent_key_configuration(monkeypatch):
    monkeypatch.delenv("SECRET_STORE_KEYRING", raising=False)
    monkeypatch.delenv("SECRET_STORE_ACTIVE_KEY_ID", raising=False)
    monkeypatch.delenv("INTEGRATIONS_ENCRYPTION_KEY", raising=False)

    with pytest.raises(SecretStoreConfigurationError):
        get_secret_store()


def test_secret_store_loads_active_key_from_environment(monkeypatch):
    key = _key()
    monkeypatch.setenv("SECRET_STORE_KEYRING", json.dumps({"key-1": key}))
    monkeypatch.setenv("SECRET_STORE_ACTIVE_KEY_ID", "key-1")
    monkeypatch.delenv("INTEGRATIONS_ENCRYPTION_KEY", raising=False)

    assert get_secret_store().active_key_id == "key-1"


def test_registry_connect_does_not_return_or_log_plaintext_credentials(monkeypatch, caplog):
    import integrations.app as api

    secret = "registry-password-never-return"
    key = _key()
    monkeypatch.setenv("SECRET_STORE_KEYRING", json.dumps({"test-key": key}))
    monkeypatch.setenv("SECRET_STORE_ACTIVE_KEY_ID", "test-key")
    monkeypatch.delenv("INTEGRATIONS_ENCRYPTION_KEY", raising=False)
    stored: dict[str, str] = {}
    monkeypatch.setattr(api, "_assert", lambda *_args: None)
    monkeypatch.setattr(api.registries, "validate_credentials", lambda *_args: {"account": "safe"})

    def put_integration(
        organization_id,
        provider,
        name,
        encrypted_credentials,
        metadata,
        created_by,
    ):
        stored["ciphertext"] = encrypted_credentials
        return {
            "id": 1,
            "organization_id": organization_id,
            "provider": provider,
            "name": name,
            "metadata": metadata,
            "created_by": created_by,
        }

    monkeypatch.setattr(api.store, "put_integration", put_integration)
    monkeypatch.setattr(api.store, "record_audit_event", lambda **_kwargs: None)
    response = api.connect_registry(
        12,
        api.RegistryConnect(
            provider="dockerhub",
            name="test-registry",
            credentials={"username": "secureflow", "password": secret},
        ),
        "user-1",
    )

    assert secret not in stored["ciphertext"]
    assert secret not in json.dumps(response)
    assert secret not in caplog.text
