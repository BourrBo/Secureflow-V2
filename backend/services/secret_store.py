"""Tenant- and purpose-scoped secret encryption for backend integrations."""

from __future__ import annotations

import base64
import json
import os
import re
from typing import Protocol

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_ENVELOPE_PREFIX = "sfsec:"
_ENVELOPE_VERSION = "v1"
_KDF_SALT = b"secureflow-secret-store-v1"
_KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_LEGACY_PURPOSE_PREFIX = "integration:"


class SecretStoreConfigurationError(RuntimeError):
    """Raised when durable encryption keys are missing or invalid."""


class SecretStoreError(ValueError):
    """Raised when ciphertext is invalid or cannot be authenticated."""


class SecretStore(Protocol):
    def encrypt(self, plaintext: str, *, tenant_id: str, purpose: str) -> str: ...

    def decrypt(self, ciphertext: str, *, tenant_id: str, purpose: str) -> str: ...

    def needs_reencryption(self, ciphertext: str) -> bool: ...

    def reencrypt(self, ciphertext: str, *, tenant_id: str, purpose: str) -> str: ...


class FernetSecretStore:
    """Fernet encryption with HKDF-derived keys for each tenant and purpose.

    Root keys use Fernet's maintained key format. New ciphertexts include a
    version and key ID so deployments can rotate keys without losing access
    to values encrypted by retained older keys.
    """

    def __init__(
        self,
        keyring: dict[str, str],
        active_key_id: str,
        legacy_key: str | None = None,
    ):
        if not keyring:
            raise SecretStoreConfigurationError("Secret-store keyring is empty")
        if not _KEY_ID_PATTERN.fullmatch(active_key_id):
            raise SecretStoreConfigurationError("Secret-store active key ID is invalid")
        if active_key_id not in keyring:
            raise SecretStoreConfigurationError("Secret-store active key ID is not in the keyring")

        self._keys: dict[str, bytes] = {}
        for key_id, key in keyring.items():
            if not isinstance(key_id, str) or not _KEY_ID_PATTERN.fullmatch(key_id):
                raise SecretStoreConfigurationError("Secret-store key ID is invalid")
            self._keys[key_id] = self._validate_key(key)

        self.active_key_id = active_key_id
        self._legacy_key = self._validate_key(legacy_key) if legacy_key else None

    @classmethod
    def from_environment(cls) -> FernetSecretStore:
        raw_keyring = os.environ.get("SECRET_STORE_KEYRING", "").strip()
        legacy_key = os.environ.get("INTEGRATIONS_ENCRYPTION_KEY", "").strip() or None

        if raw_keyring:
            try:
                keyring = json.loads(raw_keyring)
            except json.JSONDecodeError as exc:
                raise SecretStoreConfigurationError(
                    "SECRET_STORE_KEYRING must be a JSON object"
                ) from exc
            if not isinstance(keyring, dict) or not all(
                isinstance(key_id, str) and isinstance(key, str)
                for key_id, key in keyring.items()
            ):
                raise SecretStoreConfigurationError(
                    "SECRET_STORE_KEYRING must map key IDs to Fernet keys"
                )
            active_key_id = os.environ.get("SECRET_STORE_ACTIVE_KEY_ID", "").strip()
            if not active_key_id:
                raise SecretStoreConfigurationError(
                    "SECRET_STORE_ACTIVE_KEY_ID must be configured with a keyring"
                )
        elif legacy_key:
            # Compatibility for deployments that have not yet configured a
            # keyring. This remains encrypted and uses the persistent key
            # already required by the integrations service.
            keyring = {"legacy": legacy_key}
            active_key_id = "legacy"
        else:
            raise SecretStoreConfigurationError(
                "Configure SECRET_STORE_KEYRING or the existing "
                "INTEGRATIONS_ENCRYPTION_KEY; plaintext storage is disabled"
            )

        return cls(keyring, active_key_id, legacy_key=legacy_key)

    @staticmethod
    def _validate_key(key: str | None) -> bytes:
        if not isinstance(key, str) or not key:
            raise SecretStoreConfigurationError("Secret-store key is missing")
        try:
            encoded_key = key.encode("ascii", errors="strict")
            Fernet(encoded_key)
        except (TypeError, ValueError) as exc:
            raise SecretStoreConfigurationError("Secret-store key is not a valid Fernet key") from exc
        return encoded_key

    @staticmethod
    def _context(tenant_id: str, purpose: str) -> bytes:
        if not isinstance(tenant_id, str) or not tenant_id or len(tenant_id) > 256:
            raise ValueError("A valid secret tenant ID is required")
        if not isinstance(purpose, str) or not purpose or len(purpose) > 128:
            raise ValueError("A valid secret purpose is required")
        return json.dumps(
            [tenant_id, purpose],
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("ascii")

    def _fernet(self, key_id: str, context: bytes) -> Fernet:
        root_key = base64.urlsafe_b64decode(self._keys[key_id])
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=_KDF_SALT,
            info=context,
        ).derive(root_key)
        return Fernet(base64.urlsafe_b64encode(derived_key))

    def encrypt(self, plaintext: str, *, tenant_id: str, purpose: str) -> str:
        if not isinstance(plaintext, str):
            raise TypeError("SecretStore plaintext must be a string")
        context = self._context(tenant_id, purpose)
        authenticated_payload = json.dumps(
            {
                "tenant_id": tenant_id,
                "purpose": purpose,
                "plaintext": plaintext,
            },
            ensure_ascii=True,
            separators=(",", ":"),
        ).encode("utf-8")
        token = self._fernet(self.active_key_id, context).encrypt(authenticated_payload).decode("ascii")
        return f"{_ENVELOPE_PREFIX}{_ENVELOPE_VERSION}:{self.active_key_id}:{token}"

    def decrypt(self, ciphertext: str, *, tenant_id: str, purpose: str) -> str:
        if not isinstance(ciphertext, str) or not ciphertext:
            raise SecretStoreError("Encrypted secret is empty or invalid")
        context = self._context(tenant_id, purpose)
        if ciphertext.startswith(_ENVELOPE_PREFIX):
            return self._decrypt_envelope(ciphertext, tenant_id, purpose, context)
        return self._decrypt_legacy(ciphertext, tenant_id, purpose)

    def _decrypt_envelope(
        self,
        ciphertext: str,
        tenant_id: str,
        purpose: str,
        context: bytes,
    ) -> str:
        parts = ciphertext.split(":", 3)
        if len(parts) != 4 or parts[0] != "sfsec" or parts[1] != _ENVELOPE_VERSION:
            raise SecretStoreError("Encrypted secret format is unsupported")
        key_id, token = parts[2], parts[3]
        if not _KEY_ID_PATTERN.fullmatch(key_id):
            raise SecretStoreError("Encrypted secret key ID is invalid")
        if key_id not in self._keys:
            raise SecretStoreConfigurationError(
                f"Secret-store key ID {key_id!r} is not configured"
            )
        try:
            payload = self._fernet(key_id, context).decrypt(token.encode("ascii"))
            decoded = json.loads(payload)
        except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError, TypeError) as exc:
            raise SecretStoreError("Encrypted secret could not be authenticated") from exc
        if (
            not isinstance(decoded, dict)
            or decoded.get("tenant_id") != tenant_id
            or decoded.get("purpose") != purpose
            or not isinstance(decoded.get("plaintext"), str)
        ):
            raise SecretStoreError("Encrypted secret context does not match")
        return decoded["plaintext"]

    def _decrypt_legacy(self, ciphertext: str, tenant_id: str, purpose: str) -> str:
        if (
            self._legacy_key is None
            or not tenant_id.startswith("organization:")
            or not purpose.startswith(_LEGACY_PURPOSE_PREFIX)
        ):
            raise SecretStoreError("Legacy ciphertext is not supported for this context")
        try:
            return Fernet(self._legacy_key).decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except (InvalidToken, UnicodeDecodeError, UnicodeEncodeError) as exc:
            raise SecretStoreError("Legacy encrypted secret could not be authenticated") from exc

    def needs_reencryption(self, ciphertext: str) -> bool:
        """Return whether a value should be rewritten under the active key."""
        if not ciphertext.startswith(_ENVELOPE_PREFIX):
            return True
        parts = ciphertext.split(":", 3)
        if len(parts) != 4 or parts[0] != "sfsec" or parts[1] != _ENVELOPE_VERSION:
            raise SecretStoreError("Encrypted secret format is unsupported")
        return parts[2] != self.active_key_id

    def reencrypt(self, ciphertext: str, *, tenant_id: str, purpose: str) -> str:
        """Decrypt with a retained/legacy key and encrypt with the active key."""
        plaintext = self.decrypt(ciphertext, tenant_id=tenant_id, purpose=purpose)
        return self.encrypt(plaintext, tenant_id=tenant_id, purpose=purpose)


def get_secret_store() -> SecretStore:
    """Create the configured shared SecretStore; no transient key is generated."""
    return FernetSecretStore.from_environment()
