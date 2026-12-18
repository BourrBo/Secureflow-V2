"""
services/license_service.py

Signed license files for on-prem / delivered SecureFlow packages.

WHAT THIS DOES
  A license is a small JSON file you (the vendor) sign with a PRIVATE key that
  never leaves your machine. The shipped backend contains only the matching
  PUBLIC key, so it can verify a license but can never create one. The license
  says which customer it is for, when it expires and which modules they paid
  for (sast, sca, iac, secrets, container, dast, apk, exe). The backend refuses to run
  modules that aren't in it.

    {"payload": {"license_id": "...", "customer": "Acme", "issued_at": "...",
                 "expires_at": "2027-10-24", "modules": ["sast", "iac"]},
     "signature": "<base64 Ed25519 signature over the canonical payload JSON>"}

BUILD FLAGS
  The delivered image is built by Dockerfile.protected, which writes
  config/_build_flags.py (ENFORCE=True + your public key) BEFORE compiling.
  In that build the env vars below are ignored, so the customer cannot turn
  enforcement off or substitute their own key by editing .env.docker.

MODES (SECUREFLOW_LICENSE_MODE) -- dev / own-SaaS only
  off      (default) everything enabled, no license needed. This is today's
           behaviour: your own SaaS deployment and local dev are unaffected.
  enforce  a valid, unexpired, correctly-signed license is REQUIRED. Missing /
           tampered / expired -> no module is enabled.

ENV
  SECUREFLOW_LICENSE_FILE    path to the license (default /app/license.json)
  SECUREFLOW_LICENSE_PUBKEY  base64 raw Ed25519 public key (32 bytes); if unset,
                             falls back to the file config/license_pubkey.b64

HONEST LIMITS
  A license check is only as strong as the code that performs it. Someone with
  the plain .py sources could delete the check -- that is why the delivered
  image should be compiled (see Dockerfile.protected). It also cannot stop the
  host clock being set backwards. It stops casual sharing and gives you a
  contractual + technical control, not an unbreakable one.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import threading
from dataclasses import dataclass, field
from datetime import date, datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

logger = logging.getLogger(__name__)

# Generated ONLY by Dockerfile.protected (config/_build_flags.py). When it
# exists, this is a delivered/customer build: enforcement is ON and the public
# key is the one compiled in -- environment variables can NOT switch it off or
# swap the key. (Otherwise a customer could just put
# SECUREFLOW_LICENSE_MODE=off in their .env.docker.) In dev / your own SaaS the
# file doesn't exist and the env vars below apply as documented.
try:
    from config import _build_flags as _bf
except ImportError:
    _bf = None

ALL_MODULES = ("sast", "sca", "iac", "secrets", "container", "dast", "apk", "exe")
_DEFAULT_LICENSE_FILE = "/app/license.json"
_PUBKEY_FILE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "license_pubkey.b64")


def canonical_payload(payload: dict) -> bytes:
    """The exact bytes that are signed / verified. Sorted keys + no
    whitespace so signer and verifier always agree."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class LicenseState:
    mode: str                                   # "off" | "enforce"
    valid: bool
    modules: frozenset = field(default_factory=frozenset)
    customer: str | None = None
    license_id: str | None = None
    expires_at: str | None = None
    error: str | None = None

    def allows(self, module: str) -> bool:
        return self.mode == "off" or (self.valid and ("*" in self.modules or module in self.modules))

    def days_left(self) -> int | None:
        if not self.expires_at:
            return None
        try:
            return (date.fromisoformat(self.expires_at[:10]) - datetime.now(timezone.utc).date()).days
        except ValueError:
            return None

    def to_public_dict(self) -> dict:
        enabled = [m for m in ALL_MODULES if self.allows(m)]
        return {
            "mode": self.mode,
            "valid": self.valid or self.mode == "off",
            "customer": self.customer,
            "expires_at": self.expires_at,
            "days_left": self.days_left(),
            "modules": enabled,
            "error": self.error,
        }


def _mode() -> str:
    if _bf is not None and getattr(_bf, "ENFORCE", False):
        return "enforce"
    return "enforce" if os.environ.get("SECUREFLOW_LICENSE_MODE", "off").strip().lower() == "enforce" else "off"


def _load_public_key() -> Ed25519PublicKey | None:
    if _bf is not None and getattr(_bf, "ENFORCE", False):
        raw = (getattr(_bf, "PUBKEY", "") or "").strip()       # compiled in; env ignored
    else:
        raw = os.environ.get("SECUREFLOW_LICENSE_PUBKEY", "").strip()
    if not raw and not (_bf is not None and getattr(_bf, "ENFORCE", False)) and os.path.isfile(_PUBKEY_FILE):
        with open(_PUBKEY_FILE, "r", encoding="utf-8") as fh:
            raw = fh.read().strip()
    if not raw:
        return None
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(raw))
    except Exception:
        logger.error("License public key is malformed", exc_info=True)
        return None


def verify_license_document(doc: dict, public_key: Ed25519PublicKey, today: date | None = None) -> LicenseState:
    """Pure function: verify signature + expiry of an already-parsed license."""
    today = today or datetime.now(timezone.utc).date()
    try:
        payload = doc["payload"]
        signature = base64.b64decode(doc["signature"])
        public_key.verify(signature, canonical_payload(payload))
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return LicenseState("enforce", False, error="License signature is invalid (file was modified or is not from SecureFlow).")

    expires = payload.get("expires_at")
    if expires:
        try:
            if date.fromisoformat(str(expires)[:10]) < today:
                return LicenseState(
                    "enforce", False, customer=payload.get("customer"), license_id=payload.get("license_id"),
                    expires_at=str(expires), error=f"License expired on {str(expires)[:10]}.",
                )
        except ValueError:
            return LicenseState("enforce", False, error="License has an unreadable expiry date.")

    modules = payload.get("modules") or []
    if not isinstance(modules, list):
        return LicenseState("enforce", False, error="License module list is malformed.")
    return LicenseState(
        "enforce", True, modules=frozenset(str(m).lower() for m in modules),
        customer=payload.get("customer"), license_id=payload.get("license_id"),
        expires_at=str(expires) if expires else None,
    )


# Cache keyed on the file's mtime so dropping in a renewed license.json takes
# effect without a restart, but we don't re-verify a signature on every request.
_lock = threading.Lock()
_cache: dict = {"key": None, "state": None}


def get_license() -> LicenseState:
    if _mode() == "off":
        return LicenseState("off", True, modules=frozenset({"*"}))

    path = os.environ.get("SECUREFLOW_LICENSE_FILE", _DEFAULT_LICENSE_FILE)
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        return LicenseState("enforce", False, error=f"No license file found at {path}.")

    today = datetime.now(timezone.utc).date()
    cache_key = (path, mtime, today)            # re-evaluate expiry once per day
    with _lock:
        if _cache["key"] == cache_key:
            return _cache["state"]

        public_key = _load_public_key()
        if public_key is None:
            state = LicenseState("enforce", False, error="No license public key is configured in this build.")
        else:
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    doc = json.load(fh)
                state = verify_license_document(doc, public_key, today)
            except (OSError, json.JSONDecodeError):
                state = LicenseState("enforce", False, error="License file is unreadable or not valid JSON.")

        _cache["key"], _cache["state"] = cache_key, state
        if state.valid:
            logger.info("License OK: customer=%s modules=%s expires=%s", state.customer, sorted(state.modules), state.expires_at)
        else:
            logger.warning("License NOT valid: %s", state.error)
        return state
