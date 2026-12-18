"""
VENDOR-SIDE TOOL -- never ship this file to a customer.

Run ONCE to create your license signing keypair:

    python scripts/gen_license_keys.py

  license_private.key   KEEP SECRET. Offline / password manager. Anyone with it
                        can mint licenses. Never commit it, never put it in an image.
  config/license_pubkey.b64
                        Public half. Safe to commit; baked into the image so the
                        backend can VERIFY licenses (it cannot create them).
"""

import base64
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    priv_path = os.path.join(ROOT, "license_private.key")
    pub_path = os.path.join(ROOT, "config", "license_pubkey.b64")
    if os.path.exists(priv_path):
        raise SystemExit(f"{priv_path} already exists -- refusing to overwrite your signing key.")

    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    with open(priv_path, "w", encoding="utf-8") as fh:
        fh.write(base64.b64encode(priv).decode())
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass
    with open(pub_path, "w", encoding="utf-8") as fh:
        fh.write(base64.b64encode(pub).decode())

    print(f"Private key : {priv_path}   <-- KEEP SECRET, add to .gitignore")
    print(f"Public key  : {pub_path}   <-- commit this; it goes into the image")


if __name__ == "__main__":
    main()
