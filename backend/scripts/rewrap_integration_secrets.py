"""Re-encrypt stored integration credentials under the configured SecretStore."""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from dotenv import load_dotenv

from integrations import store
from integrations.security import integration_secret_context
from services.secret_store import get_secret_store


def main() -> int:
    load_dotenv(BACKEND_ROOT / ".env")
    secret_store = get_secret_store()
    rewrapped = 0

    with store.db() as connection, connection.cursor() as cursor:
        cursor.execute(
            """SELECT id, organization_id, provider, encrypted_credentials
               FROM sf_integrations
               WHERE encrypted_credentials <> ''
               FOR UPDATE"""
        )
        rows = cursor.fetchall()
        for row in rows:
            ciphertext = row["encrypted_credentials"]
            if not secret_store.needs_reencryption(ciphertext):
                continue
            tenant_id, purpose = integration_secret_context(
                row["organization_id"], row["provider"]
            )
            updated = secret_store.reencrypt(
                ciphertext,
                tenant_id=tenant_id,
                purpose=purpose,
            )
            cursor.execute(
                """UPDATE sf_integrations
                   SET encrypted_credentials = %s
                   WHERE id = %s""",
                (updated, row["id"]),
            )
            rewrapped += 1

    print(f"Rewrapped {rewrapped} integration credential record(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
