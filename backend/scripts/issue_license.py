"""
VENDOR-SIDE TOOL -- never ship this file to a customer.

Create a signed license.json for one customer:

    python scripts/issue_license.py --customer "Acme Corp" --modules sast,iac --days 365

  --modules   comma list from: sast, sca, iac, secrets, container, dast, apk, exe
              ("all" = every module)
  --days      validity from today (default 365)
  --key       path to license_private.key (default ./license_private.key)
  --out       output file (default license.json)

Give the customer license.json; they mount it at /app/license.json
(docker-compose.package.yml already does this).
"""

import argparse
import base64
import json
import os
import sys
import uuid
from datetime import date, timedelta

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from services.license_service import ALL_MODULES, canonical_payload  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--customer", required=True)
    ap.add_argument("--modules", required=True)
    ap.add_argument("--days", type=int, default=365)
    ap.add_argument("--key", default="license_private.key")
    ap.add_argument("--out", default="license.json")
    args = ap.parse_args()

    modules = list(ALL_MODULES) if args.modules.strip().lower() == "all" else [
        m.strip().lower() for m in args.modules.split(",") if m.strip()
    ]
    unknown = [m for m in modules if m not in ALL_MODULES]
    if unknown:
        raise SystemExit(f"Unknown module(s): {unknown}. Valid: {list(ALL_MODULES)}")

    with open(args.key, "r", encoding="utf-8") as fh:
        private = Ed25519PrivateKey.from_private_bytes(base64.b64decode(fh.read().strip()))

    today = date.today()
    payload = {
        "license_id": str(uuid.uuid4()),
        "customer": args.customer,
        "issued_at": today.isoformat(),
        "expires_at": (today + timedelta(days=args.days)).isoformat(),
        "modules": modules,
    }
    doc = {"payload": payload, "signature": base64.b64encode(private.sign(canonical_payload(payload))).decode()}
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
    print(f"Wrote {args.out}: {args.customer} | {modules} | expires {payload['expires_at']}")


if __name__ == "__main__":
    main()
