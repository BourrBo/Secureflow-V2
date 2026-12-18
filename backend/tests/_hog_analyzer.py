"""Test helper: an 'analyzer' that tries to allocate far more memory than the isolation cap allows."""
import json
import sys


def main(argv):
    try:
        _ = bytearray(4 * 1024 * 1024 * 1024)  # 4 GB — must fail under the child's RLIMIT_AS
        payload = {"ok": True, "meta": {}, "findings": []}
    except Exception as e:  # noqa: BLE001 - mirror the real analyzers' main()
        payload = {"ok": False, "error": f"{type(e).__name__}: {e}"}
    with open(argv[2], "w", encoding="utf-8") as f:
        json.dump(payload, f)
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
