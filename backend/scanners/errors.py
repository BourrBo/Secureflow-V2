"""Scanner failures whose message is safe to show to the user."""

import os


class ScanTimeoutError(RuntimeError):
    pass


def scan_timeout_secs() -> int:
    try:
        value = int(os.environ.get("SCAN_TIMEOUT_SECONDS", "").strip() or 1200)
    except ValueError:
        return 1200
    return value if value > 0 else 1200
