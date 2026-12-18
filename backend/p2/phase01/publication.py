"""Resolve the configured identity separately from grants in PostgreSQL."""

import os
from urllib.parse import urlsplit


def configured_publisher() -> tuple[str, str] | None:
    name = os.getenv("P2_VEX_PUBLISHER_NAME", "").strip()
    namespace = os.getenv("P2_VEX_PUBLISHER_NAMESPACE", "").strip()
    try:
        parsed = urlsplit(namespace)
        port = parsed.port
    except ValueError:
        return None
    if (
        not 0 < len(name) <= 200
        or parsed.scheme != "https"
        or not parsed.hostname
        or port == 0
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        return None
    return name, namespace
