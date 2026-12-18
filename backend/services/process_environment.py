"""Build a minimal environment for external scan and acquisition tools."""

from __future__ import annotations

import os
from collections.abc import Mapping
from urllib.parse import urlsplit

_BASE_ENVIRONMENT_KEYS = {
    "PATH",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "WINDIR",
    "PATHEXT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "JAVA_HOME",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
}
_PROXY_ENVIRONMENT_KEYS = {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"}


def _proxy_has_credentials(value: str) -> bool:
    try:
        parsed = urlsplit(value)
        return parsed.username is not None or parsed.password is not None
    except ValueError:
        return True


def scanner_process_environment(
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Keep process/runtime settings, but not application or user secrets.

    Explicit per-process credentials (for example short-lived Trivy registry
    credentials or Git askpass values) may be supplied by the trusted caller.
    """
    environment = {}
    for key, value in os.environ.items():
        normalized_key = key.upper()
        if normalized_key not in _BASE_ENVIRONMENT_KEYS:
            continue
        if (
            normalized_key in _PROXY_ENVIRONMENT_KEYS
            and _proxy_has_credentials(value)
        ):
            continue
        environment[key] = value
    if extra:
        environment.update(extra)
    return environment
