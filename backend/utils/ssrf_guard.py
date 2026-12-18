"""Authorize scan targets and resolve them to a safe, pinned destination."""

from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit, urlunsplit


class SSRFValidationError(ValueError):
    """Raised when a destination is malformed or not publicly routable."""


class DASTAuthorizationError(PermissionError):
    """Raised when an administrator has not authorized a DAST origin."""


class DASTAuthorizationNotConfigured(RuntimeError):
    """Raised when the deployment has no trusted DAST origin allowlist."""


@dataclass(frozen=True)
class ValidatedTarget:
    url: str
    scheme: str
    hostname: str
    port: int
    address: str


def _canonical_host(hostname: str) -> str:
    hostname = hostname.rstrip(".")
    if not hostname:
        raise SSRFValidationError("Target host is invalid.")
    try:
        return ipaddress.ip_address(hostname).compressed.lower()
    except ValueError:
        try:
            return hostname.encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise SSRFValidationError("Target host is invalid.") from exc


def _parsed_url(url: str, *, schemes: set[str]) -> tuple[SplitResult, str, int]:
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError("Target URL must not be empty.")
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in schemes:
        raise SSRFValidationError(f"Unsupported URL scheme '{parsed.scheme}'.")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Target URLs must not contain embedded credentials.")
    if not parsed.hostname:
        raise SSRFValidationError("Target URL has no host.")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFValidationError("Target URL has an invalid port.") from exc
    if not 1 <= port <= 65535:
        raise SSRFValidationError("Target URL has an invalid port.")
    return parsed, _canonical_host(parsed.hostname), port


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip.is_global
        and not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
            or ip.is_unspecified
        )
    )


def _resolve_public_addresses(hostname: str, port: int) -> list[str]:
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None

    if literal is not None:
        addresses = [literal.compressed]
    else:
        try:
            records = socket.getaddrinfo(
                hostname,
                port,
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise SSRFValidationError("Target host could not be resolved.") from exc
        addresses = sorted({record[4][0].split("%", 1)[0] for record in records})

    if not addresses:
        raise SSRFValidationError("Target host did not resolve to an address.")
    for value in addresses:
        try:
            address = ipaddress.ip_address(value)
        except ValueError as exc:
            raise SSRFValidationError("Target host resolved to an invalid address.") from exc
        if not _is_public_ip(address):
            raise SSRFValidationError(
                "Target host resolves to a private, loopback, link-local, "
                "reserved, or otherwise non-public address."
            )
    return addresses


def _configured_origins(value: str) -> set[tuple[str, str, int]]:
    origins: set[tuple[str, str, int]] = set()
    for item in value.split(","):
        origin = item.strip()
        if not origin:
            continue
        try:
            parsed, hostname, port = _parsed_url(origin, schemes={"http", "https"})
        except SSRFValidationError as exc:
            raise DASTAuthorizationNotConfigured(
                "DAST_AUTHORIZED_ORIGINS contains an invalid origin."
            ) from exc
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise DASTAuthorizationNotConfigured(
                "DAST_AUTHORIZED_ORIGINS entries must contain origins only."
            )
        origins.add((parsed.scheme.lower(), hostname, port))
    return origins


def _normalized_url(parsed: SplitResult, hostname: str) -> str:
    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        authority = hostname
    else:
        authority = f"[{hostname}]" if ip.version == 6 else hostname
    if parsed.port is not None:
        authority = f"{authority}:{parsed.port}"
    return urlunsplit(parsed._replace(netloc=authority))


def resolve_dast_target(
    target_url: str,
    *,
    authorized_origins: str | None = None,
) -> ValidatedTarget:
    parsed, hostname, port = _parsed_url(
        target_url,
        schemes={"http", "https"},
    )
    configured = (
        os.environ.get("DAST_AUTHORIZED_ORIGINS", "")
        if authorized_origins is None
        else authorized_origins
    )
    if not configured.strip():
        raise DASTAuthorizationNotConfigured(
            "DAST scanning is disabled until DAST_AUTHORIZED_ORIGINS is configured."
        )
    if (parsed.scheme.lower(), hostname, port) not in _configured_origins(configured):
        raise DASTAuthorizationError(
            "DAST target origin is not authorized by this deployment."
        )

    addresses = _resolve_public_addresses(hostname, port)
    return ValidatedTarget(
        url=_normalized_url(parsed, hostname),
        scheme=parsed.scheme.lower(),
        hostname=hostname,
        port=port,
        address=addresses[0],
    )


def validate_dast_target(target_url: str) -> str:
    """Compatibility helper returning the authorized, normalized URL."""
    return resolve_dast_target(target_url).url


def resolve_git_clone_target(repo_url: str) -> ValidatedTarget:
    parsed, hostname, port = _parsed_url(repo_url, schemes={"https"})
    if parsed.query or parsed.fragment:
        raise SSRFValidationError("Git URLs must not contain query parameters or fragments.")
    addresses = _resolve_public_addresses(hostname, port)
    return ValidatedTarget(
        url=_normalized_url(parsed, hostname),
        scheme="https",
        hostname=hostname,
        port=port,
        address=addresses[0],
    )


def validate_git_clone_url(repo_url: str) -> str:
    """Compatibility helper returning the normalized, safe clone URL."""
    return resolve_git_clone_target(repo_url).url
