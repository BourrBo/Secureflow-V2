"""Strict digest preparation through an operator-approved resolver."""

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass

import httpx
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import HTTPException

from p2.phase01.evidence import digest_pinned_reference

_COMPONENT = re.compile(r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
_RESOLVER_ERRORS = (
    HTTPException,
    httpx.HTTPError,
    BotoCoreError,
    ClientError,
    OSError,
    ValueError,
)


@dataclass(frozen=True)
class ContainerScanPlan:
    requested_reference: str
    pinned_reference: str


def _registry_name(value: str) -> str:
    if value.startswith("["):
        host, separator, suffix = value[1:].partition("]")
        if not separator or (suffix and not suffix.startswith(":")) or "%" in host:
            raise ValueError("Invalid registry")
        host = f"[{ipaddress.IPv6Address(host).compressed}]"
        port = suffix.removeprefix(":")
        has_port = bool(suffix)
    else:
        host, separator, port = value.partition(":")
        has_port = bool(separator)
        host = host.lower()
        if len(host) > 253 or not all(
            _LABEL.fullmatch(label) for label in host.split(".")
        ):
            raise ValueError("Invalid registry")
    if has_port:
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            raise ValueError("Invalid registry port")
        host = f"{host}:{int(port)}"
    return "docker.io" if host == "index.docker.io" else host


def _image_parts(value: str) -> tuple[str, str | None, str | None]:
    if not isinstance(value, str) or not 0 < len(value) <= 400 or not value.isascii():
        raise ValueError("Invalid image reference")
    name, has_digest, digest = value.partition("@")
    prefix, slash, leaf = name.rpartition("/")
    leaf, has_tag, tag = leaf.partition(":")
    if has_tag and not _TAG.fullmatch(tag):
        raise ValueError("Invalid tag")
    repository = prefix + slash + leaf
    first, separator, rest = repository.partition("/")
    if separator and ("." in first or ":" in first or first.lower() == "localhost"):
        registry, path = _registry_name(first), rest
    else:
        registry, path = "docker.io", repository
    if not all(_COMPONENT.fullmatch(part) for part in path.split("/")):
        raise ValueError("Invalid repository")
    if registry == "docker.io" and "/" not in path:
        path = f"library/{path}"
    repository = f"{registry}/{path}"
    if len(repository) > 255:
        raise ValueError("Repository is too long")
    if has_digest:
        digest_pinned_reference(f"{repository}@{digest}", [])
    return repository, tag if has_tag else None, digest if has_digest else None


def prepare_container_scan(
    image_name: str,
    resolve: Callable[[str], str | None] | None = None,
) -> ContainerScanPlan:
    """Resolve through a trusted adapter bound to the caller's approved registry."""
    try:
        repository, tag, digest = _image_parts(image_name)
    except ValueError:
        raise HTTPException(422, "Invalid container image reference") from None
    if digest:
        return ContainerScanPlan(image_name, f"{repository}@{digest}")

    requested_tag = f"{repository}:{tag or 'latest'}"
    try:
        resolved = resolve(requested_tag) if resolve else None
        if not resolved:
            raise ValueError("No immutable reference")
        resolved_repository, _, resolved_digest = _image_parts(resolved)
        if not resolved_digest:
            raise ValueError("Resolution returned no digest")
        pinned = digest_pinned_reference(
            requested_tag, [f"{resolved_repository}@{resolved_digest}"]
        )
    except _RESOLVER_ERRORS:
        raise HTTPException(
            503, "Container image digest resolution is unavailable"
        ) from None
    return ContainerScanPlan(image_name, pinned)


def scan_prepared_container(
    plan: ContainerScanPlan,
    scan,
    *,
    env: dict[str, str] | None = None,
) -> dict:
    """Run the existing scanner and require its reported artifact to match the pin."""
    try:
        report = scan(plan.pinned_reference, env=env, include_packages=True)
        if (
            not isinstance(report, dict)
            or report.get("ArtifactType") != "container_image"
        ):
            raise ValueError("Unexpected scan artifact")
        repository, _, digest = _image_parts(report.get("ArtifactName"))
        if f"{repository}@{digest}" != plan.pinned_reference:
            raise ValueError("Unexpected scan reference")
    except (OSError, RuntimeError, TypeError, ValueError, HTTPException):
        raise HTTPException(
            502, "Container scan could not verify its pinned artifact"
        ) from None
    return report
