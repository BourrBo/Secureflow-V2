import hashlib
import json
import re
from typing import Literal
from urllib.parse import urlsplit

from p2.phase01.evidence import canonical_purl
from p2.phase01.source_metadata import repository_revision

AssetKind = Literal[
    "repository", "package", "image", "infrastructure", "endpoint", "application"
]
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def _identity(tenant_id: str, kind: AssetKind, *parts: str) -> str:
    if not tenant_id or any(not part for part in parts):
        raise ValueError("An asset requires its tenant and complete identity")
    payload = json.dumps(
        [tenant_id, kind, *parts], separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def repository_id(tenant_id: str, repository_url: str, commit: str) -> str:
    normalized, revision = repository_revision(repository_url, commit)
    url = urlsplit(normalized)
    return _identity(
        tenant_id, "repository", url.netloc, url.path.removesuffix(".git"), revision
    )


def package_id(tenant_id: str, purl: str) -> str:
    return _identity(tenant_id, "package", canonical_purl(purl))


def image_id(tenant_id: str, digest: str) -> str:
    if not _DIGEST.fullmatch(digest):
        raise ValueError("Expected an image digest")
    return _identity(tenant_id, "image", digest)


def application_id(tenant_id: str, project_id: int, reference: str) -> str:
    return _identity(tenant_id, "application", str(project_id), reference)


def infrastructure_id(
    tenant_id: str, source_id: str, location: str, address: str
) -> str:
    location = location.replace("\\", "/").removeprefix("./")
    if location.startswith("/") or ":" in location or ".." in location.split("/"):
        raise ValueError("Infrastructure location must be relative to the source")
    return _identity(tenant_id, "infrastructure", source_id, location, address)


def endpoint_id(tenant_id: str, service: str, method: str, path: str) -> str:
    method = method.upper()
    if (
        not re.fullmatch(r"[A-Z]+", method)
        or not path.startswith("/")
        or "?" in path
        or "#" in path
    ):
        raise ValueError("Expected a method and an endpoint path template")
    if any(part in {".", ".."} for part in path.split("/")):
        raise ValueError("Endpoint path cannot contain relative segments")
    normalized = re.sub(r"\{[^/{}]+\}", "{}", path)
    return _identity(tenant_id, "endpoint", service, method, normalized)
