"""Safe repository identity extracted from existing scanner metadata."""

import re
from urllib.parse import urlsplit, urlunsplit

_COMMIT = re.compile(r"(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})")


def repository_revision(repository_url: str, commit: str) -> tuple[str, str]:
    url = urlsplit(repository_url)
    if (
        url.scheme not in {"https", "ssh"}
        or not url.hostname
        or (url.username is not None and (url.scheme != "ssh" or url.username != "git"))
        or url.password
        or url.query
        or url.fragment
        or not _COMMIT.fullmatch(commit)
    ):
        raise ValueError("Expected a credential-free repository URL and full commit")
    path = url.path.rstrip("/")
    if (
        not path
        or path.removesuffix(".git") == "/"
        or any(segment in {".", ".."} for segment in path.split("/"))
    ):
        raise ValueError("Expected the full repository path")
    host = url.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    if url.port and url.port != {"https": 443, "ssh": 22}[url.scheme]:
        host = f"{host}:{url.port}"
    return urlunsplit((url.scheme, host, path, "", "")), commit.lower()
