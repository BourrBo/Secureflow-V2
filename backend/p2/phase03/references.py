"""Expose only recognized evidence digests and opaque selectors in graph responses."""

from hashlib import sha256
from re import fullmatch


def public_reference(reference: str) -> str:
    locator, separator, selector = reference.partition("#")
    if not fullmatch(r"(?:sbom|sha256):[a-f0-9]{64}", locator):
        return ""
    if separator and selector:
        return f"{locator}#sha256:{sha256(selector.encode()).hexdigest()}"
    return locator
