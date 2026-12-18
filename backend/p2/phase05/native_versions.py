"""Concrete release ordering for the four Depsentry ecosystems."""

import re

from univers.versions import NugetVersion, RubygemsVersion

from p2.phase05.maven_version import MavenVersion

_PARSERS = {"maven": MavenVersion, "nuget": NugetVersion, "gem": RubygemsVersion}
_RELEASE = re.compile(
    r"(?=[A-Za-z0-9._+-]*[0-9])[A-Za-z0-9][A-Za-z0-9._+-]{0,255}", re.ASCII
)
_COMPOSER = re.compile(
    r"[vV]?([0-9]+(?:\.[0-9]+){0,3})"
    r"(?:(?:[._-]?)(dev|alpha|a|beta|b|rc|stable|patch|pl|p)"
    r"(?:[._-]?([0-9]+(?:\.[0-9]+)*))?([._-]dev)?)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?",
    re.IGNORECASE | re.ASCII,
)
_STABILITY = {
    "dev": 0,
    "a": 1,
    "alpha": 1,
    "b": 2,
    "beta": 2,
    "rc": 3,
    "stable": 4,
    "p": 5,
    "pl": 5,
    "patch": 5,
}


def _composer_release(value: str) -> tuple:
    """Order numeric tags using Composer normalization and PHP stability ranks."""
    match = _COMPOSER.fullmatch(value)
    if not match:
        raise ValueError("Unsupported Composer release tag")
    release, stability, revision, developing = match.groups()
    parts = tuple(map(int, release.split(".")))
    stability = (stability or "stable").lower()
    if stability in {"stable", "dev"} and (revision or developing):
        raise ValueError("Invalid Composer stability suffix")
    revision_parts = tuple(map(int, revision.split("."))) if revision else ()
    return (
        parts + (0,) * (4 - len(parts)),
        _STABILITY[stability],
        revision_parts,
        not developing,
    )


def native_precedence(ecosystem: str, value: str):
    if not isinstance(value, str) or not _RELEASE.fullmatch(value):
        raise ValueError("Expected a concrete ecosystem release")
    if ecosystem == "composer":
        return _composer_release(value)
    parser = _PARSERS.get(ecosystem)
    if not parser:
        raise ValueError("Unsupported ecosystem")
    return parser(value)


def nuget_release_key(version: str) -> str:
    """NuGet VersionRelease ignores build metadata and prerelease casing."""
    return (
        native_precedence("nuget", version).value.to_string(include_build=False).lower()
    )
