"""Package identity at the P2 advisory boundary, independent of asset identity."""

import re
from collections import Counter
from dataclasses import dataclass

from packageurl import PackageURL
from univers.versions import PypiVersion

from p2.phase01.evidence import sbom_components
from p2.phase05.native_versions import native_precedence

DEPSENTRY_ECOSYSTEMS = {
    "Maven": "maven",
    "NuGet": "nuget",
    "RubyGems": "gem",
    "Packagist": "composer",
}
OSV_ECOSYSTEMS = DEPSENTRY_ECOSYSTEMS | {"npm": "npm", "PyPI": "pypi"}
_PART = r"[A-Za-z0-9._-]+"
_LEAF = re.compile(_PART)
_COORDINATES = {
    "maven": re.compile(rf"{_PART}:{_PART}"),
    "composer": re.compile(rf"{_PART}/{_PART}"),
    "npm": re.compile(rf"(?:@{_PART}/)?{_PART}"),
}
_BAD_ESCAPE = re.compile(r"%(?![a-fA-F0-9]{2})")


class IdentityError(ValueError):
    def __init__(self, state: str, packages: tuple[str, ...] = ()):
        super().__init__(state)
        self.state = state
        self.packages = packages


def _text(value: object) -> bool:
    return (
        isinstance(value, str) and bool(value) and not any(c.isspace() for c in value)
    )


def _url(value: object) -> PackageURL:
    if not _text(value) or not value.startswith("pkg:") or _BAD_ESCAPE.search(value):
        raise IdentityError("invalid")
    try:
        return PackageURL.from_string(value)
    except ValueError as exc:
        raise IdentityError("invalid") from exc


def _coordinate(kind: str, name: str) -> PackageURL:
    if not _COORDINATES.get(kind, _LEAF).fullmatch(name):
        raise IdentityError("invalid")
    namespace, _, leaf = name.rpartition(":" if kind == "maven" else "/")
    return normalize_package(
        PackageURL(type=kind, namespace=namespace or None, name=leaf)
    )


def normalize_package(package: PackageURL) -> PackageURL:
    if package.type == "nuget":
        return package._replace(name=package.name.lower())
    if package.type == "composer":
        return package._replace(
            name=package.name.lower(),
            namespace=package.namespace.lower() if package.namespace else None,
        )
    if package.type == "pypi":
        return package._replace(name=re.sub(r"[-_.]+", "-", package.name).lower())
    return package


def release_identity(value: str) -> str:
    return normalize_package(_url(value)).to_string()


def advisory_package(package: object, ecosystems: dict[str, str]) -> PackageURL:
    """OSV ecosystem and name are required. An optional PURL must agree."""
    if not isinstance(package, dict) or not all(
        _text(package.get(field)) for field in ("ecosystem", "name")
    ):
        raise IdentityError("invalid")
    kind = ecosystems.get(package["ecosystem"])
    if kind is None or package["name"] == "*":
        raise IdentityError("unsupported")
    identity = _coordinate(kind, package["name"])
    if "purl" not in package:
        return identity
    try:
        declared = normalize_package(_url(package["purl"]))
    except IdentityError as exc:
        raise IdentityError("invalid", (identity.to_string(),)) from exc
    keys = tuple(sorted({identity.to_string(), _package_key(declared)}))
    if declared.version or declared.qualifiers or declared.subpath:
        raise IdentityError("invalid", keys)
    if declared != identity:
        raise IdentityError("conflicting", keys)
    return identity


def _package_key(package: PackageURL) -> str:
    return package._replace(version=None, qualifiers={}, subpath=None).to_string()


def _equivalent_version(kind: str, left: str, right: str) -> bool:
    if left == right:
        return True
    try:
        if kind == "pypi":
            return PypiVersion(left) == PypiVersion(right)
        if kind in {"nuget", "composer"}:
            return native_precedence(kind, left) == native_precedence(kind, right)
    except ValueError:
        return False
    return False


def component_package(component: dict, supported: set[str]) -> PackageURL:
    """Check coordinates without changing the original SBOM or its stored digest."""
    if component.get("purl") is None:
        raise IdentityError("missing")
    package = normalize_package(_url(component["purl"]))
    kind = package.type
    if kind not in supported or package.qualifiers or package.subpath:
        raise IdentityError("unsupported")
    separator = ":" if kind == "maven" else "/"
    key = _package_key(package)
    coordinates = separator.join(filter(None, (package.namespace, package.name)))
    if _package_key(_coordinate(kind, coordinates)) != key:
        raise IdentityError("invalid", (key,))
    name = component.get("name")
    group = component.get("group")
    version = component.get("version")
    assertions = (component.get("evidence") or {}).get("identity") or []
    if isinstance(assertions, dict):
        assertions = [assertions]
    name_asserted = any(row.get("field") == "name" for row in assertions)
    if (
        group
        and kind in _COORDINATES
        and (package.namespace or str(group).startswith("@"))
    ):
        if not _text(group):
            raise IdentityError("invalid", (key,))
        grouped = _coordinate(kind, f"{group}{separator}{package.name}")
        if _package_key(grouped) != key:
            raise IdentityError("conflicting", (key,))
    # Legacy CycloneDX producers use an unqualified name alone as a display
    # label. A coordinate, group, or independently supplied release can make
    # the name part of a package assertion that must agree with the PURL.
    if name is not None and (
        group or version is not None or separator in str(name) or name_asserted
    ):
        if not _text(name):
            raise IdentityError("invalid", (key,))
        if separator not in name and package.namespace:
            name = f"{package.namespace}{separator}{name}"
        if _package_key(_coordinate(kind, name)) != key:
            raise IdentityError("conflicting", (key,))
    if version is not None and not _text(version):
        raise IdentityError("invalid", (key,))
    if (
        package.version
        and version
        and not _equivalent_version(kind, package.version, version)
    ):
        raise IdentityError("conflicting", (key,))
    if not package.version and not version:
        raise IdentityError("missing_version", (key,))
    return package if package.version else package._replace(version=version)


@dataclass
class AdvisoryInventory:
    components: list[dict]
    purls: set[str]
    gaps: dict[str, int]


def advisory_inventory(
    bom: dict, supported: set[str], *, keep_purl_spelling: bool = False
) -> AdvisoryInventory:
    components, purls, gaps = [], set(), Counter()
    for component in sbom_components(bom):
        if (
            component.get("type") == "application"
            and component.get("components")
            and not component.get("purl")
            and not component.get("version")
        ):
            continue
        try:
            package = component_package(component, supported)
            purl = (
                _url(component["purl"])._replace(version=package.version).to_string()
                if keep_purl_spelling
                else package.to_string()
            )
        except IdentityError as exc:
            gaps[exc.state] += 1
            continue
        purls.add(purl)
        components.append({**component, "purl": purl})
    if not purls or any(
        part.get("aggregate") != "complete" for part in bom.get("compositions", [])
    ):
        gaps["incomplete_inventory"] += 1
    return AdvisoryInventory(components, purls, dict(sorted(gaps.items())))
