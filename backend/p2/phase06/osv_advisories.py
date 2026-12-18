"""Validate and select package evidence inside one approved OSV MAL snapshot."""

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from functools import partial

from packageurl import PackageURL
from univers.versions import PypiVersion

from p2.advisory_identity import (
    DEPSENTRY_ECOSYSTEMS,
    OSV_ECOSYSTEMS,
    IdentityError,
    advisory_package,
    component_package,
)
from p2.phase05.native_versions import native_precedence, nuget_release_key
from p2.phase05.osv_metadata import Timestamp, osv_timestamp
from p2.phase05.osv_ranges import (
    Interval,
    interval_signature,
    interval_union,
    release_intervals,
    version_precedence,
)
from p2.phase06.signals import Signal

_MAL_ID = re.compile(r"MAL-[0-9]{4}-[0-9]+")
_ACTIONS = {"introduced", "fixed", "last_affected", "limit"}
_COVERAGE = (
    "invalid_withdrawals",
    "future_revisions",
    "future_withdrawals",
    "malformed_records",
    "conflicting_revisions",
    "unsupported_records",
    "metadata_only_records",
    "retained_earlier_revisions",
    "unsupported_inventory_inputs",
    "unsupported_inventory_versions",
    "uncomparable_range_inputs",
    "conflicting_package_identities",
    "empty_snapshot",
    "packages_without_advisory_scope",
)


@dataclass(frozen=True)
class AffectedRelease:
    package: str
    versions: frozenset[str]
    intervals: frozenset[tuple[str, Interval]]


@dataclass(frozen=True)
class Revision:
    withdrawal: Timestamp | None
    affected: frozenset[AffectedRelease]
    evidence: frozenset[str]

    def signature(self) -> tuple:
        packages = {}
        for row in self.affected:
            kinds = defaultdict(set)
            for kind, interval in row.intervals:
                kinds[kind].add(interval)
            ecosystem = PackageURL.from_string(row.package).type
            packages[row.package] = (
                row.versions,
                {
                    kind: interval_signature(group, _range_parser(kind, ecosystem))
                    for kind, group in kinds.items()
                },
            )
        return packages, self.evidence


def _range_parser(kind: str, ecosystem: str):
    if kind == "SEMVER":
        return version_precedence
    return partial(native_precedence, ecosystem)


def _exact_key(version: str, ecosystem: str) -> str:
    if ecosystem == "nuget":
        return nuget_release_key(version)
    if ecosystem == "npm":
        # Retain exact numeric shorthand from reviewed historical records.
        if not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", version):
            version_precedence(version)
    elif ecosystem == "pypi":
        PypiVersion(version)
    else:
        native_precedence(ecosystem, version)
    return version


def _affected_releases(
    records: object,
) -> tuple[frozenset[AffectedRelease], bool, frozenset[str]]:
    if records is None:
        return frozenset(), False, frozenset()
    if not isinstance(records, list):
        raise ValueError("Expected an affected release array")
    exact, intervals = defaultdict(set), defaultdict(lambda: defaultdict(set))
    unsupported = False
    provenance = set()
    for entry in records:
        if not isinstance(entry, dict):
            raise ValueError("Expected an affected release object")
        package = None
        if "package" in entry:
            try:
                package = advisory_package(entry["package"], OSV_ECOSYSTEMS)
            except IdentityError as exc:
                if exc.state != "unsupported":
                    raise
        versions, ranges = entry.get("versions", []), entry.get("ranges", [])
        if not isinstance(versions, list) or not all(
            isinstance(version, str) and version and version == version.strip()
            for version in versions
        ):
            raise ValueError("Invalid affected version list")
        if not isinstance(ranges, list):
            raise ValueError("Invalid affected range list")
        accepted_versions = (
            {_exact_key(version, package.type) for version in versions}
            if package is not None
            else set()
        )
        parsed = set()
        evidence = {
            key: val
            for key, val in entry.items()
            if key not in {"package", "versions", "ranges"}
        }
        if evidence:
            provenance.add(
                json.dumps(
                    [package.to_string() if package else None, evidence], sort_keys=True
                )
            )
        for value in ranges:
            if not isinstance(value, dict):
                raise ValueError("Invalid affected range")
            kind, events = value.get("type"), value.get("events")
            if (
                kind not in ("GIT", "ECOSYSTEM", "SEMVER")
                or not isinstance(events, list)
                or not events
            ):
                raise ValueError("Invalid affected range metadata")
            if not all(
                isinstance(event, dict)
                and len(event) == 1
                and all(
                    action in _ACTIONS
                    and isinstance(ref, str)
                    and ref.strip() == ref
                    and ref
                    for action, ref in event.items()
                )
                for event in events
            ) or not any("introduced" in event for event in events):
                raise ValueError("Invalid affected range events")
            actions = {action for event in events for action in event}
            if {"fixed", "last_affected"} <= actions:
                raise ValueError("Conflicting affected range boundaries")
            if kind == "GIT" and (
                not isinstance(value.get("repo"), str) or not value["repo"].strip()
            ):
                raise ValueError("Missing repository for GIT range")
            if (
                package is None
                or kind == "GIT"
                or (
                    kind == "ECOSYSTEM"
                    and package.type not in DEPSENTRY_ECOSYSTEMS.values()
                )
            ):
                unsupported = True
                provenance.add(
                    json.dumps([entry.get("package"), value], sort_keys=True)
                )
                continue
            parser = _range_parser(kind, package.type)
            metadata = {
                key: val for key, val in value.items() if key not in {"type", "events"}
            }
            if metadata or "limit" in actions:
                provenance.add(
                    json.dumps(
                        [package.to_string(), kind, metadata, "limit" in actions],
                        sort_keys=True,
                    )
                )
            parsed.update(
                (kind, interval) for interval in release_intervals(value, kind, parser)
            )
        if package is not None and (versions or parsed):
            key = package.to_string()
            exact[key].update(accepted_versions)
            for kind, interval in parsed:
                intervals[key][kind].add(interval)
        else:
            unsupported = True
    return (
        frozenset(
            AffectedRelease(
                key,
                frozenset(exact[key]),
                frozenset(
                    (kind, interval)
                    for kind, rows in intervals[key].items()
                    for interval in interval_union(
                        rows, _range_parser(kind, PackageURL.from_string(key).type)
                    )
                ),
            )
            for key in exact
        ),
        unsupported,
        frozenset(provenance),
    )


def _selected_revisions(records, cutoff, coverage, known_packages):
    eligible = {}
    rejected = {}
    for record in records:
        if not isinstance(record, dict):
            coverage["malformed_records"] += 1
            continue
        identifier = record.get("id")
        if (
            not isinstance(identifier, str)
            or len(identifier) > 200
            or not _MAL_ID.fullmatch(identifier)
        ):
            if (
                not isinstance(identifier, str)
                or not identifier
                or identifier.startswith("MAL")
            ):
                coverage["malformed_records"] += 1
            continue
        try:
            observed = osv_timestamp(record.get("modified"))
        except ValueError:
            coverage["malformed_records"] += 1
            continue
        if cutoff is not None and observed > cutoff:
            coverage["future_revisions"] += 1
            continue
        rejected_time = max(rejected.get(identifier, observed), observed)
        try:
            withdrawal = (
                osv_timestamp(record["withdrawn"]) if "withdrawn" in record else None
            )
        except ValueError:
            coverage["invalid_withdrawals"] += 1
            rejected[identifier] = rejected_time
            continue
        if cutoff is not None and withdrawal is not None and withdrawal > cutoff:
            coverage["future_withdrawals"] += 1
            rejected[identifier] = rejected_time
            continue
        try:
            if "published" in record:
                osv_timestamp(record["published"])
            affected, unsupported, provenance = _affected_releases(
                record.get("affected")
            )
        except IdentityError as exc:
            coverage["malformed_records"] += 1
            coverage["conflicting_package_identities"] += exc.state == "conflicting"
            rejected[identifier] = rejected_time
            continue
        except ValueError:
            coverage["malformed_records"] += 1
            rejected[identifier] = rejected_time
            continue
        coverage["unsupported_records"] += unsupported
        if withdrawal is None and not affected and record.get("affected") != []:
            # Metadata-only and unsupported input convey no replacement
            # package scope. An explicit empty array can clear that scope.
            coverage["metadata_only_records"] += 1
            rejected[identifier] = rejected_time
            continue
        known_packages.update(entry.package for entry in affected)
        candidate = Revision(withdrawal, affected, provenance)
        previous = eligible.get(identifier)
        if previous is None or observed > previous[0]:
            eligible[identifier] = observed, {candidate}
        elif observed == previous[0]:
            previous[1].add(candidate)

    for identifier, (observed, revisions) in sorted(eligible.items()):
        # An eligible withdrawal at the controlling revision remains effective at equal time.
        if any(revision.withdrawal is not None for revision in revisions):
            continue
        chosen = min(
            revisions,
            key=lambda revision: sorted(
                (
                    row.package,
                    sorted(row.versions),
                    sorted(
                        (kind, i.introduced, i.end or "", i.inclusive)
                        for kind, i in row.intervals
                    ),
                )
                for row in revision.affected
            ),
        )
        if len(revisions) > 1:
            signature = chosen.signature()
            if any(
                other.signature() != signature
                for other in revisions
                if other is not chosen
            ):
                coverage["conflicting_revisions"] += 1
                continue
        if identifier in rejected and rejected[identifier] >= observed:
            coverage["retained_earlier_revisions"] += 1
        yield identifier, observed, chosen.affected


def evaluate_malicious_snapshot(
    records: list,
    purls: set[str],
    *,
    issued_at: datetime | None = None,
    issued_at_fraction_tail: str = "",
) -> tuple[list[Signal], dict]:
    """Return confirmed release matches and sanitized coverage for an approved source."""
    coverage = Counter(dict.fromkeys(_COVERAGE, 0))
    coverage["empty_snapshot"] = int(not records)
    inventory: dict[str, dict[str, str]] = {}
    unsupported_versions = set()
    exact_keys = {}
    for purl in sorted(purls):
        try:
            package = component_package({"purl": purl}, set(OSV_ECOSYSTEMS.values()))
            canonical = package.to_string()
            if len(canonical) > 512:
                raise IdentityError("unsupported")
        except IdentityError:
            coverage["unsupported_inventory_inputs"] += 1
            continue
        try:
            exact_keys[canonical] = _exact_key(package.version, package.type)
        except ValueError:
            unsupported_versions.add(canonical)
        key = package._replace(version=None).to_string()
        inventory.setdefault(key, {})[package.version] = canonical
    coverage["unsupported_inventory_versions"] = len(unsupported_versions)

    releases = {}
    uncomparable = set()
    result = []
    known_packages = set()
    cutoff = (issued_at, issued_at_fraction_tail) if issued_at is not None else None
    for identifier, observed, affected in _selected_revisions(
        records, cutoff, coverage, known_packages
    ):
        matched = {}
        for entry in affected:
            ecosystem = PackageURL.from_string(entry.package).type
            by_kind = defaultdict(list)
            for kind, interval in entry.intervals:
                by_kind[kind].append(interval)
            for version, purl in inventory.get(entry.package, {}).items():
                exact = exact_keys.get(purl) in entry.versions
                if exact:
                    matched[purl] = "lists this exact affected release"
                for kind in sorted(by_kind):
                    parser = _range_parser(kind, ecosystem)
                    key = purl, kind
                    if key not in releases:
                        try:
                            releases[key] = parser(version)
                        except ValueError:
                            releases[key] = None
                    release = releases[key]
                    if release is None:
                        uncomparable.add(purl)
                    elif (
                        not exact
                        and purl not in unsupported_versions
                        and any(
                            item.contains(release, parser) for item in by_kind[kind]
                        )
                    ):
                        matched.setdefault(
                            purl,
                            f"lists a {kind} affected interval containing this release",
                        )
        distinct = {}
        for purl, reason in sorted(matched.items()):
            package = PackageURL.from_string(purl)
            release = exact_keys[purl] if package.type == "nuget" else package.version
            key = package._replace(version=None).to_string(), release
            prior = distinct.get(key)
            if prior is None or (
                reason == "lists this exact affected release" and prior[1] != reason
            ):
                distinct[key] = purl, reason
        for purl, reason in sorted(distinct.values()):
            result.append(
                Signal(
                    kind="malicious_package",
                    product=purl,
                    source_url=f"https://osv.dev/vulnerability/{identifier}",
                    observed_at=observed[0],
                    evidence=f"OSV {identifier} {reason}.",
                ).with_timestamp_precision(observed[1])
            )
    coverage["uncomparable_range_inputs"] = len(uncomparable)
    coverage["packages_without_advisory_scope"] = len(inventory.keys() - known_packages)
    return result, {
        **coverage,
        "state": "partial" if any(coverage.values()) else "evaluated",
    }
