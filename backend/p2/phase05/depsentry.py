import argparse
import json
import os
import re
import sqlite3
import tempfile
from collections import Counter, defaultdict
from contextlib import closing
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from packageurl import PackageURL
from pydantic import (
    AwareDatetime,
    BaseModel,
    Field,
    PrivateAttr,
    TypeAdapter,
    field_serializer,
    field_validator,
    model_validator,
)

from p2.advisory_identity import (
    DEPSENTRY_ECOSYSTEMS,
    IdentityError,
    advisory_package,
    normalize_package,
)
from p2.phase01.evidence import canonical_purl
from p2.phase05.native_versions import native_precedence, nuget_release_key
from p2.phase05.osv_metadata import Timestamp, osv_timestamp, timestamp_isoformat
from p2.phase05.osv_ranges import (
    Interval,
    interval_signature,
    release_intervals,
    semver_intervals,
    version_precedence,
)

ECOSYSTEMS = DEPSENTRY_ECOSYSTEMS
MAX_MATCHES = 500
MAX_NUGET_EXACT_ROWS = 5000
MAX_NUGET_IDENTITY_KEYS = 20_000
MAX_NUGET_IDENTITY_SPELLINGS = 128
MAX_RANGE_ROWS = 5000
MAX_CANDIDATE_ROWS = 50_000
MAX_INPUTS = 5000
MAVEN_RANGE_INDEX_REVISION = 1
_COMPOSER_RELEASE = re.compile(r"v?\d+(?:\.\d+){1,3}")


class Advisory(BaseModel):
    id: str = Field(min_length=1, max_length=200)
    source: str = Field(pattern=r"^https://osv\.dev/vulnerability/[A-Za-z0-9_.:-]+$")
    modified: AwareDatetime
    affected: list[dict] = Field(max_length=2000)
    withdrawn: AwareDatetime | None = None
    superseded_by: str | None = Field(default=None, min_length=1, max_length=200)
    _timestamp_tails: dict[str, tuple[object, str]] = PrivateAttr(default_factory=dict)

    @model_validator(mode="wrap")
    @classmethod
    def retain_timestamp_precision(cls, data, handler):
        record = handler(data)
        if isinstance(data, dict):
            for field in ("modified", "withdrawn"):
                if data.get(field) is not None:
                    _, tail = osv_timestamp(data[field], allow_offsets=True)
                    if tail:
                        record._timestamp_tails[field] = getattr(record, field), tail
        return record

    def revision_timestamp(self, field: str) -> Timestamp:
        value = getattr(self, field)
        saved, tail = self._timestamp_tails.get(field, (None, ""))
        return value, tail if value == saved else ""

    def model_copy(self, *, update=None, deep=False):
        copied = super().model_copy(update=update, deep=deep)
        copied._timestamp_tails = {
            key: value
            for key, value in self._timestamp_tails.items()
            if update is None or key not in update
        }
        return copied

    @field_serializer("modified", "withdrawn", when_used="json")
    def serialize_timestamp(self, value, info):
        return (
            None
            if value is None
            else timestamp_isoformat(self.revision_timestamp(info.field_name))
        )

    @field_validator("modified", "withdrawn", mode="before")
    @classmethod
    def parse_timestamp(cls, value, info):
        # This reviewed internal model represents absence as None.
        return (
            None
            if value is None and info.field_name == "withdrawn"
            else osv_timestamp(value, allow_offsets=True)[0]
        )


def _advisory_intervals(row, ecosystem: str, native_ranges: bool):
    if native_ranges and isinstance(row, dict) and row.get("type") == "ECOSYSTEM":
        parser = partial(native_precedence, ecosystem)
        return "ECOSYSTEM", release_intervals(row, "ECOSYSTEM", parser)
    return "SEMVER", semver_intervals(row)


@dataclass
class _Selectors:
    exact: set[tuple[str, str]]
    ranges: set[tuple[str, str, Interval]]
    packages: set[str]
    gaps: set[tuple[str, str, str]]
    range_evidence: set[tuple[str, str, str]]

    def semantic_signature(self) -> tuple:
        by_scheme = defaultdict(set)
        for package, kind, interval in self.ranges:
            by_scheme[package, kind].add(interval)
        signature = {
            (package, kind): interval_signature(
                intervals,
                version_precedence
                if kind == "SEMVER"
                else partial(native_precedence, PackageURL.from_string(package).type),
            )
            for (package, kind), intervals in by_scheme.items()
        }
        exact = {
            (package, nuget_release_key(PackageURL.from_string(purl).version))
            if package.startswith("pkg:nuget/")
            else (package, purl)
            for package, purl in self.exact
        }
        return exact, signature, self.packages, self.gaps, self.range_evidence

    def representation_order(self) -> tuple:
        return (
            len(self.ranges),
            sorted(
                (package, kind, i.introduced, i.end or "", i.inclusive)
                for package, kind, i in self.ranges
            ),
            sorted(self.exact),
        )

    def usable(self, record: Advisory) -> bool:
        return bool(
            record.withdrawn
            or record.superseded_by
            or not record.affected
            or self.exact
            or self.ranges
        )


def _selectors(record: Advisory, native_ranges: bool) -> _Selectors:
    selected = _Selectors(set(), set(), set(), set(), set())
    if record.withdrawn or record.superseded_by:
        return selected
    for entry in record.affected:
        try:
            package = advisory_package(entry.get("package"), ECOSYSTEMS)
        except IdentityError as exc:
            if exc.state != "unsupported":
                evidence = json.dumps(entry.get("package"), sort_keys=True)
                for key in exc.packages or ("",):
                    selected.gaps.add((key, f"identity_{exc.state}", evidence))
            continue
        key = package.to_string()
        selected.packages.add(key)
        affected_evidence = {
            key: value
            for key, value in entry.items()
            if key not in {"package", "versions", "ranges"}
        }
        if affected_evidence:
            selected.range_evidence.add(
                (key, "affected", json.dumps(affected_evidence, sort_keys=True))
            )
        versions, ranges = entry.get("versions", []), entry.get("ranges", [])
        if not isinstance(versions, list) or (not versions and ranges == []):
            selected.gaps.add((key, "version", json.dumps(versions, sort_keys=True)))
            versions = []
        if not isinstance(ranges, list):
            selected.gaps.add((key, "range", json.dumps(ranges, sort_keys=True)))
            ranges = []
        for row in ranges:
            try:
                kind, intervals = _advisory_intervals(row, package.type, native_ranges)
            except ValueError:
                selected.gaps.add((key, "range", json.dumps(row, sort_keys=True)))
                continue
            selected.ranges.update((key, kind, interval) for interval in intervals)
            extras = {k: v for k, v in row.items() if k not in {"type", "events"}}
            if extras or any("limit" in event for event in row["events"]):
                selected.range_evidence.add(
                    (
                        key,
                        kind,
                        json.dumps(
                            [extras, any("limit" in event for event in row["events"])],
                            sort_keys=True,
                        ),
                    )
                )
        for version in versions:
            try:
                native_precedence(package.type, version)
                purl = canonical_purl(package._replace(version=version).to_string())
            except ValueError:
                selected.gaps.add((key, "version", json.dumps(version, sort_keys=True)))
                continue
            selected.exact.add((key, purl))
    return selected


def index_advisories(
    path: Path, records: list[Advisory], *, native_ranges: bool = True
) -> int:
    """Populate a new local snapshot with explicit releases and supported OSV ranges."""
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        staged = Path(directory) / "advisories.sqlite"
        skipped_ranges = _write_index(staged, records, native_ranges)
        os.link(staged, path)
    return skipped_ranges


def _write_index(path: Path, records: list[Advisory], native_ranges: bool) -> int:
    skipped_by_package: Counter[str] = Counter()
    invalid_by_package: Counter[str] = Counter()
    revisions: dict[str, list[Advisory]] = {}
    for record in records:
        if record.source != f"https://osv.dev/vulnerability/{record.id}":
            raise ValueError("The advisory source must identify the indexed record")
        revisions.setdefault(record.id, []).append(record)
    current: dict[str, tuple[Advisory, _Selectors | None]] = {}
    for identifier, candidates in revisions.items():
        if len(candidates) == 1:
            current[identifier] = candidates[0], None
            continue
        usable, rejected = [], []
        for row in candidates:
            selectors = _selectors(row, native_ranges)
            (usable if selectors.usable(row) else rejected).append((row, selectors))
        pool = usable or rejected
        latest = max(row.revision_timestamp("modified") for row, _ in pool)
        contenders = [
            (row, selectors)
            for row, selectors in pool
            if row.revision_timestamp("modified") == latest
        ]
        controlling = [
            (row, selectors) for row, selectors in contenders if row.withdrawn
        ]
        selected, index = min(
            controlling or contenders, key=lambda item: item[1].representation_order()
        )
        if len(controlling or contenders) > 1:
            signature = (
                selected.revision_timestamp("withdrawn"),
                selected.superseded_by,
                index.semantic_signature(),
            )
            if any(
                (
                    row.revision_timestamp("withdrawn"),
                    row.superseded_by,
                    selectors.semantic_signature(),
                )
                != signature
                for row, selectors in (controlling or contenders)
                if row is not selected
            ):
                raise ValueError(f"Conflicting revisions for {identifier}")
        current[identifier] = selected, index
        if usable and not selected.withdrawn and not selected.superseded_by:
            for row, rejected_index in rejected:
                if row.revision_timestamp("modified") >= latest:
                    for package in index.packages | rejected_index.packages:
                        invalid_by_package[package] += 1
                    index.gaps.update(
                        gap
                        for gap in rejected_index.gaps
                        if gap[1].startswith("identity_")
                    )
    for entry, _ in current.values():
        if entry.superseded_by:
            successor = current.get(entry.superseded_by)
            if (
                successor is None
                or successor[0].withdrawn
                or successor[0].superseded_by
            ):
                raise ValueError(f"Missing active replacement for {entry.id}")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(f"PRAGMA user_version = {MAVEN_RANGE_INDEX_REVISION}")
        db.execute("""CREATE TABLE advisories (
                      purl TEXT NOT NULL, id TEXT NOT NULL, source TEXT NOT NULL, modified TEXT NOT NULL,
                      PRIMARY KEY (purl, id)
                   )""")
        db.execute("""CREATE TABLE advisory_ranges (
                      package TEXT NOT NULL, id TEXT NOT NULL, source TEXT NOT NULL, modified TEXT NOT NULL,
                      lower_bound TEXT NOT NULL, upper_bound TEXT, inclusive INTEGER NOT NULL,
                      range_kind TEXT NOT NULL CHECK (range_kind IN ('SEMVER', 'ECOSYSTEM'))
                   )""")
        db.execute("CREATE INDEX ranges_by_package ON advisory_ranges(package, id)")
        db.execute("""CREATE TABLE advisory_states (
                      id TEXT PRIMARY KEY, modified TEXT NOT NULL, withdrawn TEXT, superseded_by TEXT
                   )""")
        db.execute("""CREATE TABLE advisory_coverage (
                      package TEXT PRIMARY KEY, unsupported_ranges INTEGER NOT NULL,
                      invalid_version_records INTEGER NOT NULL
                   )""")
        identity_gaps = Counter()
        for identifier in sorted(current):
            record, index = current[identifier]
            if index is None:
                index = _selectors(record, native_ranges)
            modified = timestamp_isoformat(record.revision_timestamp("modified"))
            db.execute(
                "INSERT INTO advisory_states VALUES (?,?,?,?)",
                (
                    record.id,
                    modified,
                    timestamp_isoformat(record.revision_timestamp("withdrawn"))
                    if record.withdrawn
                    else None,
                    record.superseded_by,
                ),
            )
            for key in index.packages:
                skipped_by_package.setdefault(key, 0)
            for key, state, _ in index.gaps:
                if state == "version":
                    invalid_by_package[key] += 1
                elif state == "range":
                    skipped_by_package[key] += 1
                else:
                    identity_gaps[key, state] += 1
                    if key:
                        skipped_by_package.setdefault(key, 0)
            db.executemany(
                "INSERT INTO advisory_ranges VALUES (?,?,?,?,?,?,?,?)",
                (
                    (
                        key,
                        record.id,
                        record.source,
                        modified,
                        interval.introduced,
                        interval.end,
                        interval.inclusive,
                        kind,
                    )
                    for key, kind, interval in sorted(
                        index.ranges,
                        key=lambda row: (
                            row[0],
                            row[1],
                            row[2].introduced,
                            row[2].end or "",
                            row[2].inclusive,
                        ),
                    )
                ),
            )
            db.executemany(
                "INSERT INTO advisories VALUES (?,?,?,?)",
                (
                    (purl, record.id, record.source, modified)
                    for _, purl in sorted(index.exact)
                ),
            )
        if identity_gaps:
            db.execute("""CREATE TABLE advisory_identity_gaps (
                          package TEXT NOT NULL, state TEXT NOT NULL, count INTEGER NOT NULL,
                          PRIMARY KEY (package, state)
                       )""")
            db.executemany(
                "INSERT INTO advisory_identity_gaps VALUES (?,?,?)",
                (
                    (key, state, count)
                    for (key, state), count in sorted(identity_gaps.items())
                ),
            )
        db.executemany(
            "INSERT INTO advisory_coverage VALUES (?, ?, ?)",
            [
                (package, count, invalid_by_package[package])
                for package, count in sorted(skipped_by_package.items())
            ],
        )
    return sum(skipped_by_package.values())


def _exact_version_keys(package: PackageURL) -> tuple[str, str]:
    original = package.to_string()
    if package.type != "composer" or not _COMPOSER_RELEASE.fullmatch(package.version):
        return original, original
    release = package.version.removeprefix("v")
    alternate = release if package.version.startswith("v") else f"v{release}"
    return original, package._replace(version=alternate).to_string()


@dataclass
class _CatalogBudget:
    remaining: int = MAX_CANDIDATE_ROWS
    exhausted: bool = False

    def fetch(self, db, statement, args, package_limit):
        limit = min(self.remaining, package_limit)
        rows = db.execute(statement, (*args, limit + 1)).fetchall()
        self.remaining -= min(len(rows), limit)
        self.exhausted |= len(rows) > limit and limit < package_limit
        return rows[:limit], len(rows) > limit


def _legacy_nuget_names(
    db: sqlite3.Connection, tables: set[str]
) -> tuple[dict[str, set[str]], bool]:
    """Discover stored aliases once using the approved snapshot's binary indexes."""
    prefix, end = "pkg:nuget/", "pkg:nuget0"
    aliases: dict[str, set[str]] = defaultdict(set)
    incomplete = False

    def remember(key):
        nonlocal incomplete
        normalized = key.lower()
        if key != normalized:
            spellings = aliases[normalized]
            if len(spellings) < MAX_NUGET_IDENTITY_SPELLINGS:
                spellings.add(key)
            elif key not in spellings:
                incomplete = True

    # Seek to the next package prefix, skipping all releases of the current
    # spelling in the advisories primary index without materializing them.
    lower = prefix
    for _ in range(MAX_NUGET_IDENTITY_KEYS + 1):
        found = db.execute(
            "SELECT purl FROM advisories WHERE purl >= ? AND purl < ? ORDER BY purl LIMIT 1",
            (lower, end),
        ).fetchone()
        if found is None:
            break
        purl = found[0]
        key, delimiter, _ = purl.partition("@")
        if delimiter:
            remember(key)
        lower = key + "A" if delimiter else purl + "\0"
    else:
        incomplete = True

    for table in sorted(tables):
        keys = db.execute(
            f"SELECT DISTINCT package FROM {table} WHERE package >= ? AND package < ? ORDER BY package LIMIT ?",
            (prefix, end, MAX_NUGET_IDENTITY_KEYS + 1),
        ).fetchall()
        incomplete |= len(keys) > MAX_NUGET_IDENTITY_KEYS
        for (key,) in keys[:MAX_NUGET_IDENTITY_KEYS]:
            remember(key)
    return aliases, incomplete


def _nuget_exact_catalog(
    db: sqlite3.Connection, keys: tuple[str, ...], budget: _CatalogBudget
) -> tuple[dict, bool, int]:
    # Read only this package's exact index entries, including spellings in older
    # approved snapshots. The @-prefix range uses the existing primary key.
    prefixes = tuple(bound for key in keys for bound in (f"{key}@", f"{key}A"))
    predicate = " OR ".join("(purl >= ? AND purl < ?)" for _ in keys)
    rows, incomplete = budget.fetch(
        db,
        f"SELECT purl, id, source, modified FROM advisories WHERE {predicate} ORDER BY purl, id LIMIT ?",
        prefixes,
        MAX_NUGET_EXACT_ROWS,
    )
    versions = defaultdict(list)
    invalid = 0
    for purl, identifier, source, modified in rows:
        try:
            version = nuget_release_key(PackageURL.from_string(purl).version)
        except ValueError:
            invalid += 1
            continue
        versions[version].append((identifier, source, modified))
    return versions, incomplete, invalid


def compare_snapshot(
    path: Path,
    purls: list[str],
    *,
    verified_bytes: bytes | None = None,
    inventory_gaps: dict[str, int] | None = None,
) -> dict:
    matches: list[dict] = []
    scanned: set[str] = set()
    unsupported = sum(
        count
        for state, count in (inventory_gaps or {}).items()
        if state not in {"missing", "incomplete_inventory"}
    )
    unsupported_versions = 0
    unassessed_nuget_ranges = 0
    uncovered_ranges = 0
    missing_packages = 0
    invalid_version_records = 0
    identity_gaps: Counter[str] = Counter()
    counted_packages = set()
    inventory = sorted(set(purls))
    input_limit_reached = len(inventory) > MAX_INPUTS
    unevaluated_inputs = max(0, len(inventory) - MAX_INPUTS)
    match_limit_reached = False
    incomplete_catalogs: dict[str, set[str]] = defaultdict(set)
    budget = _CatalogBudget(remaining=MAX_CANDIDATE_ROWS)
    maven_range_reindex_required = False
    legacy_identity_incomplete = False
    dsn = (
        ":memory:"
        if verified_bytes is not None
        else f"{path.resolve().as_uri()}?mode=ro"
    )
    with closing(sqlite3.connect(dsn, uri=True)) as db:
        if verified_bytes is not None:
            db.deserialize(verified_bytes)
        db.execute("PRAGMA query_only = ON")
        db.execute("PRAGMA trusted_schema = OFF")
        tables = {
            row[0]
            for row in db.execute(
                """SELECT name FROM sqlite_master WHERE type='table'
                   AND name IN ('advisory_ranges','advisory_coverage','advisory_identity_gaps')"""
            )
        }
        has_coverage = "advisory_coverage" in tables
        has_identity_gaps = "advisory_identity_gaps" in tables
        if has_identity_gaps:
            identity_gaps.update(
                dict(
                    db.execute(
                        "SELECT state, count FROM advisory_identity_gaps WHERE package=''"
                    )
                )
            )
        has_invalid_metadata = has_coverage and any(
            row[1] == "invalid_version_records"
            for row in db.execute("PRAGMA table_info(advisory_coverage)")
        )
        invalid_column = "invalid_version_records" if has_invalid_metadata else "0"
        has_kind = "advisory_ranges" in tables and any(
            row[1] == "range_kind"
            for row in db.execute("PRAGMA table_info(advisory_ranges)")
        )
        verified_maven_ranges = (
            db.execute("PRAGMA user_version").fetchone()[0]
            == MAVEN_RANGE_INDEX_REVISION
        )
        aliases = {}
        if any(raw.startswith("pkg:nuget/") for raw in inventory[:MAX_INPUTS]):
            aliases, legacy_identity_incomplete = _legacy_nuget_names(db, tables)
        last_nuget_package = None
        nuget_catalog = {}
        for position, raw in enumerate(inventory[:MAX_INPUTS]):
            try:
                reported_purl = canonical_purl(raw)
            except ValueError:
                unsupported += 1
                continue
            package = normalize_package(PackageURL.from_string(reported_purl))
            purl = package.to_string()
            if (
                package.type not in ECOSYSTEMS.values()
                or package.qualifiers
                or package.subpath
            ):
                unsupported += 1
                continue
            if purl in scanned:
                continue
            scanned.add(purl)
            # Old indexes could have paired or omitted events under the old
            # Maven order. Re-evaluating their stored endpoints cannot recover
            # that information. Keep explicit versions and SEMVER usable.
            stale_maven_ranges = (
                has_kind and package.type == "maven" and not verified_maven_ranges
            )
            maven_range_reindex_required |= stale_maven_ranges
            invalid_release = False
            nuget_release = None
            try:
                if package.type == "nuget":
                    nuget_release = nuget_release_key(package.version)
                else:
                    native_precedence(package.type, package.version)
            except ValueError:
                invalid_release = True
            package_key = package._replace(version=None).to_string()
            keys = tuple(sorted({package_key, *aliases.get(package_key, ())}))
            markers = ", ".join("?" for _ in keys)
            if has_coverage and package_key not in counted_packages:
                counted_packages.add(package_key)
                if has_identity_gaps:
                    for state, count in db.execute(
                        f"SELECT state, count FROM advisory_identity_gaps WHERE package IN ({markers})",
                        keys,
                    ):
                        identity_gaps[state] += count
                coverage = db.execute(
                    f"SELECT unsupported_ranges, {invalid_column} FROM advisory_coverage WHERE package IN ({markers})",
                    keys,
                ).fetchall()
                if coverage:
                    uncovered_ranges += sum(row[0] for row in coverage)
                    invalid_version_records += sum(row[1] for row in coverage)
                elif not any(_package_has_legacy_data(db, key, tables) for key in keys):
                    missing_packages += 1
            if invalid_release:
                unsupported_versions += 1
                continue
            exact = (
                tuple(f"{key}@{purl.rsplit('@', 1)[1]}" for key in keys)
                if nuget_release is not None
                else _exact_version_keys(package)
            )
            exact_markers = ", ".join("?" for _ in exact)
            rows = db.execute(
                f"""SELECT id, source, max(modified) FROM advisories
                    WHERE purl IN ({exact_markers}) GROUP BY id, source ORDER BY id LIMIT ?""",
                (*exact, MAX_MATCHES - len(matches) + 1),
            ).fetchall()
            if nuget_release is not None:
                if last_nuget_package != keys:
                    nuget_catalog, incomplete, invalid_count = _nuget_exact_catalog(
                        db, keys, budget
                    )
                    last_nuget_package = keys
                    if incomplete:
                        incomplete_catalogs[package_key].add("exact")
                    invalid_version_records += invalid_count
                rows.extend(nuget_catalog.get(nuget_release, ()))
            if "advisory_ranges" in tables:
                range_matches, range_truncated, version_unassessed = _range_matches(
                    db,
                    package,
                    has_kind,
                    budget,
                    skip_native=stale_maven_ranges,
                    keys=keys,
                )
                if nuget_release is not None:
                    unassessed_nuget_ranges += version_unassessed
                else:
                    invalid_release |= version_unassessed
                rows.extend(range_matches)
                if range_truncated:
                    incomplete_catalogs[package_key].add("ranges")
            if nuget_release is not None or "advisory_ranges" in tables:
                latest = {}
                for item in sorted(rows, key=lambda match: match[2], reverse=True):
                    latest.setdefault(item[0], item)
                rows = [latest[key] for key in sorted(latest)]
            unsupported_versions += invalid_release
            if len(matches) + len(rows) > MAX_MATCHES:
                rows = rows[: MAX_MATCHES - len(matches)]
                match_limit_reached = True
                unevaluated_inputs += min(len(inventory), MAX_INPUTS) - position - 1
            matches.extend(
                {
                    "purl": reported_purl,
                    "advisory_id": advisory,
                    "source": source,
                    "modified": modified,
                }
                for advisory, source, modified in rows
            )
            if match_limit_reached:
                break
    truncated = bool(
        incomplete_catalogs
        or input_limit_reached
        or match_limit_reached
        or legacy_identity_incomplete
    )
    coverage_state = "supported_scope"
    if truncated or identity_gaps or inventory_gaps:
        coverage_state = "partial"
    elif not has_coverage:
        coverage_state = "untracked"
    elif (
        not scanned
        or unsupported
        or unsupported_versions
        or unassessed_nuget_ranges
        or uncovered_ranges
        or missing_packages
        or invalid_version_records
        or maven_range_reindex_required
    ):
        coverage_state = "partial"

    if matches:
        match_state = "affected"
    elif unsupported and not scanned:
        match_state = "unsupported"
    elif coverage_state == "supported_scope":
        match_state = "not_affected_in_snapshot"
    else:
        match_state = "incomplete"
    return {
        "matches": matches,
        "scanned": len(scanned),
        "unsupported": unsupported,
        "unsupported_version_inputs": unsupported_versions,
        "unsupported_range_version_inputs": unassessed_nuget_ranges,
        "truncated": truncated,
        "coverage_limits": {
            "input_limit_reached": input_limit_reached,
            "match_limit_reached": match_limit_reached,
            "candidate_budget_exhausted": budget.exhausted,
            "unevaluated_inputs": unevaluated_inputs,
            "incomplete_catalogs": {
                key: sorted(parts) for key, parts in sorted(incomplete_catalogs.items())
            },
        },
        "unsupported_range_records": uncovered_ranges if has_coverage else None,
        "packages_missing_from_snapshot": missing_packages if has_coverage else None,
        "invalid_advisory_version_records": invalid_version_records
        if has_invalid_metadata
        else None,
        "coverage_state": coverage_state,
        "legacy_nuget_identity_incomplete": legacy_identity_incomplete,
        "inventory_coverage_gaps": inventory_gaps or {},
        "advisory_identity_gaps": dict(sorted(identity_gaps.items())),
        "match_state": match_state,
        "maven_range_reindex_required": maven_range_reindex_required,
        "limitations": [
            "The snapshot covers its recorded affected releases and supported OSV intervals. Packages absent from the snapshot have unknown advisory coverage. Trivy remains the default."
        ],
    }


def _package_has_legacy_data(
    db: sqlite3.Connection, package_key: str, tables: set[str]
) -> bool:
    # Historical coverage tables recorded only packages with skipped ranges.
    # The B-tree range selects the package's versioned PURL prefix without a wildcard scan.
    if db.execute(
        "SELECT 1 FROM advisories WHERE purl >= ? AND purl < ? LIMIT 1",
        (f"{package_key}@", f"{package_key}A"),
    ).fetchone():
        return True
    return (
        "advisory_ranges" in tables
        and db.execute(
            "SELECT 1 FROM advisory_ranges WHERE package=? LIMIT 1", (package_key,)
        ).fetchone()
        is not None
    )


def _range_matches(
    db: sqlite3.Connection,
    package: PackageURL,
    has_kind: bool,
    budget: _CatalogBudget,
    *,
    skip_native: bool,
    keys: tuple[str, ...],
) -> tuple[list[tuple], bool, bool]:
    markers = ", ".join("?" for _ in keys)
    # Older approved SQLite snapshots only contain SEMVER intervals.
    column = "range_kind" if has_kind else "'SEMVER'"
    semver_only = "AND range_kind = 'SEMVER'" if skip_native else ""
    rows, incomplete = budget.fetch(
        db,
        f"""SELECT id, source, modified, lower_bound, upper_bound, inclusive, {column}
            FROM advisory_ranges WHERE package IN ({markers}) {semver_only}
            ORDER BY id, lower_bound, upper_bound, inclusive, source, modified LIMIT ?""",
        keys,
        MAX_RANGE_ROWS,
    )
    precedence = {
        "SEMVER": version_precedence,
        "ECOSYSTEM": partial(native_precedence, package.type),
    }
    parsed = {}
    matches = []
    unassessed = False
    for row in rows:
        kind = row[-1]
        parser = precedence.get(kind)
        if not parser:
            unassessed = True
            continue
        if kind not in parsed:
            try:
                parsed[kind] = parser(package.version)
            except ValueError:
                parsed[kind] = None
        if parsed[kind] is None:
            unassessed = True
            continue
        try:
            if Interval(*row[3:6]).contains(parsed[kind], parser):
                matches.append(row[:3])
        except (TypeError, ValueError):
            unassessed = True
    return matches, incomplete, unassessed


def agreement(depsentry: set[tuple[str, str]], trivy: set[tuple[str, str]]) -> dict:
    union = depsentry | trivy
    return {
        "shared": len(depsentry & trivy),
        "depsentry_only": len(depsentry - trivy),
        "trivy_only": len(trivy - depsentry),
        "jaccard": len(depsentry & trivy) / len(union) if union else None,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Build a Depsentry snapshot from reviewed OSV records"
    )
    parser.add_argument(
        "records", type=Path, help="JSON array of reviewed advisory records"
    )
    parser.add_argument("output", type=Path, help="Path for a new SQLite snapshot")
    args = parser.parse_args()
    records = TypeAdapter(list[Advisory]).validate_json(args.records.read_bytes())
    skipped = index_advisories(args.output, records)
    print(f"Indexed {len(records)} advisory records. Skipped {skipped} range entries.")
