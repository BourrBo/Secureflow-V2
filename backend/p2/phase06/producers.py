"""Approved passive source observations for the existing Phase 6 signal route."""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from hashlib import sha256
from typing import Literal
from urllib.parse import urlsplit

from packageurl import PackageURL
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from p2.advisory_identity import normalize_package, release_identity
from p2.phase00.evidence_feed import VerifiedFeed
from p2.phase01.evidence import canonical_purl
from p2.phase06.signals import Signal

RuleKind = Literal["registry", "reference", "recommendation", "maintenance", "review"]
ProducedKind = Literal["typosquat", "slopsquat", "abandoned_package"]
CATEGORIES = ("typosquat", "slopsquat", "abandoned_package")
STATES = {
    "registry": {"exists", "absent", "timeout", "unauthorized", "ambiguous"},
    "reference": {"known"},
    "recommendation": {"ai_attested", "declared", "unknown"},
    "maintenance": {
        "abandoned",
        "deprecated",
        "archived",
        "active",
        "inactive",
        "version_unsupported",
    },
    "review": {"confirmed", "rejected", "withdrawn"},
}
SUPPORTED = {"npm", "pypi", "maven", "nuget", "gem", "composer"}
SLUG = r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$"
HEX = r"^[a-f0-9]{64}$"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}")
MAX_SUBJECTS = 500
MAX_REFERENCES = 48


class Scope(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    owner: str = Field(min_length=1, max_length=100)
    project_id: int = Field(strict=True, gt=0)
    scan_id: int = Field(strict=True, gt=0)
    sbom_digest: str = Field(pattern=HEX)


class SourceRule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    publisher: str = Field(pattern=SLUG)
    kind: RuleKind
    host: str = Field(
        pattern=r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+$", max_length=160
    )
    path_prefix: str = Field(pattern=r"^/(?:[a-zA-Z0-9_.-]+/)*$", max_length=240)
    max_age_hours: int = Field(strict=True, ge=1, le=720)


class SourcePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal["1.0"]
    rules: list[SourceRule] = Field(min_length=1, max_length=32)

    @model_validator(mode="after")
    def independent_roles(self):
        keys = {(row.publisher, row.kind) for row in self.rules}
        if len(keys) != len(self.rules):
            raise ValueError("Duplicate publisher role")
        return self


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    publisher: str = Field(pattern=SLUG)
    kind: RuleKind
    product: str = Field(max_length=512)
    state: str = Field(max_length=40)
    source_url: str = Field(max_length=512)
    source_at: AwareDatetime
    observed_at: AwareDatetime
    scope: Scope | None = None
    maintainer: str | None = Field(default=None, pattern=HEX)
    repository: str | None = Field(default=None, pattern=HEX)
    category: ProducedKind | None = None

    @field_validator("product")
    @classmethod
    def normalize_product(cls, value: str) -> str:
        return canonical_purl(value)

    @model_validator(mode="after")
    def allowed_data(self):
        if (
            self.state not in STATES[self.kind]
            or (self.kind == "recommendation" and self.scope is None)
            or ((self.kind == "review") != (self.category is not None))
            or self.source_at > self.observed_at
            or (self.kind == "reference" and not self.maintainer)
        ):
            raise ValueError("Invalid observation scope or state")
        return self


@dataclass(frozen=True)
class Evidence:
    signal: Signal
    classification: Literal["authoritative", "candidate", "declared"]
    publisher: str
    source_at: datetime
    evidence_refs: tuple[str, ...]
    rule_version: str
    limitations: tuple[str, ...]


def package(purl: str) -> PackageURL | None:
    result = normalize_package(PackageURL.from_string(purl))
    if (
        result.type not in SUPPORTED
        or result.qualifiers
        or result.subpath
        or not NAME.fullmatch(result.name)
        or (result.type in {"maven", "composer"} and not result.namespace)
        or result.namespace is not None
        and not NAME.fullmatch(result.namespace.lstrip("@"))
    ):
        return None
    return result


def _approved_url(url: str, rule: SourceRule) -> bool:
    try:
        if not url.isascii() or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
            return False
        parsed = urlsplit(url)
        return (
            parsed.scheme == "https"
            and parsed.netloc in {rule.host, f"{rule.host}:443"}
            and parsed.path.startswith(rule.path_prefix)
            and not parsed.query
            and not parsed.fragment
            and not set(parsed.path.split("/")).intersection({".", ".."})
            and bool(re.fullmatch(r"/[a-zA-Z0-9/._-]*", parsed.path))
        )
    except ValueError:
        return False


def _permitted(
    row: Observation, rule: SourceRule | None, feed: VerifiedFeed, now: datetime
) -> bool:
    return bool(
        rule
        and _approved_url(row.source_url, rule)
        and now - timedelta(hours=rule.max_age_hours)
        <= row.source_at
        <= row.observed_at
        <= feed.issued_at
    )


def _current(rows: list[Observation]) -> tuple[Observation | None, bool]:
    if not rows:
        return None, False
    latest = {}
    for row in rows:
        owner = latest.get(row.publisher)
        if owner is None or row.observed_at > owner[0].observed_at:
            latest[row.publisher] = [row]
        elif row.observed_at == owner[0].observed_at:
            owner.append(row)
    finalists = [row for group in latest.values() for row in set(group)]
    if len({(row.state, row.maintainer, row.repository) for row in finalists}) > 1:
        return None, True
    return max(
        finalists,
        key=lambda row: (row.observed_at, row.source_at, row.model_dump_json()),
    ), False


def _related_names(left: str, right: str) -> bool:
    if left == right or min(len(left), len(right)) < 4:
        return False
    if re.sub(r"[-_.]+", "", left) == re.sub(r"[-_.]+", "", right):
        return True
    if len(left) == len(right):
        differing = [
            i for i, (a, b) in enumerate(zip(left, right, strict=True)) if a != b
        ]
        return len(differing) == 1 or (
            len(differing) == 2
            and differing[1] == differing[0] + 1
            and left[differing[0]] == right[differing[1]]
            and left[differing[1]] == right[differing[0]]
        )
    short, long = sorted((left, right), key=len)
    if len(long) != len(short) + 1:
        return False
    index = next((i for i, (a, b) in enumerate(zip(short, long)) if a != b), len(short))
    return short[index:] == long[index + 1 :]


def _typosquat(
    pkg: PackageURL,
    registry: Observation | None,
    references: list[tuple[PackageURL, Observation]],
) -> tuple[Observation, ...]:
    if not registry or registry.state != "exists" or not registry.maintainer:
        return ()
    for reference, record in references:
        if (
            record.observed_at <= registry.observed_at
            and registry.maintainer != record.maintainer
            and _related_names(pkg.name, reference.name)
        ):
            return registry, record
    return ()


def _slopsquat(
    registry: Observation | None,
    recommendation: Observation | None,
    history: list[Observation],
) -> tuple[Observation, ...]:
    if not registry or not recommendation or recommendation.state != "ai_attested":
        return ()
    if registry.state not in {"absent", "exists"}:
        return ()
    # An earlier absence can qualify only as a historical candidate after the same
    # source records existence. Uncertain responses cannot substitute for absence.
    conflicting_times = {row.observed_at for row in history if row.state != "absent"}
    latest_absence = None
    for row in history:
        if (
            row.state == "absent"
            and row.publisher == registry.publisher
            and recommendation.observed_at <= row.observed_at <= registry.observed_at
            and row.observed_at - recommendation.observed_at <= timedelta(hours=24)
            and row.observed_at not in conflicting_times
        ):
            if latest_absence is None or (row.observed_at, row.model_dump_json()) > (
                latest_absence.observed_at,
                latest_absence.model_dump_json(),
            ):
                latest_absence = row
    if latest_absence is None:
        return ()
    return tuple(dict.fromkeys((registry, recommendation, latest_absence)))


def _render(
    kind: ProducedKind,
    classification,
    records: tuple[Observation, ...],
    feed: VerifiedFeed,
    summary: str,
    limitation: str,
) -> Evidence:
    first = records[0]
    selectors = tuple(
        sorted(
            {
                f"sha256:{feed.digest}#sha256:{sha256(row.model_dump_json().encode()).hexdigest()}"
                for row in records
            }
        )
    )
    return Evidence(
        Signal(
            kind=kind,
            product=first.product,
            source_url=first.source_url,
            observed_at=max(row.observed_at for row in records),
            evidence=summary,
        ),
        classification,
        first.publisher,
        first.source_at,
        selectors,
        "phase6/1.0",
        (limitation,),
    )


def evaluate_observations(
    feed: VerifiedFeed,
    policy: SourcePolicy,
    scope: Scope,
    products: set[str],
    now: datetime,
) -> tuple[list[Evidence], dict]:
    coverage = {
        "malformed": 0,
        "unapproved": 0,
        "stale": 0,
        "conflicting": 0,
        "unsupported_products": 0,
        "assessed_products": 0,
        "truncated": False,
    }
    found = {}
    for value in sorted(products):
        pkg = package(value)
        if pkg is None:
            coverage["unsupported_products"] += 1
        elif len(found) < MAX_SUBJECTS:
            found[pkg.to_string()] = pkg
        else:
            coverage["truncated"] = True

    rules = {(row.publisher, row.kind): row for row in policy.rules}
    observations = defaultdict(list)
    references = defaultdict(lambda: defaultdict(list))
    for raw in feed.records:
        if (
            isinstance(raw, dict)
            and raw.get("scope") is not None
            and raw["scope"] != scope.model_dump()
        ):
            continue
        try:
            row = Observation.model_validate(raw)
        except ValidationError:
            coverage["malformed"] += 1
            continue
        rule = rules.get((row.publisher, row.kind))
        if not rule or not _approved_url(row.source_url, rule):
            coverage["unapproved"] += 1
            continue
        if not _permitted(row, rule, feed, now):
            coverage["stale"] += 1
            continue
        if row.kind == "reference":
            pkg = package(row.product)
            if pkg:
                references[(pkg.type, pkg.namespace)][pkg.name].append(row)
        elif (key := release_identity(row.product)) in found:
            observations[(key, row.kind, row.category)].append(row)

    approved_references = defaultdict(list)
    for group, names in sorted(
        references.items(), key=lambda item: (item[0][0], item[0][1] or "")
    ):
        if len(names) > MAX_REFERENCES:
            coverage["truncated"] = True
            continue
        for records in names.values():
            reference, conflict = _current(records)
            coverage["conflicting"] += conflict
            if reference:
                approved_references[group].append(
                    (package(reference.product), reference)
                )
        approved_references[group].sort(key=lambda item: item[1].product)

    output = []
    category_states = {category: Counter() for category in CATEGORIES}
    for product, pkg in found.items():
        coverage["assessed_products"] += 1
        history = observations[(product, "registry", None)]
        registry, registry_conflict = _current(history)
        recommendation, rec_conflict = _current(
            observations[(product, "recommendation", None)]
        )
        maintenance, maint_conflict = _current(
            observations[(product, "maintenance", None)]
        )
        coverage["conflicting"] += sum(
            (registry_conflict, rec_conflict, maint_conflict)
        )

        for kind in CATEGORIES:
            review, conflict = _current(observations[(product, "review", kind)])
            coverage["conflicting"] += conflict
            if conflict or (review and review.state in {"rejected", "withdrawn"}):
                category_states[kind]["conflicting" if conflict else "withdrawn"] += 1
                continue
            if review:
                output.append(
                    _render(
                        kind,
                        "authoritative",
                        (review,),
                        feed,
                        "An approved reviewer confirmed this scoped signal.",
                        "This assessment is limited to the reviewed release.",
                    )
                )
                category_states[kind]["authoritative"] += 1
                continue
            if kind == "typosquat":
                related = _typosquat(
                    pkg, registry, approved_references[(pkg.type, pkg.namespace)]
                )
                if related:
                    output.append(
                        _render(
                            kind,
                            "candidate",
                            related,
                            feed,
                            "A registered dependency has a similar approved reference and a different maintainer.",
                            "Name similarity supports triage only.",
                        )
                    )
                    category_states[kind]["candidate"] += 1
                else:
                    category_states[kind][
                        "not_assessed" if not registry else "unknown"
                    ] += 1
            elif kind == "slopsquat":
                related = _slopsquat(registry, recommendation, history)
                if related:
                    message = (
                        "An approved source recorded absence near an attested recommendation. "
                        + (
                            "It later recorded registration."
                            if registry.state == "exists"
                            else "The latest lookup still records absence."
                        )
                    )
                    output.append(
                        _render(
                            kind,
                            "candidate",
                            related,
                            feed,
                            message,
                            "This observation does not establish malicious registration or intent.",
                        )
                    )
                    category_states[kind]["candidate"] += 1
                else:
                    category_states[kind][
                        "unknown" if recommendation else "not_assessed"
                    ] += 1
            else:
                if maintenance and maintenance.state == "abandoned":
                    output.append(
                        _render(
                            kind,
                            "authoritative",
                            (maintenance,),
                            feed,
                            "An approved maintenance source explicitly records abandonment.",
                            "This decision applies to the attributed package release.",
                        )
                    )
                    category_states[kind]["authoritative"] += 1
                elif maintenance and (
                    maintenance.state in {"deprecated", "version_unsupported"}
                    or (
                        maintenance.state == "archived"
                        and registry
                        and registry.state == "exists"
                        and maintenance.repository is not None
                        and maintenance.repository == registry.repository
                    )
                ):
                    output.append(
                        _render(
                            kind,
                            "declared",
                            (maintenance, registry)
                            if maintenance.state == "archived"
                            else (maintenance,),
                            feed,
                            f"The approved source reports {maintenance.state.replace('_', ' ')}.",
                            "This maintenance observation does not establish abandonment.",
                        )
                    )
                    category_states[kind]["declared"] += 1
                else:
                    category_states[kind][
                        "unknown" if maintenance else "not_assessed"
                    ] += 1
    return output, {**coverage, "categories": category_states}
