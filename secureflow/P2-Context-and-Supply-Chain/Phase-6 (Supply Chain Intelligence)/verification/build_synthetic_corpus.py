"""Generate deliberately synthetic, independently labelled policy fixtures."""

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

NOW = datetime(2026, 1, 2, 12, tzinfo=UTC)
SCOPE = {
    "owner": "fixture-owner",
    "project_id": 1,
    "scan_id": 2,
    "sbom_digest": "f" * 64,
}
MAINTAINER = "a" * 64
OTHER = "b" * 64
REPO = "c" * 64
KINDS = ("registry", "reference", "recommendation", "maintenance", "review")
POLICY = {
    "version": "1.0",
    "rules": [
        {
            "publisher": kind,
            "kind": kind,
            "host": f"{kind}.example.invalid",
            "path_prefix": "/record/",
            "max_age_hours": 72,
        }
        for kind in KINDS
    ],
}
rows = []


def observed(kind, product, state, hours=-1, **extra):
    now = (NOW + timedelta(hours=hours)).isoformat()
    return {
        "kind": kind,
        "product": product,
        "state": state,
        "publisher": kind,
        "source_url": f"https://{kind}.example.invalid/record/1",
        "source_at": now,
        "observed_at": now,
        **extra,
    }


def sample(group, case, product, records, expected):
    rows.append(
        {
            "category": group,
            "id": case,
            "products": [product],
            "records": records,
            "expected": expected,
            "evidence_class": "synthetic",
        }
    )


def spell(key, suspect, reference, expected="candidate", maint=OTHER, reg="exists"):
    sample(
        "typosquat",
        key,
        suspect,
        [
            observed("registry", suspect, reg, maintainer=maint),
            observed("reference", reference, "known", -2, maintainer=MAINTAINER),
        ],
        expected,
    )


for name, value in (
    ("substitution", "fixtxre"),
    ("insertion", "fixturre"),
    ("deletion", "fixtre"),
    ("transposition", "fitxure"),
):
    spell(name, f"pkg:npm/{value}@1", "pkg:npm/fixture@1")
spell("separator", "pkg:npm/fixturelabs@1", "pkg:npm/fixture-labs@1")
spell("npm_scope", "pkg:npm/%40fixture/fitxure@1", "pkg:npm/%40fixture/fixture@1")
spell("maven_artifact", "pkg:maven/fixture/fitxure@1", "pkg:maven/fixture/fixture@1")
spell(
    "composer_vendor",
    "pkg:composer/fixture/fitxure@1",
    "pkg:composer/fixture/fixture@1",
)
spell("nuget_identity", "pkg:nuget/fitxure@1", "pkg:nuget/fixture@1")
spell("pypi_identity", "pkg:pypi/fitxure@1", "pkg:pypi/fixture@1")
spell("ruby_identity", "pkg:gem/fitxure@1", "pkg:gem/fixture@1")
spell("same_identity", "pkg:npm/fixture@1", "pkg:npm/fixture@2", "none")
spell("different_name", "pkg:npm/fixture@1", "pkg:npm/unrelated@1", "none")
spell(
    "same_maintainer",
    "pkg:npm/fitxure@1",
    "pkg:npm/fixture@1",
    "none",
    maint=MAINTAINER,
)
spell("registry_absent", "pkg:npm/fitxure@1", "pkg:npm/fixture@1", "none", reg="absent")
spell(
    "registry_timeout", "pkg:npm/fitxure@1", "pkg:npm/fixture@1", "none", reg="timeout"
)
spell(
    "foreign_namespace",
    "pkg:maven/other/fitxure@1",
    "pkg:maven/fixture/fixture@1",
    "none",
)
spell("foreign_ecosystem", "pkg:gem/fitxure@1", "pkg:npm/fixture@1", "none")
product = "pkg:npm/fitxure@1"
reg = observed("registry", product, "exists", maintainer=OTHER)
sample(
    "typosquat",
    "stale_reference",
    product,
    [
        reg,
        observed("reference", "pkg:npm/fixture@1", "known", -73, maintainer=MAINTAINER),
    ],
    "none",
)
sample(
    "typosquat",
    "unapproved_reference",
    product,
    [
        reg,
        observed(
            "reference",
            "pkg:npm/fixture@1",
            "known",
            -2,
            maintainer=MAINTAINER,
        )
        | {"source_url": "https://untrusted.example.invalid/record/1"},
    ],
    "none",
)
sample(
    "typosquat",
    "reviewed_confirmation",
    product,
    [observed("review", product, "confirmed", category="typosquat")],
    "authoritative",
)
sample("typosquat", "no_reference", product, [reg], "none")

product = "pkg:npm/fixture-recommendation@1"
recommendation = observed("recommendation", product, "ai_attested", -6, scope=SCOPE)
absence = observed("registry", product, "absent", -5)
exists = observed("registry", product, "exists", -3)
for key, cases, status in [
    ("timed_absence", [recommendation, absence], "candidate"),
    ("later_registration", [recommendation, absence, exists], "candidate"),
    ("duplicate_absence", [recommendation, absence, absence], "candidate"),
    (
        "lookup_at_limit",
        [
            observed("recommendation", product, "ai_attested", -28, scope=SCOPE),
            observed("registry", product, "absent", -4),
        ],
        "candidate",
    ),
    ("legitimate_existing", [recommendation, exists], "none"),
    (
        "lookup_timeout",
        [recommendation, absence, observed("registry", product, "timeout", -2)],
        "none",
    ),
    (
        "lookup_unauthorized",
        [recommendation, observed("registry", product, "unauthorized", -2)],
        "none",
    ),
    (
        "lookup_ambiguous",
        [recommendation, observed("registry", product, "ambiguous", -2)],
        "none",
    ),
    (
        "before_recommendation",
        [recommendation, observed("registry", product, "absent", -7)],
        "none",
    ),
    (
        "outside_time_window",
        [observed("recommendation", product, "ai_attested", -31, scope=SCOPE), absence],
        "none",
    ),
    (
        "declared_generating_source",
        [recommendation | {"state": "declared"}, absence],
        "none",
    ),
    ("unknown_provenance", [recommendation | {"state": "unknown"}, absence], "none"),
    ("no_recommendation", [absence], "none"),
    (
        "foreign_project",
        [recommendation | {"scope": SCOPE | {"project_id": 99}}, absence],
        "none",
    ),
    (
        "foreign_owner",
        [recommendation | {"scope": SCOPE | {"owner": "other"}}, absence],
        "none",
    ),
    (
        "foreign_scan",
        [recommendation | {"scope": SCOPE | {"scan_id": 99}}, absence],
        "none",
    ),
    (
        "foreign_sbom",
        [recommendation | {"scope": SCOPE | {"sbom_digest": "e" * 64}}, absence],
        "none",
    ),
    (
        "conflicting_registry",
        [recommendation, absence, absence | {"state": "exists"}],
        "none",
    ),
    ("malformed_scope", [recommendation | {"scope": None}, absence], "none"),
    (
        "missing_approved_role",
        [recommendation | {"publisher": "unknown"}, absence],
        "none",
    ),
    (
        "reviewed_confirmation",
        [observed("review", product, "confirmed", category="slopsquat")],
        "authoritative",
    ),
    (
        "review_withdrawn",
        [
            recommendation,
            absence,
            observed("review", product, "withdrawn", category="slopsquat"),
        ],
        "none",
    ),
]:
    sample("slopsquat", key, product, cases, status)

product = "pkg:npm/fixture-maintenance@1"
maintenance = observed("maintenance", product, "abandoned", -5)
archived = observed("maintenance", product, "archived", -3, repository=REPO)
mapped = observed("registry", product, "exists", -5, repository=REPO)
for key, cases, status in [
    ("official_notice", [maintenance], "authoritative"),
    ("explicit_deprecation", [maintenance | {"state": "deprecated"}], "declared"),
    (
        "unsupported_release",
        [maintenance | {"state": "version_unsupported"}],
        "declared",
    ),
    ("archived_mapped_repo", [archived, mapped], "declared"),
    ("archived_wrong_repo", [archived, mapped | {"repository": "d" * 64}], "none"),
    ("archived_no_repo", [archived], "none"),
    ("archived_unregistered", [archived, mapped | {"state": "absent"}], "none"),
    ("inactivity_only", [maintenance | {"state": "inactive"}], "none"),
    ("maintained_mature", [maintenance | {"state": "active"}], "none"),
    (
        "reactivated",
        [maintenance, observed("maintenance", product, "active", -2)],
        "none",
    ),
    (
        "unarchived",
        [archived, mapped, observed("maintenance", product, "active", -1)],
        "none",
    ),
    ("conflicting_notice", [maintenance, maintenance | {"state": "active"}], "none"),
    ("expired_notice", [observed("maintenance", product, "abandoned", -73)], "none"),
    ("future_notice", [observed("maintenance", product, "abandoned", 1)], "none"),
    (
        "wrong_release",
        [maintenance | {"product": "pkg:npm/fixture-maintenance@2"}],
        "none",
    ),
    (
        "wrong_host",
        [maintenance | {"source_url": "https://other.example.invalid/record/1"}],
        "none",
    ),
    (
        "credentials_url",
        [
            maintenance
            | {"source_url": "https://name@maintenance.example.invalid/record/1"}
        ],
        "none",
    ),
    (
        "url_query",
        [
            maintenance
            | {
                "source_url": "https://maintenance.example.invalid/record/1?credential=fixture"
            }
        ],
        "none",
    ),
    ("unknown_state", [maintenance | {"state": "old"}], "none"),
    ("no_history", [], "none"),
    (
        "reviewed_confirmation",
        [observed("review", product, "confirmed", category="abandoned_package")],
        "authoritative",
    ),
    (
        "reviewed_withdrawal",
        [
            maintenance,
            observed("review", product, "withdrawn", category="abandoned_package"),
        ],
        "none",
    ),
]:
    sample("abandoned_package", key, product, cases, status)


def malware_record(eco="npm", name="fixture-mal", affected=None, **extra):
    return {
        "id": "MAL-2099-101",
        "modified": NOW.isoformat(),
        "affected": [
            {
                "package": {"ecosystem": eco, "name": name},
                **(affected or {"versions": ["1.0.0"]}),
            }
        ],
        **extra,
    }


product = "pkg:npm/fixture-mal@1.0.0"
mal = malware_record()
for eco, t, name in (
    ("npm", "npm", "fixture-mal"),
    ("PyPI", "pypi", "fixture-mal"),
    ("Maven", "maven", "fixture:mal"),
    ("NuGet", "nuget", "Fixture.Mal"),
    ("RubyGems", "gem", "fixture-mal"),
    ("Packagist", "composer", "fixture/mal"),
):
    part = name.replace(":", "/")
    sample(
        "malicious_package",
        "exact_" + t,
        f"pkg:{t}/{part}@1.0.0",
        [malware_record(eco, name)],
        "authoritative",
    )
for eco, t, name, p in (
    ("Maven", "maven", "fixture:mal", "fixture/mal"),
    ("NuGet", "nuget", "Fixture.Mal", "Fixture.Mal"),
    ("RubyGems", "gem", "fixture-mal", "fixture-mal"),
    ("Packagist", "composer", "fixture/mal", "fixture/mal"),
):
    sample(
        "malicious_package",
        "native_" + t,
        f"pkg:{t}/{p}@1.0.1",
        [
            malware_record(
                eco,
                name,
                {
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.2"}],
                        }
                    ]
                },
            )
        ],
        "authoritative",
    )
semver = malware_record(
    affected={
        "ranges": [
            {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.2"}]}
        ]
    }
)
for key, purl, items, expect in (
    ("semver_inclusive", product, [semver], "authoritative"),
    ("semver_fixed", "pkg:npm/fixture-mal@1.0.2", [semver], "none"),
    ("explicit_other_version", "pkg:npm/fixture-mal@2", [mal], "none"),
    ("wrong_ecosystem", "pkg:gem/fixture-mal@1.0.0", [mal], "none"),
    ("wrong_name", "pkg:npm/fixture-other@1.0.0", [mal], "none"),
    ("invalid_ID", product, [mal | {"id": "CVE-2099-100"}], "none"),
    (
        "malformed_versions",
        product,
        [malware_record(affected={"versions": "1.0.0"})],
        "none",
    ),
    (
        "unsupported_range",
        product,
        [
            malware_record(
                affected={"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}
            )
        ],
        "none",
    ),
    ("withdrawn", product, [mal | {"withdrawn": NOW.isoformat()}], "none"),
    (
        "conflicting_revisions",
        product,
        [mal, malware_record(affected={"versions": ["2.0.0"]})],
        "none",
    ),
    ("duplicate_records", product, [mal, mal], "authoritative"),
    ("malformed_modified", product, [mal | {"modified": "unknown"}], "none"),
):
    sample("malicious_package", key, purl, items, expect)

D = {"license": {"id": "GPL-3.0-only"}}
A = {"license": {"id": "MIT"}}
U = {"license": {"name": "unknown"}}
product = "pkg:npm/fixture-spdx@1"
for name, items, expected in (
    ("deny_exact", [D], "policy_match"),
    ("allow_exact", [A], "none"),
    ("missing", [], "none"),
    ("free_text", [U], "none"),
    ("conflicting_flat", [D, A], "none"),
    ("mixed_known_unknown", [D, U], "none"),
    ("repeat_denied", [D, D], "policy_match"),
    ("unknown_spdx", [{"license": {"id": "Fixture-Unknown"}}], "none"),
    ("conjunction", [{"expression": "MIT AND GPL-3.0-only"}], "policy_match"),
    ("disjunction", [{"expression": "MIT OR GPL-3.0-only"}], "none"),
    (
        "both_alternatives_denied",
        [{"expression": "GPL-3.0-only OR AGPL-3.0-only"}],
        "policy_match",
    ),
    (
        "plain_exception",
        [{"expression": "GPL-3.0-only WITH Classpath-exception-2.0"}],
        "none",
    ),
    (
        "explicit_exception",
        [{"expression": "GPL-2.0-only WITH Classpath-exception-2.0"}],
        "policy_match",
    ),
    (
        "ambiguous_expression",
        [{"expression": "MIT"}, {"expression": "GPL-3.0-only"}],
        "none",
    ),
    (
        "unknown_expression",
        [{"expression": "Fixture-Unknown AND GPL-3.0-only"}],
        "none",
    ),
    ("malformed_expression", [{"expression": "(GPL-3.0-only"}], "none"),
    ("nested_or", [{"expression": "(MIT AND GPL-3.0-only) OR Apache-2.0"}], "none"),
    (
        "nested_and",
        [{"expression": "(MIT OR Apache-2.0) AND GPL-3.0-only"}],
        "policy_match",
    ),
    (
        "conditional_mixed",
        [{"expression": "MIT OR (GPL-3.0-only WITH Classpath-exception-2.0)"}],
        "none",
    ),
    ("both_declared_denied", [D, {"expression": "AGPL-3.0-only"}], "policy_match"),
):
    sample(
        "license_policy",
        name,
        product,
        [{"purl": product, "licenses": items}],
        expected,
    )

target = Path(sys.argv[1])
target.write_text(
    json.dumps(
        {"anchor": NOW.isoformat(), "scope": SCOPE, "policy": POLICY, "cases": rows},
        indent=2,
        sort_keys=True,
    )
    + "\n",
    encoding="utf-8",
)
