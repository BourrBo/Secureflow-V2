"""Synthetic revision controls with externally specified outcomes."""

from datetime import UTC, datetime, timedelta
from itertools import permutations

import pytest

from p2.phase06.sources import evaluate_malicious_snapshot

AT = datetime(2026, 12, 5, tzinfo=UTC)
MID = (AT + timedelta(seconds=1)).isoformat()
LATEST = (AT + timedelta(seconds=2)).isoformat()
ISSUED = AT + timedelta(seconds=10)
PRODUCT = "pkg:npm/revision-fixture@1.0.0"
SIBLING = "pkg:npm/revision-sibling@3.0.0"
MAL = "MAL-2099-800"


def entry(name="revision-fixture", versions=None, **shape):
    return {
        "package": {"ecosystem": "npm", "name": name},
        "versions": ["1.0.0"] if versions is None else versions,
        **shape,
    }


def record(identifier=MAL, **overrides):
    return {
        "id": identifier,
        "modified": AT.isoformat(),
        "affected": [entry()],
        **overrides,
    }


@pytest.mark.parametrize(
    "fields",
    [
        {"withdrawn": None},
        {"withdrawn": " "},
        {"withdrawn": False},
        {"withdrawn": 1700000000},
        {"modified": True},
        {"modified": 1700000000},
        {"modified": "1700000000"},
        {"modified": "2026-12-05T01:00:00+01:00"},
        {"published": {}},
        {"affected": {}},
        {"affected": [{"package": []}]},
        {"affected": [entry(" ")]},
        {"affected": [entry("wrong%20name")]},
        {"affected": [entry(versions=[None, "1.0.0"])]},
        {"affected": [entry(versions=["nightly"])]},
        {
            "affected": [
                entry(ranges=[{"type": "SEMVER", "events": [{"introduced": False}]}])
            ]
        },
        {
            "affected": [
                entry(ranges=[{"type": "SEMVER", "events": [{"fixed": "2.0.0"}]}])
            ]
        },
        {
            "affected": [
                entry(
                    package={
                        "ecosystem": "npm",
                        "name": "revision-fixture",
                        "purl": "pkg:npm/revision-sibling",
                    }
                )
            ]
        },
        {"id": "MAL-2099-１２"},
        {"id": "MAL-2099-" + "9" * 252},
    ],
)
def test_invalid_revision_preserves_eligible_provenance_in_every_input_order(fields):
    valid = record()
    invalid = record(**({"modified": LATEST} | fields))
    other = record("MAL-2099-801", affected=[entry("revision-sibling", ["3.0.0"])])
    baseline = None
    for sequence in permutations([valid, invalid, other]):
        rows, coverage = evaluate_malicious_snapshot(
            list(sequence), {PRODUCT, SIBLING}, issued_at=ISSUED
        )
        assert {r.product for r in rows} == {PRODUCT, SIBLING}
        assert {r.observed_at for r in rows} == {AT}
        assert coverage["state"] == "partial"
        if baseline is None:
            baseline = rows, coverage
        assert (rows, coverage) == baseline
    rows, coverage = evaluate_malicious_snapshot([invalid], {PRODUCT}, issued_at=ISSUED)
    assert not rows and coverage["state"] == "partial"


@pytest.mark.parametrize(
    ("kinds", "expected"),
    [
        (("active", "withdrawn", "invalid"), 0),
        (("active", "valid-update", "invalid"), 1),
        (("active", "active-conflict", "duplicate"), 0),
        (("active", "duplicate", "same-shape"), 1),
    ],
)
def test_controlling_revision_from_independent_truth_table(kinds, expected):
    # Closed-form expectation from timestamp and precedence rules, independent of production code.
    active = record(modified=MID)
    options = {
        "active": active,
        "withdrawn": record(modified=MID, withdrawn=MID, affected=None),
        "invalid": record(modified=LATEST, withdrawn=None),
        "valid-update": record(modified=LATEST),
        "active-conflict": record(modified=MID, affected=[entry(versions=["2.0.0"])]),
        "duplicate": active,
        "same-shape": record(
            modified=MID, affected=[entry(versions=["1.0.0", "1.0.0"])]
        ),
    }
    for order in permutations(kinds):
        rows, _ = evaluate_malicious_snapshot(
            [options[key] for key in order], {PRODUCT}, issued_at=ISSUED
        )
        assert len(rows) == expected


def test_published_optional_affected_is_not_invented_and_empty_scope_is_allowed():
    for row in (
        {"id": MAL, "modified": LATEST},
        {"id": MAL, "modified": LATEST, "affected": None},
    ):
        rows, coverage = evaluate_malicious_snapshot([row], {PRODUCT}, issued_at=ISSUED)
        assert not rows and coverage["malformed_records"] == 0
        assert coverage["metadata_only_records"] == 1 and coverage["state"] == "partial"
    uncertain = (
        {"id": MAL, "modified": LATEST},
        record(modified=LATEST, affected=None),
        record(modified=LATEST, affected=[{}]),
        record(modified=LATEST, affected=[entry("*")]),
        record(
            modified=LATEST,
            affected=[entry(ranges=[{"type": "GIT", "events": [{"introduced": "0"}]}])],
        ),
    )
    for newer in uncertain:
        for order in ([record(), newer], [newer, record()]):
            rows, coverage = evaluate_malicious_snapshot(
                order, {PRODUCT}, issued_at=ISSUED
            )
            assert [row.observed_at for row in rows] == [AT]
            assert coverage["state"] == "partial"
            assert coverage["retained_earlier_revisions"] == 1
    rows, coverage = evaluate_malicious_snapshot(
        [record(), record(modified=LATEST, affected=[])], {PRODUCT}, issued_at=ISSUED
    )
    assert (
        not rows
        and coverage["malformed_records"] == coverage["conflicting_revisions"] == 0
    )


def test_distinct_submicrosecond_revisions_keep_order_and_deduplicate():
    early = record(modified="2026-12-05T00:00:00.123456001Z", affected=[])
    later = record(
        modified="2026-12-05T00:00:00.123456002Z",
        affected=[
            entry(),
            entry(ranges=[{"type": "SEMVER", "events": [{"introduced": "0"}]}]),
        ],
    )
    for order in permutations([early, later, later]):
        rows, coverage = evaluate_malicious_snapshot(
            list(order), {PRODUCT}, issued_at=ISSUED
        )
        assert len(rows) == 1 and "exact affected release" in rows[0].evidence
        assert coverage["conflicting_revisions"] == 0


def test_supported_exact_and_unsupported_ranges_report_separately():
    div = record(
        affected=[
            entry(
                ranges=[
                    {
                        "type": "GIT",
                        "repo": "https://example.invalid/repo",
                        "events": [{"introduced": "0"}],
                    },
                ]
            )
        ]
    )
    rows, coverage = evaluate_malicious_snapshot(
        [div], {PRODUCT, "pkg:gem/revision-fixture@1.0.0"}
    )
    assert [r.product for r in rows] == [PRODUCT]
    assert coverage["unsupported_records"] == 1 and coverage["state"] == "partial"


def test_unrepresentable_inventory_entry_cannot_abort_other_evidence():
    long = "pkg:npm/" + "a" * 600 + "@1.0.0"
    rows, coverage = evaluate_malicious_snapshot(
        [record(affected=[entry(), entry("a" * 600)])],
        {PRODUCT, long},
        issued_at=ISSUED,
    )
    assert [r.product for r in rows] == [PRODUCT]
    assert coverage["unsupported_inventory_inputs"] == 1
