"""Fifth-audit withdrawal and partial coverage regressions for pinned MAL data."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from p2.phase06 import routes
from p2.phase06.sources import evaluate_malicious_snapshot

ISSUED = datetime.now(UTC) - timedelta(minutes=3)
PRODUCT = "pkg:npm/audit-only-fixture@1.0.0"
PRODUCT_TWO = "pkg:npm/audit-only-fixture@2.0.0"


def record(identifier="MAL-2099-26", **extra):
    return {
        "id": identifier,
        "modified": (ISSUED - timedelta(minutes=1)).isoformat(),
        "affected": [
            {
                "package": {"name": "audit-only-fixture", "ecosystem": "npm"},
                "versions": ["1.0.0", "2.0.0"],
            }
        ],
        **extra,
    }


@pytest.mark.parametrize(
    "withdrawal",
    [
        "unknown-date",
        "2026-01-01",
        "2026-02-30T00:00:00Z",
        "2026-01-01T00:00:00",
        "",
        True,
        False,
        17,
        0,
        {},
        [],
    ],
)
def test_invalid_withdrawals_preserve_valid_prior_and_unrelated_revisions(withdrawal):
    earlier = record()
    later = record(modified=ISSUED.isoformat(), withdrawn=withdrawal)
    signals, coverage = evaluate_malicious_snapshot(
        [later, earlier, False, record("MAL-2099-27")],
        {PRODUCT, PRODUCT_TWO},
        issued_at=ISSUED,
    )
    assert len(signals) == 4
    assert coverage["invalid_withdrawals"] == 1 and coverage["malformed_records"] == 1
    assert coverage["state"] == "partial"


@pytest.mark.parametrize("value", [None, "missing"])
def test_missing_and_null_withdrawal_is_active(value):
    item = record() if value == "missing" else record(withdrawn=value)
    signals, coverage = evaluate_malicious_snapshot([item], {PRODUCT}, issued_at=ISSUED)
    if value == "missing":
        assert len(signals) == 1 and coverage["state"] == "evaluated"
    else:
        assert signals == [] and coverage["state"] == "partial"
        assert coverage["invalid_withdrawals"] == 1


def test_current_withdrawal_future_withdrawal_and_conflicts_are_distinct():
    current = record(
        modified=ISSUED.isoformat(), withdrawn=ISSUED.isoformat().replace("+00:00", "Z")
    )
    future = record(
        modified=ISSUED.isoformat(), withdrawn=(ISSUED + timedelta(days=1)).isoformat()
    )
    signals, coverage = evaluate_malicious_snapshot(
        [record(), current], {PRODUCT}, issued_at=ISSUED
    )
    assert not signals and coverage["state"] == "evaluated"
    signals, coverage = evaluate_malicious_snapshot(
        [future, record()], {PRODUCT}, issued_at=ISSUED
    )
    assert len(signals) == 1 and coverage["future_withdrawals"] == 1
    conflict = record(affected=[])
    signals, coverage = evaluate_malicious_snapshot(
        [record(), conflict], {PRODUCT}, issued_at=ISSUED
    )
    assert (
        not signals
        and coverage["conflicting_revisions"] == 1
        and coverage["state"] == "partial"
    )


def pin(monkeypatch, path, records, *, issued=ISSUED, pin_matches=True):
    envelope = {
        "schema_version": "1.0",
        "purpose": "osv_malicious",
        "issued_at": issued.isoformat(),
        "expires_at": (issued + timedelta(days=1)).isoformat(),
        "records": records,
    }
    content = json.dumps(envelope).encode()
    path.write_bytes(content)
    monkeypatch.setenv("P2_OSV_MALICIOUS_SNAPSHOT", str(path))
    monkeypatch.setenv(
        "P2_OSV_MALICIOUS_SNAPSHOT_SHA256",
        hashlib.sha256(content).hexdigest() if pin_matches else "f" * 64,
    )


def test_api_returns_sanitized_partial_coverage_beside_an_eligible_signal(
    monkeypatch, tmp_path
):
    pin(
        monkeypatch,
        tmp_path / "approved.json",
        [
            record(),
            record(modified=ISSUED.isoformat(), withdrawn={"fixture": "not-a-time"}),
            [],
        ],
    )
    document = SimpleNamespace(bom={"metadata": {"component": {"purl": PRODUCT}}})
    monkeypatch.setattr(routes, "require_document", lambda *_: document)
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    result = routes.signals(1, 2, "d" * 64, "fixture-owner")
    assert (
        len(result["signals"]) == 1
        and result["signals"][0]["classification"] == "authoritative"
    )
    coverage = result["osv_malicious_coverage"]
    assert coverage["state"] == "partial"
    assert (coverage["invalid_withdrawals"], coverage["malformed_records"]) == (1, 1)
    assert "not-a-time" not in repr(result)


@pytest.mark.parametrize("mode", ["stale", "unapproved"])
def test_api_keeps_source_eligibility_gates(monkeypatch, tmp_path, mode):
    when = ISSUED - timedelta(days=40) if mode == "stale" else ISSUED
    pin(
        monkeypatch,
        tmp_path / "candidate.json",
        [record()],
        issued=when,
        pin_matches=mode != "unapproved",
    )
    monkeypatch.setenv("P2_SIGNALS_ENABLED", "true")
    monkeypatch.setattr(routes, "require_document", lambda *_: SimpleNamespace(bom={}))
    with pytest.raises(HTTPException) as error:
        routes.signals(1, 2, "d" * 64, "fixture-owner")
    assert error.value.status_code == 503
