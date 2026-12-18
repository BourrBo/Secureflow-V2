"""Phase 7 regression tests for pinned, inert advisory metadata."""

from datetime import UTC, datetime, timedelta

from p2.phase06.sources import malicious_signals

ISSUED = datetime(2026, 12, 4, tzinfo=UTC)
PRODUCT = "pkg:npm/fixture@1.0.0"


def advisory(identifier="MAL-2099-1", ecosystem="npm"):
    return {
        "id": identifier,
        "modified": ISSUED - timedelta(hours=1),
        "affected": [
            {
                "package": {"ecosystem": ecosystem, "name": "fixture"},
                "versions": ["1.0.0"],
            }
        ],
    }


def test_post_issue_revision_cannot_hide_current_advisory():
    current = advisory()
    future = dict(
        current,
        modified=ISSUED + timedelta(hours=1),
        withdrawn=(ISSUED + timedelta(hours=1)).isoformat(),
    )
    withdrawn = dict(current, modified=ISSUED, withdrawn=ISSUED.isoformat())
    for records in ([current, future], [future, current]):
        rows = malicious_signals(records, {PRODUCT}, issued_at=ISSUED)
        assert [row.product for row in rows] == [PRODUCT]
    assert not malicious_signals([current, withdrawn], {PRODUCT}, issued_at=ISSUED)


def test_invalid_osv_package_ecosystem_does_not_hide_valid_siblings():
    malformed = advisory(identifier="MAL-2099-2", ecosystem=["npm"])
    rows = malicious_signals([malformed, advisory()], {PRODUCT}, issued_at=ISSUED)
    assert [row.product for row in rows] == [PRODUCT]
