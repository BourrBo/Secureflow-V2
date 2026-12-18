from datetime import UTC, datetime

import pytest

from p2.phase06.licenses import denied_expression
from p2.phase06.signals import Signal, select_signals
from p2.phase06.sources import LicensePolicy, license_policy_signals, malicious_signals


def test_signal_labels_require_trusted_source_version_and_time():
    package = "pkg:npm/fixture@1"
    present = datetime(2026, 12, 3, tzinfo=UTC)
    examples = [
        ("malicious_package", "https://osv.dev/vulnerability/MAL-2099-001"),
        ("malicious_package", "https://osv.dev/vulnerability/CVE-2099-0005"),
        ("typosquat", "https://names.example.invalid/report/1"),
        ("slopsquat", "https://lookalike.example.invalid/report/1"),
        ("license_policy", "https://policy.example.invalid/report/2"),
        ("abandoned_package", "https://registry.example.invalid/history/3"),
    ]
    records = [
        Signal(
            kind=kind,
            product=package,
            source_url=url,
            observed_at=present,
            evidence="Synthetic record",
        )
        for kind, url in examples
    ]
    records.append(
        Signal(
            kind="typosquat",
            product=package,
            source_url="https://names.example.invalid/report/2",
            observed_at=datetime(2027, 1, 1, tzinfo=UTC),
            evidence="Future record",
        )
    )
    trusted = {
        "typosquat": {"names.example.invalid"},
        "license_policy": {"policy.example.invalid"},
        "abandoned_package": {"registry.example.invalid"},
    }
    assert all(
        signal.kind != "malicious_package"
        for signal in select_signals(records, {package}, trusted, present)
    )
    receipt = {
        "id": "MAL-2099-001",
        "modified": present,
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "fixture"},
                "versions": ["1"],
            }
        ],
    }
    confirmed = malicious_signals([receipt], {package})
    assert len(confirmed) == 1
    selected = select_signals(
        records,
        {package},
        trusted,
        present,
        malicious_pairs={(row.product, row.source_url) for row in confirmed},
    )
    assert {record.kind for record in selected} == {
        "malicious_package",
        "typosquat",
        "license_policy",
        "abandoned_package",
    }
    assert len(selected) == 4
    with_reviewed_slopsquat = {**trusted, "slopsquat": {"lookalike.example.invalid"}}
    assert any(
        row.kind == "slopsquat"
        for row in select_signals(records, {package}, with_reviewed_slopsquat, present)
    )
    assert not select_signals(records, {"pkg:npm/fixture@2"}, trusted, present)


def test_license_policy_requires_explicit_spdx_identity():
    policy = LicensePolicy(
        source_url="https://policy.example.invalid/rules",
        observed_at="2026-12-03T00:00:00Z",
        denied_ids={"GPL-3.0-only"},
    )
    purl = "pkg:npm/fixture@1"
    exact = {"purl": purl, "licenses": [{"license": {"id": "GPL-3.0-only"}}]}
    free_text = {"purl": purl, "licenses": [{"license": {"name": "GPL-3.0-only"}}]}
    assert license_policy_signals([exact], policy)[0].product == purl
    assert not license_policy_signals([free_text], policy)


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("MIT OR GPL-3.0-only", False),
        ("MIT AND GPL-3.0-only", True),
        ("GPL-3.0-only OR AGPL-3.0-only", True),
        ("GPL-3.0-only WITH Classpath-exception-2.0", False),
        ("Unknown-ID AND GPL-3.0-only", False),
        ("(MIT AND GPL-3.0-only) OR (MIT AND AGPL-3.0-only)", True),
    ],
)
def test_expression_flags_only_when_all_declared_choices_violate_policy(
    expression, expected
):
    assert denied_expression(expression, {"GPL-3.0-only", "AGPL-3.0-only"}) == expected


def test_malicious_signal_respects_supported_ranges_and_withdrawals():
    receipt = {
        "id": "MAL-2099-012",
        "modified": "2026-12-03T00:00:00Z",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "fixture"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "1.0.0"}, {"fixed": "1.0.2"}],
                    },
                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}]},
                ],
            }
        ],
    }
    choices = {"pkg:npm/fixture@1.0.1", "pkg:npm/fixture@1.0.2", "pkg:npm/other@1.0.1"}
    result = malicious_signals([receipt], choices)
    assert [item.product for item in result] == ["pkg:npm/fixture@1.0.1"]
    assert "SEMVER" in result[0].evidence
    assert not malicious_signals(
        [{**receipt, "withdrawn": "2026-12-03T01:00:00Z"}], choices
    )
    withdrawn = {
        **receipt,
        "modified": "2026-12-03T02:00:00Z",
        "withdrawn": "2026-12-03T01:00:00Z",
    }
    assert not malicious_signals([withdrawn, receipt], choices)
    assert not malicious_signals([receipt, withdrawn], choices)
