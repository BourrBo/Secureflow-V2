"""Derive signals from offline operator policy and restricted OSV records."""

from datetime import datetime

from pydantic import AwareDatetime, BaseModel, Field

from p2.phase01.evidence import canonical_purl
from p2.phase06.licenses import expression_policy_result
from p2.phase06.osv_advisories import (
    evaluate_malicious_snapshot as evaluate_malicious_snapshot,
)
from p2.phase06.signals import Signal


class LicensePolicy(BaseModel):
    source_url: str
    observed_at: AwareDatetime
    denied_ids: set[str] = Field(max_length=1000)
    version: str = Field(default="1.0", pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$")


def evaluate_license_policy(
    components: list[dict], policy: LicensePolicy
) -> tuple[list[Signal], int]:
    results = []
    unknown = set()
    for component in components:
        declarations = [
            item.get("expression") or item.get("license", {}).get("id")
            for item in component.get("licenses", [])
        ]
        try:
            purl = canonical_purl(component.get("purl") or "")
        except ValueError:
            continue
        verdicts = [
            expression_policy_result(value, policy.denied_ids)
            if isinstance(value, str)
            else None
            for value in declarations
        ]
        if not verdicts or None in verdicts:
            unknown.add(purl)
        if not verdicts or not all(verdicts):
            continue
        results.append(
            Signal(
                kind="license_policy",
                product=purl,
                source_url=policy.source_url,
                observed_at=policy.observed_at,
                evidence=(
                    "SBOM declares a denied SPDX identifier or a compound expression whose alternatives are all denied: "
                    + ", ".join(sorted(set(declarations)))
                )[:1000],
            )
        )
    return results, len(unknown)


def license_policy_signals(
    components: list[dict], policy: LicensePolicy
) -> list[Signal]:
    rows, _ = evaluate_license_policy(components, policy)
    return rows


def malicious_signals(
    records: list, purls: set[str], *, issued_at: datetime | None = None
) -> list[Signal]:
    signals, _ = evaluate_malicious_snapshot(records, purls, issued_at=issued_at)
    return signals
