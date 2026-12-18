"""Helpers shared by the SCA (trivy_parser) and container (container_parser)
normalizers, so both describe a vulnerable package the same way."""

from __future__ import annotations


def extract_cvss_score(vuln: dict):
    """CVSS v3 score, preferring the vendor Trivy itself took the severity from
    (`SeveritySource`). Picking an arbitrary first vendor produced confusing
    rows such as '7.5 (Medium)' -- a score from one database next to a
    severity from another."""
    cvss_data = vuln.get("CVSS") or {}
    preferred = vuln.get("SeveritySource")
    ordered = ([cvss_data[preferred]] if preferred in cvss_data else []) + [
        v for k, v in cvss_data.items() if k != preferred
    ]
    for source in ordered:
        score = source.get("V3Score")
        if score is not None:
            return float(score)
    return None


def upgrade_recommendation(pkg: str, installed: str | None, fixed: str | None) -> str:
    """A concrete instruction instead of 'upgrade the package'."""
    pkg = pkg or "the package"
    inst = installed if installed and installed != "Unknown" else None
    fixed = fixed if fixed and fixed != "No fix available" else None
    if fixed:
        versions = [v.strip() for v in str(fixed).split(",") if v.strip()]
        if len(versions) > 1:
            target = "one of the fixed releases " + ", ".join(versions[:4]) + " (pick the one matching your major version)"
        else:
            target = f"{versions[0]} or later"
        frm = f" from {inst}" if inst else ""
        return f"Upgrade {pkg}{frm} to {target}, then regenerate the lockfile and re-scan."
    return (
        f"No fixed release of {pkg}{' ' + inst if inst else ''} is published yet. Check the advisory for a "
        "workaround, pin or replace the package where possible, and re-scan when a patch ships."
    )


def advisory_references(vuln: dict, limit: int = 4) -> list[str]:
    """http(s) advisory links from Trivy (primary first), de-duplicated."""
    refs: list[str] = []
    for url in [vuln.get("PrimaryURL"), *(vuln.get("References") or [])]:
        if isinstance(url, str) and url.startswith(("http://", "https://")) and url not in refs:
            refs.append(url)
        if len(refs) >= limit:
            break
    return refs
