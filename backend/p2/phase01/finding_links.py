"""Link already persisted findings to unambiguous Trivy inventory identifiers."""

from collections import defaultdict

from p2.phase01.evidence import FINDING_REFERENCE, EvidenceDocument, canonical_purl


def match_inventory_findings(
    report: dict, findings: list[dict]
) -> dict[str, list[int]]:
    candidates: dict[tuple, set[str]] = defaultdict(set)
    image = report.get("ArtifactType") == "container_image"
    for result in report.get("Results") or []:
        target = (
            report.get("ArtifactName", "Unknown Image")
            if image
            else result.get("Target", "")
        )
        ecosystem = result.get("Type", "Container" if image else "")
        for vuln in result.get("Vulnerabilities") or []:
            fields = (
                vuln.get("VulnerabilityID"),
                vuln.get("PkgName"),
                vuln.get("InstalledVersion"),
            )
            if not all(fields):
                continue
            try:
                purl = canonical_purl(
                    (vuln.get("PkgIdentifier") or {}).get("PURL") or ""
                )
            except ValueError:
                purl = ""
            candidates[(target, ecosystem, *fields)].add(purl)

    matches = defaultdict(list)
    for finding in findings:
        key = tuple(
            finding[field]
            for field in ("file", "ecosystem", "cve", "title", "installed_version")
        )
        purls = candidates.get(key, set())
        if len(purls) == 1 and "" not in purls:
            (purl,) = purls
            matches[purl].append(finding["id"])
    return {purl: sorted(set(ids)) for purl, ids in matches.items()}


def stored_finding_ids(document: EvidenceDocument, purl: str) -> list[int]:
    return sorted(finding_inventory(document).get(purl, ()))[:100]


def finding_inventory(document: EvidenceDocument) -> dict[str, set[int]]:
    if document.origin != "trivy":
        return {}
    ids = defaultdict(set)
    for component in document.bom.get("components", []):
        for prop in component.get("properties", []):
            raw = prop["value"]
            if (
                prop["name"] == FINDING_REFERENCE
                and raw.isascii()
                and raw.isdigit()
                and 0 < len(raw) <= 19
            ):
                value = int(raw)
                if 0 < value < 2**63:
                    ids[component["purl"]].add(value)
    return dict(ids)
