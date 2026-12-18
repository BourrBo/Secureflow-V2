from mappings.iso27001 import get_iso_control
from mappings.remediation import references_for
from parsers.trivy_common import advisory_references, extract_cvss_score, upgrade_recommendation
from services.epss_service import get_epss_scores
from services.priority_service import compute_epss_priority
from utils.code_context import context_from_lines, read_lines
from utils.dependency_locator import find_dependency_line, max_lockfile_bytes
from utils.severity import normalize_severity


def _extract_cvss_score(vuln):
    return extract_cvss_score(vuln)


def normalize_trivy_findings(data, base_dir: str | None = None):
    """`base_dir` is the scanned directory (clone / ZIP extraction). With it,
    each finding also carries the line in the lockfile / manifest that pulls
    the vulnerable version in, plus a snippet of it; without it the finding is
    exactly as before (no line, no snippet)."""

    findings = []
    cves = set()
    _file_cache: dict[str, list[str] | None] = {}      # lockfiles are read once, not per finding

    def _lines_of(target: str):
        if target not in _file_cache:
            _file_cache[target] = read_lines(base_dir, target, max_bytes=max_lockfile_bytes()) if base_dir else None
        return _file_cache[target]

    for result in data.get("Results", []):

        target = result.get("Target", "")
        ecosystem = result.get("Type", "")

        for vuln in result.get("Vulnerabilities", []):

            cwe_ids = vuln.get("CweIDs", [])
            cwe = cwe_ids[0] if cwe_ids else "CWE-000"

            iso = get_iso_control(
                cwe=cwe,
                scanner="trivy"
            )

            cve = (
                vuln.get("VulnerabilityID")
                or vuln.get("CVE")
                or "N/A"
            )

            if cve != "N/A":
                cves.add(cve)

            pkg = vuln.get("PkgName", "Unknown Package")
            installed = vuln.get("InstalledVersion")
            lines = _lines_of(target)
            dep_line = find_dependency_line(lines, target, pkg, installed) if lines else 0

            finding = {

                "title": pkg,
                "severity": normalize_severity(
                    vuln.get("Severity", "UNKNOWN"),
                    scanner="trivy"
                ),
                "file": target,
                "line": dep_line,
                "code_context": context_from_lines(lines, dep_line, dep_line, context=2) if dep_line else [],
                "recommendation": upgrade_recommendation(pkg, installed, vuln.get("FixedVersion")),
                "references": advisory_references(vuln) + references_for(cwe, "A06:2021"),
                "description": vuln.get("Title", ""),
                "rule": vuln.get("VulnerabilityID", ""),
                "cwe": cwe,
                "owasp": "A06:2021",
                "scanner": "trivy",

                "iso27001_control": iso["id"],
                "iso27001_control_name": iso["name"],
                "iso27001_description": iso["description"],

                "installed_version": vuln.get("InstalledVersion"),
                "fixed_version": vuln.get("FixedVersion"),

                "cvss": _extract_cvss_score(vuln),
                "ecosystem": ecosystem,

                "cve": cve,

                "epss_score": "N/A",
                "epss_percentile": "N/A",
                "epss_risk_level": "LOW"

           }

            # VEX / vendor statement that this package is not affected is an
            # authoritative "this finding does not apply to you".
            if str(vuln.get("Status", "")).lower() == "not_affected":
                finding["false_positive_reason"] = (
                    "Trivy reports this vulnerability as not affecting the installed package (VEX status: not_affected)."
                )

            findings.append(finding)

    if cves:

        epss = get_epss_scores(list(cves))

        for finding in findings:

            cve = finding["cve"]

            if cve in epss:

                finding["epss_score"] = epss[cve]["score"]
                finding["epss_percentile"] = epss[cve]["percentile"]
                finding["epss_risk_level"] = epss[cve]["risk_level"]

    for finding in findings:
        finding.update(compute_epss_priority(finding["epss_score"]))

    return findings