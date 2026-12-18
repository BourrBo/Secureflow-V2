"""
parsers/binary_parser.py

Normalizes raw findings from the APK / EXE analyzers (see
scanners/binary_common.py) into the shared `Finding` shape, adding the ISO
27001 mapping and the unified priority score like every other scanner.
"""

from mappings.iso27001 import ANNEX_A_CONTROLS, get_iso_control
from mappings.remediation import references_for
from services.priority_service import compute_cwe_priority
from utils.severity import normalize_severity

_SCANNER_LABEL = {"apk": "SecureFlow APK Analyzer", "exe": "SecureFlow PE Analyzer"}


def normalize_binary_findings(raw_findings: list[dict], scanner: str, sha256: str | None = None) -> list[dict]:
    """`scanner` is "apk" or "exe". Returns a list of Finding-compatible dicts."""
    findings: list[dict] = []
    seen: set[tuple] = set()

    for r in raw_findings:
        key = (r.get("rule"), r.get("file"), r.get("affected_path"))
        if key in seen:
            continue
        seen.add(key)

        cwe = r.get("cwe") or "CWE-000"
        iso_id = r.get("iso")
        if iso_id in ANNEX_A_CONTROLS:
            ctrl = ANNEX_A_CONTROLS[iso_id]
            iso = {"id": iso_id, "name": ctrl["name"], "description": ctrl["description"]}
        else:
            iso = get_iso_control(cwe=cwe, scanner=scanner)

        severity = normalize_severity(r.get("severity"), scanner=scanner)
        priority = compute_cwe_priority(severity=severity, cwe=cwe, confidence=r.get("confidence"))

        observations = []
        if r.get("confidence") == "LOW":
            observations.append("Heuristic indicator — verify manually before acting on it.")
        if sha256:
            observations.append(f"Sample SHA-256: {sha256}")

        findings.append({
            "title": r["title"],
            "severity": severity,
            "file": r.get("file") or "",
            "line": int(r.get("line") or 0),
            "description": r["description"],
            "rule": r["rule"],
            "cwe": cwe,
            "owasp": r.get("owasp") or "A05:2021",
            "scanner": scanner,
            "cve": "N/A",
            "epss_score": "N/A",
            "epss_percentile": "N/A",
            "epss_risk_level": "LOW",
            "affected_path": r.get("affected_path") or None,
            "recommendation": r.get("recommendation"),
            "references": references_for(cwe, r.get("owasp") or "A05:2021"),
            "additional_observations": " ".join(observations) or None,
            "iso27001_control": iso["id"],
            "iso27001_control_name": iso["name"],
            "iso27001_description": iso["description"],
            **priority,
        })

    return findings
