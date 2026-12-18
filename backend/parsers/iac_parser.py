from mappings.iso27001 import get_iso_control
from mappings.remediation import references_for
from services.priority_service import compute_cwe_priority
from utils.code_context import get_code_context
from utils.severity import normalize_severity
from utils.iac_severity import infer_iac_severity


def normalize_iac_findings(data: dict, base_dir: str | None = None) -> list:
    """
    Checkov output can be:
    - a single dict  (one resource type scanned)
    - a list of dicts (multiple resource types scanned — terraform + dockerfile etc.)
    
    TerraGoat triggers both, so we handle both cases.
    """
    findings = []

    # Normalize to always be a list
    results_list = data if isinstance(data, list) else [data]

    for results in results_list:
        if not isinstance(results, dict):
            continue

        failed_checks = results.get("results", {}).get("failed_checks", [])

        for check in failed_checks:
            file_path = check.get("repo_file_path") or check.get("file_path", "unknown")
            line_range = check.get("file_line_range", [0, 0])
            line = line_range[0] if line_range else 0
            end_line = line_range[1] if line_range and len(line_range) > 1 else line

            iso = get_iso_control(cwe="CWE-732", scanner="checkov")
            severity = infer_iac_severity(check)
            priority = compute_cwe_priority(severity=severity, cwe="CWE-732")

            findings.append({
                "title":       check.get("check_id", "UNKNOWN"),
                "severity":    severity,
                "file":        file_path,
                "line":        line,
                "description": check.get("check_result", {}).get("result", "FAILED")
                               + " — " + check.get("check_id", ""),
                "rule":        check.get("check_id", ""),
                "cwe":         "CWE-732",   # misconfiguration default
                "owasp":       "A05:2021",  # Security Misconfiguration
                "scanner":     "checkov",
                # Checkov reports "/terraform/x.tf" (leading slash, relative
                # to the scanned directory); utils.code_context handles that.
                "code_context": get_code_context(base_dir, file_path, line, end_line),
                # Checkov ships a guideline URL per check -- the best
                # remediation reference we have for IaC.
                "recommendation": (
                    f"Fix the failed policy check {check.get('check_id', '')}: "
                    + (check.get("check_name") or "see the guideline")
                    + (f". Guidance: {check['guideline']}" if check.get("guideline") else ".")
                ),
                "references": ([check["guideline"]] if check.get("guideline") else [])
                              + references_for("CWE-732", "A05:2021"),
                # IaC findings are misconfigurations, not published vulnerabilities —
                # there is no CVE to key an EPSS score off, so this is legitimately N/A.
                "cve":         "N/A",
                "epss_score":  "N/A",
                "epss_percentile": "N/A",
                "epss_risk_level": "LOW",
                "iso27001_control": iso["id"],
                "iso27001_control_name": iso["name"],
                "iso27001_description": iso["description"],
                **priority,
            })

    return findings