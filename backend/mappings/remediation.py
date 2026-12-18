"""
mappings/remediation.py

Fallback remediation guidance + reference links for the report, used only
when the scanner itself supplied nothing (Semgrep OSS rarely includes a fix;
Checkov includes a guideline URL, which the IaC parser uses first).

Replaces the generic "Remediate per the referenced standard's guidance..."
placeholder that used to print on every finding.
"""

_BY_CWE = {
    "CWE-22":  "Validate and canonicalize user-supplied paths, reject '..' sequences, and restrict file access to an allow-listed base directory.",
    "CWE-78":  "Never build shell commands from user input. Use parameterized APIs (subprocess with an argument list, no shell=True) and validate inputs against an allow-list.",
    "CWE-79":  "Contextually encode all untrusted output (HTML, attribute, JS, URL), prefer auto-escaping templates, and add a restrictive Content-Security-Policy.",
    "CWE-89":  "Use parameterized queries / prepared statements or an ORM. Never concatenate user input into SQL.",
    "CWE-94":  "Do not evaluate user-controlled data as code. Remove eval/exec-style calls or restrict them to a fixed allow-list.",
    "CWE-77":  "Avoid passing untrusted input to command interpreters; use safe APIs and strict input validation.",
    "CWE-116": "Apply output encoding appropriate to the sink (HTML, SQL, shell, URL) at the point of output.",
    "CWE-200": "Remove sensitive data from responses, logs and error messages; apply least-privilege access to data.",
    "CWE-269": "Enforce least privilege and verify authorization on every privileged operation.",
    "CWE-287": "Use a vetted authentication framework, enforce MFA where possible and validate credentials/tokens server-side.",
    "CWE-295": "Enable TLS certificate and hostname verification; never disable verification in production code.",
    "CWE-306": "Require authentication for all sensitive endpoints and functions.",
    "CWE-311": "Encrypt sensitive data in transit (TLS 1.2+) and at rest using vetted algorithms and managed keys.",
    "CWE-326": "Use strong, current cryptographic algorithms and key sizes (AES-256, RSA-2048+, SHA-256+).",
    "CWE-327": "Replace broken/weak algorithms (MD5, SHA-1, DES, RC4) with modern vetted primitives.",
    "CWE-352": "Add anti-CSRF tokens to state-changing requests and use SameSite cookies.",
    "CWE-377": "Create temporary files with secure APIs (mkstemp / tempfile) and restrictive permissions.",
    "CWE-400": "Apply limits (size, rate, timeouts) to resource-consuming operations.",
    "CWE-434": "Validate file type, size and content server-side, store uploads outside the web root and never execute them.",
    "CWE-502": "Do not deserialize untrusted data. Use safe formats (JSON) with schema validation.",
    "CWE-522": "Store credentials with a strong salted hash (argon2/bcrypt/scrypt) and protect them in transit.",
    "CWE-601": "Validate redirect targets against an allow-list of trusted destinations.",
    "CWE-611": "Disable external entity and DTD processing in XML parsers.",
    "CWE-732": "Apply least-privilege permissions and secure defaults to the resource; remove public/over-broad access.",
    "CWE-798": "Remove hard-coded credentials from source, rotate the exposed secret immediately, and load secrets from a secrets manager or environment at runtime.",
    "CWE-862": "Enforce authorization checks server-side on every request for every protected resource.",
    "CWE-918": "Validate and allow-list outbound request destinations; block requests to internal/metadata addresses.",
}

_BY_SCANNER = {
    "semgrep": "Review the flagged code and apply secure-coding practice for this rule class; re-scan to confirm the pattern no longer matches.",
    "checkov": "Update the Terraform/IaC resource configuration to satisfy the failed policy check, then re-run the scan.",
    "secrets": "Remove the credential from the repository and its git history, rotate it immediately, and load it from a secrets manager.",
    "trivy":   "Upgrade the affected package to the fixed version (or remove it) and rebuild.",
    "container": "Rebuild the image on an updated base image and upgrade the affected packages.",
    "dast":    "Fix the underlying issue on the affected endpoint and re-test it with the same request.",
    "apk":     "Fix the manifest, signing or code issue in the Android project, rebuild a release APK and re-scan it.",
    "exe":     "Enable the missing compiler/linker hardening or remove the risky code, rebuild the binary and re-scan it.",
}


def _cwe_ref(cwe: str | None) -> str | None:
    if not cwe or not cwe.upper().startswith("CWE-"):
        return None
    num = cwe.split("-", 1)[1]
    if not num.isdigit() or int(num) == 0:
        return None
    return f"https://cwe.mitre.org/data/definitions/{int(num)}.html"


def is_real_cwe(cwe: str | None) -> bool:
    """CWE-000 is this codebase's 'scanner gave us nothing' placeholder."""
    return _cwe_ref(cwe) is not None


def recommendation_for(cwe: str | None, scanner: str | None) -> str:
    c = (cwe or "").upper()
    return _BY_CWE.get(c) or _BY_SCANNER.get((scanner or "").lower()) or \
        "Review the finding, apply the vendor/standard remediation for this issue class and re-scan to verify."


def references_for(cwe: str | None, owasp: str | None = None) -> list[str]:
    refs = []
    ref = _cwe_ref(cwe)
    if ref:
        refs.append(ref)
    if owasp and owasp[:1].upper() == "A" and ":" in owasp:
        # Stable project landing page -- per-category URLs embed a slug
        # ("A03_2021-Injection") we don't want to guess.
        refs.append("https://owasp.org/www-project-top-ten/")
    return refs
