"""
scanners/binary_common.py

Helpers shared by the APK and EXE (PE) analyzers. Everything here is STATIC:
files are parsed as data, never executed, loaded, or emulated.

Raw findings (what the analyzers produce) are plain dicts with this shape:

    {
      "rule": "apk-debuggable",            # stable id, used for dedup identity
      "title": "...",
      "severity": "HIGH",                  # CRITICAL | HIGH | MEDIUM | LOW
      "description": "...",
      "cwe": "CWE-489",
      "owasp": "A05:2021",
      "iso": "8.9",                        # ISO 27001:2022 Annex A control id
      "file": "AndroidManifest.xml",       # where inside the binary
      "affected_path": "com.example.Foo",  # component / section / import (dedup identity)
      "recommendation": "...",
      "confidence": "HIGH" | "LOW",        # LOW = heuristic indicator
      "line": 0,
    }

parsers/binary_parser.py turns these into the shared `Finding` shape.
"""

import hashlib
import math
import os
import re
import tempfile
from collections import Counter

# Strings shorter than this are almost always noise.
MIN_STRING_LEN = 6
# Hard caps so a hostile / huge binary can't blow up memory or the scan.
MAX_STRINGS_PER_SOURCE = 200_000
MAX_BYTES_FOR_STRINGS = 64 * 1024 * 1024

_ASCII_RE = re.compile(rb"[\x20-\x7e]{%d,}" % MIN_STRING_LEN)
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % MIN_STRING_LEN)

# http:// URLs that are normal in binaries and not worth flagging.
_BENIGN_URL_HOSTS = (
    "schemas.android.com",
    "schemas.microsoft.com",
    "schemas.xmlsoap.org",
    "www.w3.org",
    "xmlpull.org",
    "www.apache.org",
    "ns.adobe.com",
    "java.sun.com",
    "xml.org",
    "localhost",
    "127.0.0.1",
    "10.0.2.2",
    "0.0.0.0",
    "www.microsoft.com/pki",
    "crl.microsoft.com",
    "ocsp.",
    "crl.",
    "ctldl.windowsupdate.com",
    "www.verisign.com",
    "www.symauth.com",
    "timestamp.",
    "www.digicert.com",
    "cacerts.digicert.com",
)
_URL_RE = re.compile(r"http://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,200}")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_strings(data: bytes, limit: int = MAX_STRINGS_PER_SOURCE) -> list[str]:
    """Printable ASCII + UTF-16LE strings (like `strings -a` and `strings -el`)."""
    data = data[:MAX_BYTES_FOR_STRINGS]
    out: list[str] = []
    for m in _ASCII_RE.finditer(data):
        out.append(m.group(0).decode("ascii", "ignore"))
        if len(out) >= limit:
            return out
    for m in _UTF16_RE.finditer(data):
        out.append(m.group(0).decode("utf-16le", "ignore"))
        if len(out) >= limit:
            break
    return out


def is_private_or_reserved_ip(ip: str) -> bool:
    a, b, *_ = [int(x) for x in ip.split(".")]
    return (
        a in (0, 10, 127)
        or (a == 169 and b == 254)
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or a >= 224
    )


def find_cleartext_urls(strings: list[str], max_results: int = 15) -> list[str]:
    seen: list[str] = []
    for s in strings:
        for m in _URL_RE.finditer(s):
            url = m.group(0)
            host_part = url[len("http://"):].lower()
            if any(host_part.startswith(b) or b in host_part.split("/")[0] for b in _BENIGN_URL_HOSTS):
                continue
            if url not in seen:
                seen.append(url)
                if len(seen) >= max_results:
                    return seen
    return seen


# A bare "1.1.0.14" is almost always a file-version string, so only count an
# IPv4 address when it is used like an endpoint: ip:port, or ip followed by "/"
# (e.g. a URL host). That is how malware C2 config and hardcoded servers appear.
_IP_ENDPOINT_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5})(?!\d)|/)")


def find_public_ips(strings: list[str], max_results: int = 10) -> list[str]:
    seen: list[str] = []
    for s in strings:
        for m in _IP_ENDPOINT_RE.finditer(s):
            ip = m.group(1)
            octets = [int(x) for x in ip.split(".")]
            if any(o > 255 for o in octets) or is_private_or_reserved_ip(ip):
                continue
            label = ip + (f":{m.group(2)}" if m.group(2) else "")
            if label not in seen:
                seen.append(label)
                if len(seen) >= max_results:
                    return seen
    return seen


_B64ISH_40 = re.compile(r"[A-Za-z0-9/+=]{40}")
# Cap per-file so one noisy binary can't produce thousands of rows.
_MAX_SECRET_FINDINGS_PER_SOURCE = 25


def _shannon(s: str) -> float:
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_like_real_secret(rule_id: str, text: str) -> bool:
    """Extra validation for rules that are too loose on compiled binaries.

    The shared `aws-secret-key` rule is "any 40-char [A-Za-z0-9/+=] token".
    On source code that is a useful heuristic; on DEX / PE string tables it
    matches every long class or method name. A genuine AWS secret key is random
    base64, so require mixed case + a digit + high entropy, and reject anything
    that looks like a Java/JNI identifier or a path.
    """
    if rule_id != "aws-secret-key":
        return True
    for m in _B64ISH_40.finditer(text):
        tok = m.group(0)
        if not (any(c.isdigit() for c in tok) and any(c.isupper() for c in tok) and any(c.islower() for c in tok)):
            continue
        if tok[0] in "L[" and ("/" in tok or ";" in tok):
            continue
        if _shannon(tok) < 4.3:
            continue
        return True
    return False


def scan_strings_for_secrets(sources: dict[str, list[str]]) -> list[dict]:
    """Run the existing SecureFlow secret scanner over extracted strings.

    `sources` maps a display name (e.g. "classes.dex", "assets/config.json")
    to a list of strings; each string becomes one "line" so the existing
    line-based scanner works unchanged. Entropy detection is OFF here: compiled
    binaries are full of high-entropy tokens (class names, base64 blobs,
    hashes) and entropy matching would drown real findings in noise. Only the
    known-pattern rules (AWS keys, tokens, private keys, ...) are used.

    Returns raw findings (see module docstring).
    """
    from secret_detection.scanner import scan_directory_for_secrets

    if not sources:
        return []

    findings: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="sf_strings_") as tmp:
        name_map: dict[str, str] = {}
        for i, (display, strings) in enumerate(sources.items()):
            if not strings:
                continue
            fname = f"src{i}.txt"
            name_map[fname] = display
            with open(os.path.join(tmp, fname), "w", encoding="utf-8", errors="ignore") as f:
                for s in strings:
                    # One string per line; strip newlines so indices stay aligned.
                    f.write(s.replace("\r", " ").replace("\n", " ") + "\n")

        result = scan_directory_for_secrets(tmp, enable_entropy_scan=False)

        per_source: Counter = Counter()
        for sf in result.findings:
            display = name_map.get(sf.file_path, sf.file_path)
            src_strings = sources.get(display) or []
            original = src_strings[sf.line - 1] if 0 < sf.line <= len(src_strings) else ""
            if not _looks_like_real_secret(sf.rule_id, original):
                continue
            per_source[display] += 1
            if per_source[display] > _MAX_SECRET_FINDINGS_PER_SOURCE:
                continue
            findings.append({
                "rule": sf.rule_id,
                "title": sf.rule_id,
                "severity": sf.severity.value.upper(),
                "description": f"{sf.description} (matched: {sf.match}; string #{sf.line} in {display})",
                "cwe": "CWE-798",
                "owasp": "A02:2021",
                "iso": "5.17",
                "file": display,
                "line": 0,
                "affected_path": f"string #{sf.line}",
                "recommendation": (
                    "Remove the credential from the shipped binary, rotate it, and load secrets at "
                    "runtime from a secure backend or the platform keystore."
                ),
                "confidence": "HIGH",
                "scanner_kind": "secrets",
            })
    return findings
