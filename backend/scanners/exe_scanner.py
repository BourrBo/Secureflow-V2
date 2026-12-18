"""
scanners/exe_scanner.py

Static analysis of Windows PE files (.exe / .dll / .sys / .scr / .ocx).
The file is parsed as data with `pefile` — it is never executed, loaded, or
emulated.

What it checks
  * Exploit-mitigation flags: ASLR, DEP/NX, high-entropy ASLR, CFG, SafeSEH
  * Authenticode: whether a signature blob is present (presence only — the
    signature chain is NOT cryptographically validated here)
  * Packing / obfuscation: high-entropy sections, known packer section names,
    suspicious entry point, writable+executable sections
  * Imports: dangerous C runtime functions, and capability *indicators*
    (process injection, keylogging, anti-debugging, downloaders, ...).
    Indicators describe what the binary CAN do; many legitimate programs
    (debuggers, AV, installers) import the same APIs. They are marked
    confidence=LOW and are not a malware verdict.
  * Embedded strings: hardcoded secrets (pattern rules only), cleartext
    http:// URLs, public IP addresses, shell/PowerShell command lines

Runs inside a short-lived subprocess (scanners/binary_isolated.py); can also be
run directly:

    python -m scanners.exe_scanner input.exe output.json
"""

import json
import math
import re
import sys
from collections import Counter

from scanners.binary_common import (
    extract_strings,
    find_cleartext_urls,
    find_public_ips,
    scan_strings_for_secrets,
    sha256_file,
)

# DllCharacteristics bits
_DYNAMIC_BASE = 0x0040
_HIGH_ENTROPY_VA = 0x0020
_NX_COMPAT = 0x0100
_NO_SEH = 0x0400
_GUARD_CF = 0x4000
# Section characteristics
_SCN_MEM_EXECUTE = 0x20000000
_SCN_MEM_WRITE = 0x80000000
_SCN_CNT_CODE = 0x00000020

_PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack",
    ".themida": "Themida", ".vmp0": "VMProtect", ".vmp1": "VMProtect", ".vmp2": "VMProtect",
    ".petite": "Petite", ".nsp0": "NsPack", ".nsp1": "NsPack", ".mpress1": "MPRESS",
    ".mpress2": "MPRESS", ".enigma1": "Enigma", ".enigma2": "Enigma", "pec1": "PECompact",
    "pec2": "PECompact", ".packed": "generic packer", ".yp": "Y0da", ".perplex": "Perplex",
}

# Unsafe C runtime functions (name -> severity). Matching is on the exact import name.
_UNSAFE_FUNCS = {
    "gets": "HIGH", "_getws": "HIGH",
    "strcpy": "MEDIUM", "strcat": "MEDIUM", "sprintf": "MEDIUM", "vsprintf": "MEDIUM",
    "wcscpy": "MEDIUM", "wcscat": "MEDIUM", "swprintf": "MEDIUM", "lstrcpyA": "MEDIUM",
    "lstrcpyW": "MEDIUM", "lstrcatA": "MEDIUM", "lstrcatW": "MEDIUM", "StrCpyA": "MEDIUM",
    "StrCatA": "MEDIUM", "scanf": "MEDIUM", "wscanf": "MEDIUM", "makepath": "LOW",
    "_makepath": "LOW", "strncpy": "LOW", "strncat": "LOW",
}

# Capability indicators: rule -> (title, severity, description, [api names], min_hits)
_CAPABILITIES = {
    "exe-cap-process-injection": (
        "Process injection APIs imported", "HIGH",
        "The binary imports APIs commonly combined to inject code into other processes.",
        {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
         "NtCreateThreadEx", "QueueUserAPC", "NtQueueApcThread", "SetThreadContext",
         "NtUnmapViewOfSection", "ZwUnmapViewOfSection", "RtlCreateUserThread", "NtWriteVirtualMemory"},
        2,
    ),
    "exe-cap-keylogging": (
        "Keyboard capture / hooking APIs imported", "HIGH",
        "The binary imports APIs used to hook or poll keyboard input system-wide.",
        {"SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyboardState",
         "RegisterRawInputDevices", "GetRawInputData"},
        2,
    ),
    "exe-cap-downloader": (
        "File download / remote fetch APIs imported", "MEDIUM",
        "The binary imports APIs that download files or content from remote servers.",
        {"URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA", "URLDownloadToCacheFileW",
         "InternetOpenUrlA", "InternetOpenUrlW", "InternetReadFile", "WinHttpReadData"},
        1,
    ),
    "exe-cap-anti-debug": (
        "Anti-debugging APIs imported", "LOW",
        "The binary imports APIs used to detect debuggers, which makes analysis harder (also used by licence/DRM code).",
        {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
         "OutputDebugStringA", "NtSetInformationThread", "ZwSetInformationThread"},
        2,
    ),
    "exe-cap-privilege": (
        "Privilege manipulation APIs imported", "MEDIUM",
        "The binary imports APIs used to adjust process privileges or impersonate tokens.",
        {"AdjustTokenPrivileges", "LookupPrivilegeValueA", "LookupPrivilegeValueW", "ImpersonateLoggedOnUser",
         "DuplicateTokenEx", "SetThreadToken", "ImpersonateNamedPipeClient"},
        2,
    ),
    "exe-cap-persistence": (
        "Persistence APIs imported", "LOW",
        "The binary imports APIs used to register services or write registry autorun values.",
        {"CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW", "RegSetValueExA",
         "RegSetValueExW", "RegCreateKeyExA", "RegCreateKeyExW"},
        3,
    ),
    "exe-cap-crypto-api": (
        "Bulk encryption APIs imported", "LOW",
        "The binary imports Windows CryptoAPI encrypt/decrypt routines. Normal for many programs; also used by ransomware.",
        {"CryptEncrypt", "CryptDecrypt", "CryptGenKey", "BCryptEncrypt", "BCryptDecrypt", "CryptImportKey"},
        3,
    ),
}

_SHELL_PATTERNS = [
    (re.compile(r"powershell(?:\.exe)?\s+.*-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{16,}", re.I),
     "Encoded PowerShell command line"),
    (re.compile(r"powershell(?:\.exe)?\s+.*(?:-w(?:indowstyle)?\s+hidden|-nop|-noprofile|iex\b|downloadstring)", re.I),
     "PowerShell download/hidden-window command"),
    (re.compile(r"cmd(?:\.exe)?\s+/c\s+.{6,}", re.I), "cmd.exe /c command line"),
    (re.compile(r"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", re.I), "Registry Run key (autostart persistence)"),
    (re.compile(r"\bvssadmin(?:\.exe)?\s+delete\s+shadows", re.I), "Volume shadow copy deletion"),
    (re.compile(r"\bbcdedit(?:\.exe)?\s+.*recoveryenabled\s+no", re.I), "Recovery disabling command"),
]


def _finding(**kw) -> dict:
    kw.setdefault("line", 0)
    kw.setdefault("confidence", "HIGH")
    kw.setdefault("affected_path", "")
    kw.setdefault("file", "PE header")
    return kw


# Entropy is computed on at most this much of each section: it keeps huge sections (hundreds of MB)
# from being copied into memory and counted byte-by-byte in Python. The head of a section is
# representative enough to tell packed/encrypted data from code or text.
_ENTROPY_SAMPLE_BYTES = 16 * 1024 * 1024


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def _section_name(s) -> str:
    return s.Name.rstrip(b"\x00").decode("latin-1", "ignore")


def _header_findings(pe, is_dll: bool) -> list[dict]:
    out: list[dict] = []
    oh = pe.OPTIONAL_HEADER
    chars = oh.DllCharacteristics
    is64 = oh.Magic == 0x20B
    is_driver = oh.Subsystem == 1  # IMAGE_SUBSYSTEM_NATIVE

    def miss(flag, rule, title, sev, cwe, desc, rec):
        return _finding(
            rule=rule, title=title, severity=sev, cwe=cwe, owasp="A05:2021", iso="8.9",
            description=desc, recommendation=rec, affected_path=f"DllCharacteristics={hex(chars)}",
        )

    if not chars & _DYNAMIC_BASE:
        out.append(miss(_DYNAMIC_BASE, "exe-no-aslr", "ASLR not enabled (no DYNAMIC_BASE)", "MEDIUM", "CWE-693",
                        "The image does not opt in to Address Space Layout Randomization, so its code and data load at predictable addresses, making memory-corruption exploits easier.",
                        "Link with /DYNAMICBASE (and /HIGHENTROPYVA for 64-bit)."))
    if not chars & _NX_COMPAT:
        out.append(miss(_NX_COMPAT, "exe-no-dep", "DEP / NX not enabled (no NX_COMPAT)", "MEDIUM", "CWE-693",
                        "The image is not marked compatible with Data Execution Prevention, so injected data pages may be executable.",
                        "Link with /NXCOMPAT."))
    if is64 and not chars & _HIGH_ENTROPY_VA and chars & _DYNAMIC_BASE:
        out.append(miss(_HIGH_ENTROPY_VA, "exe-no-high-entropy-aslr", "High-entropy ASLR not enabled", "LOW", "CWE-693",
                        "A 64-bit image without HIGH_ENTROPY_VA gets less randomization than it could.",
                        "Link with /HIGHENTROPYVA."))
    if not chars & _GUARD_CF and not is_driver:
        out.append(miss(_GUARD_CF, "exe-no-cfg", "Control Flow Guard not enabled", "LOW", "CWE-693",
                        "The image is not built with Control Flow Guard, which hardens indirect calls against hijacking.",
                        "Compile with /guard:cf and link with /GUARD:CF."))
    if not is64 and not chars & _NO_SEH:
        has_safeseh = False
        try:
            lc = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
            has_safeseh = getattr(lc, "SEHandlerTable", 0) != 0
        except AttributeError:
            pass
        if not has_safeseh:
            out.append(miss(_NO_SEH, "exe-no-safeseh", "SafeSEH not enabled (32-bit image)", "LOW", "CWE-693",
                            "A 32-bit image without a SafeSEH handler table (and without NO_SEH) is exposed to SEH-overwrite exploitation.",
                            "Link with /SAFESEH."))
    return out


def _signature_finding(pe) -> list[dict]:
    try:
        sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]  # IMAGE_DIRECTORY_ENTRY_SECURITY
        has_sig = sec.VirtualAddress != 0 and sec.Size != 0
    except Exception:
        has_sig = False
    if has_sig:
        return []
    return [_finding(
        rule="exe-unsigned", title="No Authenticode signature present", severity="MEDIUM", cwe="CWE-347",
        owasp="A08:2021", iso="8.24", file="PE security directory",
        description=("The file carries no Authenticode signature, so users and OS reputation systems cannot verify "
                     "its publisher or detect tampering. (SecureFlow checks presence only; it does not validate the signature chain.)"),
        recommendation="Sign release binaries with a code-signing certificate and timestamp them.",
    )]


def _section_findings(pe, file_size: int) -> list[dict]:
    out: list[dict] = []
    packers: dict[str, str] = {}
    high_entropy: list[str] = []
    wx: list[str] = []
    for s in pe.sections:
        name = _section_name(s)
        if name.lower() in _PACKER_SECTIONS:
            packers[name] = _PACKER_SECTIONS[name.lower()]
        if not name.lower().startswith((".rsrc", ".reloc")):
            raw = s.get_data(length=min(int(s.SizeOfRawData), _ENTROPY_SAMPLE_BYTES))
            if len(raw) >= 1024:
                ent = _entropy(raw)
                if ent >= 7.2:
                    high_entropy.append(f"{name} ({ent:.2f})")
        ch = s.Characteristics
        if ch & _SCN_MEM_EXECUTE and ch & _SCN_MEM_WRITE:
            wx.append(name)

    if packers:
        out.append(_finding(
            rule="exe-packed", title=f"Known packer/protector section names ({', '.join(sorted(set(packers.values())))})",
            severity="MEDIUM", cwe="CWE-656", owasp="A04:2021", iso="8.7", file="PE sections",
            affected_path=", ".join(sorted(packers)),
            description=("Section names match known executable packers/protectors. Packing hides the real code from static "
                         "analysis and is common in malware, but also in legitimate commercial software."),
            recommendation="Obtain the unpacked build for analysis; treat unexplained packed binaries as untrusted.",
            confidence="LOW",
        ))
    if high_entropy:
        out.append(_finding(
            rule="exe-high-entropy", title="High-entropy sections (possibly packed or encrypted)", severity="MEDIUM",
            cwe="CWE-656", owasp="A04:2021", iso="8.7", file="PE sections", affected_path=", ".join(high_entropy),
            description=("One or more sections look statistically random (entropy ≥ 7.2 of 8), which is typical of "
                         "compressed, encrypted or packed content: " + ", ".join(high_entropy) + "."),
            recommendation="Verify the binary's origin; analyse the unpacked build where possible.",
            confidence="LOW",
        ))
    if wx:
        out.append(_finding(
            rule="exe-writable-executable-section", title="Section is both writable and executable", severity="MEDIUM",
            cwe="CWE-693", owasp="A05:2021", iso="8.9", file="PE sections", affected_path=", ".join(wx),
            description=("Sections " + ", ".join(wx) + " are mapped writable and executable (W+X), which defeats DEP/W^X "
                         "and is typical of self-modifying or packed code."),
            recommendation="Avoid W+X sections; split code and data and mark them with the least privilege needed.",
        ))

    # Entry point outside the first code section / in a non-code section.
    try:
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if ep:
            sec = pe.get_section_by_rva(ep)
            if sec is None:
                out.append(_finding(
                    rule="exe-entrypoint-outside-sections", title="Entry point lies outside every section",
                    severity="MEDIUM", cwe="CWE-656", owasp="A04:2021", iso="8.7", file="PE header",
                    affected_path=f"EntryPoint RVA {hex(ep)}",
                    description="The program entry point does not fall inside any section — a malformed or deliberately crafted layout.",
                    recommendation="Treat as untrusted unless the layout is explained (e.g. a tiny hand-built binary).",
                    confidence="LOW",
                ))
            elif not sec.Characteristics & _SCN_MEM_EXECUTE:
                out.append(_finding(
                    rule="exe-entrypoint-non-executable", title="Entry point is in a non-executable section",
                    severity="LOW", cwe="CWE-656", owasp="A04:2021", iso="8.7", file="PE header",
                    affected_path=f"{_section_name(sec)} @ {hex(ep)}",
                    description="Execution starts in a section not marked executable, which is unusual and common in packed binaries.",
                    recommendation="Investigate the section layout.", confidence="LOW",
                ))
    except Exception:
        pass

    # Appended data (overlay) that is large relative to the file.
    try:
        overlay_off = pe.get_overlay_data_start_offset()
        if overlay_off is not None and file_size:
            overlay = file_size - overlay_off
            if overlay > 256 * 1024 and overlay / file_size > 0.4:
                out.append(_finding(
                    rule="exe-large-overlay", title="Large appended data (overlay) after the last section", severity="LOW",
                    cwe="CWE-656", owasp="A04:2021", iso="8.7", file="PE overlay",
                    affected_path=f"{overlay} bytes ({overlay * 100 // file_size}% of file)",
                    description=("A large block of data follows the last section. Installers and self-extractors do this "
                                 "legitimately; droppers and packers use it to hide a payload."),
                    recommendation="Inspect the overlay contents.", confidence="LOW",
                ))
    except Exception:
        pass
    return out


def _import_findings(pe) -> tuple[list[dict], bool]:
    out: list[dict] = []
    names: set[str] = set()
    dll_by_name: dict[str, str] = {}
    try:
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode("latin-1", "ignore") if entry.dll else "?"
            for imp in entry.imports:
                if imp.name:
                    n = imp.name.decode("latin-1", "ignore")
                    names.add(n)
                    dll_by_name.setdefault(n, dll)
    except AttributeError:
        pass

    dotnet = hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR") or "_CorExeMain" in names or "_CorDllMain" in names

    # Unsafe CRT functions, grouped by severity so the table stays short.
    unsafe_by_sev: dict[str, list[str]] = {}
    for n in sorted(names):
        base = n.lstrip("_") if n.lstrip("_") in _UNSAFE_FUNCS else n
        sev = _UNSAFE_FUNCS.get(n) or _UNSAFE_FUNCS.get(base)
        if sev:
            unsafe_by_sev.setdefault(sev, []).append(n)
    for sev, funcs in unsafe_by_sev.items():
        out.append(_finding(
            rule=f"exe-unsafe-functions-{sev.lower()}", title="Unsafe C runtime functions imported", severity=sev,
            cwe="CWE-676", owasp="A06:2021", iso="8.28", file="PE import table",
            affected_path=", ".join(funcs[:12]),
            description=("The binary imports functions that perform no bounds checking and are a classic source of buffer "
                         "overflows: " + ", ".join(funcs[:12]) + (" …" if len(funcs) > 12 else "") + "."),
            recommendation="Replace with bounds-checked equivalents (strncpy_s / snprintf / fgets / std::string).",
            confidence="LOW",
        ))

    for rule, (title, sev, desc, apis, min_hits) in _CAPABILITIES.items():
        hits = sorted(names & apis)
        if len(hits) >= min_hits:
            out.append(_finding(
                rule=rule, title=title, severity=sev, cwe="CWE-676", owasp="A04:2021", iso="8.7",
                file="PE import table", affected_path=", ".join(hits),
                description=desc + " Imported: " + ", ".join(hits) + ". This is a capability indicator, not proof of malicious behaviour.",
                recommendation="Confirm the binary's origin and purpose; run it only in an isolated analysis environment if unknown.",
                confidence="LOW",
            ))
    return out, dotnet


def _string_findings(path: str) -> list[dict]:
    with open(path, "rb") as f:
        data = f.read(64 * 1024 * 1024)
    strings = extract_strings(data)
    out: list[dict] = []

    urls = find_cleartext_urls(strings)
    if urls:
        out.append(_finding(
            rule="exe-cleartext-urls", title="Hardcoded cleartext (http://) URLs", severity="LOW", cwe="CWE-319",
            owasp="A02:2021", iso="8.24", file="embedded strings", affected_path=f"{len(urls)} URL(s)",
            description="Unencrypted http:// endpoints are embedded in the binary: " + "; ".join(urls[:10]) + (" …" if len(urls) > 10 else ""),
            recommendation="Use HTTPS for every network endpoint.", confidence="LOW",
        ))
    ips = find_public_ips(strings)
    if ips:
        out.append(_finding(
            rule="exe-hardcoded-ips", title="Hardcoded public IP addresses", severity="LOW", cwe="CWE-1051",
            owasp="A05:2021", iso="8.9", file="embedded strings", affected_path=", ".join(ips[:6]),
            description="The binary contains hardcoded public IPv4 addresses: " + ", ".join(ips) + ". Hardcoded endpoints are hard to rotate and are a common trait of malware C2 configuration.",
            recommendation="Use configurable DNS names and verify every endpoint is expected.", confidence="LOW",
        ))

    seen_cmds: set[str] = set()
    for s in strings:
        if len(s) > 4000:
            continue
        for rx, label in _SHELL_PATTERNS:
            if label not in seen_cmds and rx.search(s):
                seen_cmds.add(label)
                snippet = s.strip()[:160]
                out.append(_finding(
                    rule="exe-suspicious-command-" + re.sub(r"[^a-z]+", "-", label.lower()).strip("-")[:40],
                    title=f"Embedded command line: {label}", severity="MEDIUM",
                    cwe="CWE-78", owasp="A03:2021", iso="8.7", file="embedded strings", affected_path=label,
                    description=f"The binary embeds a string that looks like: {label}. Sample: {snippet!r}",
                    recommendation="Confirm the command is intended; avoid shelling out with user-influenced input.",
                    confidence="LOW",
                ))

    out += scan_strings_for_secrets({"embedded strings": strings})
    return out


def analyze_pe(path: str) -> dict:
    import os

    import pefile

    with open(path, "rb") as f:
        if f.read(2) != b"MZ":
            raise ValueError("File is not a Windows PE (missing MZ header).")
    try:
        pe = pefile.PE(path, fast_load=False)
    except pefile.PEFormatError as e:
        raise ValueError(f"File is not a valid Windows PE: {e}") from e
    try:
        if pe.NT_HEADERS is None or pe.NT_HEADERS.Signature != 0x4550:
            raise ValueError("MZ file has no valid PE header (DOS-only or corrupt).")
        file_size = os.path.getsize(path)
        is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)

        findings: list[dict] = []
        findings += _header_findings(pe, is_dll)
        findings += _signature_finding(pe)
        findings += _section_findings(pe, file_size)
        import_findings, dotnet = _import_findings(pe)
        findings += import_findings
        findings += _string_findings(path)

        warnings = pe.get_warnings()
        if len(warnings) >= 3:
            findings.append(_finding(
                rule="exe-malformed-pe", title="Malformed or non-standard PE structures", severity="LOW",
                cwe="CWE-1287", owasp="A04:2021", iso="8.7", file="PE header", affected_path=f"{len(warnings)} parser warnings",
                description=("The PE parser raised " + str(len(warnings)) + " warnings, e.g.: " + "; ".join(w[:120] for w in warnings[:3])
                             + ". Hand-crafted, packed, or corrupted binaries often look like this."),
                recommendation="Investigate how the file was produced.", confidence="LOW",
            ))

        return {
            "meta": {
                "kind": "exe",
                "machine": hex(pe.FILE_HEADER.Machine),
                "is_64bit": pe.OPTIONAL_HEADER.Magic == 0x20B,
                "is_dll": is_dll,
                "is_dotnet": dotnet,
                "sections": [_section_name(s) for s in pe.sections],
                "sha256": sha256_file(path),
            },
            "findings": findings,
        }
    finally:
        pe.close()


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: python -m scanners.exe_scanner <input.exe> <output.json>", file=sys.stderr)
        return 2
    try:
        payload = {"ok": True, **analyze_pe(argv[1])}
    except Exception as e:  # noqa: BLE001
        payload = {"ok": False, "error": str(e) if isinstance(e, ValueError) else f"{type(e).__name__}: {e}"}
    with open(argv[2], "w", encoding="utf-8") as f:
        json.dump(payload, f)
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
