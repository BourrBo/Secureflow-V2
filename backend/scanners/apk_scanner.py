"""
scanners/apk_scanner.py

Static analysis of Android APKs. The APK is parsed as data (androguard) — it is
never installed, executed, or emulated.

What it checks
  * Manifest: debuggable, allowBackup, cleartext traffic, testOnly, exported
    components with no permission, old minSdk / targetSdk, dangerous permissions
  * Signing: unsigned, debug certificate, v1-only (Janus), weak signature hash
  * DEX / resource strings: hardcoded secrets (pattern rules only), cleartext
    http:// URLs, and *indicators* of risky API use (dynamic code loading,
    JavaScript bridges, trust-all hostname verifiers, weak crypto strings).
    Indicators are string-level heuristics and are marked confidence=LOW.

This module is run inside a short-lived subprocess by scanners/binary_isolated.py
so a malformed / hostile APK can crash or hang the parser without taking the API
process down. It can also be run directly:

    python -m scanners.apk_scanner input.apk output.json
"""

import json
import os
import sys
import zipfile

try:  # androguard logs every parsed AXML tag at DEBUG; silence it completely.
    from loguru import logger as _loguru_logger

    _loguru_logger.remove()
except Exception:  # pragma: no cover - loguru always ships with androguard 4.x
    pass

from scanners.binary_common import (  # noqa: E402
    extract_strings,
    find_cleartext_urls,
    scan_strings_for_secrets,
    sha256_file,
)

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# Text-ish resources worth running through the secret scanner.
_TEXT_EXTS = {
    ".json", ".properties", ".txt", ".js", ".html", ".htm", ".yml", ".yaml",
    ".cfg", ".conf", ".ini", ".env", ".plist", ".pem", ".xml", ".kt", ".java",
}
_MAX_ENTRY_BYTES = 20 * 1024 * 1024
_MAX_TOTAL_BYTES = 200 * 1024 * 1024

# Permissions that deserve a closer look. HIGH_RISK ones are the classic
# spyware / abuse set; the rest are ordinary "dangerous" runtime permissions.
_HIGH_RISK_PERMS = {
    "android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS", "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.SYSTEM_ALERT_WINDOW", "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN", "android.permission.RECORD_AUDIO",
    "android.permission.READ_CONTACTS", "android.permission.ACCESS_BACKGROUND_LOCATION",
}
_DANGEROUS_PERMS = _HIGH_RISK_PERMS | {
    "android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION", "android.permission.READ_PHONE_STATE",
    "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_CALENDAR", "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS", "android.permission.CALL_PHONE",
    "android.permission.READ_PHONE_NUMBERS", "android.permission.BODY_SENSORS",
}

# String-level indicators found in the DEX string pool: (needle, how, rule, ...).
# how = "exact" (whole string equals needle) | "contains" | "prefix"
_INDICATORS = [
    dict(needle="addJavascriptInterface", how="exact", rule="apk-webview-js-bridge",
         title="WebView JavaScript bridge in use", severity="MEDIUM", cwe="CWE-749", owasp="A05:2021",
         iso="8.28",
         desc=("The app references WebView.addJavascriptInterface. If the WebView ever loads untrusted "
                "content, injected JavaScript can call into app code."),
         rec="Only expose the bridge to trusted, bundled content; annotate methods with @JavascriptInterface "
             "and avoid loading remote URLs in that WebView."),
    dict(needle="setAllowUniversalAccessFromFileURLs", how="exact", rule="apk-webview-universal-file-access",
         title="WebView universal access from file:// URLs", severity="MEDIUM", cwe="CWE-200",
         owasp="A05:2021", iso="8.28",
         desc="The app references setAllowUniversalAccessFromFileURLs, which can let local files read remote content.",
         rec="Leave it disabled (the default on modern Android)."),
    dict(needle="setWebContentsDebuggingEnabled", how="exact", rule="apk-webview-debugging",
         title="WebView remote debugging toggle present", severity="LOW", cwe="CWE-489",
         owasp="A05:2021", iso="8.9",
         desc="The app calls setWebContentsDebuggingEnabled; if enabled in release builds, page content can be inspected remotely.",
         rec="Enable WebView debugging only in debug builds."),
    dict(needle="ALLOW_ALL_HOSTNAME_VERIFIER", how="contains", rule="apk-trust-all-hostnames",
         title="Allow-all hostname verifier referenced", severity="HIGH", cwe="CWE-295",
         owasp="A02:2021", iso="8.24",
         desc="The app references an allow-all hostname verifier, which disables TLS host validation and enables man-in-the-middle attacks.",
         rec="Use the platform default HostnameVerifier."),
    dict(needle="AllowAllHostnameVerifier", how="contains", rule="apk-trust-all-hostnames",
         title="Allow-all hostname verifier referenced", severity="HIGH", cwe="CWE-295",
         owasp="A02:2021", iso="8.24",
         desc="The app references an allow-all hostname verifier, which disables TLS host validation and enables man-in-the-middle attacks.",
         rec="Use the platform default HostnameVerifier."),
    dict(needle="onReceivedSslError", how="exact", rule="apk-webview-ssl-error-handler",
         title="WebView SSL error handler overridden", severity="MEDIUM", cwe="CWE-295",
         owasp="A02:2021", iso="8.24",
         desc=("The app overrides onReceivedSslError. If it calls handler.proceed(), invalid TLS certificates "
               "are silently accepted. (String-level indicator — verify the implementation.)"),
         rec="Call handler.cancel() on SSL errors; never proceed past certificate errors."),
    dict(needle="Ldalvik/system/DexClassLoader;", how="exact", rule="apk-dynamic-code-loading",
         title="Dynamic code loading (DexClassLoader)", severity="MEDIUM", cwe="CWE-94", owasp="A08:2021",
         iso="8.28",
         desc="The app references DexClassLoader and may load executable code at runtime, which bypasses static review and can be abused if the code source is writable or remote.",
         rec="Avoid loading code from external or writable locations; verify integrity of any dynamically loaded code."),
    dict(needle="AES/ECB", how="prefix", rule="apk-weak-crypto-ecb",
         title="AES in ECB mode", severity="MEDIUM", cwe="CWE-327", owasp="A02:2021", iso="8.24",
         desc="A cipher transformation string requests ECB mode, which leaks plaintext patterns.",
         rec="Use an authenticated mode such as AES/GCM/NoPadding with a random IV."),
    dict(needle="DES", how="exact", rule="apk-weak-crypto-des",
         title="DES/3DES cipher referenced", severity="MEDIUM", cwe="CWE-327", owasp="A02:2021", iso="8.24",
         desc="DES is broken for practical purposes (56-bit key).", rec="Use AES-256-GCM."),
    dict(needle="DES/", how="prefix", rule="apk-weak-crypto-des",
         title="DES/3DES cipher referenced", severity="MEDIUM", cwe="CWE-327", owasp="A02:2021", iso="8.24",
         desc="DES is broken for practical purposes (56-bit key).", rec="Use AES-256-GCM."),
    dict(needle="RC4", how="exact", rule="apk-weak-crypto-rc4",
         title="RC4 cipher referenced", severity="MEDIUM", cwe="CWE-327", owasp="A02:2021", iso="8.24",
         desc="RC4 has known biases and is prohibited in modern TLS.", rec="Use AES-GCM or ChaCha20-Poly1305."),
    dict(needle="MD5", how="exact", rule="apk-weak-hash",
         title="Weak hash algorithm referenced (MD5 / SHA-1)", severity="LOW", cwe="CWE-328",
         owasp="A02:2021", iso="8.24",
         desc="MD5 or SHA-1 is referenced. Harmless for non-security checksums, but unsafe for signatures, passwords, or integrity.",
         rec="Use SHA-256 or stronger; use a password KDF (bcrypt/scrypt/Argon2) for passwords."),
    dict(needle="SHA-1", how="exact", rule="apk-weak-hash",
         title="Weak hash algorithm referenced (MD5 / SHA-1)", severity="LOW", cwe="CWE-328",
         owasp="A02:2021", iso="8.24",
         desc="MD5 or SHA-1 is referenced. Harmless for non-security checksums, but unsafe for signatures, passwords, or integrity.",
         rec="Use SHA-256 or stronger; use a password KDF (bcrypt/scrypt/Argon2) for passwords."),
    dict(needle="Ljava/util/Random;", how="exact", rule="apk-insecure-random",
         title="java.util.Random referenced", severity="LOW", cwe="CWE-330", owasp="A02:2021", iso="8.24",
         desc="java.util.Random is predictable. Fine for UI/game logic; unsafe for tokens, keys, or IVs.",
         rec="Use java.security.SecureRandom for anything security-relevant."),
]


def _truthy(v) -> bool:
    return str(v).strip().lower() in ("true", "1", "-1", "0xffffffff")


def _norm_component(name: str, package: str) -> str:
    if not name:
        return ""
    if name.startswith("."):
        return package + name
    if "." not in name:
        return f"{package}.{name}"
    return name


def _finding(**kw) -> dict:
    kw.setdefault("line", 0)
    kw.setdefault("confidence", "HIGH")
    kw.setdefault("affected_path", "")
    kw.setdefault("file", "AndroidManifest.xml")
    return kw


# ── Manifest checks ─────────────────────────────────────────────────────────

def _manifest_findings(a, min_sdk: int, target_sdk: int) -> list[dict]:
    out: list[dict] = []
    package = a.get_package() or ""

    def app_attr(name):
        return a.get_attribute_value("application", name)

    if _truthy(app_attr("debuggable")):
        out.append(_finding(
            rule="apk-debuggable", title="Application is debuggable", severity="HIGH",
            cwe="CWE-489", owasp="A05:2021", iso="8.9",
            description=("android:debuggable=\"true\". Anyone with USB or adb access can attach a debugger, "
                         "read app memory and private files, and run code in the app's context."),
            recommendation="Set android:debuggable to false (or omit it) in release builds.",
        ))

    allow_backup = app_attr("allowBackup")
    if allow_backup is None or _truthy(allow_backup):
        out.append(_finding(
            rule="apk-allow-backup", title="Application data backup is allowed", severity="MEDIUM",
            cwe="CWE-530", owasp="A05:2021", iso="8.9",
            description=("android:allowBackup is enabled" + (" (it defaults to true when unset)" if allow_backup is None else "")
                         + ". App data can be extracted with `adb backup` on devices where it is permitted."),
            recommendation="Set android:allowBackup=\"false\" or define explicit backup/data-extraction rules that exclude sensitive data.",
        ))

    if _truthy(app_attr("usesCleartextTraffic")):
        out.append(_finding(
            rule="apk-cleartext-traffic", title="Cleartext (HTTP) traffic is permitted", severity="MEDIUM",
            cwe="CWE-319", owasp="A02:2021", iso="8.24",
            description="android:usesCleartextTraffic=\"true\" allows the app to use unencrypted HTTP.",
            recommendation="Use HTTPS only; if exceptions are required, scope them with a network security config.",
        ))

    if _truthy(app_attr("testOnly")):
        out.append(_finding(
            rule="apk-test-only", title="Application is marked testOnly", severity="MEDIUM",
            cwe="CWE-489", owasp="A05:2021", iso="8.9",
            description="android:testOnly=\"true\" builds are not meant for distribution and bypass some install-time checks.",
            recommendation="Ship release builds without the testOnly flag.",
        ))

    if min_sdk and min_sdk < 21:
        out.append(_finding(
            rule="apk-min-sdk-old", title=f"Supports very old Android versions (minSdk {min_sdk})", severity="MEDIUM",
            cwe="CWE-1104", owasp="A06:2021", iso="8.8", affected_path=f"minSdkVersion={min_sdk}",
            description=(f"minSdkVersion is {min_sdk} (Android < 5.0). These versions lack many platform security "
                         "fixes and protections, and the app can be installed on devices that no longer get patches."),
            recommendation="Raise minSdkVersion to a currently supported level (21+ at minimum; higher is better).",
        ))
    elif min_sdk and min_sdk < 24:
        out.append(_finding(
            rule="apk-min-sdk-old", title=f"Supports older Android versions (minSdk {min_sdk})", severity="LOW",
            cwe="CWE-1104", owasp="A06:2021", iso="8.8", affected_path=f"minSdkVersion={min_sdk}",
            description=f"minSdkVersion is {min_sdk}; devices below Android 7.0 trust user-installed CAs by default and miss newer protections.",
            recommendation="Consider raising minSdkVersion to 24 or higher.",
        ))

    if target_sdk and target_sdk < 28:
        out.append(_finding(
            rule="apk-target-sdk-old", title=f"Targets an old Android API level (targetSdk {target_sdk})", severity="MEDIUM",
            cwe="CWE-1104", owasp="A06:2021", iso="8.8", affected_path=f"targetSdkVersion={target_sdk}",
            description=(f"targetSdkVersion is {target_sdk}. Apps targeting API < 28 opt out of platform hardening "
                         "such as the cleartext-traffic block, and < 23 uses install-time (not runtime) permissions."),
            recommendation="Update targetSdkVersion to a current API level and re-test.",
        ))

    # Permissions
    perms = sorted(set(a.get_permissions() or []))
    risky = [p for p in perms if p in _HIGH_RISK_PERMS]
    other = [p for p in perms if p in _DANGEROUS_PERMS and p not in _HIGH_RISK_PERMS]
    if risky or other:
        names = lambda ps: ", ".join(p.replace("android.permission.", "") for p in ps)
        desc = []
        if risky:
            desc.append(f"High-risk: {names(risky)}.")
        if other:
            desc.append(f"Other dangerous: {names(other)}.")
        out.append(_finding(
            rule="apk-dangerous-permissions",
            title="Sensitive permissions requested" if risky else "Dangerous permissions requested",
            severity="MEDIUM" if risky else "LOW", cwe="CWE-250", owasp="A04:2021", iso="8.3",
            affected_path=f"{len(risky) + len(other)} permission(s)",
            description=" ".join(desc) + " Each permission widens what an attacker gains if the app is compromised.",
            recommendation="Remove permissions the app does not truly need; request the rest at runtime with a clear rationale.",
        ))

    # Exported components
    try:
        root = a.get_android_manifest_xml()
        application = root.find("application") if root is not None else None
    except Exception:
        application = None
    if application is not None:
        for kind in ("activity", "activity-alias", "service", "receiver", "provider"):
            for comp in application.findall(kind):
                name = _norm_component(comp.get(_ANDROID_NS + "name", ""), package)
                exported_attr = comp.get(_ANDROID_NS + "exported")
                has_filter = comp.find("intent-filter") is not None
                if exported_attr is not None:
                    exported = _truthy(exported_attr)
                elif kind == "provider":
                    exported = (target_sdk or 0) <= 16
                else:
                    exported = has_filter
                if not exported:
                    continue
                perm = comp.get(_ANDROID_NS + "permission")
                if kind == "provider":
                    perm = perm or comp.get(_ANDROID_NS + "readPermission") or comp.get(_ANDROID_NS + "writePermission")
                if perm:
                    continue
                if kind in ("activity", "activity-alias") and _is_launcher(comp):
                    continue
                sev = {"provider": "HIGH", "service": "MEDIUM", "receiver": "MEDIUM"}.get(kind, "LOW")
                label = "activity" if kind == "activity-alias" else kind
                out.append(_finding(
                    rule=f"apk-exported-{label}", title=f"Exported {label} without permission", severity=sev,
                    cwe="CWE-926", owasp="A01:2021", iso="8.3", affected_path=name,
                    description=(f"{name} is exported (reachable by any app on the device) and is not protected by a "
                                 "permission. Other apps can invoke it with crafted intents"
                                 + (" or read/write its data." if kind == "provider" else ".")),
                    recommendation=("Set android:exported=\"false\" unless it must be public; otherwise require a "
                                    "signature-level permission and validate all incoming data."),
                ))
    return out


def _is_launcher(comp) -> bool:
    for f in comp.findall("intent-filter"):
        actions = {x.get(_ANDROID_NS + "name") for x in f.findall("action")}
        cats = {x.get(_ANDROID_NS + "name") for x in f.findall("category")}
        if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
            return True
    return False


# ── Signing checks ──────────────────────────────────────────────────────────

def _signing_findings(a, min_sdk: int) -> list[dict]:
    out: list[dict] = []
    v1, v2, v3 = a.is_signed_v1(), a.is_signed_v2(), a.is_signed_v3()
    try:
        signed_any = a.is_signed()
    except Exception:
        signed_any = v1 or v2 or v3
    if not signed_any:
        out.append(_finding(
            rule="apk-unsigned", title="APK is not signed", severity="HIGH", cwe="CWE-347", owasp="A08:2021",
            iso="8.24", file="META-INF/",
            description="No valid signature block was found. Unsigned APKs cannot be installed normally and provide no integrity or origin guarantee.",
            recommendation="Sign release builds with a protected release key (apksigner).",
        ))
        return out

    if v1 and not (v2 or v3) and (min_sdk or 0) < 26:
        out.append(_finding(
            rule="apk-v1-only-signature", title="Signed with the legacy v1 (JAR) scheme only", severity="MEDIUM",
            cwe="CWE-347", owasp="A08:2021", iso="8.24", file="META-INF/",
            description=("Only the v1 signature scheme is present. v1-only APKs on Android 5.0–8.0 are exposed to the "
                         "'Janus' vulnerability (CVE-2017-13156), where extra code can be prepended to a signed APK."),
            recommendation="Also sign with APK Signature Scheme v2/v3 (apksigner does this by default).",
        ))

    try:
        certs = a.get_certificates()
    except Exception:
        certs = []
    for cert in certs:
        try:
            subject = cert.subject.human_friendly
        except Exception:
            subject = ""
        if "android debug" in subject.lower():
            out.append(_finding(
                rule="apk-debug-certificate", title="Signed with the Android debug certificate", severity="HIGH",
                cwe="CWE-321", owasp="A02:2021", iso="8.24", file="META-INF/", affected_path=subject[:120],
                description="The signing certificate is the well-known Android debug key, which anyone can use to forge updates for this app.",
                recommendation="Sign release builds with a private release key stored in a keystore you control.",
            ))
        try:
            hash_algo = (cert.hash_algo or "").lower()
        except Exception:
            hash_algo = ""
        if hash_algo in ("md5", "sha1"):
            out.append(_finding(
                rule="apk-weak-signature-hash", title=f"Signing certificate uses a weak hash ({hash_algo.upper()})",
                severity="MEDIUM", cwe="CWE-327", owasp="A02:2021", iso="8.24", file="META-INF/",
                affected_path=hash_algo,
                description=f"The signing certificate is signed with {hash_algo.upper()}, which is no longer collision resistant.",
                recommendation="Re-issue the signing key with SHA-256 or stronger.",
            ))
    return out


# ── Content scanning (DEX strings, resources, native libs) ─────────────────

def _collect_strings(path: str, a) -> tuple[dict[str, list[str]], list[str]]:
    """Returns ({source_name: [strings]}, all_dex_strings)."""
    from androguard.core.dex import DEX

    sources: dict[str, list[str]] = {}
    all_dex: list[str] = []

    for i, raw in enumerate(a.get_all_dex()):
        try:
            strings = [str(s) for s in DEX(raw).get_strings()]
        except Exception:
            strings = extract_strings(raw)
        name = "classes.dex" if i == 0 else f"classes{i + 1}.dex"
        strings = [s for s in strings if len(s) >= 6]
        sources[name] = strings
        all_dex.extend(strings)

    total = 0
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            if info.is_dir() or info.file_size == 0:
                continue
            name = info.filename
            lower = name.lower()
            ext = os.path.splitext(lower)[1]
            is_text = (ext in _TEXT_EXTS and not lower.startswith(("res/", "androidmanifest.xml"))) or (
                lower.startswith(("assets/", "res/raw/")) and ext not in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".mp3", ".mp4", ".ogg", ".ttf", ".otf", ".woff", ".woff2")
            )
            is_native = lower.startswith("lib/") and lower.endswith(".so")
            is_arsc = lower == "resources.arsc"
            if not (is_text or is_native or is_arsc):
                continue
            if info.file_size > _MAX_ENTRY_BYTES or total + info.file_size > _MAX_TOTAL_BYTES:
                continue
            try:
                data = z.read(name)
            except Exception:
                continue
            total += len(data)
            if is_text:
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    text = data.decode("latin-1", "ignore")
                if "\x00" in text[:512]:
                    strs = extract_strings(data)
                else:
                    strs = [ln for ln in text.splitlines() if ln.strip()]
            else:
                strs = extract_strings(data)
            if strs:
                sources[name] = strs
    return sources, all_dex


def _indicator_findings(all_dex: list[str]) -> list[dict]:
    out: list[dict] = []
    emitted: set[str] = set()
    string_set = set(all_dex)
    for ind in _INDICATORS:
        hit = False
        needle = ind["needle"]
        if ind["how"] == "exact":
            hit = needle in string_set
        elif ind["how"] == "contains":
            hit = any(needle in s for s in all_dex if len(s) < 200)
        elif ind["how"] == "prefix":
            hit = any(s.startswith(needle) for s in all_dex if len(s) < 100)
        if hit and ind["rule"] not in emitted:
            emitted.add(ind["rule"])
            out.append(_finding(
                rule=ind["rule"], title=ind["title"], severity=ind["severity"], cwe=ind["cwe"],
                owasp=ind["owasp"], iso=ind["iso"], file="classes.dex",
                description=ind["desc"] + " (String-level indicator from the DEX string pool — not proof of a reachable flaw.)",
                recommendation=ind["rec"], confidence="LOW",
            ))
    return out


def analyze_apk(path: str) -> dict:
    from androguard.core.apk import APK

    if not zipfile.is_zipfile(path):
        raise ValueError("File is not a valid APK (not a ZIP container).")
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
    if "AndroidManifest.xml" not in names:
        raise ValueError("File is a ZIP but has no AndroidManifest.xml — not an APK (AAB/XAPK bundles are not supported).")

    a = APK(path)
    if not a.is_valid_APK():
        raise ValueError("androguard could not validate this APK.")

    try:
        min_sdk = int(a.get_min_sdk_version() or 0)
    except (TypeError, ValueError):
        min_sdk = 0
    try:
        target_sdk = int(a.get_target_sdk_version() or 0)
    except (TypeError, ValueError):
        target_sdk = 0

    findings: list[dict] = []
    findings += _manifest_findings(a, min_sdk, target_sdk)
    findings += _signing_findings(a, min_sdk)

    sources, all_dex = _collect_strings(path, a)
    findings += _indicator_findings(all_dex)

    urls = find_cleartext_urls(all_dex + [s for k, v in sources.items() if k.startswith(("assets/", "res/raw/")) for s in v])
    if urls:
        findings.append(_finding(
            rule="apk-cleartext-urls", title="Hardcoded cleartext (http://) URLs", severity="LOW",
            cwe="CWE-319", owasp="A02:2021", iso="8.24", file="classes.dex",
            affected_path=f"{len(urls)} URL(s)",
            description="Unencrypted http:// endpoints are embedded in the app: " + "; ".join(urls[:10]) + (" …" if len(urls) > 10 else ""),
            recommendation="Use HTTPS for every endpoint and reject cleartext via a network security config.",
            confidence="LOW",
        ))

    findings += scan_strings_for_secrets(sources)

    return {
        "meta": {
            "kind": "apk",
            "package": a.get_package(),
            "version_name": a.get_androidversion_name(),
            "min_sdk": min_sdk,
            "target_sdk": target_sdk,
            "permissions": len(a.get_permissions() or []),
            "dex_files": len(list(a.get_dex_names())) if hasattr(a, "get_dex_names") else 0,
            "sha256": sha256_file(path),
        },
        "findings": findings,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: python -m scanners.apk_scanner <input.apk> <output.json>", file=sys.stderr)
        return 2
    try:
        result = analyze_apk(argv[1])
        payload = {"ok": True, **result}
    except Exception as e:  # noqa: BLE001 - report any parse failure to the parent
        payload = {"ok": False, "error": str(e) if isinstance(e, ValueError) else f"{type(e).__name__}: {e}"}
    with open(argv[2], "w", encoding="utf-8") as f:
        json.dump(payload, f)
    return 0 if payload["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
