"""Build CycloneDX 1.7 SBOM/VEX documents from Trivy inventory and findings."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

_PURL_TYPE = {
    "npm": "npm", "yarn": "npm", "pnpm": "npm", "bundler": "gem",
    "gem": "gem", "pip": "pypi", "poetry": "pypi", "uv": "pypi",
    "python": "pypi", "golang": "golang", "go": "golang", "cargo": "cargo",
    "rust": "cargo", "maven": "maven", "gradle": "maven", "nuget": "nuget",
    "composer": "composer", "conan": "conan", "hex": "hex", "pub": "pub",
}
_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "unknown"}
_VEX_STATE = {
    "affected": "exploitable",
    "not_affected": "not_affected",
    "under_investigation": "in_triage",
    "fixed": "resolved",
}
_MAX_PROVENANCE_FILE_BYTES = 32 * 1024 * 1024


def _first(mapping: dict, *paths):
    for path in paths:
        value = mapping
        for key in path.split("."):
            value = value.get(key) if isinstance(value, dict) else None
        if value:
            return value
    return None


def _package_ref(package: dict, ecosystem: str, target: str) -> tuple[str, str | None]:
    name = str(package.get("Name") or package.get("PkgName") or "unknown")
    version = str(package.get("Version") or package.get("InstalledVersion") or "unknown")
    purl = _first(package, "PURL", "Purl", "Identifier.PURL", "PkgIdentifier.PURL")
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        purl = None
    if not purl:
        purl_type = _PURL_TYPE.get(ecosystem.lower())
        if purl_type and version != "unknown":
            purl = f"pkg:{purl_type}/{quote(name, safe='@/.:_-')}@{quote(version, safe='._+-')}"
    identity = f"{ecosystem}\0{name}\0{version}\0{target}"
    bom_ref = purl or f"urn:secureflow:component:{hashlib.sha256(identity.encode()).hexdigest()}"
    return bom_ref, purl


def _licenses(package: dict) -> list[dict]:
    raw = package.get("Licenses") or package.get("License")
    values = raw if isinstance(raw, list) else ([raw] if raw else [])
    result = []
    for item in values:
        value = item.get("Name") or item.get("name") if isinstance(item, dict) else str(item)
        if value:
            result.append({"license": {"name": str(value)}})
    return result


def _component(package: dict, ecosystem: str, target: str, bom_ref: str, purl: str | None) -> dict:
    component = {
        "type": "library",
        "bom-ref": bom_ref,
        "name": str(package.get("Name") or package.get("PkgName") or "unknown"),
        "version": str(package.get("Version") or package.get("InstalledVersion") or "unknown"),
        "scope": "required" if str(package.get("Relationship", "")).lower() == "direct" else "optional",
        "properties": [{"name": "secureflow:ecosystem", "value": ecosystem}],
    }
    if purl:
        component["purl"] = purl
    if target:
        component["properties"].append({"name": "secureflow:source-target", "value": target})
    licenses = _licenses(package)
    if licenses:
        component["licenses"] = licenses
    hashes = package.get("Digests") or package.get("Hashes") or []
    normalized = []
    for item in hashes:
        algorithm, _, content = str(item).partition(":")
        if algorithm.lower() in {"sha256", "sha384", "sha512", "md5", "sha1"} and content:
            normalized.append({"alg": algorithm.upper(), "content": content})
    if normalized:
        component["hashes"] = normalized
    return component


def _source_target_label(raw_target: str, root: Path | None) -> str:
    target_path = Path(raw_target)
    resolved = (target_path if target_path.is_absolute() else (root / target_path if root else target_path)).resolve()
    if root:
        try:
            return resolved.relative_to(root).as_posix()
        except ValueError:
            # Do not expose scanner paths outside this checkout.
            return Path(raw_target.replace("\\", "/")).name
    return raw_target.replace("\\", "/")


def _source_evidence(report: dict, source_root: str | Path | None) -> list[dict]:
    """Return safe Trivy target labels and hashes for source files we can verify."""
    root = Path(source_root).resolve() if source_root else None
    evidence: dict[str, dict] = {}
    for result in report.get("Results") or []:
        raw_target = str(result.get("Target") or "").strip()
        if not raw_target:
            continue
        target_path = Path(raw_target)
        resolved = (target_path if target_path.is_absolute() else (root / target_path if root else target_path)).resolve()
        relative = _source_target_label(raw_target, root)
        if not relative or relative in {".", ".."}:
            continue
        item = evidence.setdefault(relative, {"path": relative, "sha256": None})
        if not root or item["sha256"]:
            continue
        try:
            resolved.relative_to(root)
            if resolved.is_file() and resolved.stat().st_size <= _MAX_PROVENANCE_FILE_BYTES:
                digest = hashlib.sha256()
                with resolved.open("rb") as source_file:
                    for chunk in iter(lambda: source_file.read(1024 * 1024), b""):
                        digest.update(chunk)
                item["sha256"] = digest.hexdigest()
        except (OSError, ValueError):
            # Missing, unreadable, oversized, or out-of-root files remain explicitly unhashed.
            pass
    return [evidence[target] for target in sorted(evidence)]


def trivy_report_digest(report: dict) -> str:
    """Identify the same scanner input across both CycloneDX projections."""
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def trivy_content_digest(report: dict) -> str:
    """Identify repeatable scanner content while retaining the full input hash separately."""
    return trivy_report_digest(
        {key: value for key, value in report.items() if key not in {"CreatedAt", "ReportID"}}
    )


def build_cyclonedx_sbom(
    report: dict,
    project_name: str,
    project_id: int,
    scan_type: str,
    *,
    scan_id: int | None = None,
    source_root: str | Path | None = None,
) -> dict:
    """Create an honest, partial inventory and attach scanner-reported CVEs."""
    results = report.get("Results") or []
    source_evidence = _source_evidence(report, source_root)
    components: dict[str, dict] = {}
    package_refs: dict[tuple[str, str, str, str], str] = {}
    dependencies: dict[str, set[str]] = {}

    for result in results:
        target = _source_target_label(str(result.get("Target") or ""), Path(source_root).resolve() if source_root else None)
        ecosystem = str(result.get("Type") or "generic")
        local_packages = result.get("Packages") or []
        name_lookup: dict[str, list[str]] = {}
        package_data: list[tuple[dict, str]] = []
        for package in local_packages:
            ref, purl = _package_ref(package, ecosystem, target)
            component = _component(package, ecosystem, target, ref, purl)
            existing = components.get(ref)
            if existing:
                existing_props = {(p["name"], p["value"]) for p in existing.get("properties", [])}
                existing["properties"] = existing.get("properties", []) + [
                    prop for prop in component.get("properties", [])
                    if (prop["name"], prop["value"]) not in existing_props
                ]
            else:
                components[ref] = component
            package_name = component["name"]
            version = component["version"]
            package_refs[(ecosystem, package_name, version, target)] = ref
            package_refs[(ecosystem, package_name, version, "")] = ref
            name_lookup.setdefault(package_name, []).append(ref)
            package_data.append((package, ref))

        for package, ref in package_data:
            depends_on = package.get("DependsOn") or package.get("Dependencies") or []
            children = dependencies.setdefault(ref, set())
            for child in depends_on:
                child_name = child.get("Name") if isinstance(child, dict) else str(child).split("@", 1)[0]
                matches = name_lookup.get(child_name, [])
                children.update(matches)

    vulnerabilities: dict[str, dict] = {}
    for result in results:
        target = _source_target_label(str(result.get("Target") or ""), Path(source_root).resolve() if source_root else None)
        ecosystem = str(result.get("Type") or "generic")
        for vuln in result.get("Vulnerabilities") or []:
            vuln_id = str(vuln.get("VulnerabilityID") or vuln.get("CVE") or "").strip()
            package_name = str(vuln.get("PkgName") or "unknown")
            version = str(vuln.get("InstalledVersion") or "unknown")
            if not vuln_id:
                continue
            ref = package_refs.get((ecosystem, package_name, version, target))
            if not ref:
                synthetic = {"Name": package_name, "Version": version}
                ref, purl = _package_ref(synthetic, ecosystem, target)
                components.setdefault(ref, _component(synthetic, ecosystem, target, ref, purl))
            entry = vulnerabilities.setdefault(vuln_id, {
                "id": vuln_id,
                "source": {"name": "Trivy vulnerability database"},
                "affects": [],
            })
            if not any(affect["ref"] == ref for affect in entry["affects"]):
                entry["affects"].append({"ref": ref, "versions": [{"version": version, "status": "affected"}]})
            severity = _SEVERITY.get(str(vuln.get("Severity") or "UNKNOWN").upper(), "unknown")
            rating = {"severity": severity, "method": "other", "source": {"name": "Trivy"}}
            cvss = _first(vuln, "CVSS.nvd.V3Score", "CVSS.redhat.V3Score", "CVSS.nvd.V2Score")
            if cvss is not None:
                try:
                    rating["score"] = float(cvss)
                    rating["method"] = "CVSSv3" if "V3" in str(vuln.get("CVSS", "")) else "CVSSv2"
                except (TypeError, ValueError):
                    pass
            if not any(r.get("severity") == severity and r.get("score") == rating.get("score") for r in entry.get("ratings", [])):
                entry.setdefault("ratings", []).append(rating)
            if vuln.get("Title") and "description" not in entry:
                entry["description"] = str(vuln["Title"])
            refs = vuln.get("References") or []
            if refs:
                entry["advisories"] = [{"url": str(url)} for url in refs if str(url).startswith(("https://", "http://"))]

    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    root_ref = f"urn:secureflow:project:{project_id}"
    deps = [{"ref": ref, "dependsOn": sorted(children)} for ref, children in sorted(dependencies.items())]
    metadata_properties = [
        {"name": "secureflow:scan-type", "value": scan_type},
        {"name": "secureflow:input:sha256", "value": trivy_report_digest(report)},
        {"name": "secureflow:content:sha256", "value": trivy_content_digest(report)},
        {"name": "secureflow:inventory-scope", "value": "Trivy-detected packages; completeness is declared incomplete"},
    ]
    if scan_id is not None:
        metadata_properties.append({"name": "secureflow:scan-id", "value": str(scan_id)})
    for index, source in enumerate(source_evidence):
        metadata_properties.append({"name": f"secureflow:source:{index}:path", "value": source["path"]})
        if source["sha256"]:
            metadata_properties.append({"name": f"secureflow:source:{index}:sha256", "value": source["sha256"]})
    return {
        "$schema": "https://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {"components": [{"type": "application", "name": "SecureFlow"}, {"type": "application", "name": "Trivy"}]},
            "component": {"type": "application", "bom-ref": root_ref, "name": project_name or f"project-{project_id}"},
            "properties": metadata_properties,
        },
        "components": sorted(components.values(), key=lambda c: (c["name"], c.get("version", ""), c["bom-ref"])),
        "dependencies": deps,
        "compositions": [{"aggregate": "incomplete"}],
        "vulnerabilities": sorted(vulnerabilities.values(), key=lambda v: v["id"]),
    }


def build_vex_document(sbom: dict, statements: list[dict]) -> dict:
    """Apply active reviews only to unambiguous affected components in this snapshot."""
    import copy
    from collections import defaultdict

    document = copy.deepcopy(sbom)
    identities = {
        component["bom-ref"]: (component.get("name"), component.get("version"))
        for component in document.get("components", [])
        if component.get("bom-ref")
    }
    by_cve = defaultdict(list)
    for statement in statements:
        by_cve[statement.get("cve")].append(statement)

    version_status = {
        "not_affected": "unaffected", "fixed": "unaffected",
        "under_investigation": "unknown", "affected": "affected",
    }
    for vuln in document.get("vulnerabilities", []):
        targets = defaultdict(list)
        for affect in vuln.get("affects", []):
            ref = affect.get("ref")
            if ref not in identities:
                continue
            name, installed = identities[ref]
            for version in affect.get("versions", []):
                if installed and installed == version.get("version"):
                    targets[(name, installed)].append(version)

        reviews = defaultdict(list)
        for record in by_cve.get(vuln["id"], []):
            key = (record.get("finding_title"), record.get("installed_version"))
            if len(targets[key]) == 1 and record.get("status") in version_status:
                reviews[key].append(record)
        if not reviews:
            continue

        for key, records in reviews.items():
            states = {record["status"] for record in records}
            targets[key][0]["status"] = version_status[next(iter(states))] if len(states) == 1 else "unknown"

        records = [record for group in reviews.values() for record in group]
        states = {record["status"] for record in records}
        # A vulnerability-wide conclusion is only valid when every affected
        # version has the same review. Unresolved targets retain scanner status.
        affects = vuln.get("affects", [])
        complete = (
            all(affect.get("versions") for affect in affects)
            and len(reviews) == sum(len(affect["versions"]) for affect in affects)
        )
        latest = max(records, key=lambda record: str(record.get("created_at") or ""))
        status = latest["status"] if complete and len(states) == 1 else "under_investigation"
        analysis = {"state": _VEX_STATE[status], "detail": str(latest.get("statement") or "")}
        if not complete or len(states) > 1:
            analysis["detail"] = "Review coverage is incomplete or component decisions differ. Check each affected version."
        elif status == "not_affected" and latest.get("justification"):
            justifications = {record.get("justification") for record in records}
            if len(justifications) == 1:
                analysis["justification"] = latest["justification"]
        elif status == "fixed":
            analysis["response"] = ["update"]
        if issued := latest.get("created_at"):
            analysis["firstIssued"] = str(issued).replace("+00:00", "Z")
            analysis["lastUpdated"] = analysis["firstIssued"]
        vuln["analysis"] = analysis
    document.setdefault("metadata", {}).setdefault("properties", []).append(
        {"name": "secureflow:document-purpose", "value": "CycloneDX VEX assertions over the latest SBOM inventory"}
    )
    return document
