"""Supply-chain evidence recorded separately from the shared Finding model."""

import hashlib
import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlsplit
from uuid import NAMESPACE_URL, uuid5

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packageurl import PackageURL
from pydantic import BaseModel, ConfigDict, Field, model_validator

from p2.phase01.source_metadata import repository_revision
from services.sbom_service import trivy_content_digest, trivy_report_digest

DOCUMENT_LIMIT = 2 * 1024 * 1024
FINDING_REFERENCE = "secureflow:finding:id"
SUPPORTED_BOM_VERSIONS = {"1.5": SchemaVersion.V1_5, "1.6": SchemaVersion.V1_6}
VexStatus = Literal["affected", "not_affected", "fixed", "under_investigation"]


class EvidenceDocument(BaseModel):
    model_config = ConfigDict(frozen=True)

    digest: str
    input_digest: str
    origin: Literal["customer", "trivy"]
    engine_version: str | None
    observed_at: datetime
    bom: dict


class VexReview(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    product: str = Field(max_length=512)
    vulnerability: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
    status: VexStatus
    rationale: str = Field(max_length=2000)

    @model_validator(mode="after")
    def validate_review(self) -> "VexReview":
        self.product = canonical_purl(self.product)
        if not self.rationale:
            raise ValueError("A reviewer rationale is required")
        return self


def sbom_components(bom: dict) -> Iterator[dict]:
    pending = list(bom.get("components") or [])
    root = (bom.get("metadata") or {}).get("component")
    if root:
        pending.append(root)
    while pending:
        component = pending.pop()
        pending.extend(component.get("components") or [])
        yield component


def canonical_purl(value: str) -> str:
    if not value.startswith("pkg:"):
        raise ValueError("A package URL is required")
    package = PackageURL.from_string(value)
    if not package.version:
        raise ValueError("A versioned package URL is required")
    return package.to_string()


def import_cyclonedx(raw: bytes) -> EvidenceDocument:
    return _document(
        raw, input_digest=hashlib.sha256(raw).hexdigest(), origin="customer"
    )


def _document(
    raw: bytes,
    *,
    input_digest: str,
    origin: Literal["customer", "trivy"],
    engine_version: str | None = None,
) -> EvidenceDocument:
    if len(raw) > DOCUMENT_LIMIT:
        raise ValueError("SBOM exceeds the size limit")
    try:
        bom = json.loads(raw)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValueError("SBOM is not valid JSON") from exc
    if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX":
        raise ValueError("The document must be a CycloneDX JSON SBOM")
    version = bom.get("specVersion")
    if not isinstance(version, str) or version not in SUPPORTED_BOM_VERSIONS:
        raise ValueError("Supported CycloneDX versions are 1.5 and 1.6")
    if JsonStrictValidator(SUPPORTED_BOM_VERSIONS[version]).validate_str(
        raw.decode("utf-8")
    ):
        raise ValueError("SBOM does not satisfy the CycloneDX schema")
    return EvidenceDocument(
        digest=hashlib.sha256(raw).hexdigest(),
        input_digest=input_digest,
        origin=origin,
        engine_version=engine_version,
        observed_at=datetime.now(UTC),
        bom=bom,
    )


def from_trivy_report(
    report: dict,
    engine_version: str,
    *,
    inventory_requested: bool = False,
    finding_ids: dict[str, list[int]] | None = None,
    requested_image: str | None = None,
) -> EvidenceDocument:
    """Project from the scanner's full package inventory and explicit dependency IDs."""
    if not engine_version.strip():
        raise ValueError("Scanner version is required")
    input_digest = trivy_report_digest(report)
    components: dict[str, dict] = {}
    relationships: dict[str, set[str]] = {}
    has_inventory = False
    incomplete = False
    target_coverage = []
    for result in report.get("Results") or []:
        package_ids: dict[str, str] = {}
        ambiguous_ids: set[str] = set()
        packages = result.get("Packages")
        if not isinstance(packages, list):
            target_coverage.append("unavailable")
            incomplete = True
            continue
        target_coverage.append("present" if packages else "empty")
        has_inventory = True
        for package in packages:
            identifier = package.get("Identifier") or {}
            try:
                purl = canonical_purl(identifier.get("PURL") or "")
            except ValueError:
                incomplete = True
                continue
            package_id = package.get("ID")
            if package_id:
                if package_ids.setdefault(package_id, purl) != purl:
                    ambiguous_ids.add(package_id)
            component = components.setdefault(
                purl,
                {
                    "type": "library",
                    "bom-ref": purl,
                    "purl": purl,
                    "name": package.get("Name") or PackageURL.from_string(purl).name,
                    "version": PackageURL.from_string(purl).version,
                    "properties": [],
                },
            )
            relationship = package.get("Relationship")
            if relationship in {"root", "workspace", "direct", "indirect"}:
                prop = {"name": "secureflow:trivy:relationship", "value": relationship}
                if prop not in component["properties"]:
                    component["properties"].append(prop)
        for package_id in ambiguous_ids:
            package_ids.pop(package_id)
        incomplete |= bool(ambiguous_ids)
        for package in packages:
            source = package_ids.get(package.get("ID"))
            if source and isinstance(package.get("DependsOn"), list):
                incomplete |= any(
                    dependency_id not in package_ids
                    for dependency_id in package["DependsOn"]
                )
                relationships.setdefault(source, set()).update(
                    package_ids[dependency_id]
                    for dependency_id in package["DependsOn"]
                    if dependency_id in package_ids
                    and package_ids[dependency_id] != source
                )
    if not has_inventory and not inventory_requested:
        raise ValueError("Trivy report did not include a package inventory")
    for purl, ids in (finding_ids or {}).items():
        if purl in components:
            components[purl]["properties"].extend(
                {"name": FINDING_REFERENCE, "value": str(finding_id)}
                for finding_id in ids
            )
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "serialNumber": f"urn:uuid:{uuid5(NAMESPACE_URL, input_digest)}",
        "metadata": {
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "Trivy",
                        "version": engine_version,
                    }
                ]
            }
        },
        "components": [components[key] for key in sorted(components)],
        "dependencies": [
            {"ref": key, "dependsOn": sorted(relationships[key])}
            for key in sorted(relationships)
        ],
    }
    if incomplete or not has_inventory:
        bom["compositions"] = [{"aggregate": "incomplete"}]
    state = (
        "unavailable"
        if not has_inventory
        else ("partial" if incomplete else "complete")
    )
    properties = [
        {"name": "secureflow:inventory:state", "value": state},
        {"name": "secureflow:content:sha256", "value": trivy_content_digest(report)},
    ]
    properties.extend(
        {"name": f"secureflow:inventory:result:{i}", "value": coverage}
        for i, coverage in enumerate(target_coverage)
    )
    artifact = report.get("ArtifactName", "")
    if report.get("ArtifactType") == "container_image" and _DIGEST.fullmatch(
        artifact.rpartition("@")[2]
    ):
        properties.append({"name": "secureflow:image:reference", "value": artifact})
        if requested_image is not None:
            properties.append(
                {
                    "name": "secureflow:image:requested-reference",
                    "value": requested_image,
                }
            )
            image_metadata = report.get("Metadata")
            if isinstance(image_metadata, dict):
                config = image_metadata.get("ImageConfig")
                image_id = image_metadata.get("ImageID")
                if isinstance(image_id, str) and _DIGEST.fullmatch(image_id):
                    properties.append(
                        {"name": "secureflow:image:reported-id", "value": image_id}
                    )
                if isinstance(config, dict):
                    os_name, arch = config.get("os"), config.get("architecture")
                    if all(
                        isinstance(part, str)
                        and re.fullmatch(r"[a-z0-9_.-]{1,64}", part)
                        for part in (os_name, arch)
                    ):
                        properties.append(
                            {
                                "name": "secureflow:image:platform",
                                "value": f"{os_name}/{arch}",
                            }
                        )

    metadata = report.get("Metadata") or {}
    try:
        repository, commit = repository_revision(
            metadata.get("RepoURL", ""), metadata.get("Commit", "")
        )
    except (TypeError, ValueError):
        repository = commit = None
    if repository and commit:
        properties.extend(
            [
                {"name": "secureflow:repository:url", "value": repository},
                {"name": "secureflow:repository:commit", "value": commit},
            ]
        )
    if properties:
        bom["metadata"]["properties"] = properties
    return _document(
        json.dumps(bom, sort_keys=True, separators=(",", ":")).encode(),
        input_digest=input_digest,
        origin="trivy",
        engine_version=engine_version,
    )


def openvex(
    document_id: str,
    author: str,
    reviewed_at: datetime,
    revision: int,
    review: VexReview,
) -> dict:
    statement = {
        "vulnerability": {"name": review.vulnerability},
        "products": [{"@id": review.product}],
        "status": review.status,
        "status_notes": review.rationale,
    }
    if review.status == "not_affected":
        statement["impact_statement"] = review.rationale
    if review.status == "affected":
        statement["action_statement"] = review.rationale
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": document_id,
        "author": author,
        "timestamp": reviewed_at.isoformat(),
        "version": revision,
        "statements": [statement],
    }


def csaf_vex(
    document_id: str,
    publisher: str,
    publisher_namespace: str,
    reviewed_at: datetime,
    review: VexReview,
) -> dict:
    namespace = urlsplit(publisher_namespace)
    if not publisher.strip() or namespace.scheme != "https" or not namespace.hostname:
        raise ValueError("CSAF requires a publisher name and HTTPS namespace")
    product_id = f"P-{uuid5(NAMESPACE_URL, review.product)}"
    status = {"affected": "known_affected", "not_affected": "known_not_affected"}.get(
        review.status, review.status
    )
    timestamp = reviewed_at.isoformat()
    vulnerability = {
        "ids": [{"system_name": "SecureFlow", "text": review.vulnerability}],
        "notes": [{"category": "description", "text": review.rationale}],
        "product_status": {status: [product_id]},
    }
    if review.status == "not_affected":
        vulnerability["threats"] = [
            {
                "category": "impact",
                "details": review.rationale,
                "product_ids": [product_id],
            }
        ]
    if review.status == "affected":
        vulnerability["remediations"] = [
            {
                "category": "mitigation",
                "details": review.rationale,
                "product_ids": [product_id],
            }
        ]
    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": "SecureFlow VEX review",
            "publisher": {
                "category": "other",
                "name": publisher,
                "namespace": publisher_namespace,
            },
            "tracking": {
                "id": document_id,
                "status": "final",
                "version": "1",
                "initial_release_date": timestamp,
                "current_release_date": timestamp,
                "revision_history": [
                    {"number": "1", "date": timestamp, "summary": "Reviewer assessment"}
                ],
            },
        },
        "product_tree": {
            "full_product_names": [
                {
                    "name": review.product,
                    "product_id": product_id,
                    "product_identification_helper": {"purl": review.product},
                }
            ]
        },
        "vulnerabilities": [vulnerability],
    }


_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


def digest_pinned_reference(reference: str, repo_digests: list[str]) -> str:
    """Accept only an explicit digest or one attributed to the exact requested repository."""
    repository, separator, digest = reference.partition("@")
    if separator:
        if not repository or not _DIGEST.fullmatch(digest):
            raise ValueError("Image must have a valid SHA-256 digest")
        return reference
    repository = (
        reference.rsplit(":", 1)[0]
        if ":" in reference.rsplit("/", 1)[-1]
        else reference
    )
    matches = {
        candidate
        for candidate in repo_digests
        if candidate.startswith(f"{repository}@")
        and _DIGEST.fullmatch(candidate.split("@", 1)[1])
    }
    if len(matches) != 1:
        raise ValueError(
            "Image digest is missing or ambiguous for the requested repository"
        )
    return matches.pop()
