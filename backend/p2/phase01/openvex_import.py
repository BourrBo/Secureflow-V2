"""Import bounded OpenVEX statements as explicit workspace reviewer decisions."""

import hashlib
from dataclasses import dataclass

from pydantic import AwareDatetime, BaseModel, Field, ValidationError

from p2.phase01.evidence import VexReview, VexStatus, canonical_purl, sbom_components

OPENVEX_CONTEXT = "https://openvex.dev/ns/v0.2.0"
OPENVEX_LIMIT = 256 * 1024
MAX_REVIEWS = 100


class Product(BaseModel):
    id: str = Field(alias="@id", max_length=512)


class Vulnerability(BaseModel):
    name: str = Field(max_length=128)


class Statement(BaseModel):
    vulnerability: Vulnerability
    products: list[Product] = Field(min_length=1, max_length=MAX_REVIEWS)
    status: VexStatus
    status_notes: str = Field(default="", max_length=2000)
    impact_statement: str = Field(default="", max_length=2000)
    action_statement: str = Field(default="", max_length=2000)
    justification: str = Field(default="", max_length=2000)


class OpenVex(BaseModel):
    context: str = Field(alias="@context")
    id: str = Field(alias="@id", min_length=1, max_length=512)
    author: str = Field(min_length=1, max_length=512)
    timestamp: AwareDatetime
    version: int = Field(strict=True, ge=1)
    statements: list[Statement] = Field(min_length=1, max_length=MAX_REVIEWS)


@dataclass(frozen=True)
class VexImport:
    digest: str
    source: bytes
    reviews: tuple[VexReview, ...]


def bom_products(bom: dict) -> set[str]:
    products = set()
    for component in sbom_components(bom):
        try:
            products.add(canonical_purl(component.get("purl") or ""))
        except ValueError:
            continue
    return products


def parse_openvex(raw: bytes, products: set[str]) -> VexImport:
    if len(raw) > OPENVEX_LIMIT:
        raise ValueError("OpenVEX exceeds the size limit")
    try:
        artifact = OpenVex.model_validate_json(raw)
    except ValidationError as exc:
        raise ValueError("Unsupported or malformed OpenVEX document") from exc
    if artifact.context != OPENVEX_CONTEXT:
        raise ValueError("Only OpenVEX 0.2.0 is supported")
    reviews = {}
    for statement in artifact.statements:
        if len(reviews) + len(statement.products) > MAX_REVIEWS:
            raise ValueError("OpenVEX exceeds the review limit")
        rationale = next(
            (
                item.strip()
                for item in (
                    statement.status_notes,
                    statement.impact_statement,
                    statement.action_statement,
                    statement.justification,
                )
                if item.strip()
            ),
            "",
        )
        for product in statement.products:
            try:
                review = VexReview(
                    product=product.id,
                    vulnerability=statement.vulnerability.name,
                    status=statement.status,
                    rationale=rationale,
                )
            except ValidationError as exc:
                raise ValueError(
                    "OpenVEX contains an unsupported reviewer statement"
                ) from exc
            if review.product not in products:
                raise ValueError("VEX product is missing from the SBOM")
            key = (review.product, review.vulnerability)
            if key in reviews:
                raise ValueError("OpenVEX repeats a product and vulnerability")
            reviews[key] = review
    return VexImport(hashlib.sha256(raw).hexdigest(), raw, tuple(reviews.values()))
