import json
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from p2.phase01.capture import pinned_container_scan, resolve_registry_digest
from p2.phase01.evidence import (
    VexReview,
    csaf_vex,
    digest_pinned_reference,
    from_trivy_report,
    import_cyclonedx,
    openvex,
)


def sample_bom():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "components": [
            {
                "type": "library",
                "name": "fixture",
                "bom-ref": "fixture",
                "purl": "pkg:npm/fixture@1.0.0",
            }
        ],
    }


def test_registry_adapter_resolves_only_the_selected_repository(monkeypatch):
    monkeypatch.setenv("P2_CONTEXT_ENABLED", "true")
    prefix = "registry.example.invalid/demo"
    selected = {"repository": "demo", "reference_prefix": prefix}
    digest = "sha256:" + "a" * 64
    fetch_tags = Mock(return_value=[{"tag": "fixture", "digest": digest}])
    resolved = resolve_registry_digest(prefix, "fixture", selected, fetch_tags)
    fetch_tags.assert_called_once_with("demo")
    scanner = Mock(return_value={"Results": []})
    assert pinned_container_scan(f"{prefix}:fixture", scanner, resolved=resolved)[1]
    scanner.assert_called_once_with(
        f"{prefix}@{digest}", env=None, include_packages=True
    )
    fetch_tags.reset_mock()
    assert (
        resolve_registry_digest(
            "unselected.example.invalid/demo", "fixture", selected, fetch_tags
        )
        is None
    )
    fetch_tags.assert_not_called()


def test_sbom_preserves_document_and_direct_transitive_relationships():
    generated = from_trivy_report(
        {
            "Results": [
                {
                    "Packages": [
                        {
                            "ID": "parent",
                            "Identifier": {"PURL": "pkg:npm/parent@1.0.0"},
                            "Relationship": "direct",
                            "DependsOn": ["child"],
                        },
                        {
                            "ID": "child",
                            "Identifier": {"PURL": "pkg:npm/child@1.0.0"},
                            "Relationship": "indirect",
                        },
                    ]
                }
            ]
        },
        "0.73.0",
    )
    assert generated.origin == "trivy"
    assert generated.digest != generated.input_digest
    assert generated.bom["dependencies"] == [
        {"ref": "pkg:npm/parent@1.0.0", "dependsOn": ["pkg:npm/child@1.0.0"]}
    ]
    assert import_cyclonedx(json.dumps(generated.bom).encode()).bom == generated.bom
    with pytest.raises(ValueError, match="package inventory"):
        from_trivy_report({"Results": [{"Vulnerabilities": []}]}, "0.73.0")


def test_missing_cyclonedx_fields_reject_import():
    with pytest.raises(ValueError, match="CycloneDX schema"):
        import_cyclonedx(
            b'{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{}]}'
        )


@pytest.mark.parametrize(
    "status", ["affected", "not_affected", "fixed", "under_investigation"]
)
def test_vex_formats_preserve_reviewer_statement(status):
    review = VexReview(
        product="pkg:npm/fixture@1.0.0",
        vulnerability="CVE-2099-0001",
        status=status,
        rationale="Fixture rationale",
    )
    timestamp = datetime(2026, 12, 3, tzinfo=UTC)
    document = openvex(
        "urn:uuid:4e8b5b6a-9c77-4a10-82ed-07e000000001",
        "Fixture publisher",
        timestamp,
        1,
        review,
    )
    assert document["statements"][0]["status"] == status
    csaf = csaf_vex(
        "p2-local-1", "Fixture publisher", "https://example.invalid", timestamp, review
    )
    product = csaf["product_tree"]["full_product_names"][0]
    assert product["product_identification_helper"]["purl"] == review.product
    assert list(csaf["vulnerabilities"][0]["product_status"].values()) == [
        [product["product_id"]]
    ]


def test_digest_resolution_requires_a_unique_match():
    image = "registry.example.invalid:5000/demo"
    pinned = f"{image}@sha256:{'a' * 64}"
    assert digest_pinned_reference(f"{image}:v1", [pinned]) == pinned
    assert digest_pinned_reference(pinned, []) == pinned
    with pytest.raises(ValueError, match="missing or ambiguous"):
        digest_pinned_reference(f"{image}:v1", [pinned, f"{image}@sha256:{'b' * 64}"])


def test_local_supabase_sbom_vex_history_and_rls(local_supabase_accounts, monkeypatch):
    from main import app
    from services import db_service

    (owner, owner_headers), (other, other_headers) = local_supabase_accounts
    monkeypatch.setenv("P2_VEX_PUBLISHER_NAME", "Fixture publisher")
    monkeypatch.setenv("P2_VEX_PUBLISHER_NAMESPACE", "https://example.invalid")
    with TestClient(app) as client:
        project = db_service.get_or_create_project(
            owner, "Local evidence fixture", "upload"
        )
        scan = db_service.create_scan(owner, project, "sca")
        url = f"/api/p2/v1/projects/{project}/scans/{scan}/sboms"
        try:
            first = client.post(url, json=sample_bom(), headers=owner_headers)
            assert first.status_code == 201
            digest = first.json()["digest"]
            assert (
                client.post(url, json=sample_bom(), headers=owner_headers).status_code
                == 201
            )
            assert len(client.get(url, headers=owner_headers).json()["documents"]) == 1
            assert (
                client.get(f"{url}/{digest}", headers=owner_headers).json()
                == sample_bom()
            )
            assert (
                client.get(f"{url}/{digest}", headers=other_headers).status_code == 404
            )
            vex_url = f"{url}/{digest}/vex"
            review = {
                "product": "pkg:npm/fixture@1.0.0",
                "vulnerability": "CVE-2099-0001",
                "rationale": "Fixture note",
            }
            for status in ["under_investigation", "fixed"]:
                assert (
                    client.post(
                        vex_url,
                        headers=owner_headers,
                        json={**review, "status": status},
                    ).status_code
                    == 201
                )
            history = client.get(vex_url, headers=owner_headers).json()["reviews"]
            assert [entry["status"] for entry in history] == [
                "fixed",
                "under_investigation",
            ]
            for export_format, expected in [("openvex", 200), ("csaf", 409)]:
                export_url = f"{vex_url}/{history[0]['id']}/{export_format}"
                assert (
                    client.get(export_url, headers=owner_headers).status_code
                    == expected
                )
                assert client.get(export_url, headers=other_headers).status_code == 404
            with db_service.get_db() as connection, connection.cursor() as cursor:
                cursor.execute("SET LOCAL ROLE authenticated")
                for subject, expected in [(owner, 2), (other, 0)]:
                    cursor.execute(
                        "SELECT set_config('request.jwt.claim.sub', %s, true)",
                        (subject,),
                    )
                    cursor.execute(
                        "SELECT count(*) AS total FROM sf_p2.vex_reviews WHERE digest = %s",
                        (digest,),
                    )
                    assert cursor.fetchone()["total"] == expected
        finally:
            with db_service.get_db() as connection, connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM sf_p2.sbom_documents WHERE user_id = %s AND project_id = %s",
                    (owner, project),
                )
