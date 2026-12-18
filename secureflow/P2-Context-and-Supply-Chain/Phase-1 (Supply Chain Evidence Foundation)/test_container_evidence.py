from unittest.mock import Mock

import httpx
import pytest
from fastapi import HTTPException

from p2.phase01 import capture
from p2.phase01.container_evidence import (
    prepare_container_scan,
    scan_prepared_container,
)
from p2.phase01.evidence import from_trivy_report, trivy_report_digest

HASH = "sha256:" + "a" * 64
OTHER_HASH = "sha256:" + "b" * 64


@pytest.mark.parametrize(
    ("reference", "requested"),
    [
        ("alpine", "docker.io/library/alpine:latest"),
        ("team/alpine:stable", "docker.io/team/alpine:stable"),
        ("index.docker.io/alpine:3.20", "docker.io/library/alpine:3.20"),
        ("fixture.invalid:5000/team/image:RC1", "fixture.invalid:5000/team/image:RC1"),
        ("[::1]:5000/team/image:tag", "[::1]:5000/team/image:tag"),
    ],
)
def test_valid_tags_use_the_approved_resolver(reference, requested):
    pinned = f"{requested.rsplit(':', 1)[0]}@{HASH}"
    resolve = Mock(return_value=pinned)
    plan = prepare_container_scan(reference, resolve)
    resolve.assert_called_once_with(requested)
    assert plan.requested_reference == reference
    assert plan.pinned_reference == pinned


def test_valid_explicit_digest_bypasses_the_resolver():
    reference = f"alpine:3.20@{HASH}"
    resolve = Mock()
    plan = prepare_container_scan(reference, resolve)
    resolve.assert_not_called()
    assert plan.requested_reference == reference
    assert plan.pinned_reference == f"docker.io/library/alpine@{HASH}"


@pytest.mark.parametrize(
    "reference",
    [
        "",
        f"@{HASH}",
        "image@sha256:bad",
        f"image@sha256:{'f' * 63}",
        f"image@sha256:{'x' * 64}",
        f"image@sha512:{'f' * 128}",
        "image@",
        "https://fixture.invalid/repo:tag",
        "team//image:tag",
        "fixture.invalid:70000/team/image:tag",
        "fixture.invalid:/image",
        "image:tag with space",
        "image:bad:tag",
        "Image:tag",
    ],
)
def test_bad_reference_returns_422_before_resolution(reference):
    resolve = Mock()
    with pytest.raises(HTTPException) as exc:
        prepare_container_scan(reference, resolve)
    assert (exc.value.status_code, exc.value.detail) == (
        422,
        "Invalid container image reference",
    )
    resolve.assert_not_called()


@pytest.mark.parametrize(
    "response",
    [
        None,
        "fixture.invalid/team/image:tag",
        f"other.invalid/team/image@{HASH}",
        f"fixture.invalid/team/other@{HASH}",
        "fixture.invalid/team/image@sha256:bad",
    ],
)
def test_missing_or_mismatched_registry_pin_fails_closed(response):
    with pytest.raises(HTTPException) as exc:
        prepare_container_scan(
            "fixture.invalid/team/image:tag", Mock(return_value=response)
        )
    assert exc.value.status_code == 503


def test_missing_approved_adapter_never_resolves_from_user_input():
    with pytest.raises(HTTPException) as exc:
        prepare_container_scan("fixture.invalid/team/image:tag")
    assert exc.value.status_code == 503


def test_provider_authentication_error_is_sanitized():
    request = httpx.Request("GET", "https://fixture.invalid")
    response = httpx.Response(401, request=request)
    resolve = Mock(
        side_effect=httpx.HTTPStatusError(
            "private upstream text", request=request, response=response
        )
    )
    with pytest.raises(HTTPException) as exc:
        prepare_container_scan("fixture.invalid/team/image:tag", resolve)
    assert exc.value.status_code == 503
    assert "private upstream text" not in exc.value.detail


def test_scanner_pins_exact_artifact_and_preserves_scan_environment():
    plan = prepare_container_scan(f"alpine@{HASH}")
    report = {
        "ArtifactType": "container_image",
        "ArtifactName": f"alpine@{HASH}",
        "Metadata": {
            "ImageID": OTHER_HASH,
            "ImageConfig": {"os": "linux", "architecture": "amd64"},
        },
    }
    scan = Mock(return_value=report)
    env = {
        "TRIVY_USERNAME": "synthetic-user",
        "TRIVY_PASSWORD": "synthetic-placeholder",
    }
    assert scan_prepared_container(plan, scan, env=env) is report
    scan.assert_called_once_with(plan.pinned_reference, env=env, include_packages=True)
    document = from_trivy_report(
        report,
        "0.73.0",
        inventory_requested=True,
        requested_image=plan.requested_reference,
    )
    properties = {p["name"]: p["value"] for p in document.bom["metadata"]["properties"]}
    assert properties["secureflow:image:requested-reference"] == f"alpine@{HASH}"
    assert properties["secureflow:image:reference"] == f"alpine@{HASH}"
    assert properties["secureflow:image:reported-id"] == OTHER_HASH
    assert properties["secureflow:image:platform"] == "linux/amd64"
    assert document.input_digest == trivy_report_digest(report)
    assert "synthetic-placeholder" not in str(document.bom)


@pytest.mark.parametrize(
    "observed",
    [
        "alpine:latest",
        f"alpine@{OTHER_HASH}",
        f"registry.invalid/alpine@{HASH}",
        "",
        None,
    ],
)
def test_scanner_cannot_claim_mismatched_or_unreported_pin(observed):
    plan = prepare_container_scan(f"alpine@{HASH}")
    scan = Mock(
        return_value={"ArtifactType": "container_image", "ArtifactName": observed}
    )
    with pytest.raises(HTTPException) as exc:
        scan_prepared_container(plan, scan)
    assert exc.value.status_code == 502


def test_scanner_error_is_sanitized():
    plan = prepare_container_scan(f"alpine@{HASH}")
    scan = Mock(side_effect=RuntimeError("private scanner text"))
    with pytest.raises(HTTPException) as exc:
        scan_prepared_container(plan, scan)
    assert exc.value.status_code == 502
    assert "private scanner text" not in exc.value.detail


def test_verified_provenance_uses_existing_scoped_capture(monkeypatch):
    monkeypatch.setenv("P2_CONTEXT_ENABLED", "true")
    findings, save = Mock(return_value=[]), Mock()
    monkeypatch.setattr(capture, "scanned_finding_identifiers", findings)
    monkeypatch.setattr(capture, "save_document", save)
    requested = "fixture.invalid/team/image:current"
    plan = prepare_container_scan(
        requested, lambda _: f"fixture.invalid/team/image@{HASH}"
    )
    report = {
        "ArtifactType": "container_image",
        "ArtifactName": plan.pinned_reference,
        "Trivy": {"Version": "0.73.0"},
        "Results": [{"Packages": []}],
    }
    verified = scan_prepared_container(plan, Mock(return_value=report))
    capture.capture_trivy_document(
        "synthetic-owner", 17, 39, verified, requested_image=requested
    )
    findings.assert_called_once_with("synthetic-owner", 17, 39, "container")
    (owner, project, scan, document) = save.call_args.args
    assert (owner, project, scan) == ("synthetic-owner", 17, 39)
    assert save.call_args.kwargs == {"capture_state": "complete"}
    props = {p["name"]: p["value"] for p in document.bom["metadata"]["properties"]}
    assert props["secureflow:image:requested-reference"] == requested
    assert document.input_digest == trivy_report_digest(report)
