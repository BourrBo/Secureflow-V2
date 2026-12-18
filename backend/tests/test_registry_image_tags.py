import pytest
from fastapi import HTTPException

from integrations import app as integrations_app
from integrations.app import RegistryImageSelection, RegistryScanRequest


def _bypass_permissions(monkeypatch, integration):
    monkeypatch.setattr(integrations_app, "_assert", lambda *args: None)
    monkeypatch.setattr(
        integrations_app,
        "_registry_credentials",
        lambda *args: (integration, {}),
    )


def test_select_registry_image_rejects_invalid_tag_before_persisting(monkeypatch):
    integration = {"metadata": {}}
    _bypass_permissions(monkeypatch, integration)
    monkeypatch.setattr(
        integrations_app.store,
        "update_integration_metadata",
        lambda *args: pytest.fail("invalid image selection must not be persisted"),
    )

    with pytest.raises(HTTPException) as exc_info:
        integrations_app.select_registry_image(
            1,
            2,
            RegistryImageSelection(
                repository="team/app",
                reference_prefix="team/app",
                tag="invalid tag",
            ),
            "user",
        )

    assert exc_info.value.status_code == 400


@pytest.mark.parametrize(
    "stored_tag,override",
    [
        ("bad tag", None),
        ("latest", "bad:tag"),
    ],
)
def test_scan_registry_image_rejects_invalid_stored_or_override_tag(
    monkeypatch, stored_tag, override
):
    integration = {
        "provider": "dockerhub",
        "metadata": {
            "selected_image": {
                "reference_prefix": "team/app",
                "tag": stored_tag,
            }
        },
    }
    _bypass_permissions(monkeypatch, integration)

    with pytest.raises(HTTPException) as exc_info:
        integrations_app.scan_registry_image(
            1,
            2,
            RegistryScanRequest(tag=override),
            "user",
        )

    assert exc_info.value.status_code == 400


@pytest.mark.parametrize(
    "payload",
    [
        RegistryScanRequest(reference_prefix="ghcr.io/unrelated/private-image"),
        RegistryScanRequest(tag="other-tag"),
    ],
)
def test_registry_scan_rejects_image_or_tag_overrides(
    monkeypatch,
    payload,
):
    integration = {
        "provider": "ghcr",
        "metadata": {
            "selected_image": {
                "reference_prefix": "ghcr.io/secureflow/app",
                "tag": "stable",
            }
        },
    }
    _bypass_permissions(monkeypatch, integration)
    monkeypatch.setattr(
        integrations_app,
        "get_or_create_project",
        lambda *_args, **_kwargs: pytest.fail(
            "an unselected image must not start a scan"
        ),
    )

    with pytest.raises(HTTPException) as exc_info:
        integrations_app.scan_registry_image(1, 2, payload, "user")

    assert exc_info.value.status_code == 403


def test_registry_scan_cannot_bypass_selection_with_request_override(monkeypatch):
    integration = {"provider": "ghcr", "metadata": {}}
    _bypass_permissions(monkeypatch, integration)
    monkeypatch.setattr(
        integrations_app,
        "get_or_create_project",
        lambda *_args, **_kwargs: pytest.fail(
            "a request override must not bypass image selection"
        ),
    )

    with pytest.raises(HTTPException) as exc_info:
        integrations_app.scan_registry_image(
            1,
            2,
            RegistryScanRequest(
                reference_prefix="ghcr.io/unrelated/private-image",
                tag="latest",
            ),
            "user",
        )

    assert exc_info.value.status_code == 403
