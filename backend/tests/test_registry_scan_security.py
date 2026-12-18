import pytest
from fastapi import HTTPException

from integrations.registries import validate_image_tag, validate_scan_target


def test_dockerhub_target_rejects_an_external_registry():
    with pytest.raises(HTTPException):
        validate_scan_target("dockerhub", "attacker.example/private-image")


def test_dockerhub_target_accepts_provider_image_names():
    validate_scan_target("dockerhub", "secureflow/private-image")
    validate_scan_target("dockerhub", "nginx")
    assert validate_scan_target("dockerhub", "docker.io/library/alpine") == "docker.io/library/alpine"
    validate_scan_target("dockerhub", "index.docker.io/library/alpine")


@pytest.mark.parametrize(
    "reference",
    [
        " docker.io/library/alpine",
        "docker.io/library/alpine ",
    ],
)
def test_registry_target_rejects_leading_or_trailing_whitespace(reference):
    with pytest.raises(HTTPException) as exc_info:
        validate_scan_target("dockerhub", reference)
    assert exc_info.value.status_code == 400


@pytest.mark.parametrize(
    "reference",
    [
        "my__repo",
        "team/my__repo",
        "team/my---repo",
        "team/my.repo",
        "docker.io/library/my__repo",
    ],
)
def test_dockerhub_target_accepts_docker_repository_separators(reference):
    validate_scan_target("dockerhub", reference)


@pytest.mark.parametrize(
    "reference",
    [
        "localhost/private-image",
        "registry.example.com/private-image",
        "team//private-image",
        "team/private-image/extra",
        "Team/private-image",
        "team/Private-image",
        "_repo",
        "team/-repo",
        "team/repo_",
        "team/my___repo",
        "team/my...repo",
        "docker.io//alpine",
        "docker.io/registry.example.com/image",
    ],
)
def test_dockerhub_target_rejects_malformed_or_ambiguous_references(reference):
    with pytest.raises(HTTPException):
        validate_scan_target("dockerhub", reference)


def test_ghcr_target_requires_ghcr_host():
    with pytest.raises(HTTPException):
        validate_scan_target("ghcr", "attacker.example/secureflow/image")

    validate_scan_target("ghcr", "ghcr.io/secureflow/image")


@pytest.mark.parametrize(
    "reference",
    [
        "ghcr.io/Secureflow/image",
        "ghcr.io/secureflow/Image",
    ],
)
def test_ghcr_target_rejects_uppercase_owner_or_image_names(reference):
    with pytest.raises(HTTPException):
        validate_scan_target("ghcr", reference)


@pytest.mark.parametrize(
    "reference",
    [
        "ghcr.io/secureflow/image",
        "ghcr.io/secure-flow/private_image",
        "ghcr.io/secureflow.private/team.image",
    ],
)
def test_ghcr_target_accepts_valid_lowercase_references(reference):
    validate_scan_target("ghcr", reference)


def test_ecr_target_matches_connected_account_and_region():
    validate_scan_target(
        "ecr",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/private-image",
        account_id="123456789012",
        region="us-east-1",
    )
    with pytest.raises(HTTPException):
        validate_scan_target(
            "ecr",
            "123456789012.dkr.ecr.eu-west-1.amazonaws.com/private-image",
            account_id="123456789012",
            region="us-east-1",
        )
    with pytest.raises(HTTPException):
        validate_scan_target(
            "ecr",
            "999999999999.dkr.ecr.us-east-1.amazonaws.com/private-image",
            account_id="123456789012",
            region="us-east-1",
        )


@pytest.mark.parametrize(
    "reference,account_id,region",
    [
        ("dkr.ecr.us-east-1.amazonaws.com/private-image", "123456789012", "us-east-1"),
        ("123456789012.dkr.ecr.amazonaws.com/private-image", "123456789012", "us-east-1"),
        ("123456789012.dkr.ecr.us-east-1.amazonaws.com/private-image", None, "us-east-1"),
        ("123456789012.dkr.ecr.us-east-1.amazonaws.com/private-image", "123456789012", None),
    ],
)
def test_ecr_target_requires_account_region_and_complete_host(reference, account_id, region):
    with pytest.raises(HTTPException):
        validate_scan_target("ecr", reference, account_id=account_id, region=region)


@pytest.mark.parametrize(
    "reference",
    [
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/private-image:latest",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/private-image@sha256:abcdef",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/team//private-image",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/team//",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/Team/private-image",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/team/private..image",
    ],
)
def test_ecr_target_rejects_tags_digests_and_malformed_paths(reference):
    with pytest.raises(HTTPException):
        validate_scan_target(
            "ecr",
            reference,
            account_id="123456789012",
            region="us-east-1",
        )


def test_ecr_target_accepts_valid_nested_repository_paths():
    validate_scan_target(
        "ecr",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/team/services/private-image",
        account_id="123456789012",
        region="us-east-1",
    )


@pytest.mark.parametrize(
    "reference",
    [
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/team__name/private-image",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/team---name/private-image",
        "123456789012.dkr.ecr.us-east-1.amazonaws.com/team/name--with__separators",
    ],
)
def test_ecr_target_accepts_double_underscores_and_repeated_hyphens(reference):
    validate_scan_target(
        "ecr",
        reference,
        account_id="123456789012",
        region="us-east-1",
    )


@pytest.mark.parametrize(
    "path",
    [
        "team___name/repository",
        "team--/repository",
        f"{'a' * 257}",
    ],
)
def test_ecr_target_rejects_malformed_or_oversized_repository_components(path):
    with pytest.raises(HTTPException):
        validate_scan_target(
            "ecr",
            f"123456789012.dkr.ecr.us-east-1.amazonaws.com/{path}",
            account_id="123456789012",
            region="us-east-1",
        )


@pytest.mark.parametrize(
    "tag",
    [
        "latest",
        "_private",
        "Release_1.2-rc",
        "a" * 128,
    ],
)
def test_image_tag_validator_accepts_valid_tags(tag):
    validate_image_tag(tag)


@pytest.mark.parametrize(
    "tag",
    [
        "",
        ".latest",
        "-latest",
        " latest",
        "latest ",
        "a" * 129,
        "latest:debug",
        "latest/other",
        "latest@sha256",
    ],
)
def test_image_tag_validator_rejects_invalid_tags(tag):
    with pytest.raises(HTTPException) as exc_info:
        validate_image_tag(tag)
    assert exc_info.value.status_code == 400


def test_unsupported_registry_provider_is_rejected():
    with pytest.raises(HTTPException):
        validate_scan_target("quay", "quay.io/team/image")
