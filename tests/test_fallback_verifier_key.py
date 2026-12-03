from datetime import timedelta

import pytest

from propelauth_py import TokenVerificationMetadata, UnauthorizedException, init_base_auth
from tests.auth_helpers import create_access_token, orgs_to_org_id_map, random_org, random_user_id
from tests.conftest import TEST_BASE_AUTH_URL, WRONG_TEST_BASE_AUTH_URL, generate_rsa_keys

ISSUER = TEST_BASE_AUTH_URL


@pytest.fixture(scope="function")
def fallback_rsa_keys():
    return generate_rsa_keys()


def init_auth_with_manual_metadata(*args, **kwargs):
    # Passing the metadata in manually means no request is made to the PropelAuth API
    return init_base_auth(TEST_BASE_AUTH_URL, "api_key", TokenVerificationMetadata(*args, **kwargs))


@pytest.fixture(scope="function")
def auth_with_fallback(rsa_keys, fallback_rsa_keys):
    return init_auth_with_manual_metadata(
        verifier_key=rsa_keys.public_pem,
        issuer=ISSUER,
        fallback_verifier_key=fallback_rsa_keys.public_pem,
    )


def test_token_signed_by_primary_key_is_valid(auth_with_fallback, rsa_keys):
    user_id = random_user_id()
    access_token = create_access_token({"user_id": user_id}, rsa_keys.private_pem)
    user = auth_with_fallback.validate_access_token_and_get_user("Bearer " + access_token)
    assert user.user_id == user_id


def test_token_signed_by_fallback_key_is_valid(auth_with_fallback, fallback_rsa_keys):
    user_id = random_user_id()
    access_token = create_access_token({"user_id": user_id}, fallback_rsa_keys.private_pem)
    user = auth_with_fallback.validate_access_token_and_get_user("Bearer " + access_token)
    assert user.user_id == user_id


def test_token_signed_by_unknown_key_is_rejected(auth_with_fallback):
    unknown_rsa_keys = generate_rsa_keys()
    access_token = create_access_token({"user_id": random_user_id()}, unknown_rsa_keys.private_pem)
    with pytest.raises(UnauthorizedException):
        auth_with_fallback.validate_access_token_and_get_user("Bearer " + access_token)


def test_expired_token_signed_by_fallback_key_is_rejected(auth_with_fallback, fallback_rsa_keys):
    access_token = create_access_token(
        {"user_id": random_user_id()}, fallback_rsa_keys.private_pem, expires_in=timedelta(minutes=-5)
    )
    with pytest.raises(UnauthorizedException):
        auth_with_fallback.validate_access_token_and_get_user("Bearer " + access_token)


def test_expired_token_signed_by_primary_key_is_rejected(auth_with_fallback, rsa_keys):
    access_token = create_access_token(
        {"user_id": random_user_id()}, rsa_keys.private_pem, expires_in=timedelta(minutes=-5)
    )
    with pytest.raises(UnauthorizedException):
        auth_with_fallback.validate_access_token_and_get_user("Bearer " + access_token)


def test_bad_issuer_token_signed_by_fallback_key_is_rejected(auth_with_fallback, fallback_rsa_keys):
    access_token = create_access_token(
        {"user_id": random_user_id()}, fallback_rsa_keys.private_pem, issuer=WRONG_TEST_BASE_AUTH_URL
    )
    with pytest.raises(UnauthorizedException):
        auth_with_fallback.validate_access_token_and_get_user("Bearer " + access_token)


def test_malformed_token_is_rejected(auth_with_fallback):
    with pytest.raises(UnauthorizedException):
        auth_with_fallback.validate_access_token_and_get_user("Bearer whatisthis")


def test_fallback_key_works_for_org_validation(auth_with_fallback, fallback_rsa_keys):
    user_id = random_user_id()
    org = random_org("Owner")
    access_token = create_access_token(
        {"user_id": user_id, "org_id_to_org_member_info": orgs_to_org_id_map([org])},
        fallback_rsa_keys.private_pem,
    )
    user_and_org = auth_with_fallback.validate_access_token_and_get_user_with_org(
        "Bearer " + access_token, org["org_id"]
    )
    assert user_and_org.user.user_id == user_id
    assert user_and_org.org_member_info.org_id == org["org_id"]


def test_fallback_key_defaults_to_none(rsa_keys):
    metadata = TokenVerificationMetadata(rsa_keys.public_pem, ISSUER)
    assert metadata.verifier_key == rsa_keys.public_pem
    assert metadata.issuer == ISSUER
    assert metadata.fallback_verifier_key is None


def test_verifier_key_and_issuer_are_still_required(rsa_keys):
    with pytest.raises(TypeError):
        TokenVerificationMetadata()
    with pytest.raises(TypeError):
        TokenVerificationMetadata(verifier_key=rsa_keys.public_pem)


@pytest.mark.parametrize("metadata_kwargs", [{}, {"fallback_verifier_key": None}, {"fallback_verifier_key": ""}])
def test_without_fallback_key_only_primary_key_is_accepted(rsa_keys, metadata_kwargs):
    auth = init_auth_with_manual_metadata(rsa_keys.public_pem, ISSUER, **metadata_kwargs)

    user_id = random_user_id()
    access_token = create_access_token({"user_id": user_id}, rsa_keys.private_pem)
    assert auth.validate_access_token_and_get_user("Bearer " + access_token).user_id == user_id

    other_rsa_keys = generate_rsa_keys()
    other_access_token = create_access_token({"user_id": user_id}, other_rsa_keys.private_pem)
    with pytest.raises(UnauthorizedException):
        auth.validate_access_token_and_get_user("Bearer " + other_access_token)


@pytest.mark.parametrize("missing_key", [None, ""])
def test_missing_primary_key_without_fallback_is_rejected(rsa_keys, missing_key):
    auth = init_auth_with_manual_metadata(missing_key, ISSUER)
    access_token = create_access_token({"user_id": random_user_id()}, rsa_keys.private_pem)
    with pytest.raises(UnauthorizedException):
        auth.validate_access_token_and_get_user("Bearer " + access_token)
