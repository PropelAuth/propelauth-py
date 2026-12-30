import json
from typing import Any, Optional, Dict, Union
from propelauth_py.user import _to_org_member_info
import requests
import httpx

from propelauth_py.api import (
    _ApiKeyAuth,
    _format_params,
    _is_valid_id,
    _is_valid_path_segment_name,
    BACKEND_API_BASE_URL,
    _auth_hostname_header,
    _get_async_headers,
)
from propelauth_py.api.end_user_api_keys import _validate_api_key, _validate_api_key_async
from propelauth_py.types.user import (
    MfaPhoneType,
    MfaPhones,
    MfaTotpType,
    UserMetadata,
    UsersPagedResponse,
    CreatedUser,
    PersonalApiKeyValidation,
    UserSignupQueryParams,
    FetchUserMfaMethodsResponse,
    SocialLoginTokensResponse,
    SocialLoginToken,
    SocialLoginTokenProvider
)
from propelauth_py.errors import (
    BadRequestException,
    CreateUserException,
    EndUserApiKeyException,
    InviteUserToOrgException,
    UpdateUserEmailException,
    UpdateUserMetadataException,
    UpdateUserPasswordException,
    RateLimitedException,
)

BASE_ENDPOINT_URL = f"{BACKEND_API_BASE_URL}/api/backend/v1"
USER_ENDPOINT_URL = f"{BACKEND_API_BASE_URL}/api/backend/v1/user"


####################
#       GET        #
####################
def _fetch_user_metadata_by_user_id(
    auth_hostname, integration_api_key, user_id, include_orgs=False
) -> Optional[UserMetadata]:
    if not _is_valid_id(user_id):
        return None

    user_info_url = f"{USER_ENDPOINT_URL}/{user_id}"
    query = {"include_orgs": include_orgs}
    return _fetch_user_metadata_by_query(
        integration_api_key, user_info_url, query, auth_hostname
    )
    
async def _fetch_user_metadata_by_user_id_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id,
    include_orgs=False
) -> Optional[UserMetadata]:
    if not _is_valid_id(user_id):
        return None

    user_info_url = f"{USER_ENDPOINT_URL}/{user_id}"
    query = {"include_orgs": include_orgs}
    return await _fetch_user_metadata_by_query_async(
        httpx_client, integration_api_key, user_info_url, query, auth_hostname
    )


def _fetch_user_signup_query_params_by_user_id(
    auth_hostname,
    integration_api_key,
    user_id,
) -> Optional[UserSignupQueryParams]:
    if not _is_valid_id(user_id):
        return None

    user_signup_query_params_url = f"{USER_ENDPOINT_URL}/{user_id}/signup_query_parameters"
    response = requests.get(
        url=user_signup_query_params_url,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return None
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching user signup query params")

    json_response = response.json()
    return UserSignupQueryParams(
        user_signup_query_parameters=json_response.get("user_signup_query_parameters")
    )
    
async def _fetch_user_signup_query_params_by_user_id_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id,
) -> Optional[UserSignupQueryParams]:
    if not _is_valid_id(user_id):
        return None

    url = f"{USER_ENDPOINT_URL}/{user_id}/signup_query_parameters"
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.get(
        url=url,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return None

    response.raise_for_status()

    json_response = response.json()
    return UserSignupQueryParams(
        user_signup_query_parameters=json_response.get("user_signup_query_parameters")
    )


def _fetch_user_metadata_by_email(
    auth_hostname, integration_api_key, email, include_orgs=False
) -> Optional[UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/email"
    query = {"include_orgs": include_orgs, "email": email}
    return _fetch_user_metadata_by_query(
        integration_api_key, user_info_url, query, auth_hostname
    )
    
async def _fetch_user_metadata_by_email_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    email,
    include_orgs=False
) -> Optional[UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/email"
    query = {"include_orgs": include_orgs, "email": email}
    return await _fetch_user_metadata_by_query_async(
        httpx_client, integration_api_key, user_info_url, query, auth_hostname
    )


def _fetch_user_metadata_by_username(
    auth_hostname, integration_api_key, username, include_orgs=False
) -> Optional[UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/username"
    query = {"include_orgs": include_orgs, "username": username}
    return _fetch_user_metadata_by_query(
        integration_api_key, user_info_url, query, auth_hostname
    )
    
async def _fetch_user_metadata_by_username_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    username,
    include_orgs=False
) -> Optional[UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/username"
    query = {"include_orgs": include_orgs, "username": username}
    return await _fetch_user_metadata_by_query_async(
        httpx_client, integration_api_key, user_info_url, query, auth_hostname
    )


def _fetch_user_metadata_by_query(
    integration_api_key, user_info_url, query, auth_hostname
) -> Optional[UserMetadata]:
    response = requests.get(
        user_info_url,
        params=_format_params(query),
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )
    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise ValueError("Bad request: " + response.text)
    elif response.status_code == 404:
        return None
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching user metadata")

    json_response = response.json()

    return UserMetadata(
        user_id=json_response.get("user_id"),
        email=json_response.get("email"),
        email_confirmed=json_response.get("email_confirmed"),
        has_password=json_response.get("has_password"),
        username=json_response.get("username"),
        first_name=json_response.get("first_name"),
        last_name=json_response.get("last_name"),
        picture_url=json_response.get("picture_url"),
        locked=json_response.get("locked"),
        enabled=json_response.get("enabled"),
        mfa_enabled=json_response.get("mfa_enabled"),
        can_create_orgs=json_response.get("can_create_orgs"),
        created_at=json_response.get("created_at"),
        last_active_at=json_response.get("last_active_at"),
        org_id_to_org_info=_to_org_member_info(json_response.get("org_id_to_org_info")),
        legacy_user_id=json_response.get("legacy_user_id"),
        impersonator_user_id=json_response.get("impersonator_user_id"),
        metadata=json_response.get("metadata"),
        properties=json_response.get("properties"),
    )
    
async def _fetch_user_metadata_by_query_async(
    httpx_client: httpx.AsyncClient,
    integration_api_key,
    user_info_url,
    query,
    auth_hostname,
) -> Optional[UserMetadata]:
    headers = _get_async_headers(auth_hostname, integration_api_key)
    params = _format_params(query)

    response = await httpx_client.get(
        url=user_info_url,
        params=params,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise BadRequestException(response.text)
    elif response.status_code == 404:
        return None

    response.raise_for_status()

    json_response = response.json()
        
    return UserMetadata(
        user_id=json_response.get("user_id"),
        email=json_response.get("email"),
        email_confirmed=json_response.get("email_confirmed"),
        has_password=json_response.get("has_password"),
        username=json_response.get("username"),
        first_name=json_response.get("first_name"),
        last_name=json_response.get("last_name"),
        picture_url=json_response.get("picture_url"),
        locked=json_response.get("locked"),
        enabled=json_response.get("enabled"),
        mfa_enabled=json_response.get("mfa_enabled"),
        can_create_orgs=json_response.get("can_create_orgs"),
        created_at=json_response.get("created_at"),
        last_active_at=json_response.get("last_active_at"),
        org_id_to_org_info=_to_org_member_info(json_response.get("org_id_to_org_info")),
        legacy_user_id=json_response.get("legacy_user_id"),
        impersonator_user_id=json_response.get("impersonator_user_id"),
        metadata=json_response.get("metadata"),
        properties=json_response.get("properties"),
    )


def _fetch_batch_user_metadata_by_user_ids(
    auth_hostname, integration_api_key, user_ids, include_orgs
) -> Dict[str, UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/user_ids"
    params = {"include_orgs": include_orgs}
    body = {"user_ids": user_ids}
    return _fetch_batch_user_metadata_by_query(
        user_info_url,
        integration_api_key,
        params,
        body,
        lambda x: x["user_id"],
        auth_hostname,
    )
    
async def _fetch_batch_user_metadata_by_user_ids_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_ids,
    include_orgs,
) -> Dict[str, UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/user_ids"
    params = {"include_orgs": include_orgs}
    body = {"user_ids": user_ids}
    return await _fetch_batch_user_metadata_by_query_async(
        httpx_client,
        user_info_url,
        integration_api_key,
        params,
        body,
        lambda x: x["user_id"],
        auth_hostname,
    )


def _fetch_batch_user_metadata_by_emails(
    auth_hostname, integration_api_key, emails, include_orgs
) -> Dict[str, UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/emails"
    params = {"include_orgs": include_orgs}
    body = {"emails": emails}
    return _fetch_batch_user_metadata_by_query(
        user_info_url,
        integration_api_key,
        params,
        body,
        lambda x: x["email"],
        auth_hostname,
    )
    
async def _fetch_batch_user_metadata_by_emails_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    emails,
    include_orgs,
) -> Dict[str, UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/emails"
    params = {"include_orgs": include_orgs}
    body = {"emails": emails}
    return await _fetch_batch_user_metadata_by_query_async(
        httpx_client,
        user_info_url,
        integration_api_key,
        params,
        body,
        lambda x: x["email"],
        auth_hostname,
    )


def _fetch_batch_user_metadata_by_usernames(
    auth_hostname, integration_api_key, usernames, include_orgs
) -> Dict[str, UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/usernames"
    params = {"include_orgs": include_orgs}
    body = {"usernames": usernames}
    return _fetch_batch_user_metadata_by_query(
        user_info_url,
        integration_api_key,
        params,
        body,
        lambda x: x["username"],
        auth_hostname,
    )
    
async def _fetch_batch_user_metadata_by_usernames_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    usernames,
    include_orgs,
) -> Dict[str, UserMetadata]:
    user_info_url = f"{USER_ENDPOINT_URL}/usernames"
    params = {"include_orgs": include_orgs}
    body = {"usernames": usernames}
    return await _fetch_batch_user_metadata_by_query_async(
        httpx_client,
        user_info_url,
        integration_api_key,
        params,
        body,
        lambda x: x["username"],
        auth_hostname,
    )


def _fetch_batch_user_metadata_by_query(
    user_info_url, integration_api_key, params, body, key_fn, auth_hostname
) -> Dict[str, UserMetadata]:
    response = requests.post(
        user_info_url,
        params=_format_params(params),
        json=body,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )
    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise ValueError("Bad request: " + response.text)
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching batch user metadata")

    json_response = response.json()
    return_value = {}
    for single_item in json_response:
        return_value[key_fn(single_item)] = single_item

    return return_value

async def _fetch_batch_user_metadata_by_query_async(
    httpx_client: httpx.AsyncClient,
    user_info_url,
    integration_api_key,
    params,
    body,
    key_fn,
    auth_hostname
) -> Dict[str, UserMetadata]:
    headers = _get_async_headers(auth_hostname, integration_api_key)
    formatted_params = _format_params(params)

    response = await httpx_client.post(
        user_info_url,
        params=formatted_params,
        json=body,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise BadRequestException(response.text)

    response.raise_for_status()

    json_response = response.json()
    return_value = {}
    for single_item in json_response:
        return_value[key_fn(single_item)] = single_item

    return return_value


def _fetch_users_by_query(
    auth_hostname,
    integration_api_key,
    page_size,
    page_number,
    order_by,
    email_or_username,
    include_orgs,
    legacy_user_id,
) -> UsersPagedResponse:
    url = f"{USER_ENDPOINT_URL}/query"
    params = {
        "page_size": page_size,
        "page_number": page_number,
        "order_by": order_by,
        "email_or_username": email_or_username,
        "include_orgs": include_orgs,
        "legacy_user_id": legacy_user_id,
    }
    response = requests.get(
        url,
        params=_format_params(params),
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )
    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise ValueError("Bad request: " + response.text)
    elif response.status_code == 426:
        raise RuntimeError(
            "Cannot use organizations unless B2B support is enabled. Enable it in your PropelAuth "
            "dashboard."
        )
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching orgs by query")

    json_response = response.json()

    users = [
        UserMetadata(
            user_id=key.get("user_id"),
            email=key.get("email"),
            email_confirmed=key.get("email_confirmed"),
            has_password=key.get("has_password"),
            username=key.get("username"),
            first_name=key.get("first_name"),
            last_name=key.get("last_name"),
            picture_url=key.get("picture_url"),
            locked=key.get("locked"),
            enabled=key.get("enabled"),
            mfa_enabled=key.get("mfa_enabled"),
            can_create_orgs=key.get("can_create_orgs"),
            created_at=key.get("created_at"),
            last_active_at=key.get("last_active_at"),
            org_id_to_org_info=_to_org_member_info(key.get("org_id_to_org_info")),
            legacy_user_id=key.get("legacy_user_id"),
            impersonator_user_id=key.get("impersonator_user_id"),
            metadata=key.get("metadata"),
            properties=key.get("properties"),
        )
        for key in json_response.get("users")
    ]

    return UsersPagedResponse(
        users=users,
        total_users=json_response.get("total_users"),
        current_page=json_response.get("current_page"),
        page_size=json_response.get("page_size"),
        has_more_results=json_response.get("has_more_results"),
    )
    
async def _fetch_users_by_query_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    page_size,
    page_number,
    order_by,
    email_or_username,
    include_orgs,
    legacy_user_id,
) -> UsersPagedResponse:
    url = f"{USER_ENDPOINT_URL}/query"
    order_by_value = order_by.value if hasattr(order_by, 'value') else order_by
    params = {
        "page_size": page_size,
        "page_number": page_number,
        "order_by": order_by_value,
        "email_or_username": email_or_username,
        "include_orgs": include_orgs,
        "legacy_user_id": legacy_user_id,
    }
    headers = _get_async_headers(auth_hostname, integration_api_key)
    formatted_params = _format_params(params)

    response = await httpx_client.get(
        url,
        params=formatted_params,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise BadRequestException(response.text)
    elif response.status_code == 426:
        raise RuntimeError(
            "Cannot use organizations unless B2B support is enabled. Enable it in your PropelAuth "
            "dashboard."
        )

    response.raise_for_status()

    json_response = response.json()

    users = [
        UserMetadata(
            user_id=key.get("user_id"),
            email=key.get("email"),
            email_confirmed=key.get("email_confirmed"),
            has_password=key.get("has_password"),
            username=key.get("username"),
            first_name=key.get("first_name"),
            last_name=key.get("last_name"),
            picture_url=key.get("picture_url"),
            locked=key.get("locked"),
            enabled=key.get("enabled"),
            mfa_enabled=key.get("mfa_enabled"),
            can_create_orgs=key.get("can_create_orgs"),
            created_at=key.get("created_at"),
            last_active_at=key.get("last_active_at"),
            org_id_to_org_info=_to_org_member_info(key.get("org_id_to_org_info")),
            legacy_user_id=key.get("legacy_user_id"),
            impersonator_user_id=key.get("impersonator_user_id"),
            metadata=key.get("metadata"),
            properties=key.get("properties"),
        )
        for key in json_response.get("users")
    ]

    return UsersPagedResponse(
        users=users,
        total_users=json_response.get("total_users"),
        current_page=json_response.get("current_page"),
        page_size=json_response.get("page_size"),
        has_more_results=json_response.get("has_more_results"),
    )


def _fetch_users_in_org(
    auth_hostname,
    integration_api_key,
    org_id,
    page_size,
    page_number,
    include_orgs,
    role,
) -> UsersPagedResponse:
    if not _is_valid_id(org_id):
        return UsersPagedResponse(
            users=[],
            total_users=0,
            current_page=page_number,
            page_size=page_size,
            has_more_results=False,
        )

    url = f"{USER_ENDPOINT_URL}/org/{org_id}"
    params = {
        "page_size": page_size,
        "page_number": page_number,
        "include_orgs": include_orgs,
        "role": role,
    }
    response = requests.get(
        url,
        params=_format_params(params),
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )
    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise ValueError("Bad request: " + response.text)
    elif response.status_code == 426:
        raise RuntimeError(
            "Cannot use organizations unless B2B support is enabled. Enable it in your PropelAuth "
            "dashboard."
        )
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching users in org")

    json_response = response.json()

    users = [
        UserMetadata(
            user_id=key.get("user_id"),
            email=key.get("email"),
            email_confirmed=key.get("email_confirmed"),
            has_password=key.get("has_password"),
            username=key.get("username"),
            first_name=key.get("first_name"),
            last_name=key.get("last_name"),
            picture_url=key.get("picture_url"),
            locked=key.get("locked"),
            enabled=key.get("enabled"),
            mfa_enabled=key.get("mfa_enabled"),
            can_create_orgs=key.get("can_create_orgs"),
            created_at=key.get("created_at"),
            last_active_at=key.get("last_active_at"),
            org_id_to_org_info=_to_org_member_info(key.get("org_id_to_org_info")),
            legacy_user_id=key.get("legacy_user_id"),
            impersonator_user_id=key.get("impersonator_user_id"),
            metadata=key.get("metadata"),
            properties=key.get("properties"),
        )
        for key in json_response.get("users")
    ]

    return UsersPagedResponse(
        users=users,
        total_users=json_response.get("total_users"),
        current_page=json_response.get("current_page"),
        page_size=json_response.get("page_size"),
        has_more_results=json_response.get("has_more_results"),
    )
    
async def _fetch_users_in_org_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    org_id,
    page_size,
    page_number,
    include_orgs,
    role,
) -> UsersPagedResponse:
    if not _is_valid_id(org_id):
        return UsersPagedResponse(
            users=[],
            total_users=0,
            current_page=page_number,
            page_size=page_size,
            has_more_results=False,
        )

    url = f"{USER_ENDPOINT_URL}/org/{org_id}"
    params = {
        "page_size": page_size,
        "page_number": page_number,
        "include_orgs": include_orgs,
        "role": role,
    }
    headers = _get_async_headers(auth_hostname, integration_api_key)
    formatted_params = _format_params(params)

    response = await httpx_client.get(
        url,
        params=formatted_params,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise BadRequestException(response.text)
    elif response.status_code == 426:
        raise RuntimeError(
            "Cannot use organizations unless B2B support is enabled. Enable it in your PropelAuth "
            "dashboard."
        )

    response.raise_for_status()

    json_response = response.json()

    users = [
        UserMetadata(
            user_id=key.get("user_id"),
            email=key.get("email"),
            email_confirmed=key.get("email_confirmed"),
            has_password=key.get("has_password"),
            username=key.get("username"),
            first_name=key.get("first_name"),
            last_name=key.get("last_name"),
            picture_url=key.get("picture_url"),
            locked=key.get("locked"),
            enabled=key.get("enabled"),
            mfa_enabled=key.get("mfa_enabled"),
            can_create_orgs=key.get("can_create_orgs"),
            created_at=key.get("created_at"),
            last_active_at=key.get("last_active_at"),
            org_id_to_org_info=_to_org_member_info(key.get("org_id_to_org_info")),
            legacy_user_id=key.get("legacy_user_id"),
            impersonator_user_id=key.get("impersonator_user_id"),
            metadata=key.get("metadata"),
            properties=key.get("properties"),
        )
        for key in json_response.get("users")
    ]

    return UsersPagedResponse(
        users=users,
        total_users=json_response.get("total_users"),
        current_page=json_response.get("current_page"),
        page_size=json_response.get("page_size"),
        has_more_results=json_response.get("has_more_results"),
    )
    
    
def _deserialize_mfa_setup(mfa_data: Optional[Dict[str, Any]]) -> Optional[Union[MfaTotpType, MfaPhoneType]]:
    if mfa_data is None:
        return None
    
    mfa_type = mfa_data.get("type")
    
    if mfa_type == MfaTotpType.type:
        return MfaTotpType(type=mfa_type)
    elif mfa_type == MfaPhoneType.type:
        phone_numbers = [
            MfaPhones(
                mfa_phone_number_suffix=phone["mfa_phone_number_suffix"],
                mfa_phone_id=phone["mfa_phone_id"]
            )
            for phone in mfa_data.get("phone_numbers", [])
        ]
        return MfaPhoneType(type=mfa_type, phone_numbers=phone_numbers)
    else:
        raise ValueError(f"Unknown MFA type: {mfa_type}")
    
def _fetch_user_mfa_methods(
    auth_hostname, integration_api_key, user_id
) -> Optional[FetchUserMfaMethodsResponse]:
    if not _is_valid_id(user_id):
        return None

    response = requests.get(
        url=f"{USER_ENDPOINT_URL}/{user_id}/mfa",
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )
    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise ValueError("Bad request: " + response.text)
    elif response.status_code == 404:
        return None
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching user mfa methods")

    json_response = response.json()
    mfa_setup = _deserialize_mfa_setup(json_response.get("mfa_setup"))

    return FetchUserMfaMethodsResponse(mfa_setup=mfa_setup)
    
async def _fetch_user_mfa_methods_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id,
) -> Optional[FetchUserMfaMethodsResponse]:
    if not _is_valid_id(user_id):
        return None

    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.get(
        url=f"{USER_ENDPOINT_URL}/{user_id}/mfa",
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise BadRequestException(response.text)
    elif response.status_code == 404:
        return None

    response.raise_for_status()

    json_response = response.json()
    mfa_setup = _deserialize_mfa_setup(json_response.get("mfa_setup"))

    return FetchUserMfaMethodsResponse(mfa_setup=mfa_setup)
    
def _fetch_user_oauth_tokens(
    auth_hostname, integration_api_key, user_id
) -> Optional[SocialLoginTokensResponse]:
    if not _is_valid_id(user_id):
        return None

    response = requests.get(
        url=f"{USER_ENDPOINT_URL}/{user_id}/oauth_token",
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )
    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise ValueError("Bad request: " + response.text)
    elif response.status_code == 404:
        return None
    elif not response.ok:
        raise RuntimeError("Unknown error when fetching user OAuth tokens")

    json_response = response.json()
    return {
        provider: SocialLoginToken(
            access_token=token_data.get("access_token"),
            token_provider=token_data.get("token_provider"),
            refresh_token=token_data.get("refresh_token"),
            token_expiration=token_data.get("token_expiration"),
            authorized_scopes=token_data.get("authorized_scopes"),
        )
        for provider, token_data in json_response.items()
    }
    
async def _fetch_user_oauth_tokens_async(
    httpx_client: httpx.AsyncClient, auth_hostname, integration_api_key, user_id
) -> Optional[SocialLoginTokensResponse]:
    if not _is_valid_id(user_id):
        return None

    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.get(
        url=f"{USER_ENDPOINT_URL}/{user_id}/oauth_token",
        headers=headers,
    )
    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise ValueError("Bad request: " + response.text)
    elif response.status_code == 404:
        return None
        
    response.raise_for_status()

    json_response = response.json()
    return {
        provider: SocialLoginToken(
            access_token=token_data.get("access_token"),
            token_provider=token_data.get("token_provider"),
            refresh_token=token_data.get("refresh_token"),
            token_expiration=token_data.get("token_expiration"),
            authorized_scopes=token_data.get("authorized_scopes"),
        )
        for provider, token_data in json_response.items()
    }

def _fetch_fresh_token_from_provider(
    auth_hostname, integration_api_key, user_id, provider: SocialLoginTokenProvider
) -> Optional[SocialLoginToken]:
    if not _is_valid_id(user_id):
        return None
    if not _is_valid_path_segment_name(provider):
        raise ValueError("provider is not a valid provider name")

    response = requests.get(
        url=f"{USER_ENDPOINT_URL}/{user_id}/{provider}/fresh_token",
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )
    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise ValueError("Bad request: " + response.text)
    elif response.status_code == 404:
        return None
    elif not response.ok:
        raise RuntimeError("Unknown error when refreshing user token")

    json_response = response.json()
    return SocialLoginToken(
            access_token=json_response.get("access_token"),
            token_provider=json_response.get("token_provider"),
            refresh_token=json_response.get("refresh_token"),
            token_expiration=json_response.get("token_expiration"),
            authorized_scopes=json_response.get("authorized_scopes"),
        )
    
async def _fetch_fresh_token_from_provider_async(
    httpx_client: httpx.AsyncClient, auth_hostname, integration_api_key, user_id, provider: SocialLoginTokenProvider
) -> Optional[SocialLoginToken]:
    if not _is_valid_id(user_id):
        return None
    if not _is_valid_path_segment_name(provider):
        raise ValueError("provider is not a valid provider name")

    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.get(
        url=f"{USER_ENDPOINT_URL}/{user_id}/{provider}/fresh_token",
        headers=headers,
    )
    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise ValueError("Bad request: " + response.text)
    elif response.status_code == 404:
        return None
        
    response.raise_for_status()

    json_response = response.json()
    return SocialLoginToken(
            access_token=json_response.get("access_token"),
            token_provider=json_response.get("token_provider"),
            refresh_token=json_response.get("refresh_token"),
            token_expiration=json_response.get("token_expiration"),
            authorized_scopes=json_response.get("authorized_scopes"),
        )

####################
#       POST     #
####################
def _create_user(
    auth_hostname,
    integration_api_key,
    email,
    email_confirmed,
    send_email_to_confirm_email_address,
    ask_user_to_update_password_on_login,
    password,
    username,
    first_name,
    last_name,
    properties,
    ignore_domain_restrictions,
) -> CreatedUser:
    url = f"{USER_ENDPOINT_URL}/"
    json = {
        "email": email,
        "email_confirmed": email_confirmed,
        "send_email_to_confirm_email_address": send_email_to_confirm_email_address,
        "ask_user_to_update_password_on_login": ask_user_to_update_password_on_login,
    }
    if password is not None:
        json["password"] = password
    if username is not None:
        json["username"] = username
    if first_name is not None:
        json["first_name"] = first_name
    if last_name is not None:
        json["last_name"] = last_name
    if properties is not None:
        json["properties"] = properties
    if ignore_domain_restrictions is not None:
        json["ignore_domain_restrictions"] = ignore_domain_restrictions

    response = requests.post(
        url,
        json=json,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise CreateUserException(response.json())
    elif not response.ok:
        raise RuntimeError("Unknown error when creating user")

    json_response = response.json()
    return CreatedUser(user_id=json_response.get("user_id"))

async def _create_user_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    email,
    email_confirmed,
    send_email_to_confirm_email_address,
    ask_user_to_update_password_on_login,
    password,
    username,
    first_name,
    last_name,
    properties,
    ignore_domain_restrictions,
) -> CreatedUser:
    url = f"{USER_ENDPOINT_URL}/"
    json_body = {
        "email": email,
        "email_confirmed": email_confirmed,
        "send_email_to_confirm_email_address": send_email_to_confirm_email_address,
        "ask_user_to_update_password_on_login": ask_user_to_update_password_on_login,
    }
    # Add optional fields if they are provided
    if password is not None:
        json_body["password"] = password
    if username is not None:
        json_body["username"] = username
    if first_name is not None:
        json_body["first_name"] = first_name
    if last_name is not None:
        json_body["last_name"] = last_name
    if properties is not None:
        json_body["properties"] = properties
    if ignore_domain_restrictions is not None:
        json_body["ignore_domain_restrictions"] = ignore_domain_restrictions

    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.post(
        url,
        json=json_body,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise CreateUserException(response.json())

    response.raise_for_status()

    json_response = response.json()
    return CreatedUser(user_id=json_response.get("user_id"))


def _disable_user(auth_hostname, integration_api_key, user_id) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/disable"

    response = requests.post(
        url,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when disabling user")

    return True

async def _disable_user_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/disable"
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.post(
        url,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


def _enable_user(auth_hostname, integration_api_key, user_id) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/enable"

    response = requests.post(
        url,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when enabling user")

    return True

async def _enable_user_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/enable"
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.post(
        url,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


def _disable_user_2fa(auth_hostname, integration_api_key, user_id) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/disable_2fa"

    response = requests.post(
        url,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when enabling user")

    return True

async def _disable_user_2fa_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/disable_2fa"
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.post(
        url,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


def _invite_user_to_org(
    auth_hostname, integration_api_key, email, org_id, role, additional_roles=[]
) -> bool:
    if not _is_valid_id(org_id):
        return False

    url = BACKEND_API_BASE_URL + "/api/backend/v1/invite_user"
    json = {
        "email": email,
        "org_id": org_id,
        "role": role,
        "additional_roles": additional_roles,
    }
    response = requests.post(
        url,
        json=json,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        try:
            response_json = response.json()
            raise InviteUserToOrgException(response_json)
        except requests.exceptions.JSONDecodeError:
            raise ValueError("Bad request: " + response.text)
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when updating metadata")

    return True

async def _invite_user_to_org_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    email,
    org_id,
    role,
    additional_roles=[],
) -> bool:
    if not _is_valid_id(org_id):
        return False

    url = BACKEND_API_BASE_URL + "/api/backend/v1/invite_user"
    json_body = {
        "email": email,
        "org_id": org_id,
        "role": role,
        "additional_roles": additional_roles if additional_roles else [], # Ensure it's a list
    }
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.post(
        url,
        json=json_body,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        try:
            raise InviteUserToOrgException(response.json())
        except Exception:
             raise BadRequestException(response.text)
    elif response.status_code == 404:
        return False 

    response.raise_for_status()
    return True

def _invite_user_to_org_by_user_id(
    auth_hostname, integration_api_key, user_id, org_id, role, additional_roles=[]
) -> bool:
    if not _is_valid_id(org_id):
        return False

    url = BACKEND_API_BASE_URL + "/api/backend/v1/invite_user_by_id"
    json = {
        "user_id": user_id,
        "org_id": org_id,
        "role": role,
        "additional_roles": additional_roles,
    }
    response = requests.post(
        url,
        json=json,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        try:
            response_json = response.json()
            raise InviteUserToOrgException(response_json)
        except requests.exceptions.JSONDecodeError:
            raise ValueError("Bad request: " + response.text)
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when updating metadata")

    return True

async def _invite_user_to_org_by_user_id_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id,
    org_id,
    role,
    additional_roles=[],
) -> bool:
    if not _is_valid_id(org_id):
        return False

    url = BACKEND_API_BASE_URL + "/api/backend/v1/invite_user_by_id"
    json_body = {
        "user_id": user_id,
        "org_id": org_id,
        "role": role,
        "additional_roles": additional_roles if additional_roles else [], # Ensure it's a list
    }
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.post(
        url,
        json=json_body,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        try:
            raise InviteUserToOrgException(response.json())
        except Exception:
             raise BadRequestException(response.text)
    elif response.status_code == 404:
        return False 

    response.raise_for_status()
    return True


def _resend_email_confirmation(auth_hostname, integration_api_key, user_id) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = BACKEND_API_BASE_URL + "/api/backend/v1/resend_email_confirmation"

    json = {
        "user_id": user_id,
    }

    response = requests.post(
        url,
        json=json,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 404:
        return False
    elif response.status_code == 429:
        try:
            # Check if this is specifically an email-send rate limit error
            error_message = response.json()["user_facing_error"]
            raise RateLimitedException(error_message)
        except requests.exceptions.JSONDecodeError:
            raise RateLimitedException(response.text)
    elif response.status_code == 400:
        if response.json().get("user_facing_error"):
            raise ValueError(response.json().get("user_facing_error"))
        else:
            raise RuntimeError("Unknown error when resending email confirmation")
    elif not response.ok:
        raise RuntimeError("Unknown error when resending email confirmation")

    return True

async def _resend_email_confirmation_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = BACKEND_API_BASE_URL + "/api/backend/v1/resend_email_confirmation"
    json_body = {"user_id": user_id}
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.post(
        url,
        json=json_body,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 404:
        return False
    elif response.status_code == 429:
        try:
            error_message = response.json().get("user_facing_error", response.text)
            raise RateLimitedException(error_message)
        except httpx.ResponseNotRead:
            raise RateLimitedException(response.text)
        except Exception:
            raise RateLimitedException(response.text)
    elif response.status_code == 400:
        try:
            error_message = response.json().get("user_facing_error")
            if error_message:
                raise ValueError(error_message)
            else:
                raise BadRequestException(response.text)
        except httpx.ResponseNotRead:
             raise BadRequestException(response.text)
        except Exception:
            raise BadRequestException(response.text)


    response.raise_for_status()
    return True


def _logout_all_user_sessions(auth_hostname, integration_api_key, user_id) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/logout_all_sessions"

    response = requests.post(
        url,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when logging out all user sessions")

    return True

async def _logout_all_user_sessions_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/logout_all_sessions"
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.post(
        url,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


####################
#     PATCH/PUT    #
####################
def _update_user_metadata(
    auth_hostname,
    integration_api_key,
    user_id,
    username=None,
    first_name=None,
    last_name=None,
    metadata=None,
    properties=None,
    picture_url=None,
    update_password_required=None,
    legacy_user_id=None,
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}"
    json = {}
    if username is not None:
        json["username"] = username
    if first_name is not None:
        json["first_name"] = first_name
    if last_name is not None:
        json["last_name"] = last_name
    if metadata is not None:
        json["metadata"] = metadata
    if properties is not None:
        json["properties"] = properties
    if picture_url is not None:
        json["picture_url"] = picture_url
    if update_password_required is not None:
        json["update_password_required"] = update_password_required
    if legacy_user_id is not None:
        json["legacy_user_id"] = legacy_user_id

    response = requests.put(
        url,
        json=json,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise UpdateUserMetadataException(response.json())
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when updating metadata")

    return True

async def _update_user_metadata_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id,
    username=None,
    first_name=None,
    last_name=None,
    metadata=None,
    properties=None,
    picture_url=None,
    update_password_required=None,
    legacy_user_id=None,
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}"
    json_body = {}
    if username is not None:
        json_body["username"] = username
    if first_name is not None:
        json_body["first_name"] = first_name
    if last_name is not None:
        json_body["last_name"] = last_name
    if metadata is not None:
        json_body["metadata"] = metadata
    if properties is not None:
        json_body["properties"] = properties
    if picture_url is not None:
        json_body["picture_url"] = picture_url
    if update_password_required is not None:
        json_body["update_password_required"] = update_password_required
    if legacy_user_id is not None:
        json_body["legacy_user_id"] = legacy_user_id

    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.put(
        url,
        json=json_body,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise UpdateUserMetadataException(response.json())
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


def _update_user_password(
    auth_hostname,
    integration_api_key,
    user_id,
    password,
    ask_user_to_update_password_on_login,
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/password"
    json = {"password": password}
    if ask_user_to_update_password_on_login is not None:
        json["ask_user_to_update_password_on_login"] = (
            ask_user_to_update_password_on_login
        )

    response = requests.put(
        url,
        json=json,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise UpdateUserPasswordException(response.json())
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when updating password")

    return True

async def _update_user_password_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id,
    password,
    ask_user_to_update_password_on_login,
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/password"
    json_body = {"password": password}
    if ask_user_to_update_password_on_login is not None:
        json_body["ask_user_to_update_password_on_login"] = (
            ask_user_to_update_password_on_login
        )

    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.put(
        url,
        json=json_body,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise UpdateUserPasswordException(response.json())
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


def _clear_user_password(auth_hostname, integration_api_key, user_id) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/clear_password"

    response = requests.put(
        url,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise UpdateUserEmailException(response.json())
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when updating user email")

    return True

async def _clear_user_password_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/clear_password"
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.put(
        url,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise UpdateUserEmailException(response.json())
    elif response.status_code == 404:
        return False 

    response.raise_for_status()
    return True


def _update_user_email(
    auth_hostname, integration_api_key, user_id, new_email, require_email_confirmation
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/email"
    json = {
        "new_email": new_email,
        "require_email_confirmation": require_email_confirmation,
    }

    response = requests.put(
        url,
        json=json,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise UpdateUserEmailException(response.json())
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when updating user email")

    return True

async def _update_user_email_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id,
    new_email,
    require_email_confirmation
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/email"
    json_body = {
        "new_email": new_email,
        "require_email_confirmation": require_email_confirmation,
    }
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.put(
        url,
        json=json_body,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 400:
        raise UpdateUserEmailException(response.json())
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


def _enable_user_can_create_orgs(auth_hostname, integration_api_key, user_id) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/can_create_orgs/enable"

    response = requests.put(
        url,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when enabling can_create_orgs")

    return True

async def _enable_user_can_create_orgs_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/can_create_orgs/enable"
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.put(
        url,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


def _disable_user_can_create_orgs(auth_hostname, integration_api_key, user_id) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/can_create_orgs/disable"

    response = requests.put(
        url,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when disabling can_create_orgs")

    return True

async def _disable_user_can_create_orgs_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}/can_create_orgs/disable"
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.put(
        url,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


####################
#       DELETE     #
####################
def _delete_user(auth_hostname, integration_api_key, user_id) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}"

    response = requests.delete(
        url,
        auth=_ApiKeyAuth(integration_api_key),
        headers=_auth_hostname_header(auth_hostname),
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False
    elif not response.ok:
        raise RuntimeError("Unknown error when deleting user")

    return True

async def _delete_user_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    user_id
) -> bool:
    if not _is_valid_id(user_id):
        return False

    url = f"{USER_ENDPOINT_URL}/{user_id}"
    headers = _get_async_headers(auth_hostname, integration_api_key)

    response = await httpx_client.delete(
        url,
        headers=headers,
    )

    if response.status_code == 401:
        raise ValueError("integration_api_key is incorrect")
    elif response.status_code == 429:
        raise RateLimitedException(response.text)
    elif response.status_code == 404:
        return False

    response.raise_for_status()
    return True


####################
#       HELPERS    #
####################


def _validate_personal_api_key(
    auth_hostname, integration_api_key, api_key_token
) -> PersonalApiKeyValidation:
    api_key_validation = _validate_api_key(
        auth_hostname, integration_api_key, api_key_token
    )
    if not api_key_validation.user or api_key_validation.org:
        raise EndUserApiKeyException({"api_key_token": ["Not a personal API Key"]})
    return PersonalApiKeyValidation(
        user=api_key_validation.user,
        metadata=api_key_validation.metadata,
    )

async def _validate_personal_api_key_async(
    httpx_client: httpx.AsyncClient,
    auth_hostname,
    integration_api_key,
    api_key_token
) -> PersonalApiKeyValidation:
    api_key_validation = await _validate_api_key_async(
        httpx_client=httpx_client,
        auth_hostname=auth_hostname,
        integration_api_key=integration_api_key,
        api_key_token=api_key_token
    )
    if not api_key_validation.user or api_key_validation.org:
        raise EndUserApiKeyException({"api_key_token": ["Not a personal API Key"]})

    return PersonalApiKeyValidation(
        user=api_key_validation.user,
        metadata=api_key_validation.metadata,
    )
