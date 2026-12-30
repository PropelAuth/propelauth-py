import re
from collections import namedtuple
from typing import Dict
from enum import Enum
from uuid import UUID

BACKEND_API_BASE_URL = "https://propelauth-api.com"

TokenVerificationMetadata = namedtuple(
    "TokenVerificationMetadata",
    ["verifier_key", "issuer", "fallback_verifier_key"],
    defaults=[None],  # only fallback_verifier_key is optional
)

from requests.auth import AuthBase


class OrgQueryOrderBy(str, Enum):
    CREATED_AT_ASC = "CREATED_AT_ASC"
    CREATED_AT_DESC = "CREATED_AT_DESC"
    NAME = "NAME"


class UserQueryOrderBy(str, Enum):
    CREATED_AT_ASC = "CREATED_AT_ASC"
    CREATED_AT_DESC = "CREATED_AT_DESC"
    LAST_ACTIVE_AT_ASC = "LAST_ACTIVE_AT_ASC"
    LAST_ACTIVE_AT_DESC = "LAST_ACTIVE_AT_DESC"
    EMAIL = "EMAIL"
    USERNAME = "USERNAME"


class _ApiKeyAuth(AuthBase):
    """Attaches API Key Authentication to the given Request object."""

    def __init__(self, integration_api_key):
        self.integration_api_key = integration_api_key

    def __call__(self, r):
        r.headers["Authorization"] = "Bearer " + self.integration_api_key
        return r


def remove_bearer_if_exists(token: str) -> str:
    if not token:
        return token
    elif token.lower().startswith("bearer "):
        return token[7:]
    else:
        return token


def _format_params(params):
    return {
        key: _format_param(value) for key, value in params.items() if value is not None
    }


def _format_param(param):
    if type(param) == bool:
        if param:
            return "true"
        else:
            return "false"
    else:
        return param


def _is_valid_id(identifier):
    try:
        uuid_obj = UUID(identifier, version=4)
        return str(uuid_obj) == identifier
    except ValueError:
        return False


def _is_valid_hex(identifier):
    try:
        int(identifier, 16)
        return True
    except ValueError:
        return False


# Fixed route names such as "google" or "top_inviter".
_PATH_SEGMENT_NAME_REGEX = re.compile(r"[a-zA-Z_-]+")


def _is_valid_path_segment_name(name):
    return isinstance(name, str) and _PATH_SEGMENT_NAME_REGEX.fullmatch(name) is not None


def _auth_hostname_header(auth_hostname: str) -> Dict[str, str]:
    return {"X-Propelauth-url": auth_hostname}

def _get_async_headers(auth_hostname: str, integration_api_key: str) -> Dict[str, str]:
    """Creates standard headers for async API calls."""
    return {
        "X-Propelauth-url": auth_hostname,
        "Authorization": f"Bearer {integration_api_key}",
    }