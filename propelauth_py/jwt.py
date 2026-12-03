import datetime

import jwt

from propelauth_py.errors import UnauthorizedException
from propelauth_py.user import _to_user
from propelauth_py.logging_config import get_logger, should_log_exceptions

OPTIONS = {
    "verify_signature": True,
    "verify_exp": True,
    "verify_iat": True,
    "verify_iss": True,
    "verify_aud": False,
    "require": ["exp", "iat", "iss"],
}


def _validate_access_token_and_get_user(access_token, token_verification_metadata):
    # The primary key is always tried, even if it is unset, so that a missing key
    # fails verification instead of skipping it. The fallback key is only tried when
    # the primary key rejects the token's signature (e.g. during a key rotation).
    verifier_keys = [token_verification_metadata.verifier_key]
    if token_verification_metadata.fallback_verifier_key:
        verifier_keys.append(token_verification_metadata.fallback_verifier_key)

    for index, verifier_key in enumerate(verifier_keys):
        has_remaining_keys = index < len(verifier_keys) - 1
        try:
            decoded_token = jwt.decode(
                access_token,
                verifier_key,
                options=OPTIONS,
                issuer=token_verification_metadata.issuer,
                algorithms=["RS256"],
                leeway=datetime.timedelta(seconds=60),
            )
            return _to_user(decoded_token)
        except UnauthorizedException:
            raise
        except Exception as e:
            if has_remaining_keys and isinstance(e, jwt.InvalidSignatureError):
                continue
            if should_log_exceptions():
                get_logger().exception(
                    "An error occurred while validating the access token"
                )
            raise UnauthorizedException.invalid_access_token()
