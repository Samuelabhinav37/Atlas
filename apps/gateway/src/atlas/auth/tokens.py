"""
Signed identity tokens for authenticating callers of the Atlas gateway.

/v1/agent/evaluate and the step-up approval endpoints must not derive a caller's
identity or scopes from the request body -- that lets any caller self-grant
arbitrary privileges (e.g. POST {"user": {"scopes": ["admin:all"]}}). Callers
instead present a Bearer JWT, and the gateway derives the verified UserIdentity
from its signed claims via verify_user_token.
"""

import os
import time

import jwt
from atlas.auth.signing import sign, verification_key
from atlas.models import UserIdentity

_ALGORITHM = "HS256"
_ENV_VAR = "ATLAS_JWT_SECRET"

# Tokens are issued and verified with an explicit audience so a token minted for
# some *other* service that happens to share this secret cannot be replayed
# against Atlas. Deployments that mint tokens from their own IdP must set the
# same `aud`; override the expected value with ATLAS_JWT_AUDIENCE.
_AUDIENCE = os.environ.get("ATLAS_JWT_AUDIENCE", "atlas-gateway")


class InvalidTokenError(Exception):
    """Raised when a bearer token is missing, malformed, expired, or has a bad signature."""


def _signing_key() -> str:
    key = os.environ.get(_ENV_VAR)
    if not key:
        raise RuntimeError(
            f"{_ENV_VAR} is not set. Atlas will not start an identity-verifying endpoint "
            "with a default or generated signing key -- that would make every previously "
            "issued token invalid on restart and invites accidentally shipping a weak "
            f"default. Set {_ENV_VAR} to a long random secret before starting the gateway."
        )
    return key


def issue_user_token(
    user_id: str,
    scopes: list[str],
    tenant_id: str = "default",
    roles: list[str] | None = None,
    ttl_seconds: int = 3600,
) -> str:
    """Issue a signed JWT asserting the given identity and scopes.

    This is the only place scopes are allowed to be granted -- whoever holds the
    signing key controls authorization. In production, tokens should be minted by
    the deploying org's own identity provider using the same secret/algorithm, not
    by calling this function from an untrusted request path.
    """
    now = int(time.time())
    payload = {
        "sub": user_id,
        "aud": _AUDIENCE,
        "tenant_id": tenant_id,
        "roles": roles or ["user"],
        "scopes": scopes,
        "iat": now,
        "exp": now + ttl_seconds,
    }
    issuer = os.getenv("ATLAS_JWT_ISSUER")
    if issuer:
        payload["iss"] = issuer
    return sign(payload, _signing_key)


def verify_user_token(token: str) -> UserIdentity:
    """Verify a bearer token's signature, expiry, and audience, returning the identity it asserts."""
    try:
        key, algorithm = verification_key(token, _signing_key)
        payload = jwt.decode(
            token,
            key,
            algorithms=[algorithm],
            audience=_AUDIENCE,
            issuer=os.getenv("ATLAS_JWT_ISSUER"),
            options={"require": ["sub", "aud", "exp", "iat"]},
        )
    except jwt.PyJWTError as e:
        raise InvalidTokenError(str(e)) from e

    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub:
        raise InvalidTokenError("Token is missing required 'sub' claim")
    for claim in ("roles", "scopes"):
        value = payload.get(claim, [])
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            raise InvalidTokenError(f"Invalid {claim} claim")
    if not isinstance(payload.get("tenant_id", "default"), str) or not payload.get("tenant_id", "default"):
        raise InvalidTokenError("Invalid tenant_id claim")

    return UserIdentity(
        user_id=sub,
        tenant_id=payload.get("tenant_id", "default"),
        roles=payload.get("roles", ["user"]),
        scopes=payload.get("scopes", []),
    )
