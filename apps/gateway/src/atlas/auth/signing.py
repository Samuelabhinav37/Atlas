"""Operator-selected token signing; remote headers never select keys or algorithms."""

import json
import os
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def algorithm():
    value = os.getenv("ATLAS_JWT_ALGORITHM", "HS256")
    if value not in {"HS256", "ES256"}:
        raise RuntimeError("ATLAS_JWT_ALGORITHM must be HS256 or ES256")
    return value


def public_jwks():
    """Load only explicitly provisioned public P-256 verification keys."""
    path = os.getenv("ATLAS_JWT_JWKS_FILE")
    if not path:
        raise RuntimeError("ATLAS_JWT_JWKS_FILE is required for ES256")
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list) or not document["keys"]:
        raise RuntimeError("Invalid public JWKS")
    keys = []
    seen = set()
    for key in document["keys"]:
        if (not isinstance(key, dict) or key.get("kty") != "EC" or key.get("crv") != "P-256"
                or key.get("alg", "ES256") != "ES256" or key.get("use", "sig") != "sig"
                or "d" in key or not isinstance(key.get("kid"), str) or not key["kid"] or key["kid"] in seen):
            raise RuntimeError("JWKS must contain unique public ES256 signing keys")
        seen.add(key["kid"])
        public = {field: key[field] for field in ("kty", "crv", "x", "y", "kid")}
        public.update(alg="ES256", use="sig")
        jwt.PyJWK.from_dict(public, algorithm="ES256")
        keys.append(public)
    return {"keys": keys}


def sign(payload, legacy_key):
    if algorithm() == "HS256":
        return jwt.encode(payload, legacy_key(), algorithm="HS256")
    kid = os.getenv("ATLAS_JWT_KEY_ID")
    path = os.getenv("ATLAS_JWT_PRIVATE_KEY_FILE")
    if not path or not kid:
        raise RuntimeError("ES256 issuance requires a private key file and key ID")
    private = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(private, ec.EllipticCurvePrivateKey) or not isinstance(private.curve, ec.SECP256R1):
        raise RuntimeError("ES256 requires a P-256 private key")
    public = next((key for key in public_jwks()["keys"] if key["kid"] == kid), None)
    if public is None or jwt.PyJWK.from_dict(public).key.public_numbers() != private.public_key().public_numbers():
        raise RuntimeError("Signing key does not match the provisioned verification key")
    return jwt.encode(payload, private, algorithm="ES256", headers={"kid": kid})


def verification_key(token, legacy_key):
    selected = algorithm()
    header = jwt.get_unverified_header(token)
    if header.get("alg") != selected or header.get("crit") or "jku" in header or "jwk" in header or "x5u" in header:
        raise jwt.InvalidTokenError("Unsupported token header")
    if selected == "HS256":
        return legacy_key(), selected
    kid = header.get("kid")
    if not isinstance(kid, str):
        raise jwt.InvalidTokenError("Missing token key ID")
    key = next((item for item in public_jwks()["keys"] if item["kid"] == kid), None)
    if key is None:
        raise jwt.InvalidTokenError("Unknown token key ID")
    return jwt.PyJWK.from_dict(key, algorithm="ES256").key, selected
