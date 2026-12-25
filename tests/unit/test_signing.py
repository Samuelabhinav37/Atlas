import json
import time

import jwt
import pytest
from atlas.auth.signing import public_jwks
from atlas.auth.tokens import InvalidTokenError, issue_user_token, verify_user_token
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


@pytest.fixture
def keys(monkeypatch, tmp_path):
    private = ec.generate_private_key(ec.SECP256R1())
    private_path = tmp_path / "signing.pem"
    private_path.write_bytes(private.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(private.public_key()))
    public.update(kid="first", alg="ES256", use="sig")
    jwks_path = tmp_path / "jwks.json"
    jwks_path.write_text(json.dumps({"keys": [public]}))
    monkeypatch.setenv("ATLAS_JWT_ALGORITHM", "ES256")
    monkeypatch.setenv("ATLAS_JWT_KEY_ID", "first")
    monkeypatch.setenv("ATLAS_JWT_PRIVATE_KEY_FILE", str(private_path))
    monkeypatch.setenv("ATLAS_JWT_JWKS_FILE", str(jwks_path))
    monkeypatch.setenv("ATLAS_JWT_ISSUER", "https://issuer.test")
    return private, jwks_path, public


def test_es256_verification_needs_no_private_key(keys, monkeypatch):
    token = issue_user_token("alice", ["sql_query:execute"], tenant_id="tenant-a")
    monkeypatch.delenv("ATLAS_JWT_PRIVATE_KEY_FILE")
    assert verify_user_token(token).tenant_id == "tenant-a"
    assert jwt.get_unverified_header(token)["kid"] == "first"
    assert "d" not in public_jwks()["keys"][0]


def test_rotation_removes_old_key(keys):
    _, path, public = keys
    token = issue_user_token("alice", [])
    public["kid"] = "replacement"
    path.write_text(json.dumps({"keys": [public]}))
    with pytest.raises(InvalidTokenError, match="Unknown"):
        verify_user_token(token)


@pytest.mark.parametrize("headers", [{"kid": "unknown"}, {"kid": "first", "jku": "https://evil.test"}])
def test_untrusted_header_cannot_select_remote_key(keys, headers):
    private, _, _ = keys
    token = jwt.encode({"sub": "alice", "aud": "atlas-gateway", "iat": int(time.time()),
                        "exp": int(time.time()) + 100, "iss": "https://issuer.test"},
                       private, algorithm="ES256", headers=headers)
    with pytest.raises(InvalidTokenError):
        verify_user_token(token)


def test_es256_rejects_hmac_algorithm_confusion(keys, monkeypatch):
    monkeypatch.setenv("ATLAS_JWT_SECRET", "test-secret-for-unit-tests-only-32bytes-min")
    token = jwt.encode({"sub": "alice"}, "test-secret-for-unit-tests-only-32bytes-min", algorithm="HS256")
    with pytest.raises(InvalidTokenError):
        verify_user_token(token)


def test_private_jwk_is_never_published(keys):
    _, path, public = keys
    public["d"] = "private-value"
    path.write_text(json.dumps({"keys": [public]}))
    with pytest.raises(RuntimeError):
        public_jwks()


@pytest.mark.parametrize("overrides", [{"exp": None}, {"scopes": "admin:all"}, {"tenant_id": []}])
def test_malformed_claims_rejected(monkeypatch, overrides):
    monkeypatch.setenv("ATLAS_JWT_ALGORITHM", "HS256")
    monkeypatch.setenv("ATLAS_JWT_SECRET", "test-secret-for-unit-tests-only-32bytes-min")
    payload = {"sub": "alice", "aud": "atlas-gateway", "iat": int(time.time()), "exp": int(time.time()) + 100}
    payload.update(overrides)
    if payload.get("exp") is None:
        payload.pop("exp")
    token = jwt.encode(payload, "test-secret-for-unit-tests-only-32bytes-min", algorithm="HS256")
    with pytest.raises(InvalidTokenError):
        verify_user_token(token)
