import base64
import secrets

import pytest
from fastapi.testclient import TestClient

from app.services.silent_lib import (
    SILENT_AUTH_LOGIN,
    SILENT_AUTH_REGISTER,
    SILENT_SUITE_DEFAULT,
    auth_sign,
    generate_keypair,
)


def unique_alias(prefix="user"):
    return f"{prefix}_{secrets.token_hex(4)}"


def generate_v2_keys(suite: int = SILENT_SUITE_DEFAULT):
    """Generates a new libsilent v2 (secret_bytes, public_bundle_bytes) pair."""
    return generate_keypair(suite)


def serialize_public_key(public_bundle: bytes) -> str:
    """Serializes a raw libsilent public bundle to sc2: format."""
    return "sc2:" + base64.b64encode(public_bundle).decode("ascii")


def sign_auth_challenge(secret: bytes, purpose: int, alias: str, nonce: bytes) -> bytes:
    """Signs a registration or login challenge via libsilent."""
    return auth_sign(secret, purpose, alias.encode("utf-8"), nonce)


@pytest.fixture(scope="function")
def registered_user(client: TestClient):
    """Fixture to create and register a v2 user, returning keys and alias."""
    secret_key, public_bundle = generate_v2_keys()
    alias = unique_alias("fixture")

    response = client.post("/auth/register-challenge", json={"alias": alias})
    assert response.status_code == 200
    nonce = response.json()["nonce"].encode("utf-8")

    signature = sign_auth_challenge(secret_key, SILENT_AUTH_REGISTER, alias, nonce)

    response = client.post(
        "/auth/register-complete",
        json={
            "alias": alias,
            "nonce": nonce.decode("utf-8"),
            "publicKey": serialize_public_key(public_bundle),
            "signedNonce": base64.b64encode(signature).decode("ascii"),
        },
    )
    assert response.status_code == 201

    return {"secret_key": secret_key, "public_key": public_bundle, "alias": alias}


def test_health_check(client: TestClient):
    response = client.get("/")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_register_challenge_endpoint_succeeds(client: TestClient):
    alias = unique_alias("challenge")
    response = client.post("/auth/register-challenge", json={"alias": alias})
    assert response.status_code == 200
    assert "nonce" in response.json()


def test_full_registration_flow(client: TestClient):
    secret_key, public_bundle = generate_v2_keys()
    alias = unique_alias("full_flow")

    response = client.post("/auth/register-challenge", json={"alias": alias})
    assert response.status_code == 200
    nonce = response.json()["nonce"].encode("utf-8")

    signature = sign_auth_challenge(secret_key, SILENT_AUTH_REGISTER, alias, nonce)

    response = client.post(
        "/auth/register-complete",
        json={
            "alias": alias,
            "nonce": nonce.decode("utf-8"),
            "publicKey": serialize_public_key(public_bundle),
            "signedNonce": base64.b64encode(signature).decode("ascii"),
        },
    )
    assert response.status_code == 201
    assert response.json()["message"] == "User registered successfully"


def test_legacy_pem_public_key_rejected(client: TestClient):
    """Legacy non-sc2 PEM keys are rejected outright."""
    alias = unique_alias("legacy_pem")
    response = client.post("/auth/register-challenge", json={"alias": alias})
    assert response.status_code == 200
    nonce = response.json()["nonce"]

    response = client.post(
        "/auth/register-complete",
        json={
            "alias": alias,
            "nonce": nonce,
            "publicKey": "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----",
            "signedNonce": base64.b64encode(b"legacy").decode("ascii"),
        },
    )
    assert response.status_code == 400


def test_login_flow(client: TestClient, registered_user):
    alias = registered_user["alias"]
    secret_key = registered_user["secret_key"]

    response = client.post("/auth/login-challenge", json={"alias": alias})
    assert response.status_code == 200
    challenge = response.json()["nonce"].encode("utf-8")

    signed_challenge = sign_auth_challenge(secret_key, SILENT_AUTH_LOGIN, alias, challenge)

    response = client.post(
        "/auth/login-complete",
        json={
            "alias": alias,
            "nonce": challenge.decode("utf-8"),
            "signedChallenge": base64.b64encode(signed_challenge).decode("ascii"),
        },
    )
    assert response.status_code == 200
    assert "token" in response.json()


def test_register_with_bad_signature(client: TestClient):
    _, public_bundle = generate_v2_keys()
    alias = unique_alias("bad_sig")

    response = client.post("/auth/register-challenge", json={"alias": alias})
    assert response.status_code == 200

    bad_signature = base64.b64encode(b"this is not a valid signature").decode("ascii")

    response = client.post(
        "/auth/register-complete",
        json={
            "alias": alias,
            "nonce": response.json()["nonce"],
            "publicKey": serialize_public_key(public_bundle),
            "signedNonce": bad_signature,
        },
    )
    assert response.status_code == 401


def test_login_with_bad_signature(client: TestClient, registered_user):
    alias = registered_user["alias"]

    response = client.post("/auth/login-challenge", json={"alias": alias})
    assert response.status_code == 200
    nonce = response.json()["nonce"]

    bad_signature = base64.b64encode(b"this is not a valid signature").decode("ascii")

    response = client.post(
        "/auth/login-complete",
        json={
            "alias": alias,
            "nonce": nonce,
            "signedChallenge": bad_signature,
        },
    )
    assert response.status_code == 401
