import base64

from app.services.silent_lib import SILENT_AUTH_LOGIN, SILENT_AUTH_REGISTER
from tests.test_auth import generate_v2_keys, serialize_public_key, sign_auth_challenge, unique_alias


def get_authenticated_user(client, alias_prefix):
    secret_key, public_key = generate_v2_keys()
    alias = unique_alias(alias_prefix)

    resp = client.post("/auth/register-challenge", json={"alias": alias})
    if resp.status_code != 200:
        raise RuntimeError(f"Registration challenge failed: {resp.text}")
    nonce_str = resp.json()["nonce"]
    sig = sign_auth_challenge(secret_key, SILENT_AUTH_REGISTER, alias, nonce_str.encode("utf-8"))

    resp = client.post(
        "/auth/register-complete",
        json={
            "alias": alias,
            "nonce": nonce_str,
            "publicKey": serialize_public_key(public_key),
            "signedNonce": base64.b64encode(sig).decode("ascii"),
        },
    )
    if resp.status_code != 201:
        raise RuntimeError(f"Registration complete failed: {resp.text}")

    resp = client.post("/auth/login-challenge", json={"alias": alias})
    if resp.status_code != 200:
        raise RuntimeError(f"Login challenge failed: {resp.text}")
    login_nonce = resp.json()["nonce"]
    sig = sign_auth_challenge(secret_key, SILENT_AUTH_LOGIN, alias, login_nonce.encode("utf-8"))

    resp = client.post(
        "/auth/login-complete",
        json={
            "alias": alias,
            "nonce": login_nonce,
            "signedChallenge": base64.b64encode(sig).decode("ascii"),
        },
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Login complete failed: {resp.text}")

    return {"alias": alias, "token": resp.json()["token"]}


def test_large_message_crash(client):
    alice = get_authenticated_user(client, "alice_crash")
    bob = get_authenticated_user(client, "bob_crash")
    headers = {"Authorization": f"Bearer {alice['token']}"}

    large_payload = "A" * (10 * 1024 * 1024)
    response = client.post(
        "/messages",
        json={
            "recipientAlias": bob["alias"],
            "type": "TEXT",
            "encryptedMessage": large_payload,
            "signature": "fake_sig",
        },
        headers=headers,
    )
    assert response.status_code == 202
