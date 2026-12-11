from fastapi.testclient import TestClient
import pytest
from app.services.silent_lib import SILENT_AUTH_LOGIN, SILENT_AUTH_REGISTER
from tests.test_auth import generate_v2_keys, sign_auth_challenge, serialize_public_key, unique_alias
import base64

@pytest.fixture(scope="function")
def registered_alice(client: TestClient):
    secret_key, public_key = generate_v2_keys()
    alias = unique_alias("alice")
    resp = client.post("/auth/register-challenge", json={"alias": alias})
    nonce = resp.json()['nonce'].encode('utf-8')
    sig = sign_auth_challenge(secret_key, SILENT_AUTH_REGISTER, alias, nonce)
    client.post("/auth/register-complete", json={
        "alias": alias,
        "nonce": nonce.decode('utf-8'),
        "publicKey": serialize_public_key(public_key),
        "signedNonce": base64.b64encode(sig).decode('utf-8')
    })
    return {"secret_key": secret_key, "public_key": public_key, "alias": alias}

@pytest.fixture(scope="function")
def registered_bob(client: TestClient):
    secret_key, public_key = generate_v2_keys()
    alias = unique_alias("bob")
    resp = client.post("/auth/register-challenge", json={"alias": alias})
    nonce = resp.json()['nonce'].encode('utf-8')
    sig = sign_auth_challenge(secret_key, SILENT_AUTH_REGISTER, alias, nonce)
    client.post("/auth/register-complete", json={
        "alias": alias,
        "nonce": nonce.decode('utf-8'),
        "publicKey": serialize_public_key(public_key),
        "signedNonce": base64.b64encode(sig).decode('utf-8')
    })
    return {"secret_key": secret_key, "public_key": public_key, "alias": alias}


def get_jwt_for_user(client: TestClient, user_details):
    resp = client.post("/auth/login-challenge", json={"alias": user_details["alias"]})
    nonce = resp.json()["nonce"].encode('utf-8')
    sig = sign_auth_challenge(user_details["secret_key"], SILENT_AUTH_LOGIN, user_details["alias"], nonce)
    resp = client.post("/auth/login-complete", json={
        "alias": user_details["alias"],
        "nonce": nonce.decode('utf-8'),
        "signedChallenge": base64.b64encode(sig).decode('utf-8')
    })
    return resp.json()["token"]

def test_get_public_key_unauthenticated(client: TestClient):
    response = client.get("/keys/some_user")
    assert response.status_code == 401 # Should be Unauthorized without a token

def test_get_public_key_authenticated(client: TestClient, registered_alice, registered_bob):
    """
    Tests that Alice (authenticated) can retrieve Bob's public key.
    """
    alice_token = get_jwt_for_user(client, registered_alice)
    headers = {"Authorization": f"Bearer {alice_token}"}
    
    response = client.get(f"/keys/{registered_bob['alias']}", headers=headers)
    
    assert response.status_code == 200
    response_data = response.json()
    assert response_data["alias"] == registered_bob["alias"]
    assert response_data["publicKey"] == serialize_public_key(registered_bob["public_key"])

def test_send_message_unauthenticated(client: TestClient):
    response = client.post("/messages", json={})
    assert response.status_code == 401

def test_legacy_key_exchange_type_rejected(client: TestClient, registered_alice, registered_bob):
    """Legacy KEY_EXCHANGE message type is rejected in v2."""
    alice_token = get_jwt_for_user(client, registered_alice)
    headers = {"Authorization": f"Bearer {alice_token}"}

    payload = {
        "recipientAlias": registered_bob['alias'],
        "type": "KEY_EXCHANGE",
        "encryptedMessage": "LEGACY_KEY_EXCHANGE_PAYLOAD",
        "signature": "LEGACY_SIGNATURE"
    }
    response = client.post("/messages", json=payload, headers=headers)
    assert response.status_code == 422

def test_get_messages_unauthenticated(client: TestClient):
    response = client.get("/messages")
    assert response.status_code == 401

def test_get_messages_authenticated(client: TestClient, registered_bob):
    """
    Tests retrieving messages for Bob.
    """
    bob_token = get_jwt_for_user(client, registered_bob)
    headers = {"Authorization": f"Bearer {bob_token}"}
    response = client.get("/messages?timeout_seconds=0", headers=headers)
    assert response.status_code == 200
    assert isinstance(response.json(), list)

def test_user_cannot_get_others_messages(client: TestClient, registered_alice, registered_bob):
    """
    Tests that a user can only retrieve messages addressed to them.
    """
    # 1. Alice sends a message to Bob
    alice_token = get_jwt_for_user(client, registered_alice)
    payload = {
        "recipientAlias": registered_bob['alias'],
        "type": "TEXT",
        "encryptedMessage": "...",
        "signature": "..."
    }
    response = client.post("/messages", json=payload, headers={"Authorization": f"Bearer {alice_token}"})
    assert response.status_code == 202

    # 2. Bob logs in and should see one message
    bob_token = get_jwt_for_user(client, registered_bob)
    response = client.get("/messages", headers={"Authorization": f"Bearer {bob_token}"})
    assert response.status_code == 200
    bob_messages = response.json()
    assert len(bob_messages) == 1
    assert bob_messages[0]['senderAlias'] == registered_alice['alias']

    # 3. Alice logs in again and should see zero messages
    alice_token_again = get_jwt_for_user(client, registered_alice)
    response = client.get("/messages?timeout_seconds=0", headers={"Authorization": f"Bearer {alice_token_again}"})
    assert response.status_code == 200
    alice_messages = response.json()
    assert len(alice_messages) == 0

def test_get_messages_since_filter(client: TestClient, registered_alice, registered_bob):
    """
    Tests that the 'since' parameter correctly filters messages by ID.
    """
    # 1. Alice sends a first message to Bob
    alice_token = get_jwt_for_user(client, registered_alice)
    client.post("/messages", json={
        "recipientAlias": registered_bob['alias'], "type": "TEXT",
        "encryptedMessage": "message1", "signature": "..."
    }, headers={"Authorization": f"Bearer {alice_token}"})

    # 2. Bob fetches all messages to get the first message's ID
    bob_token = get_jwt_for_user(client, registered_bob)
    response = client.get("/messages", headers={"Authorization": f"Bearer {bob_token}"})
    assert response.status_code == 200
    messages = response.json()
    assert len(messages) >= 1
    first_message_id = messages[-1]["id"]

    # 3. Alice sends a second message
    client.post("/messages", json={
        "recipientAlias": registered_bob['alias'], "type": "TEXT",
        "encryptedMessage": "message2", "signature": "..."
    }, headers={"Authorization": f"Bearer {alice_token}"})

    # 4. Bob fetches messages 'since' the first message ID
    response = client.get(f"/messages?since={first_message_id}", headers={"Authorization": f"Bearer {bob_token}"})
    
    # 5. Bob should only see the second message
    assert response.status_code == 200
    messages = response.json()
    assert len(messages) == 1
    assert messages[0]["encryptedMessage"] == "message2"


def test_send_file_message(client: TestClient, registered_alice, registered_bob):
    """
    Tests sending a FILE type message.
    """
    alice_token = get_jwt_for_user(client, registered_alice)
    headers = {"Authorization": f"Bearer {alice_token}"}

    payload = {
        "recipientAlias": registered_bob['alias'],
        "type": "FILE",
        "encryptedMessage": "BASE64_ENCRYPTED_FILE_CONTENT",
        "signature": "BASE64_SIGNATURE"
    }
    response = client.post("/messages", json=payload, headers=headers)
    assert response.status_code == 202


def test_retrieve_file_as_recipient(client: TestClient, registered_alice, registered_bob):
    """
    Tests that the recipient can retrieve file content.
    """
    alice_token = get_jwt_for_user(client, registered_alice)
    
    # Alice sends a file to Bob
    payload = {
        "recipientAlias": registered_bob['alias'],
        "type": "FILE",
        "encryptedMessage": "ENCRYPTED_IMAGE_DATA_HERE",
        "signature": "SIG"
    }
    client.post("/messages", json=payload, headers={"Authorization": f"Bearer {alice_token}"})
    
    # Bob fetches messages
    bob_token = get_jwt_for_user(client, registered_bob)
    response = client.get("/messages", headers={"Authorization": f"Bearer {bob_token}"})
    messages = response.json()
    
    # Find the FILE message
    import json
    file_message = [m for m in messages if m["type"] == "FILE"][0]
    file_ref = json.loads(file_message["encryptedMessage"])
    file_id = file_ref["fileId"]
    
    # Bob retrieves the file
    response = client.get(f"/files/{file_id}", headers={"Authorization": f"Bearer {bob_token}"})
    assert response.status_code == 200
    assert response.json()["encryptedContent"] == "ENCRYPTED_IMAGE_DATA_HERE"


def test_retrieve_file_as_sender(client: TestClient, registered_alice, registered_bob):
    """
    Tests that the sender can also retrieve the file they sent.
    """
    alice_token = get_jwt_for_user(client, registered_alice)
    
    # Alice sends a file to Bob
    payload = {
        "recipientAlias": registered_bob['alias'],
        "type": "FILE",
        "encryptedMessage": "SENDER_CAN_ACCESS_THIS",
        "signature": "SIG"
    }
    client.post("/messages", json=payload, headers={"Authorization": f"Bearer {alice_token}"})
    
    # Bob fetches messages to get the file ID
    bob_token = get_jwt_for_user(client, registered_bob)
    response = client.get("/messages", headers={"Authorization": f"Bearer {bob_token}"})
    messages = response.json()
    
    import json
    file_message = [m for m in messages if m["type"] == "FILE"][0]
    file_ref = json.loads(file_message["encryptedMessage"])
    file_id = file_ref["fileId"]
    
    # Alice (sender) can also retrieve the file
    response = client.get(f"/files/{file_id}", headers={"Authorization": f"Bearer {alice_token}"})
    assert response.status_code == 200


def test_retrieve_file_unauthorized(client: TestClient, registered_alice, registered_bob):
    """
    Tests that a third party cannot access files they're not part of.
    """
    # Register a third user (Charlie)
    secret_key, public_key = generate_v2_keys()
    charlie_alias = unique_alias("charlie")
    resp = client.post("/auth/register-challenge", json={"alias": charlie_alias})
    nonce = resp.json()['nonce'].encode('utf-8')
    sig = sign_auth_challenge(secret_key, SILENT_AUTH_REGISTER, charlie_alias, nonce)
    client.post("/auth/register-complete", json={
        "alias": charlie_alias,
        "nonce": nonce.decode('utf-8'),
        "publicKey": serialize_public_key(public_key),
        "signedNonce": base64.b64encode(sig).decode('utf-8')
    })

    charlie_details = {"secret_key": secret_key, "public_key": public_key, "alias": charlie_alias}
    
    alice_token = get_jwt_for_user(client, registered_alice)
    
    # Alice sends a file to Bob
    payload = {
        "recipientAlias": registered_bob['alias'],
        "type": "FILE",
        "encryptedMessage": "SECRET_FILE_CONTENT",
        "signature": "SIG"
    }
    client.post("/messages", json=payload, headers={"Authorization": f"Bearer {alice_token}"})
    
    # Bob fetches messages to get the file ID
    bob_token = get_jwt_for_user(client, registered_bob)
    response = client.get("/messages", headers={"Authorization": f"Bearer {bob_token}"})
    messages = response.json()
    
    import json
    file_message = [m for m in messages if m["type"] == "FILE"][0]
    file_ref = json.loads(file_message["encryptedMessage"])
    file_id = file_ref["fileId"]
    
    # Charlie tries to access the file - should be denied
    charlie_token = get_jwt_for_user(client, charlie_details)
    response = client.get(f"/files/{file_id}", headers={"Authorization": f"Bearer {charlie_token}"})
    assert response.status_code == 403


def test_expired_files_cleanup(client: TestClient, registered_alice, registered_bob):
    """
    Files older than the retention window (48h / 2 days) are automatically deleted,
    while recent files remain accessible.
    """
    import asyncio
    import json
    import aiosqlite
    from datetime import datetime, timedelta, UTC
    from app.db import db

    alice_token = get_jwt_for_user(client, registered_alice)
    bob_token = get_jwt_for_user(client, registered_bob)

    for content, sig in (("OLD_FILE_BLOB", "SIG_OLD"), ("FRESH_FILE_BLOB", "SIG_FRESH")):
        resp = client.post(
            "/messages",
            json={
                "recipientAlias": registered_bob["alias"],
                "type": "FILE",
                "encryptedMessage": content,
                "signature": sig,
            },
            headers={"Authorization": f"Bearer {alice_token}"},
        )
        assert resp.status_code == 202

    msgs = client.get("/messages", headers={"Authorization": f"Bearer {bob_token}"}).json()
    file_ids = [
        json.loads(m["encryptedMessage"])["fileId"]
        for m in msgs
        if m["type"] == "FILE"
    ]
    assert len(file_ids) == 2
    old_id, fresh_id = file_ids

    # Backdate the first file to 49 hours ago
    expired_ts = (datetime.now(UTC) - timedelta(hours=49)).isoformat()

    async def _backdate_and_cleanup():
        async with aiosqlite.connect(db.db_name) as conn:
            await conn.execute(
                "UPDATE files SET createdAt = ? WHERE id = ?",
                (expired_ts, old_id),
            )
            await conn.commit()
        return await db.delete_expired_files(retention_hours=48)

    deleted = asyncio.run(_backdate_and_cleanup())
    assert deleted == 1

    # Expired file is gone (404), fresh file is still downloadable (200)
    resp_old = client.get(f"/files/{old_id}", headers={"Authorization": f"Bearer {bob_token}"})
    assert resp_old.status_code == 404

    resp_fresh = client.get(f"/files/{fresh_id}", headers={"Authorization": f"Bearer {bob_token}"})
    assert resp_fresh.status_code == 200
    assert resp_fresh.json()["encryptedContent"] == "FRESH_FILE_BLOB"


@pytest.mark.parametrize("kind", ["TEXT", "FILE"])
def test_retry_commits_and_notifies_once(client, registered_alice, registered_bob, kind, monkeypatch):
    from unittest.mock import AsyncMock, Mock
    from app.apis import messaging

    send = AsyncMock()
    push = Mock()
    monkeypatch.setattr(messaging.manager, "send_personal_message", send)
    monkeypatch.setattr(messaging, "schedule_push_to_user", push)
    headers = {"Authorization": f"Bearer {get_jwt_for_user(client, registered_alice)}"}
    payload = {
        "recipientAlias": registered_bob["alias"],
        "type": kind,
        "clientMsgId": "retry-one",
        "encryptedMessage": "first",
        "signature": "sig1",
    }
    receipts = []
    for body in (payload, dict(payload, encryptedMessage="resealed", signature="sig2")):
        response = client.post("/messages", json=body, headers=headers)
        assert response.status_code == 202
        receipts.append(response.json())
    assert receipts[0] == receipts[1]
    send.assert_awaited_once()
    push.assert_called_once()

    # Two intentional sends with identical content must stay separate.
    assert client.post("/messages", json=dict(payload, clientMsgId="another"), headers=headers).status_code == 202
    recipient = {"Authorization": f"Bearer {get_jwt_for_user(client, registered_bob)}"}
    messages = client.get("/messages?timeout_seconds=0", headers=recipient).json()
    assert [m["signature"] for m in messages] == ["sig1", "sig1"]
    assert messages[0]["id"] == receipts[0]["id"]
    assert messages[0]["serverTimestamp"] == receipts[0]["serverTimestamp"]
    query = {"sentClientIds": ["another"], "receivedIds": [messages[0]["id"]]}
    sender_times = client.post("/messages/times", json=query, headers=headers).json()
    recipient_times = client.post("/messages/times", json=query, headers=recipient).json()
    assert [row["id"] for row in sender_times] == [messages[1]["id"]]
    assert [row["id"] for row in recipient_times] == [messages[0]["id"]]
    if kind == "FILE":
        import json
        file_id = json.loads(messages[0]["encryptedMessage"])["fileId"]
        assert client.get(f"/files/{file_id}", headers=recipient).json()["encryptedContent"] == "first"
