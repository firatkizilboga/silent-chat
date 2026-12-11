"""
RFC 8291 (aes128gcm) + RFC 8292 (VAPID) Web Push service for SilentChat.

Uses only `cryptography` (already installed via python-jose[cryptography]) and
the Python standard library. Payloads are strictly metadata-minimal wakeups —
message plaintext never touches Web Push.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import os
import socket
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import settings
from app.db import db

logger = logging.getLogger(__name__)

_VAPID_PUB_CONFIG_KEY = "vapid_public_key"
_VAPID_PRIV_CONFIG_KEY = "vapid_private_key"
_vapid_cache: Optional[Tuple[str, str]] = None
_vapid_lock = asyncio.Lock()
_background_tasks: set[asyncio.Task[Any]] = set()


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    cleaned = value.strip().replace("+", "-").replace("/", "_")
    padding = "=" * ((4 - len(cleaned) % 4) % 4)
    return base64.urlsafe_b64decode(cleaned + padding)


def generate_vapid_keypair() -> Tuple[str, str]:
    """Return (public_key_b64url, private_key_b64url) for a fresh P-256 VAPID keypair."""
    priv = ec.generate_private_key(ec.SECP256R1())
    priv_bytes = priv.private_numbers().private_value.to_bytes(32, "big")
    pub_bytes = priv.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    return b64url_encode(pub_bytes), b64url_encode(priv_bytes)


def _load_private_key(private_b64url: str) -> ec.EllipticCurvePrivateKey:
    raw = b64url_decode(private_b64url)
    if len(raw) != 32:
        raise ValueError("Invalid VAPID private key length")
    scalar = int.from_bytes(raw, "big")
    return ec.derive_private_key(scalar, ec.SECP256R1())


async def get_vapid_keys() -> Tuple[str, str]:
    """Return (public_key_b64url, private_key_b64url), generating and persisting if needed."""
    global _vapid_cache
    if settings.VAPID_PUBLIC_KEY and settings.VAPID_PRIVATE_KEY:
        return settings.VAPID_PUBLIC_KEY.strip(), settings.VAPID_PRIVATE_KEY.strip()

    if _vapid_cache is not None:
        return _vapid_cache

    async with _vapid_lock:
        if _vapid_cache is not None:
            return _vapid_cache

        pub = await db.get_server_config(_VAPID_PUB_CONFIG_KEY)
        priv = await db.get_server_config(_VAPID_PRIV_CONFIG_KEY)
        if pub and priv:
            _vapid_cache = (pub, priv)
            return _vapid_cache

        pub, priv = generate_vapid_keypair()
        await db.set_server_config(_VAPID_PUB_CONFIG_KEY, pub)
        await db.set_server_config(_VAPID_PRIV_CONFIG_KEY, priv)
        _vapid_cache = (pub, priv)
        logger.info("Generated and persisted new VAPID keypair for Web Push")
        return _vapid_cache


def validate_subscription_fields(endpoint: str, p256dh: str, auth: str) -> None:
    """Validate push subscription URL and client ECDH/auth keys."""
    if not isinstance(endpoint, str) or len(endpoint) > 2048:
        raise ValueError("Invalid push endpoint URL")

    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Push endpoint must use https://")
    if parsed.username or parsed.password:
        raise ValueError("Push endpoint must not contain credentials")

    host = parsed.hostname.lower()
    if host == "localhost" or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError("Push endpoint host is not allowed")

    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            raise ValueError("Push endpoint IP must be global")
    except ValueError as exc:
        if "global" in str(exc):
            raise

    ua_pub = b64url_decode(p256dh)
    if len(ua_pub) != 65 or ua_pub[0] != 0x04:
        raise ValueError("Invalid p256dh public key")
    ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_pub)

    auth_bytes = b64url_decode(auth)
    if len(auth_bytes) != 16:
        raise ValueError("Invalid Web Push auth secret length")


def build_vapid_auth_header(
    endpoint: str,
    public_b64url: str,
    private_b64url: str,
    subject: str,
    exp_seconds: int = 12 * 3600,
) -> str:
    """Build RFC 8292 `Authorization: vapid t=<jwt>, k=<pub>` header value."""
    parsed = urllib.parse.urlparse(endpoint)
    audience = f"{parsed.scheme}://{parsed.netloc}"

    header_b64 = b64url_encode(b'{"typ":"JWT","alg":"ES256"}')
    claims_json = json.dumps(
        {
            "aud": audience,
            "exp": int(time.time()) + exp_seconds,
            "sub": subject,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    claims_b64 = b64url_encode(claims_json)

    signing_input = f"{header_b64}.{claims_b64}".encode("ascii")
    priv_key = _load_private_key(private_b64url)
    der_sig = priv_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")

    token = f"{header_b64}.{claims_b64}.{b64url_encode(raw_sig)}"
    return f"vapid t={token}, k={public_b64url}"


def encrypt_webpush_payload(
    plaintext: bytes,
    p256dh_b64url: str,
    auth_b64url: str,
    *,
    as_private_b64url: Optional[str] = None,
    salt: Optional[bytes] = None,
) -> bytes:
    """Encrypt Web Push payload using RFC 8291 (`aes128gcm` content encoding)."""
    if len(plaintext) > 3800:
        raise ValueError("Web Push payload exceeds 4KB limit")

    ua_public = b64url_decode(p256dh_b64url)
    auth_secret = b64url_decode(auth_b64url)
    ua_pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)

    if as_private_b64url is not None:
        as_private = _load_private_key(as_private_b64url)
    else:
        as_private = ec.generate_private_key(ec.SECP256R1())

    as_public = as_private.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )

    ecdh_secret = as_private.exchange(ec.ECDH(), ua_pub_key)
    key_info = b"WebPush: info\x00" + ua_public + as_public
    ikm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=auth_secret,
        info=key_info,
    ).derive(ecdh_secret)

    content_salt = salt if salt is not None else os.urandom(16)
    if len(content_salt) != 16:
        raise ValueError("Salt must be 16 bytes")

    cek = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=content_salt,
        info=b"Content-Encoding: aes128gcm\x00",
    ).derive(ikm)

    nonce = HKDF(
        algorithm=hashes.SHA256(),
        length=12,
        salt=content_salt,
        info=b"Content-Encoding: nonce\x00",
    ).derive(ikm)

    ciphertext = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)
    header = content_salt + struct.pack(">I", 4096) + bytes([len(as_public)]) + as_public
    return header + ciphertext


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, "Redirects disallowed for Web Push", headers, fp)


def _assert_global_destination(endpoint: str) -> None:
    parsed = urllib.parse.urlparse(endpoint)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Invalid push endpoint")
    port = parsed.port or 443
    infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("Unable to resolve push endpoint host")
    for info in infos:
        ip_str = info[4][0]
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            raise ValueError(f"Blocked non-global push destination IP: {ip_str}")


def _post_webpush_sync(
    endpoint: str,
    body: bytes,
    auth_header: str,
    ttl: int = 86400,
    timeout: float = 10.0,
) -> int:
    _assert_global_destination(endpoint)
    headers = {
        "Authorization": auth_header,
        "Content-Type": "application/octet-stream",
        "Content-Encoding": "aes128gcm",
        "Content-Length": str(len(body)),
        "TTL": str(ttl),
        "Urgency": "high",
    }
    req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(resp.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


async def _deliver_single(
    sub: Dict[str, Any],
    plaintext: bytes,
    vapid_pub: str,
    vapid_priv: str,
) -> None:
    endpoint = sub["endpoint"]
    try:
        body = encrypt_webpush_payload(plaintext, sub["p256dh"], sub["auth"])
        auth_header = build_vapid_auth_header(
            endpoint,
            vapid_pub,
            vapid_priv,
            settings.VAPID_SUBJECT,
        )
        status_code = await asyncio.to_thread(_post_webpush_sync, endpoint, body, auth_header)
        if status_code in (404, 410):
            logger.info("Removing expired Web Push subscription (%d)", status_code)
            await db.delete_push_subscription_by_endpoint(endpoint)
        elif status_code >= 400:
            logger.warning("Web Push delivery returned HTTP %d", status_code)
    except Exception as exc:
        logger.warning("Web Push delivery error: %s", exc)


async def send_push_to_user(recipient_alias: str, payload: Dict[str, Any]) -> None:
    """Deliver a metadata-only Web Push notification to all subscriptions of recipient_alias."""
    subs = await db.get_push_subscriptions(recipient_alias)
    if not subs:
        return

    vapid_pub, vapid_priv = await get_vapid_keys()
    plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    await asyncio.gather(
        *(_deliver_single(sub, plaintext, vapid_pub, vapid_priv) for sub in subs),
        return_exceptions=True,
    )


def schedule_push_to_user(recipient_alias: str, payload: Dict[str, Any]) -> None:
    """Fire-and-forget background push task tracked to prevent GC cancellation."""
    task = asyncio.create_task(send_push_to_user(recipient_alias, payload))
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)
