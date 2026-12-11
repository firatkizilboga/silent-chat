import json
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from app.services.webpush import (
    b64url_decode,
    b64url_encode,
    build_vapid_auth_header,
    encrypt_webpush_payload,
    generate_vapid_keypair,
    validate_subscription_fields,
)


def test_rfc8291_section5_test_vector():
    """Verify exact byte-for-byte compliance with RFC 8291 Section 5 aes128gcm test vector."""
    plaintext = b"When I grow up, I want to be a watermelon"
    ua_public = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
    auth_secret = "BTBZMqHH6r4Tts7J_aSIgg"
    as_private = "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"
    salt = b64url_decode("DGv6ra1nlYgDCS1FRnbzlw")

    expected = (
        "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml"
        "mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT"
        "pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
    )

    body = encrypt_webpush_payload(
        plaintext,
        ua_public,
        auth_secret,
        as_private_b64url=as_private,
        salt=salt,
    )
    assert b64url_encode(body) == expected


def test_vapid_jwt_signature_verifies():
    pub, priv = generate_vapid_keypair()
    header_val = build_vapid_auth_header(
        "https://web.push.apple.com/QHVl...",
        pub,
        priv,
        "mailto:noreply@firatkizilboga.com",
    )
    assert header_val.startswith("vapid t=")
    assert f", k={pub}" in header_val

    token = header_val.split("t=", 1)[1].split(",", 1)[0]
    h_b64, c_b64, sig_b64 = token.split(".")
    claims = json.loads(b64url_decode(c_b64))
    assert claims["aud"] == "https://web.push.apple.com"
    assert claims["sub"] == "mailto:noreply@firatkizilboga.com"

    raw_sig = b64url_decode(sig_b64)
    assert len(raw_sig) == 64
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    der_sig = encode_dss_signature(r, s)

    pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b64url_decode(pub))
    pub_key.verify(der_sig, f"{h_b64}.{c_b64}".encode("ascii"), ec.ECDSA(hashes.SHA256()))


def test_ssrf_endpoint_validation():
    ua_public = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
    auth_secret = "BTBZMqHH6r4Tts7J_aSIgg"

    validate_subscription_fields("https://fcm.googleapis.com/fcm/send/abc", ua_public, auth_secret)

    for bad in [
        "http://fcm.googleapis.com/fcm/send/abc",
        "https://localhost:8000/hook",
        "https://127.0.0.1/hook",
        "https://192.168.1.5/hook",
        "https://internal.local/hook",
    ]:
        try:
            validate_subscription_fields(bad, ua_public, auth_secret)
            assert False, f"Expected ValueError for {bad}"
        except ValueError:
            pass
