import base64
import ctypes

import pytest

from app.services.silent_lib import (
    SILENT_AUTH_LOGIN,
    SILENT_AUTH_REGISTER,
    SILENT_OK,
    SILENT_SUITE_HYBRID_MLDSA,
    SILENT_SUITE_HYBRID_SLHDSA,
    get_libsilent,
)


class _SuiteInfo(ctypes.Structure):
    _fields_ = [
        ("suite", ctypes.c_uint8),
        ("secret_len", ctypes.c_size_t),
        ("public_len", ctypes.c_size_t),
        ("kem_ct_len", ctypes.c_size_t),
        ("sig_len", ctypes.c_size_t),
        ("overhead", ctypes.c_size_t),
    ]


class _SilentIdentity:
    def __init__(self, suite: int):
        self.lib = get_libsilent()
        self._configure()
        self.info = _SuiteInfo()
        assert self.lib.silent_get_suite_info(suite, ctypes.byref(self.info)) == SILENT_OK

        sec = ctypes.create_string_buffer(self.info.secret_len)
        sec_len = ctypes.c_size_t()
        assert (
            self.lib.silent_generate(
                suite, sec, self.info.secret_len, ctypes.byref(sec_len)
            )
            == SILENT_OK
        )
        self.secret = sec.raw[: sec_len.value]

        self.handle = ctypes.c_void_p()
        assert (
            self.lib.silent_identity_create(
                self.secret, len(self.secret), ctypes.byref(self.handle)
            )
            == SILENT_OK
        )

        pub = ctypes.create_string_buffer(self.info.public_len)
        pub_len = ctypes.c_size_t()
        assert (
            self.lib.silent_identity_public(
                self.handle, pub, self.info.public_len, ctypes.byref(pub_len)
            )
            == SILENT_OK
        )
        self.public = pub.raw[: pub_len.value]

    def _configure(self):
        self.lib.silent_get_suite_info.argtypes = [
            ctypes.c_uint8,
            ctypes.POINTER(_SuiteInfo),
        ]
        self.lib.silent_get_suite_info.restype = ctypes.c_int

        self.lib.silent_generate.argtypes = [
            ctypes.c_uint8,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.silent_generate.restype = ctypes.c_int

        self.lib.silent_identity_create.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        self.lib.silent_identity_create.restype = ctypes.c_int

        self.lib.silent_identity_free.argtypes = [ctypes.c_void_p]
        self.lib.silent_identity_free.restype = None

        self.lib.silent_identity_public.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.silent_identity_public.restype = ctypes.c_int

        self.lib.silent_auth_sign.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint8,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self.lib.silent_auth_sign.restype = ctypes.c_int

    def auth_sign(self, purpose: int, alias: str, nonce: str) -> str:
        sig = ctypes.create_string_buffer(self.info.sig_len)
        sig_len = ctypes.c_size_t()
        alias_b = alias.encode("utf-8")
        nonce_b = nonce.encode("utf-8")
        assert (
            self.lib.silent_auth_sign(
                self.handle,
                purpose,
                alias_b,
                len(alias_b),
                nonce_b,
                len(nonce_b),
                sig,
                self.info.sig_len,
                ctypes.byref(sig_len),
            )
            == SILENT_OK
        )
        return base64.b64encode(sig.raw[: sig_len.value]).decode("ascii")

    def close(self):
        if self.handle:
            self.lib.silent_identity_free(self.handle)
            self.handle = None


@pytest.mark.parametrize(
    "suite,alias",
    [
        (SILENT_SUITE_HYBRID_MLDSA, "v2-mldsa-user"),
        (SILENT_SUITE_HYBRID_SLHDSA, "v2-slhdsa-user"),
    ],
)
def test_v2_auth_registration_and_login_hardened(client, suite, alias):
    user = _SilentIdentity(suite)
    other = _SilentIdentity(suite)
    try:
        pub_b64 = "sc2:" + base64.b64encode(user.public).decode("ascii")

        nonce = client.post("/auth/register-challenge", json={"alias": alias}).json()[
            "nonce"
        ]
        reg_proof = user.auth_sign(SILENT_AUTH_REGISTER, alias, nonce)

        # 1. Invalid ML-KEM-768 public key (all 0xFF coefficients >= q) rejected (400).
        bad_kem = bytearray(user.public)
        bad_kem[1 : 1 + 1184] = b"\xff" * 1184
        res = client.post(
            "/auth/register-complete",
            json={
                "alias": alias,
                "publicKey": "sc2:" + base64.b64encode(bytes(bad_kem)).decode("ascii"),
                "nonce": nonce,
                "signedNonce": reg_proof,
            },
        )
        assert res.status_code == 400

        # 2. Low-order all-zero X25519 public key rejected (400).
        bad_x25519 = bytearray(user.public)
        bad_x25519[1 + 1184 : 1 + 1184 + 32] = b"\x00" * 32
        res = client.post(
            "/auth/register-complete",
            json={
                "alias": alias,
                "publicKey": "sc2:"
                + base64.b64encode(bytes(bad_x25519)).decode("ascii"),
                "nonce": nonce,
                "signedNonce": reg_proof,
            },
        )
        assert res.status_code == 400

        # 3. Valid but substituted ML-KEM key fails bundle binding (401).
        swapped_kem = bytearray(user.public)
        swapped_kem[1 : 1 + 1184] = other.public[1 : 1 + 1184]
        res = client.post(
            "/auth/register-complete",
            json={
                "alias": alias,
                "publicKey": "sc2:"
                + base64.b64encode(bytes(swapped_kem)).decode("ascii"),
                "nonce": nonce,
                "signedNonce": reg_proof,
            },
        )
        assert res.status_code == 401

        # 4. Signature bound to wrong alias rejected (401).
        wrong_alias_proof = user.auth_sign(SILENT_AUTH_REGISTER, "other-alias", nonce)
        res = client.post(
            "/auth/register-complete",
            json={
                "alias": alias,
                "publicKey": pub_b64,
                "nonce": nonce,
                "signedNonce": wrong_alias_proof,
            },
        )
        assert res.status_code == 401

        # 5. Signature with LOGIN purpose cannot complete REGISTER (401).
        login_purpose_proof = user.auth_sign(SILENT_AUTH_LOGIN, alias, nonce)
        res = client.post(
            "/auth/register-complete",
            json={
                "alias": alias,
                "publicKey": pub_b64,
                "nonce": nonce,
                "signedNonce": login_purpose_proof,
            },
        )
        assert res.status_code == 401

        # 6. Malformed base64 signature rejected (400).
        res = client.post(
            "/auth/register-complete",
            json={
                "alias": alias,
                "publicKey": pub_b64,
                "nonce": nonce,
                "signedNonce": "!!!not-valid-base64!!!",
            },
        )
        assert res.status_code == 400

        # 7. Valid registration succeeds (201).
        res = client.post(
            "/auth/register-complete",
            json={
                "alias": alias,
                "publicKey": pub_b64,
                "nonce": nonce,
                "signedNonce": reg_proof,
            },
        )
        assert res.status_code == 201

        # 8. Login challenge cannot be used on register-complete (404).
        challenge = client.post("/auth/login-challenge", json={"alias": alias}).json()[
            "nonce"
        ]
        res = client.post(
            "/auth/register-complete",
            json={
                "alias": alias,
                "publicKey": pub_b64,
                "nonce": challenge,
                "signedNonce": user.auth_sign(SILENT_AUTH_REGISTER, alias, challenge),
            },
        )
        assert res.status_code in (400, 404)

        # 9. Registration signature replayed for login fails (401).
        res = client.post(
            "/auth/login-complete",
            json={"alias": alias, "nonce": challenge, "signedChallenge": reg_proof},
        )
        assert res.status_code == 401

        # 10. Signature over fresh challenge with REGISTER purpose fails login (401).
        wrong_purpose_login = user.auth_sign(SILENT_AUTH_REGISTER, alias, challenge)
        res = client.post(
            "/auth/login-complete",
            json={
                "alias": alias,
                "nonce": challenge,
                "signedChallenge": wrong_purpose_login,
            },
        )
        assert res.status_code == 401

        # 11. Fresh login with LOGIN purpose succeeds (200).
        login_proof = user.auth_sign(SILENT_AUTH_LOGIN, alias, challenge)
        res = client.post(
            "/auth/login-complete",
            json={"alias": alias, "nonce": challenge, "signedChallenge": login_proof},
        )
        assert res.status_code == 200
        assert "token" in res.json()
    finally:
        user.close()
        other.close()
