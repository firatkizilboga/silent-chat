"""Thin ctypes binding to compiled libsilent.so (zero Python crypto duplication)."""

from __future__ import annotations

import ctypes
import ctypes.util
import os
from functools import lru_cache
from pathlib import Path

SILENT_OK = 0
SILENT_ERR_BAD_ARG = -1
SILENT_ERR_OVERLAP = -2
SILENT_ERR_BUFFER_TOO_SMALL = -3
SILENT_ERR_BAD_SUITE = -4
SILENT_ERR_BAD_KEY = -5
SILENT_ERR_AUTH_FAILED = -6
SILENT_ERR_DECRYPT_FAILED = -7
SILENT_ERR_CRYPTO = -8
SILENT_ERR_OOM = -9

SILENT_SUITE_HYBRID_MLDSA = 1
SILENT_SUITE_HYBRID_SLHDSA = 2
SILENT_SUITE_DEFAULT = 2

SILENT_AUTH_REGISTER = 1
SILENT_AUTH_LOGIN = 2

SILENT_MAX_SECRET = 145
SILENT_MAX_PUBLIC = 3169
SILENT_MAX_SIGNATURE = 17088


class InvalidAuthSignature(Exception):
    """Raised when libsilent rejects an authentication signature."""


class _SuiteInfo(ctypes.Structure):
    _fields_ = [
        ("suite", ctypes.c_uint8),
        ("secret_len", ctypes.c_size_t),
        ("public_len", ctypes.c_size_t),
        ("kem_ct_len", ctypes.c_size_t),
        ("sig_len", ctypes.c_size_t),
        ("overhead", ctypes.c_size_t),
    ]


def _candidate_library_paths() -> list[str]:
    candidates: list[str] = []
    env_path = os.environ.get("LIBSILENT_PATH", "").strip()
    if env_path:
        candidates.append(env_path)

    repo_root = Path(__file__).resolve().parents[3]
    repo_lib = repo_root / "libsilent" / "build" / "libsilent.so"
    if repo_lib.is_file():
        candidates.append(str(repo_lib))

    found = ctypes.util.find_library("silent")
    if found:
        candidates.append(found)

    candidates.append("libsilent.so")
    return candidates


@lru_cache(maxsize=1)
def get_libsilent() -> ctypes.CDLL:
    last_error: OSError | None = None
    for path in _candidate_library_paths():
        try:
            lib = ctypes.CDLL(path)
            break
        except OSError as exc:
            last_error = exc
    else:
        raise RuntimeError(
            "Unable to load libsilent.so. Build libsilent or set LIBSILENT_PATH."
        ) from last_error

    lib.silent_get_suite_info.argtypes = [ctypes.c_uint8, ctypes.POINTER(_SuiteInfo)]
    lib.silent_get_suite_info.restype = ctypes.c_int

    lib.silent_generate.argtypes = [
        ctypes.c_uint8,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.silent_generate.restype = ctypes.c_int

    lib.silent_identity_create.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.silent_identity_create.restype = ctypes.c_int

    lib.silent_identity_free.argtypes = [ctypes.c_void_p]
    lib.silent_identity_free.restype = None

    lib.silent_identity_public.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.silent_identity_public.restype = ctypes.c_int

    lib.silent_auth_sign.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint8,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.silent_auth_sign.restype = ctypes.c_int

    lib.silent_public_validate.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.silent_public_validate.restype = ctypes.c_int

    lib.silent_auth_verify.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_uint8,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    lib.silent_auth_verify.restype = ctypes.c_int
    return lib


def generate_keypair(suite: int = SILENT_SUITE_DEFAULT) -> tuple[bytes, bytes]:
    """Generates a raw (secret_bytes, public_bundle_bytes) pair via libsilent.so."""
    lib = get_libsilent()
    sec_buf = ctypes.create_string_buffer(SILENT_MAX_SECRET)
    sec_len = ctypes.c_size_t(0)
    if lib.silent_generate(suite, sec_buf, SILENT_MAX_SECRET, ctypes.byref(sec_len)) != SILENT_OK:
        raise RuntimeError("silent_generate failed")
    secret = sec_buf.raw[: sec_len.value]

    ident = ctypes.c_void_p()
    if lib.silent_identity_create(secret, len(secret), ctypes.byref(ident)) != SILENT_OK:
        raise RuntimeError("silent_identity_create failed")
    try:
        pub_buf = ctypes.create_string_buffer(SILENT_MAX_PUBLIC)
        pub_len = ctypes.c_size_t(0)
        if lib.silent_identity_public(ident, pub_buf, SILENT_MAX_PUBLIC, ctypes.byref(pub_len)) != SILENT_OK:
            raise RuntimeError("silent_identity_public failed")
        return secret, pub_buf.raw[: pub_len.value]
    finally:
        lib.silent_identity_free(ident)


def auth_sign(secret: bytes, purpose: int, alias: bytes, nonce: bytes) -> bytes:
    """Signs an authentication challenge using compiled libsilent.so."""
    lib = get_libsilent()
    ident = ctypes.c_void_p()
    if lib.silent_identity_create(secret, len(secret), ctypes.byref(ident)) != SILENT_OK:
        raise RuntimeError("silent_identity_create failed")
    try:
        sig_buf = ctypes.create_string_buffer(SILENT_MAX_SIGNATURE)
        sig_len = ctypes.c_size_t(0)
        rc = lib.silent_auth_sign(
            ident,
            purpose,
            alias,
            len(alias),
            nonce,
            len(nonce),
            sig_buf,
            SILENT_MAX_SIGNATURE,
            ctypes.byref(sig_len),
        )
        if rc != SILENT_OK:
            raise RuntimeError(f"silent_auth_sign failed (status={rc})")
        return sig_buf.raw[: sig_len.value]
    finally:
        lib.silent_identity_free(ident)


def public_validate(pub: bytes) -> int:
    lib = get_libsilent()
    return int(lib.silent_public_validate(pub, len(pub)))


def auth_verify(
    pub: bytes,
    purpose: int,
    alias: bytes,
    nonce: bytes,
    sig: bytes,
) -> int:
    lib = get_libsilent()
    return int(
        lib.silent_auth_verify(
            pub,
            len(pub),
            purpose,
            alias,
            len(alias),
            nonce,
            len(nonce),
            sig,
            len(sig),
        )
    )
