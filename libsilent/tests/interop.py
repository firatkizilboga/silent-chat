"""Run with: python3 interop.py path/to/libsilent.so path/to/silent.mjs."""
import base64
import ctypes
import json
import subprocess
import sys
from pathlib import Path

SILENT_OK = 0
SILENT_ERR_AUTH_FAILED = -6
SILENT_SUITE_HYBRID_MLDSA = 1
SILENT_SUITE_HYBRID_SLHDSA = 2
SILENT_AUTH_REGISTER = 1
SILENT_AUTH_LOGIN = 2
SILENT_MAX_SECRET = 145
SILENT_MAX_PUBLIC = 3169
SILENT_MAX_SIGNATURE = 17088


class SuiteInfo(ctypes.Structure):
    _fields_ = [
        ("suite", ctypes.c_uint8),
        ("secret_len", ctypes.c_size_t),
        ("public_len", ctypes.c_size_t),
        ("kem_ct_len", ctypes.c_size_t),
        ("sig_len", ctypes.c_size_t),
        ("overhead", ctypes.c_size_t),
    ]


lib = ctypes.CDLL(sys.argv[1])
lib.silent_version.restype = ctypes.c_uint32
lib.silent_get_suite_info.argtypes = [ctypes.c_uint8, ctypes.POINTER(SuiteInfo)]
lib.silent_get_suite_info.restype = ctypes.c_int
lib.silent_generate.argtypes = [
    ctypes.c_uint8, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
]
lib.silent_generate.restype = ctypes.c_int
lib.silent_identity_create.argtypes = [
    ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p),
]
lib.silent_identity_create.restype = ctypes.c_int
lib.silent_identity_free.argtypes = [ctypes.c_void_p]
lib.silent_identity_public.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
]
lib.silent_identity_public.restype = ctypes.c_int
lib.silent_public_validate.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
lib.silent_public_validate.restype = ctypes.c_int
lib.silent_seal.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint8,
    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
lib.silent_seal.restype = ctypes.c_int
lib.silent_open.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint8,
    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
lib.silent_open.restype = ctypes.c_int
lib.silent_auth_sign.argtypes = [
    ctypes.c_void_p, ctypes.c_uint8, ctypes.c_char_p, ctypes.c_size_t,
    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
lib.silent_auth_sign.restype = ctypes.c_int
lib.silent_auth_verify.argtypes = [
    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint8,
    ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
    ctypes.c_char_p, ctypes.c_size_t,
]
lib.silent_auth_verify.restype = ctypes.c_int

assert lib.silent_version() == 0x00020000
wasm = Path(sys.argv[2]).resolve().as_uri()
encode = lambda data: base64.b64encode(data).decode("ascii")


def js(request):
    result = subprocess.run(
        ["node", str(Path(__file__).with_name("interop.mjs")), wasm],
        input=json.dumps(request), text=True, capture_output=True, check=True,
    )
    return json.loads(result.stdout)


def suite_info(suite):
    info = SuiteInfo()
    assert lib.silent_get_suite_info(suite, ctypes.byref(info)) == SILENT_OK
    return info


payload = bytes(range(256)) + b"\0silent-v2"

for native_suite in (SILENT_SUITE_HYBRID_MLDSA, SILENT_SUITE_HYBRID_SLHDSA):
    ninfo = suite_info(native_suite)
    sec_buf = ctypes.create_string_buffer(SILENT_MAX_SECRET)
    sec_len = ctypes.c_size_t(0)
    assert lib.silent_generate(native_suite, sec_buf, SILENT_MAX_SECRET, ctypes.byref(sec_len)) == SILENT_OK
    native_secret = sec_buf.raw[:sec_len.value]

    nid = ctypes.c_void_p(0)
    assert lib.silent_identity_create(native_secret, len(native_secret), ctypes.byref(nid)) == SILENT_OK
    try:
        pub_buf = ctypes.create_string_buffer(SILENT_MAX_PUBLIC)
        pub_len = ctypes.c_size_t(0)
        assert lib.silent_identity_public(nid, pub_buf, SILENT_MAX_PUBLIC, ctypes.byref(pub_len)) == SILENT_OK
        native_pub = pub_buf.raw[:pub_len.value]

        for wasm_suite in (SILENT_SUITE_HYBRID_MLDSA, SILENT_SUITE_HYBRID_SLHDSA):
            winfo = suite_info(wasm_suite)
            peer = js({"op": "generate", "suite": wasm_suite})
            wasm_pub = base64.b64decode(peer["public"])
            assert lib.silent_public_validate(wasm_pub, len(wasm_pub)) == SILENT_OK

            wire = ctypes.create_string_buffer(ninfo.overhead + len(payload))
            wire_len = ctypes.c_size_t(0)
            assert lib.silent_seal(
                nid, wasm_pub, len(wasm_pub), 1, payload, len(payload),
                wire, len(wire), ctypes.byref(wire_len),
            ) == SILENT_OK

            reply = js({
                "op": "open_and_reply",
                "peer_secret": peer["secret"],
                "sender_public": encode(native_pub),
                "wire": encode(wire.raw[:wire_len.value]),
                "open_context": 1,
                "reply_context": 2,
            })
            assert base64.b64decode(reply["opened"]) == payload
            incoming = base64.b64decode(reply["wire"])

            out = ctypes.create_string_buffer(len(payload))
            out_len = ctypes.c_size_t(0)
            assert lib.silent_open(
                nid, wasm_pub, len(wasm_pub), 2, incoming, len(incoming),
                out, len(out), ctypes.byref(out_len),
            ) == SILENT_OK
            assert out.raw[:out_len.value] == payload

            # Verify 1-bit tampering fails with AUTH_FAILED and zeroes out
            for off in (0, winfo.sig_len, winfo.sig_len + 4, winfo.sig_len + 1124, len(incoming) - 1):
                changed = bytearray(incoming)
                changed[off] ^= 1
                out_mut = ctypes.create_string_buffer(b"\xA5" * len(payload), len(payload))
                out_len_m = ctypes.c_size_t(99)
                st = lib.silent_open(
                    nid, wasm_pub, len(wasm_pub), 2, bytes(changed), len(changed),
                    out_mut, len(out_mut), ctypes.byref(out_len_m),
                )
                assert st == SILENT_ERR_AUTH_FAILED and out_len_m.value == 0
                assert out_mut.raw == b"\x00" * len(payload)
    finally:
        lib.silent_identity_free(nid)

print("Native and WASM v2 interoperability (Suite 1 & Suite 2 + cross-suite) passed.")
