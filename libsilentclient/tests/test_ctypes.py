#!/usr/bin/env python3
"""Verify libsilentclient.so C ABI cleanly via Python ctypes."""

import ctypes
import http.server
import json
import threading
from pathlib import Path

LIB_PATH = Path(__file__).resolve().parents[1] / "build" / "libsilentclient.so"
lib = ctypes.CDLL(str(LIB_PATH))


class KdfParams(ctypes.Structure):
    _fields_ = [
        ("mem_kib", ctypes.c_uint32),
        ("iterations", ctypes.c_uint32),
        ("lanes", ctypes.c_uint32),
    ]


lib.sc_version.restype = ctypes.c_uint32
lib.sc_free.argtypes = [ctypes.c_void_p]
lib.sc_client_create.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
lib.sc_client_create.restype = ctypes.c_int
lib.sc_client_free.argtypes = [ctypes.c_void_p]
lib.sc_client_set_kdf_params.argtypes = [ctypes.c_void_p, ctypes.POINTER(KdfParams)]
lib.sc_client_set_kdf_params.restype = ctypes.c_int
lib.sc_client_create_identity.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
lib.sc_client_create_identity.restype = ctypes.c_int
lib.sc_client_export_state.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.POINTER(ctypes.c_uint8)),
    ctypes.POINTER(ctypes.c_size_t),
]
lib.sc_client_export_state.restype = ctypes.c_int
lib.sc_client_import_state.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_uint8),
    ctypes.c_size_t,
    ctypes.c_char_p,
]
lib.sc_client_import_state.restype = ctypes.c_int
lib.sc_client_get_status_json.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
lib.sc_client_get_status_json.restype = ctypes.c_int
lib.sc_client_authenticate.argtypes = [ctypes.c_void_p]
lib.sc_client_authenticate.restype = ctypes.c_int
lib.sc_client_pump_http_native.argtypes = [
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.c_int,
    ctypes.POINTER(ctypes.c_int),
]
lib.sc_client_pump_http_native.restype = ctypes.c_int


def status_json(client):
    ptr = ctypes.c_void_p()
    assert lib.sc_client_get_status_json(client, ctypes.byref(ptr)) == 0
    raw = ctypes.cast(ptr, ctypes.c_char_p).value.decode("utf-8")
    lib.sc_free(ptr)
    return json.loads(raw)


def main():
    assert lib.sc_version() == 0x00010000
    kdf = KdfParams(256, 1, 1)

    c1 = ctypes.c_void_p()
    assert lib.sc_client_create(b"https://silentchat-api.firatkizilboga.com", ctypes.byref(c1)) == 0
    assert lib.sc_client_set_kdf_params(c1, ctypes.byref(kdf)) == 0
    assert lib.sc_client_create_identity(c1, b"py_tester", b"secret-pass") == 0

    s1 = status_json(c1)
    assert s1["unlocked"] is True
    assert s1["alias"] == "py_tester"
    assert s1["publicKey"].startswith("sc2:")

    blob_ptr = ctypes.POINTER(ctypes.c_uint8)()
    blob_len = ctypes.c_size_t()
    assert lib.sc_client_export_state(c1, ctypes.byref(blob_ptr), ctypes.byref(blob_len)) == 0
    assert blob_len.value > 64

    c2 = ctypes.c_void_p()
    assert lib.sc_client_create(b"https://silentchat-api.firatkizilboga.com", ctypes.byref(c2)) == 0
    assert lib.sc_client_import_state(c2, blob_ptr, blob_len.value, b"wrong") == -4
    assert lib.sc_client_import_state(c2, blob_ptr, blob_len.value, b"secret-pass") == 0

    s2 = status_json(c2)
    assert s2["alias"] == s1["alias"]
    assert s2["publicKey"] == s1["publicKey"]

    lib.sc_free(blob_ptr)
    lib.sc_client_free(c1)
    lib.sc_client_free(c2)

    # Also test sc_client_pump_http_native over a real local TCP HTTP/1.1 socket
    class MiniRelay(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8"))
            if self.path == "/auth/register-challenge":
                resp = json.dumps({"nonce": "tcp-reg-nonce"}).encode()
                code = 200
            elif self.path == "/auth/register-complete":
                assert body["alias"] == "tcp_user" and body["publicKey"].startswith("sc2:")
                resp = json.dumps({"message": "ok"}).encode()
                code = 201
            elif self.path == "/auth/login-challenge":
                resp = json.dumps({"nonce": "tcp-login-nonce"}).encode()
                code = 200
            elif self.path == "/auth/login-complete":
                assert body["alias"] == "tcp_user" and body["signedChallenge"]
                resp = json.dumps({"token": "tcp-jwt-ok"}).encode()
                code = 200
            else:
                resp = b"{}"
                code = 404
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MiniRelay)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        c3 = ctypes.c_void_p()
        url = f"http://127.0.0.1:{port}".encode("utf-8")
        assert lib.sc_client_create(url, ctypes.byref(c3)) == 0
        assert lib.sc_client_set_kdf_params(c3, ctypes.byref(kdf)) == 0
        assert lib.sc_client_create_identity(c3, b"tcp_user", b"pw") == 0
        assert lib.sc_client_authenticate(c3) == 0
        processed = ctypes.c_int(0)
        assert lib.sc_client_pump_http_native(c3, None, 5000, ctypes.byref(processed)) == 0
        assert processed.value == 4  # reg-challenge -> reg-complete -> login-challenge -> login-complete
        assert status_json(c3)["hasToken"] is True
        lib.sc_client_free(c3)
    finally:
        srv.shutdown()
        srv.server_close()

    print("PYTHON CTYPES + NATIVE TCP HTTP TEST PASSED!")


if __name__ == "__main__":
    main()
