#!/usr/bin/env python3
"""
silent-cli — Post-quantum end-to-end encrypted SilentChat CLI.

Delegates 100% of cryptographic operations to compiled libsilent.so via ctypes
(ML-KEM-768 + X25519 hybrid KEM, SLH-DSA-SHA2-128f signatures,
HKDF-SHA-512, AES-256-GCM with AAD). Zero external Python dependencies.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

# ---------------------------------------------------------------------------
# libsilent C ABI wrapper (ctypes)
# ---------------------------------------------------------------------------

SILENT_OK = 0
SILENT_ERR_BAD_ARG = -1
SILENT_ERR_OVERLAP = -2
SILENT_ERR_BUFFER_TOO_SMALL = -3
SILENT_ERR_BAD_SUITE = -4
SILENT_ERR_BAD_KEY = -5
SILENT_ERR_AUTH_FAILED = -6
SILENT_ERR_DECRYPT_FAILED = -7
SILENT_ERR_CRYPTO = -8
SILENT_ERR_ALLOC = -9

SILENT_SUITE_HYBRID_SLHDSA = 2
SILENT_SUITE_DEFAULT = SILENT_SUITE_HYBRID_SLHDSA

SILENT_AUTH_REGISTER = 1
SILENT_AUTH_LOGIN = 2

CONTEXT_MAP = {
    "TEXT": 1,
    "FILE": 2,
    "SELF_SYNC": 3,
}

SUITE_NAMES = {
    SILENT_SUITE_HYBRID_SLHDSA: "Suite 2 (ML-KEM-768 + X25519 + SLH-DSA-SHA2-128f)",
}


class SilentSuiteInfo(ctypes.Structure):
    _fields_ = [
        ("suite_id", ctypes.c_uint8),
        ("secret_len", ctypes.c_size_t),
        ("public_len", ctypes.c_size_t),
        ("kem_ct_len", ctypes.c_size_t),
        ("sig_len", ctypes.c_size_t),
        ("overhead", ctypes.c_size_t),
    ]


class SilentError(RuntimeError):
    pass


class KeyPinMismatchError(SilentError):
    pass


class LibSilent:
    def __init__(self, lib_path: Optional[str] = None):
        path = self._resolve_library(lib_path)
        self._lib = ctypes.CDLL(str(path))
        self._bind()

    @staticmethod
    def _resolve_library(explicit: Optional[str]) -> Path:
        candidates: list[Path] = []
        if explicit:
            candidates.append(Path(explicit))
        env_path = os.environ.get("LIBSILENT_PATH")
        if env_path:
            candidates.append(Path(env_path))
        repo_root = Path(__file__).resolve().parent.parent
        candidates.extend(
            [
                repo_root / "libsilent" / "build" / "libsilent.so",
                repo_root / "libsilent" / "build" / "libsilent.dylib",
                Path("/usr/local/lib/libsilent.so"),
                Path("/usr/lib/libsilent.so"),
            ]
        )
        for p in candidates:
            if p.is_file():
                return p
        searched = ", ".join(str(p) for p in candidates)
        raise SilentError(
            f"Could not find libsilent shared library. Checked: {searched}. "
            "Build libsilent or pass --lib / set LIBSILENT_PATH."
        )

    def _bind(self) -> None:
        c = self._lib
        c.silent_get_suite_info.argtypes = [ctypes.c_uint8, ctypes.POINTER(SilentSuiteInfo)]
        c.silent_get_suite_info.restype = ctypes.c_int

        c.silent_generate.argtypes = [
            ctypes.c_uint8,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.silent_generate.restype = ctypes.c_int

        c.silent_identity_create.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        c.silent_identity_create.restype = ctypes.c_int

        c.silent_identity_free.argtypes = [ctypes.c_void_p]
        c.silent_identity_free.restype = None

        c.silent_identity_suite.argtypes = [ctypes.c_void_p]
        c.silent_identity_suite.restype = ctypes.c_uint8

        c.silent_identity_public.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.silent_identity_public.restype = ctypes.c_int

        c.silent_public_validate.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        c.silent_public_validate.restype = ctypes.c_int

        c.silent_auth_sign.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint8,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.silent_auth_sign.restype = ctypes.c_int

        c.silent_seal.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint8,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.silent_seal.restype = ctypes.c_int

        c.silent_open.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint8,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.silent_open.restype = ctypes.c_int

    def suite_info(self, suite_id: int) -> SilentSuiteInfo:
        info = SilentSuiteInfo()
        rc = self._lib.silent_get_suite_info(ctypes.c_uint8(suite_id), ctypes.byref(info))
        if rc != SILENT_OK:
            raise SilentError(f"Unsupported suite {suite_id} (rc={rc})")
        return info

    def generate_secret(self, suite_id: int = SILENT_SUITE_DEFAULT) -> bytes:
        info = self.suite_info(suite_id)
        buf = (ctypes.c_uint8 * info.secret_len)()
        out_len = ctypes.c_size_t(0)
        rc = self._lib.silent_generate(
            ctypes.c_uint8(suite_id), buf, info.secret_len, ctypes.byref(out_len)
        )
        if rc != SILENT_OK or out_len.value != info.secret_len:
            raise SilentError(f"silent_generate failed (rc={rc})")
        try:
            return bytes(buf[: out_len.value])
        finally:
            ctypes.memset(buf, 0, info.secret_len)

    def validate_public(self, pub_bytes: bytes) -> SilentSuiteInfo:
        if not pub_bytes:
            raise SilentError("Empty public key")
        c_pub = (ctypes.c_uint8 * len(pub_bytes)).from_buffer_copy(pub_bytes)
        rc = self._lib.silent_public_validate(c_pub, len(pub_bytes))
        if rc != SILENT_OK:
            raise SilentError(f"Invalid sc2 public key bundle (rc={rc})")
        return self.suite_info(pub_bytes[0])

    def open_identity(self, secret_bytes: bytes) -> "SilentIdentity":
        return SilentIdentity(self, secret_bytes)


class SilentIdentity:
    def __init__(self, lib: LibSilent, secret_bytes: bytes):
        self._lib = lib
        self._handle = ctypes.c_void_p(0)
        c_sec = (ctypes.c_uint8 * len(secret_bytes)).from_buffer_copy(secret_bytes)
        try:
            rc = lib._lib.silent_identity_create(
                c_sec, len(secret_bytes), ctypes.byref(self._handle)
            )
            if rc != SILENT_OK or not self._handle.value:
                raise SilentError(f"silent_identity_create failed (rc={rc})")
        finally:
            ctypes.memset(c_sec, 0, len(secret_bytes))

        self.suite_id = int(lib._lib.silent_identity_suite(self._handle))
        self.info = lib.suite_info(self.suite_id)

        pub_buf = (ctypes.c_uint8 * self.info.public_len)()
        pub_len = ctypes.c_size_t(0)
        rc = lib._lib.silent_identity_public(
            self._handle, pub_buf, self.info.public_len, ctypes.byref(pub_len)
        )
        if rc != SILENT_OK or pub_len.value != self.info.public_len:
            self.close()
            raise SilentError(f"silent_identity_public failed (rc={rc})")
        self.public_bytes = bytes(pub_buf[: pub_len.value])
        self.public_bundle = "sc2:" + base64.b64encode(self.public_bytes).decode("ascii")

    def close(self) -> None:
        if self._handle and self._handle.value:
            self._lib._lib.silent_identity_free(self._handle)
            self._handle = ctypes.c_void_p(0)

    def __enter__(self) -> "SilentIdentity":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def auth_sign(self, purpose: int, alias: str, nonce: str) -> str:
        alias_b = alias.encode("utf-8")
        nonce_b = nonce.encode("utf-8")
        c_alias = (ctypes.c_uint8 * len(alias_b)).from_buffer_copy(alias_b)
        c_nonce = (ctypes.c_uint8 * len(nonce_b)).from_buffer_copy(nonce_b)
        sig_buf = (ctypes.c_uint8 * self.info.sig_len)()
        sig_len = ctypes.c_size_t(0)
        rc = self._lib._lib.silent_auth_sign(
            self._handle,
            ctypes.c_uint8(purpose),
            c_alias,
            len(alias_b),
            c_nonce,
            len(nonce_b),
            sig_buf,
            self.info.sig_len,
            ctypes.byref(sig_len),
        )
        if rc != SILENT_OK or sig_len.value != self.info.sig_len:
            raise SilentError(f"silent_auth_sign failed (rc={rc})")
        return base64.b64encode(bytes(sig_buf[: sig_len.value])).decode("ascii")

    def seal(self, recipient_bundle: str, msg_type: str, plaintext: bytes) -> tuple[str, str]:
        if msg_type not in CONTEXT_MAP:
            raise SilentError(f"Unsupported message type: {msg_type}")
        rec_bytes = decode_sc2(recipient_bundle)
        self._lib.validate_public(rec_bytes)

        out_cap = self.info.overhead + len(plaintext)
        out_buf = (ctypes.c_uint8 * out_cap)()
        out_len = ctypes.c_size_t(0)
        c_rec = (ctypes.c_uint8 * len(rec_bytes)).from_buffer_copy(rec_bytes)
        if plaintext:
            c_pt = (ctypes.c_uint8 * len(plaintext)).from_buffer_copy(plaintext)
            pt_ptr: Any = c_pt
        else:
            pt_ptr = None

        rc = self._lib._lib.silent_seal(
            self._handle,
            c_rec,
            len(rec_bytes),
            ctypes.c_uint8(CONTEXT_MAP[msg_type]),
            pt_ptr,
            len(plaintext),
            out_buf,
            out_cap,
            ctypes.byref(out_len),
        )
        if rc != SILENT_OK or out_len.value != out_cap:
            raise SilentError(f"silent_seal failed (rc={rc})")

        wire = bytes(out_buf[: out_len.value])
        sig_b64 = base64.b64encode(wire[: self.info.sig_len]).decode("ascii")
        body_b64 = base64.b64encode(wire[self.info.sig_len :]).decode("ascii")
        return body_b64, sig_b64

    def open(
        self, sender_bundle: str, msg_type: str, body_b64: str, sig_b64: str
    ) -> bytes:
        if msg_type not in CONTEXT_MAP:
            raise SilentError(f"Unsupported message type: {msg_type}")
        sender_bytes = decode_sc2(sender_bundle)
        sender_info = self._lib.validate_public(sender_bytes)

        sig_bytes = base64.b64decode(sig_b64, validate=True)
        body_bytes = base64.b64decode(body_b64, validate=True)
        body_overhead = sender_info.overhead - sender_info.sig_len
        if len(sig_bytes) != sender_info.sig_len or len(body_bytes) < body_overhead:
            raise SilentError("Malformed envelope length")

        wire = sig_bytes + body_bytes
        pt_len = len(body_bytes) - body_overhead
        c_sender = (ctypes.c_uint8 * len(sender_bytes)).from_buffer_copy(sender_bytes)
        c_wire = (ctypes.c_uint8 * len(wire)).from_buffer_copy(wire)
        out_len = ctypes.c_size_t(0)
        if pt_len > 0:
            out_buf = (ctypes.c_uint8 * pt_len)()
            out_ptr: Any = out_buf
        else:
            out_buf = None
            out_ptr = None

        rc = self._lib._lib.silent_open(
            self._handle,
            c_sender,
            len(sender_bytes),
            ctypes.c_uint8(CONTEXT_MAP[msg_type]),
            c_wire,
            len(wire),
            out_ptr,
            pt_len,
            ctypes.byref(out_len),
        )
        if rc != SILENT_OK or out_len.value != pt_len:
            raise SilentError(f"Envelope verification/decryption failed (rc={rc})")
        return bytes(out_buf[: out_len.value]) if out_buf is not None else b""


def decode_sc2(bundle: str) -> bytes:
    if not isinstance(bundle, str) or not bundle.startswith("sc2:"):
        raise SilentError("Expected sc2: key bundle")
    try:
        return base64.b64decode(bundle[4:].strip(), validate=True)
    except Exception as exc:
        raise SilentError(f"Invalid base64 in sc2 bundle: {exc}") from exc


def key_fingerprint(bundle: str) -> str:
    raw = decode_sc2(bundle)
    digest = hashlib.sha256(raw).hexdigest()
    return ":".join(digest[i : i + 4] for i in range(0, 32, 4))


def validate_alias(alias: str) -> str:
    if not alias or len(alias) > 64 or not re.match(r"^[a-z0-9._:-]+$", alias):
        raise SilentError(
            "Invalid alias: must be 1-64 chars of lowercase letters, digits, '.', '_', ':', '-'"
        )
    if alias in (".", ".."):
        raise SilentError("Invalid alias")
    return alias


# ---------------------------------------------------------------------------
# Local Storage (atomic 0600 files + SQLite chatlog & TOFU key pinning)
# ---------------------------------------------------------------------------


def ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)


def write_private_file(path: Path, content: str, mode: int = 0o600) -> None:
    ensure_private_dir(path.parent)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.chmod(fd, mode)
        data = content.encode("utf-8")
        view = memoryview(data)
        written = 0
        while written < len(data):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write")
            written += n
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    os.replace(tmp, path)


class LocalStore:
    def __init__(self, data_dir: Path, alias: str):
        self.root_dir = data_dir
        self.alias = validate_alias(alias)
        self.user_dir = data_dir / "identities" / self.alias
        ensure_private_dir(self.root_dir)
        ensure_private_dir(self.root_dir / "identities")
        ensure_private_dir(self.user_dir)

        self.secret_path = self.user_dir / "secret.sc2"
        self.public_path = self.user_dir / "public.sc2"
        self.token_path = self.user_dir / "token"
        self.db_path = self.user_dir / "chat.db"

        if not self.db_path.exists():
            fd = os.open(str(self.db_path), os.O_RDWR | os.O_CREAT, 0o600)
            os.close(fd)
        else:
            os.chmod(self.db_path, 0o600)

        self.conn = sqlite3.connect(str(self.db_path))
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS peer_keys (
                peer TEXT PRIMARY KEY,
                public_key TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                pinned_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages (
                local_id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id INTEGER,
                peer TEXT NOT NULL,
                sender TEXT NOT NULL,
                msg_type TEXT NOT NULL DEFAULT 'TEXT',
                body TEXT NOT NULL,
                timestamp REAL NOT NULL,
                signature TEXT UNIQUE NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_messages_peer_ts
                ON messages(peer, timestamp, local_id);
            CREATE INDEX IF NOT EXISTS idx_messages_ts
                ON messages(timestamp, local_id);
            """
        )
        self.conn.commit()

    def has_identity(self) -> bool:
        return self.secret_path.is_file()

    def save_identity(self, secret_bytes: bytes, public_bundle: str, force: bool = False) -> None:
        if self.secret_path.exists() and not force:
            raise SilentError(
                f"Identity '{self.alias}' already exists at {self.secret_path}. "
                "Use --force to overwrite."
            )
        encoded = "sc2:" + base64.b64encode(secret_bytes).decode("ascii") + "\n"
        write_private_file(self.secret_path, encoded, mode=0o600)
        write_private_file(self.public_path, public_bundle + "\n", mode=0o644)
        self.set_default_alias(self.root_dir, self.alias)

    def load_secret_bytes(self) -> bytes:
        if not self.secret_path.is_file():
            raise SilentError(
                f"No local identity found for '{self.alias}' at {self.secret_path}. "
                f"Run: silent-cli init {self.alias}"
            )
        raw = self.secret_path.read_text(encoding="utf-8").strip()
        return decode_sc2(raw)

    def save_token(self, token: str) -> None:
        write_private_file(self.token_path, token.strip() + "\n", mode=0o600)

    def load_token(self) -> Optional[str]:
        if not self.token_path.is_file():
            return None
        tok = self.token_path.read_text(encoding="utf-8").strip()
        return tok or None

    def get_last_message_id(self) -> int:
        row = self.conn.execute(
            "SELECT value FROM meta WHERE key = 'last_message_id'"
        ).fetchone()
        return int(row["value"]) if row else 0

    def set_last_message_id(self, msg_id: int) -> None:
        current = self.get_last_message_id()
        if msg_id > current:
            self.conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES ('last_message_id', ?)",
                (str(msg_id),),
            )
            self.conn.commit()

    def get_pinned_key(self, peer: str) -> Optional[str]:
        row = self.conn.execute(
            "SELECT public_key FROM peer_keys WHERE peer = ?", (peer,)
        ).fetchone()
        return str(row["public_key"]) if row else None

    def pin_peer_key(self, peer: str, public_key: str) -> str:
        fp = key_fingerprint(public_key)
        existing = self.conn.execute(
            "SELECT public_key, fingerprint FROM peer_keys WHERE peer = ?", (peer,)
        ).fetchone()
        if existing:
            if existing["public_key"] != public_key:
                raise KeyPinMismatchError(
                    f"SECURITY WARNING: public key for @{peer} changed! "
                    f"Pinned={existing['fingerprint']} Received={fp}"
                )
            return str(existing["public_key"])
        self.conn.execute(
            "INSERT INTO peer_keys(peer, public_key, fingerprint, pinned_at) VALUES (?, ?, ?, ?)",
            (peer, public_key, fp, time.time()),
        )
        self.conn.commit()
        return public_key

    def list_pinned_keys(self) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                "SELECT peer, public_key, fingerprint, pinned_at FROM peer_keys ORDER BY peer ASC"
            ).fetchall()
        )

    def add_message(
        self,
        *,
        server_id: Optional[int],
        peer: str,
        sender: str,
        msg_type: str,
        body: str,
        timestamp: float,
        signature: str,
    ) -> bool:
        cur = self.conn.execute(
            """
            INSERT OR IGNORE INTO messages
                (server_id, peer, sender, msg_type, body, timestamp, signature)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (server_id, peer, sender, msg_type, body, timestamp, signature),
        )
        self.conn.commit()
        return cur.rowcount > 0

    def query_logs(
        self,
        *,
        peer: Optional[str] = None,
        sender: Optional[str] = None,
        since_ts: Optional[float] = None,
        until_ts: Optional[float] = None,
        search: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
        reverse: bool = False,
    ) -> list[sqlite3.Row]:
        clauses: list[str] = []
        params: list[Any] = []
        if peer:
            clauses.append("peer = ?")
            params.append(peer)
        if sender:
            clauses.append("sender = ?")
            params.append(sender)
        if since_ts is not None:
            clauses.append("timestamp >= ?")
            params.append(since_ts)
        if until_ts is not None:
            clauses.append("timestamp <= ?")
            params.append(until_ts)
        if search:
            clauses.append("body LIKE ?")
            params.append(f"%{search}%")

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        if reverse:
            sql = f"SELECT * FROM messages {where} ORDER BY timestamp DESC, local_id DESC"
            if limit > 0:
                sql += " LIMIT ? OFFSET ?"
                params.extend([limit, offset])
            return list(self.conn.execute(sql, params).fetchall())

        # Chronological (oldest -> newest), taking the most recent `limit` rows
        if limit > 0:
            sql = (
                f"SELECT * FROM ("
                f"  SELECT * FROM messages {where} ORDER BY timestamp DESC, local_id DESC LIMIT ? OFFSET ?"
                f") ORDER BY timestamp ASC, local_id ASC"
            )
            params.extend([limit, offset])
        else:
            sql = f"SELECT * FROM messages {where} ORDER BY timestamp ASC, local_id ASC"
        return list(self.conn.execute(sql, params).fetchall())

    def list_chat_peers(self) -> list[sqlite3.Row]:
        return list(
            self.conn.execute(
                """
                SELECT peer, COUNT(*) AS count, MAX(timestamp) AS last_ts
                FROM messages
                GROUP BY peer
                ORDER BY last_ts DESC
                """
            ).fetchall()
        )

    @staticmethod
    def set_default_alias(data_dir: Path, alias: str) -> None:
        write_private_file(data_dir / "current_alias", alias + "\n", mode=0o600)

    @staticmethod
    def get_default_alias(data_dir: Path) -> Optional[str]:
        p = data_dir / "current_alias"
        if not p.is_file():
            return None
        val = p.read_text(encoding="utf-8").strip()
        return val or None


# ---------------------------------------------------------------------------
# HTTP Client (zero external dependencies)
# ---------------------------------------------------------------------------


class HttpError(SilentError):
    def __init__(self, status: int, body: str):
        self.status = status
        self.body = body
        super().__init__(f"HTTP {status}: {body}")


class SilentClient:
    def __init__(
        self,
        server_url: str,
        store: LocalStore,
        identity: SilentIdentity,
        lib: LibSilent,
    ):
        self.server_url = server_url.rstrip("/")
        self.store = store
        self.identity = identity
        self.lib = lib
        self.token: Optional[str] = store.load_token()

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[dict[str, Any]] = None,
        *,
        auth: bool = False,
        timeout: float = 35.0,
        _retried: bool = False,
    ) -> Any:
        url = f"{self.server_url}{path}"
        headers = {"Accept": "application/json", "User-Agent": "silent-cli/2.0"}
        data: Optional[bytes] = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if auth:
            if not self.token:
                self.login()
            headers["Authorization"] = f"Bearer {self.token}"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            body = err.read().decode("utf-8", errors="replace")
            if err.code == 401 and auth and not _retried:
                self.login()
                return self._request(
                    method, path, payload, auth=True, timeout=timeout, _retried=True
                )
            raise HttpError(err.code, body) from err
        except urllib.error.URLError as err:
            raise SilentError(f"Connection failed ({url}): {err.reason}") from err

    def register(self) -> bool:
        """Register this identity with the server. Returns True if newly registered, False if already taken."""
        try:
            chal = self._request(
                "POST", "/auth/register-challenge", {"alias": self.store.alias}
            )
        except HttpError as err:
            if err.status == 409:
                return False
            raise
        nonce = chal["nonce"]
        signed = self.identity.auth_sign(SILENT_AUTH_REGISTER, self.store.alias, nonce)
        self._request(
            "POST",
            "/auth/register-complete",
            {
                "alias": self.store.alias,
                "publicKey": self.identity.public_bundle,
                "nonce": nonce,
                "signedNonce": signed,
            },
        )
        return True

    def login(self) -> str:
        chal = self._request("POST", "/auth/login-challenge", {"alias": self.store.alias})
        nonce = chal.get("nonce") or chal.get("challenge")
        signed = self.identity.auth_sign(SILENT_AUTH_LOGIN, self.store.alias, nonce)
        res = self._request(
            "POST",
            "/auth/login-complete",
            {
                "alias": self.store.alias,
                "nonce": nonce,
                "signedChallenge": signed,
            },
        )
        self.token = res["token"]
        self.store.save_token(self.token)
        return self.token

    def get_peer_key(self, peer: str, refresh: bool = False) -> str:
        if not refresh:
            pinned = self.store.get_pinned_key(peer)
            if pinned:
                return pinned
        res = self._request(
            "GET", f"/keys/{urllib.parse.quote(peer, safe='')}", auth=True
        )
        pub = res.get("publicKey")
        if not isinstance(pub, str) or not pub.startswith("sc2:"):
            raise SilentError(f"Peer @{peer} has an unsupported public key format")
        self.lib.validate_public(decode_sc2(pub))
        return self.store.pin_peer_key(peer, pub)

    def send_text(self, recipient: str, text: str, self_sync: bool = False) -> dict[str, Any]:
        peer_pub = self.get_peer_key(recipient)
        body_b64, sig_b64 = self.identity.seal(peer_pub, "TEXT", text.encode("utf-8"))
        self._request(
            "POST",
            "/messages",
            {
                "recipientAlias": recipient,
                "type": "TEXT",
                "encryptedMessage": body_b64,
                "signature": sig_b64,
            },
            auth=True,
        )
        now = time.time()
        self.store.add_message(
            server_id=None,
            peer=recipient,
            sender="me",
            msg_type="TEXT",
            body=text,
            timestamp=now,
            signature=sig_b64,
        )
        if self_sync:
            sync_payload = json.dumps(
                {
                    "kind": "TEXT",
                    "targetAlias": recipient,
                    "text": text,
                    "timestamp": int(now * 1000),
                }
            ).encode("utf-8")
            s_body, s_sig = self.identity.seal(
                self.identity.public_bundle, "SELF_SYNC", sync_payload
            )
            self._request(
                "POST",
                "/messages",
                {
                    "recipientAlias": self.store.alias,
                    "type": "SELF_SYNC",
                    "encryptedMessage": s_body,
                    "signature": s_sig,
                },
                auth=True,
            )
        return {
            "peer": recipient,
            "sender": "me",
            "type": "TEXT",
            "body": text,
            "timestamp": now,
            "signature": sig_b64,
        }

    def fetch_messages_once(
        self, since: int, limit: int = 100, timeout_seconds: int = 0
    ) -> list[dict[str, Any]]:
        qs = urllib.parse.urlencode(
            {"since": since, "limit": limit, "timeout_seconds": timeout_seconds}
        )
        return self._request(
            "GET",
            f"/messages?{qs}",
            auth=True,
            timeout=float(timeout_seconds) + 15.0,
        )

    def fetch_file(self, file_id: str) -> str:
        res = self._request(
            "GET", f"/files/{urllib.parse.quote(file_id, safe='')}", auth=True
        )
        return str(res["encryptedContent"])


# ---------------------------------------------------------------------------
# Timestamp & formatting helpers
# ---------------------------------------------------------------------------


def parse_server_timestamp(raw: Any) -> float:
    if isinstance(raw, (int, float)):
        return float(raw) / 1000.0 if float(raw) > 1e12 else float(raw)
    if isinstance(raw, str) and raw:
        try:
            iso = raw.replace("Z", "+00:00")
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            pass
    return time.time()


def parse_user_time(spec: str) -> float:
    """Parse relative ('10m', '2h', '7d', '30s'), epoch, or ISO-8601 timestamp."""
    spec = spec.strip()
    m = re.match(r"^(\d+)\s*([smhdw])$", spec, re.IGNORECASE)
    if m:
        amount = int(m.group(1))
        unit = m.group(2).lower()
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
        return time.time() - amount * mult
    if re.match(r"^\d+(\.\d+)?$", spec):
        return float(spec)
    iso = spec.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.astimezone()
        return dt.timestamp()
    except ValueError as exc:
        raise SilentError(
            f"Invalid time '{spec}'. Use ISO-8601 (e.g. 2026-12-03T18:00), epoch, or relative (10m, 2h, 7d)."
        ) from exc


def format_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def print_message(msg: dict[str, Any], *, as_json: bool = False, raw: bool = False) -> None:
    if as_json:
        print(json.dumps(msg, ensure_ascii=False), flush=True)
    elif raw:
        print(msg["body"], flush=True)
    else:
        ts_str = format_ts(msg["timestamp"])
        sender = msg["sender"]
        peer = msg["peer"]
        header = f"[{ts_str}] {sender} -> {peer}" if sender == "me" else f"[{ts_str}] {sender}"
        if msg.get("msg_type") == "FILE":
            print(f"{header} [FILE]: {msg['body']}", flush=True)
        else:
            print(f"{header}: {msg['body']}", flush=True)


# ---------------------------------------------------------------------------
# Message decryption pipeline
# ---------------------------------------------------------------------------


def process_incoming_batch(
    client: SilentClient,
    raw_messages: list[dict[str, Any]],
    *,
    save_files_dir: Optional[Path] = None,
) -> tuple[list[dict[str, Any]], int]:
    """Decrypt, verify, and persist a batch of server messages. Returns (decrypted_msgs, max_id)."""
    decrypted: list[dict[str, Any]] = []
    max_id = client.store.get_last_message_id()

    for m in raw_messages:
        msg_id = int(m.get("id") or 0)
        if msg_id > max_id:
            max_id = msg_id

        sender = m.get("senderAlias") or ""
        msg_type = m.get("type") or ""
        sig = m.get("signature") or ""
        enc = m.get("encryptedMessage") or ""
        ts = parse_server_timestamp(m.get("serverTimestamp") or m.get("timestamp"))

        if not sender or not sig or msg_type not in CONTEXT_MAP:
            continue

        if sender == client.store.alias and msg_type != "SELF_SYNC":
            continue

        try:
            sender_pub = (
                client.identity.public_bundle
                if sender == client.store.alias
                else client.get_peer_key(sender)
            )
        except KeyPinMismatchError as exc:
            print(f"[!] {exc}", file=sys.stderr, flush=True)
            continue
        except SilentError as exc:
            print(f"[!] Could not fetch key for @{sender}: {exc}", file=sys.stderr, flush=True)
            break

        try:
            if msg_type == "TEXT":
                pt = client.identity.open(sender_pub, "TEXT", enc, sig).decode("utf-8", errors="replace")
                record = {
                    "server_id": msg_id,
                    "peer": sender,
                    "sender": sender,
                    "msg_type": "TEXT",
                    "body": pt,
                    "timestamp": ts,
                    "signature": sig,
                }
            elif msg_type == "SELF_SYNC":
                if sender != client.store.alias:
                    continue
                pt = client.identity.open(sender_pub, "SELF_SYNC", enc, sig).decode("utf-8")
                payload = json.loads(pt)
                target = payload.get("targetAlias")
                if not target:
                    continue
                body_text = (
                    payload.get("text", "")
                    if payload.get("kind") == "TEXT"
                    else f"[attachment: {payload.get('attachment', {}).get('name', 'file')}]"
                )
                record = {
                    "server_id": msg_id,
                    "peer": target,
                    "sender": "me",
                    "msg_type": payload.get("kind", "TEXT"),
                    "body": body_text,
                    "timestamp": parse_server_timestamp(payload.get("timestamp") or ts),
                    "signature": sig,
                }
            elif msg_type == "FILE":
                ref = json.loads(enc)
                file_id = ref["fileId"]
                enc_content = client.fetch_file(file_id)
                pt = client.identity.open(sender_pub, "FILE", enc_content, sig).decode("utf-8")
                attachment = json.loads(pt)
                name = os.path.basename(attachment.get("name") or f"{file_id}.bin")
                size = attachment.get("size", 0)
                saved_note = f"{name} ({size} bytes)"
                if save_files_dir is not None and isinstance(attachment.get("data"), str):
                    save_files_dir.mkdir(parents=True, exist_ok=True)
                    raw_data = attachment["data"]
                    if "," in raw_data and raw_data.startswith("data:"):
                        raw_data = raw_data.split(",", 1)[1]
                    file_bytes = base64.b64decode(raw_data)
                    out_path = save_files_dir / f"{msg_id}_{name}"
                    out_path.write_bytes(file_bytes)
                    saved_note = f"{name} ({len(file_bytes)} bytes -> {out_path})"
                record = {
                    "server_id": msg_id,
                    "peer": sender,
                    "sender": sender,
                    "msg_type": "FILE",
                    "body": saved_note,
                    "timestamp": ts,
                    "signature": sig,
                }
            else:
                continue
        except Exception as exc:
            print(
                f"[!] Failed to verify/decrypt message id={msg_id} from @{sender}: {exc}",
                file=sys.stderr,
                flush=True,
            )
            continue

        inserted = client.store.add_message(**record)
        if inserted:
            decrypted.append(record)

    if max_id > client.store.get_last_message_id():
        client.store.set_last_message_id(max_id)
    return decrypted, max_id


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------


def resolve_alias(args: argparse.Namespace, data_dir: Path) -> str:
    alias = getattr(args, "alias", None) or os.environ.get("SILENTCHAT_ALIAS")
    if not alias:
        alias = LocalStore.get_default_alias(data_dir)
    if not alias:
        raise SilentError(
            "No alias specified and no default identity set. "
            "Pass --alias <name> or run: silent-cli init <alias>"
        )
    return validate_alias(alias)


def cmd_init(args: argparse.Namespace, data_dir: Path, lib: LibSilent) -> int:
    alias = validate_alias(args.new_alias)
    store = LocalStore(data_dir, alias)
    try:
        secret = lib.generate_secret(SILENT_SUITE_DEFAULT)
        with lib.open_identity(secret) as ident:
            store.save_identity(secret, ident.public_bundle, force=args.force)
            registered = False
            if not args.local_only:
                client = SilentClient(args.server, store, ident, lib)
                registered = client.register()
                client.login()
            out = {
                "alias": alias,
                "suite": ident.suite_id,
                "suite_name": SUITE_NAMES.get(ident.suite_id, str(ident.suite_id)),
                "fingerprint": key_fingerprint(ident.public_bundle),
                "registered": registered,
                "data_dir": str(store.user_dir),
            }
            if args.json:
                print(json.dumps(out))
            else:
                print(f"Identity created: @{alias}")
                print(f"  Suite      : {out['suite_name']}")
                print(f"  Fingerprint: {out['fingerprint']}")
                print(f"  Stored at  : {out['data_dir']}")
                if args.local_only:
                    print("  Server     : local-only (not registered yet)")
                else:
                    status_str = "registered & logged in" if registered else "logged in (already registered)"
                    print(f"  Server     : {args.server} ({status_str})")
        return 0
    finally:
        store.close()


def cmd_register(args: argparse.Namespace, data_dir: Path, lib: LibSilent) -> int:
    alias = validate_alias(args.reg_alias) if args.reg_alias else resolve_alias(args, data_dir)
    store = LocalStore(data_dir, alias)
    try:
        secret = store.load_secret_bytes()
        with lib.open_identity(secret) as ident:
            client = SilentClient(args.server, store, ident, lib)
            created = client.register()
            client.login()
            if args.json:
                print(json.dumps({"alias": alias, "registered": created, "server": args.server}))
            else:
                msg = "Registered and logged in" if created else "Already registered; logged in"
                print(f"{msg} as @{alias} on {args.server}")
        return 0
    finally:
        store.close()


def cmd_login(args: argparse.Namespace, data_dir: Path, lib: LibSilent) -> int:
    alias = validate_alias(args.login_alias) if args.login_alias else resolve_alias(args, data_dir)
    store = LocalStore(data_dir, alias)
    try:
        secret = store.load_secret_bytes()
        with lib.open_identity(secret) as ident:
            client = SilentClient(args.server, store, ident, lib)
            client.login()
            LocalStore.set_default_alias(data_dir, alias)
            if args.json:
                print(json.dumps({"alias": alias, "logged_in": True, "server": args.server}))
            else:
                print(f"Logged in as @{alias} on {args.server}")
        return 0
    finally:
        store.close()


def cmd_whoami(args: argparse.Namespace, data_dir: Path, lib: LibSilent) -> int:
    alias = resolve_alias(args, data_dir)
    store = LocalStore(data_dir, alias)
    try:
        secret = store.load_secret_bytes()
        with lib.open_identity(secret) as ident:
            out = {
                "alias": alias,
                "suite": ident.suite_id,
                "suite_name": SUITE_NAMES.get(ident.suite_id, str(ident.suite_id)),
                "fingerprint": key_fingerprint(ident.public_bundle),
                "data_dir": str(store.user_dir),
                "last_message_id": store.get_last_message_id(),
            }
            if args.public_key:
                out["public_key"] = ident.public_bundle
            if args.json:
                print(json.dumps(out))
            else:
                print(f"Alias      : @{alias}")
                print(f"Suite      : {out['suite_name']}")
                print(f"Fingerprint: {out['fingerprint']}")
                print(f"Data dir   : {out['data_dir']}")
                print(f"Watermark  : {out['last_message_id']}")
                if args.public_key:
                    print(f"Public key : {ident.public_bundle}")
        return 0
    finally:
        store.close()


def cmd_send(args: argparse.Namespace, data_dir: Path, lib: LibSilent) -> int:
    alias = resolve_alias(args, data_dir)
    recipient = validate_alias(args.recipient)
    if args.message is None or args.message == "-":
        if sys.stdin.isatty():
            raise SilentError("Provide a message argument or pipe text via stdin.")
        text = sys.stdin.read().rstrip("\n")
    else:
        text = args.message

    store = LocalStore(data_dir, alias)
    try:
        secret = store.load_secret_bytes()
        with lib.open_identity(secret) as ident:
            client = SilentClient(args.server, store, ident, lib)
            rec = client.send_text(recipient, text, self_sync=args.self_sync)
            if args.json:
                print(json.dumps(rec, ensure_ascii=False))
            else:
                print(f"Sent to @{recipient} ({len(text.encode('utf-8'))} bytes)")
        return 0
    finally:
        store.close()


def cmd_recv(args: argparse.Namespace, data_dir: Path, lib: LibSilent) -> int:
    alias = resolve_alias(args, data_dir)
    store = LocalStore(data_dir, alias)
    save_files_dir = Path(args.save_files) if args.save_files else None

    stop = False

    def _handle_sig(_signum: int, _frame: Any) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    hanging = bool(args.wait or args.follow or args.count)
    target_count = args.count if args.count else (1 if args.wait and not args.follow else 0)
    deadline = (time.monotonic() + args.timeout) if args.timeout is not None else None

    try:
        secret = store.load_secret_bytes()
        with lib.open_identity(secret) as ident:
            client = SilentClient(args.server, store, ident, lib)
            since = args.since if args.since is not None else store.get_last_message_id()
            printed = 0

            while not stop:
                if hanging:
                    poll_timeout = args.poll_timeout
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        poll_timeout = max(1, min(poll_timeout, int(remaining)))
                else:
                    poll_timeout = 0

                try:
                    batch = client.fetch_messages_once(
                        since=since, limit=args.limit, timeout_seconds=poll_timeout
                    )
                except KeyboardInterrupt:
                    break

                if batch:
                    msgs, max_id = process_incoming_batch(
                        client, batch, save_files_dir=save_files_dir
                    )
                    if max_id > since:
                        since = max_id
                    for msg in msgs:
                        if args.from_peer and msg["sender"] != args.from_peer:
                            continue
                        print_message(msg, as_json=args.json, raw=args.raw)
                        printed += 1
                        if target_count and printed >= target_count:
                            return 0
                    # If bulk mode with --all and we got a full page, keep draining
                    if not hanging and args.all and len(batch) >= args.limit:
                        continue

                if not hanging:
                    break

            if hanging and deadline is not None and printed == 0 and not stop:
                return 124  # standard timeout exit code
        return 0
    finally:
        store.close()


def cmd_logs(args: argparse.Namespace, data_dir: Path) -> int:
    alias = resolve_alias(args, data_dir)
    store = LocalStore(data_dir, alias)
    try:
        if args.peers:
            rows = store.list_chat_peers()
            if args.json:
                print(
                    json.dumps(
                        [
                            {"peer": r["peer"], "count": r["count"], "last_ts": r["last_ts"]}
                            for r in rows
                        ]
                    )
                )
            else:
                if not rows:
                    print("No local chat history yet.")
                for r in rows:
                    print(f"@{r['peer']:<24} {r['count']:>5} msgs   last: {format_ts(r['last_ts'])}")
            return 0

        since_ts = parse_user_time(args.since) if args.since else None
        until_ts = parse_user_time(args.until) if args.until else None

        rows = store.query_logs(
            peer=args.peer,
            sender=args.sender,
            since_ts=since_ts,
            until_ts=until_ts,
            search=args.search,
            limit=args.limit,
            offset=args.offset,
            reverse=args.reverse,
        )
        for r in rows:
            print_message(
                {
                    "local_id": r["local_id"],
                    "server_id": r["server_id"],
                    "peer": r["peer"],
                    "sender": r["sender"],
                    "msg_type": r["msg_type"],
                    "body": r["body"],
                    "timestamp": r["timestamp"],
                    "signature": r["signature"],
                },
                as_json=args.json,
                raw=args.raw,
            )
        return 0
    finally:
        store.close()


def cmd_peers(args: argparse.Namespace, data_dir: Path, lib: LibSilent) -> int:
    alias = resolve_alias(args, data_dir)
    store = LocalStore(data_dir, alias)
    try:
        if args.verify:
            secret = store.load_secret_bytes()
            with lib.open_identity(secret) as ident:
                client = SilentClient(args.server, store, ident, lib)
                pub = client.get_peer_key(validate_alias(args.verify), refresh=True)
                fp = key_fingerprint(pub)
                if args.json:
                    print(json.dumps({"peer": args.verify, "fingerprint": fp, "verified": True}))
                else:
                    print(f"@{args.verify}: verified & pinned ({fp})")
                return 0

        rows = store.list_pinned_keys()
        if args.json:
            print(
                json.dumps(
                    [
                        {
                            "peer": r["peer"],
                            "fingerprint": r["fingerprint"],
                            "pinned_at": r["pinned_at"],
                        }
                        for r in rows
                    ]
                )
            )
        else:
            if not rows:
                print("No pinned peer keys yet.")
            for r in rows:
                print(
                    f"@{r['peer']:<24} {r['fingerprint']}   pinned: {format_ts(r['pinned_at'])}"
                )
        return 0
    finally:
        store.close()


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    default_server = os.environ.get("SILENTCHAT_SERVER", "http://127.0.0.1:8000")
    default_data_dir = os.environ.get(
        "SILENTCHAT_DATA_DIR",
        str(Path.home() / ".local" / "state" / "silentchat-cli"),
    )

    def _add_global_args(p: argparse.ArgumentParser, *, is_sub: bool) -> None:
        sup = argparse.SUPPRESS
        p.add_argument(
            "--server",
            default=sup if is_sub else default_server,
            help="SilentChat server URL (default: $SILENTCHAT_SERVER or http://127.0.0.1:8000)",
        )
        p.add_argument(
            "--data-dir",
            default=sup if is_sub else default_data_dir,
            help="Local state directory for identities and chatlogs",
        )
        p.add_argument(
            "-a",
            "--alias",
            default=sup if is_sub else None,
            help="Identity alias to use (default: $SILENTCHAT_ALIAS or last created/logged-in)",
        )
        p.add_argument(
            "--lib",
            default=sup if is_sub else None,
            help="Path to libsilent.so (default: $LIBSILENT_PATH or repo libsilent/build/libsilent.so)",
        )
        p.add_argument(
            "--json",
            action="store_true",
            default=sup if is_sub else False,
            help="Output JSON / JSON Lines for scripting",
        )

    parser = argparse.ArgumentParser(
        prog="silent-cli",
        description="SilentChat post-quantum CLI backed by libsilent.so",
    )
    _add_global_args(parser, is_sub=False)

    # Subparser parent uses SUPPRESS so flags before the subcommand are never overwritten
    common = argparse.ArgumentParser(add_help=False)
    _add_global_args(common, is_sub=True)

    sub = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser(
        "init",
        parents=[common],
        help="Generate a new v2 post-quantum identity and register it with the server",
    )
    p_init.add_argument("new_alias", metavar="ALIAS", help="Lowercase username/alias")
    p_init.add_argument(
        "--local-only",
        action="store_true",
        help="Create identity locally without contacting the server",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing local identity with the same alias",
    )

    # register
    p_reg = sub.add_parser(
        "register",
        parents=[common],
        help="Register an existing local identity with the server",
    )
    p_reg.add_argument("reg_alias", nargs="?", metavar="ALIAS", help="Identity alias (optional)")

    # login
    p_login = sub.add_parser(
        "login",
        parents=[common],
        help="Authenticate with the server and refresh JWT token",
    )
    p_login.add_argument("login_alias", nargs="?", metavar="ALIAS", help="Identity alias (optional)")

    # whoami
    p_who = sub.add_parser(
        "whoami",
        parents=[common],
        help="Display current identity info and key fingerprint",
    )
    p_who.add_argument("--public-key", action="store_true", help="Print full sc2: public key bundle")

    # send
    p_send = sub.add_parser(
        "send",
        parents=[common],
        help="Encrypt and send a message to a peer",
    )
    p_send.add_argument("recipient", help="Recipient alias")
    p_send.add_argument(
        "message",
        nargs="?",
        default=None,
        help="Message text (omit or pass '-' to read from stdin)",
    )
    p_send.add_argument(
        "--self-sync",
        action="store_true",
        help="Also upload an encrypted SELF_SYNC copy for other devices",
    )

    # recv
    p_recv = sub.add_parser(
        "recv",
        parents=[common],
        help="Fetch messages in bulk, or hang until new messages arrive, decrypt and print",
    )
    p_recv.add_argument(
        "-w",
        "--wait",
        action="store_true",
        help="Hang until at least one new message arrives, decrypt & print it, then exit",
    )
    p_recv.add_argument(
        "-f",
        "--follow",
        action="store_true",
        help="Hang continuously and stream decrypted messages as they arrive",
    )
    p_recv.add_argument(
        "-n",
        "--count",
        type=int,
        default=0,
        help="Hang until N new messages have been received, then exit",
    )
    p_recv.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Overall timeout in seconds when hanging (exits 124 if none received)",
    )
    p_recv.add_argument(
        "--poll-timeout",
        type=int,
        default=25,
        help="Per-request server long-poll window in seconds (1-60, default: 25)",
    )
    p_recv.add_argument(
        "--limit",
        type=int,
        default=100,
        help="Max messages per fetch request (1-1000, default: 100)",
    )
    p_recv.add_argument(
        "--all",
        action="store_true",
        help="In bulk mode, keep fetching pages until all queued messages are drained",
    )
    p_recv.add_argument(
        "--since",
        type=int,
        default=None,
        help="Override starting server message ID (e.g. --since 0)",
    )
    p_recv.add_argument(
        "--from",
        dest="from_peer",
        default=None,
        help="Only print messages from this sender (all messages are still saved locally)",
    )
    p_recv.add_argument(
        "--raw",
        action="store_true",
        help="Print only decrypted message text (no timestamps/headers)",
    )
    p_recv.add_argument(
        "--save-files",
        default=None,
        help="Directory to save decrypted FILE attachments into",
    )

    # logs
    p_logs = sub.add_parser(
        "logs",
        parents=[common],
        help="Display older chatlogs from local SQLite history",
    )
    p_logs.add_argument("-p", "--peer", default=None, help="Filter by conversation partner")
    p_logs.add_argument("--sender", default=None, help="Filter by sender ('me' or peer alias)")
    p_logs.add_argument(
        "-n",
        "--limit",
        type=int,
        default=50,
        help="Maximum messages to display (default: 50, 0 for all)",
    )
    p_logs.add_argument("--offset", type=int, default=0, help="Skip N messages (pagination)")
    p_logs.add_argument(
        "--since",
        default=None,
        help="Show messages since time (ISO-8601, epoch, or relative: 10m, 2h, 7d)",
    )
    p_logs.add_argument(
        "--until",
        default=None,
        help="Show messages up to time (ISO-8601, epoch, or relative: 10m, 2h, 7d)",
    )
    p_logs.add_argument("-s", "--search", default=None, help="Filter messages containing substring")
    p_logs.add_argument("-r", "--reverse", action="store_true", help="Show newest messages first")
    p_logs.add_argument("--peers", action="store_true", help="List all peers with message counts")
    p_logs.add_argument("--raw", action="store_true", help="Print only message text")

    # peers
    p_peers = sub.add_parser(
        "peers",
        parents=[common],
        help="List pinned peer public keys and fingerprints",
    )
    p_peers.add_argument(
        "--verify",
        metavar="ALIAS",
        default=None,
        help="Fetch and verify/pin a peer's public key against the server",
    )

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    data_dir = Path(args.data_dir).expanduser()

    try:
        if args.command == "logs":
            return cmd_logs(args, data_dir)

        lib = LibSilent(args.lib)
        if args.command == "init":
            return cmd_init(args, data_dir, lib)
        if args.command == "register":
            return cmd_register(args, data_dir, lib)
        if args.command == "login":
            return cmd_login(args, data_dir, lib)
        if args.command == "whoami":
            return cmd_whoami(args, data_dir, lib)
        if args.command == "send":
            return cmd_send(args, data_dir, lib)
        if args.command == "recv":
            return cmd_recv(args, data_dir, lib)
        if args.command == "peers":
            return cmd_peers(args, data_dir, lib)
        parser.print_help()
        return 2
    except SilentError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
