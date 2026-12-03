#!/usr/bin/env python3
"""End-to-end integration test for silent_cli.py against the live FastAPI backend."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI = str(REPO_ROOT / "cli" / "silent_cli.py")


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def start_backend(port: int, db_path: Path):
    import uvicorn

    os.environ.setdefault("PROJECT_NAME", "SilentChatTest")
    os.environ.setdefault("SECRET_KEY", "test-secret-key-32-bytes-minimum")
    os.environ.setdefault("ALGORITHM", "HS256")
    os.environ.setdefault("ACCESS_TOKEN_EXPIRE_MINUTES", "30")

    from app.main import app
    from app.db import db

    db.db_path = str(db_path)

    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=1) as resp:
                if resp.status == 200:
                    return server, thread
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("Backend did not start in time")


def run_cli(
    args: list[str],
    *,
    server_url: str,
    data_dir: Path,
    stdin_text: str | None = None,
    expect_rc: int = 0,
) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, CLI, "--server", server_url, "--data-dir", str(data_dir), *args]
    res = subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        timeout=20,
    )
    if res.returncode != expect_rc:
        raise AssertionError(
            f"CLI failed (rc={res.returncode}, expected {expect_rc}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def main() -> int:
    port = find_free_port()
    server_url = f"http://127.0.0.1:{port}"

    with tempfile.TemporaryDirectory(prefix="silent-cli-e2e-") as tmp:
        tmp_path = Path(tmp)
        alice_dir = tmp_path / "alice_data"
        bob_dir = tmp_path / "bob_data"
        server, thread = start_backend(port, tmp_path / "server.db")

        try:
            # 1. Create & register Suite 2 identities for alice and bob
            r_alice = run_cli(["init", "alice", "--json"], server_url=server_url, data_dir=alice_dir)
            alice_info = json.loads(r_alice.stdout)
            assert alice_info["alias"] == "alice"
            assert alice_info["suite"] == 2
            assert alice_info["registered"] is True

            r_bob = run_cli(
                ["init", "bob", "--json"],
                server_url=server_url,
                data_dir=bob_dir,
            )
            bob_info = json.loads(r_bob.stdout)
            assert bob_info["alias"] == "bob"
            assert bob_info["suite"] == 2
            assert bob_info["registered"] is True

            # Verify secret file permissions are 0600
            sec_mode = (alice_dir / "identities" / "alice" / "secret.sc2").stat().st_mode & 0o777
            assert sec_mode == 0o600, f"Expected 0600 secret permissions, got {oct(sec_mode)}"

            # 2. whoami + peers --verify
            who = json.loads(
                run_cli(["whoami", "--public-key", "--json"], server_url=server_url, data_dir=alice_dir).stdout
            )
            assert who["public_key"].startswith("sc2:")

            run_cli(["peers", "--verify", "bob"], server_url=server_url, data_dir=alice_dir)

            # 3. Bulk send (including stdin pipe) + bulk recv
            run_cli(["send", "bob", "first bulk message"], server_url=server_url, data_dir=alice_dir)
            run_cli(["send", "bob", "second deploy notice"], server_url=server_url, data_dir=alice_dir)
            run_cli(
                ["send", "bob", "-"],
                server_url=server_url,
                data_dir=alice_dir,
                stdin_text="third piped message\n",
            )

            bulk = run_cli(["recv", "--all", "--raw"], server_url=server_url, data_dir=bob_dir)
            assert bulk.stdout.splitlines() == [
                "first bulk message",
                "second deploy notice",
                "third piped message",
            ], f"Unexpected bulk output: {bulk.stdout!r}"

            # Re-fetching should produce no duplicates
            empty = run_cli(["recv", "--raw"], server_url=server_url, data_dir=bob_dir)
            assert empty.stdout == ""

            # 4. Hang (--wait) until a new message arrives, decrypt & print
            wait_proc = subprocess.Popen(
                [
                    sys.executable,
                    CLI,
                    "--server",
                    server_url,
                    "--data-dir",
                    str(bob_dir),
                    "recv",
                    "--wait",
                    "--timeout",
                    "10",
                    "--raw",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(0.5)
            assert wait_proc.poll() is None, "recv --wait should still be hanging before message arrives"

            run_cli(["send", "bob", "live wakeup payload"], server_url=server_url, data_dir=alice_dir)
            out, err = wait_proc.communicate(timeout=10)
            assert wait_proc.returncode == 0, f"recv --wait failed: rc={wait_proc.returncode} err={err}"
            assert out.strip() == "live wakeup payload", f"Unexpected --wait output: {out!r}"

            # 5. Timeout exit code 124 when hanging with no incoming messages
            run_cli(
                ["recv", "--wait", "--timeout", "1", "--poll-timeout", "1"],
                server_url=server_url,
                data_dir=bob_dir,
                expect_rc=124,
            )

            # 6. Older chatlogs with filters (--peer, --search, --limit, --reverse, --since, --peers, --json)
            search_res = run_cli(
                ["logs", "--peer", "alice", "--search", "deploy", "--raw"],
                server_url=server_url,
                data_dir=bob_dir,
            )
            assert search_res.stdout.splitlines() == ["second deploy notice"]

            rev_res = run_cli(
                ["logs", "--peer", "alice", "--limit", "2", "--reverse", "--raw"],
                server_url=server_url,
                data_dir=bob_dir,
            )
            assert rev_res.stdout.splitlines() == ["live wakeup payload", "third piped message"]

            since_res = run_cli(
                ["logs", "--since", "1h", "--json"],
                server_url=server_url,
                data_dir=bob_dir,
            )
            parsed_logs = [json.loads(line) for line in since_res.stdout.splitlines() if line.strip()]
            assert len(parsed_logs) == 4

            peers_res = json.loads(
                run_cli(["logs", "--peers", "--json"], server_url=server_url, data_dir=bob_dir).stdout
            )
            assert len(peers_res) == 1
            assert peers_res[0]["peer"] == "alice"
            assert peers_res[0]["count"] == 4

            print("ALL silent-cli E2E TESTS PASSED (init, register, Suite 2 send/bulk-recv, --wait hang, timeout, logs)!")
            return 0
        finally:
            server.should_exit = True
            thread.join(timeout=5)


if __name__ == "__main__":
    sys.exit(main())
