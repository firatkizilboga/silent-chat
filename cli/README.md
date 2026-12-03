# silent-cli

A zero-dependency Python 3 CLI for SilentChat backed directly by compiled `libsilent.so` (ML-KEM-768 + X25519 hybrid KEM, SLH-DSA-SHA2-128f signatures, HKDF-SHA-512, AES-256-GCM).

## Quick Start

```sh
# 1. Create a new v2 identity (Suite 2 default) and register it with the server
./cli/silent_cli.py init alice --server http://127.0.0.1:8000

# 2. Send an encrypted message (or pipe from stdin)
./cli/silent_cli.py send bob "hello from post-quantum cli"
echo "piped secret" | ./cli/silent_cli.py send bob -

# 3. Bulk-fetch all pending messages, decrypt, store, and print
./cli/silent_cli.py recv --all

# 4. Hang until a single new message arrives, decrypt & print it, then exit
./cli/silent_cli.py recv --wait

# 5. Hang continuously and stream decrypted messages (Ctrl-C to exit)
./cli/silent_cli.py recv --follow

# 6. Inspect older local chatlogs with filters
./cli/silent_cli.py logs --peer bob --limit 20
./cli/silent_cli.py logs --since 2h --search "deploy" --reverse
./cli/silent_cli.py logs --peers
./cli/silent_cli.py logs --peer bob --json
```

## Environment Variables

- `SILENTCHAT_SERVER`: Default server URL (`http://127.0.0.1:8000`)
- `SILENTCHAT_ALIAS`: Default identity alias
- `SILENTCHAT_DATA_DIR`: Local identity & SQLite chatlog directory (`~/.local/state/silentchat-cli`)
- `LIBSILENT_PATH`: Explicit path to `libsilent.so` (auto-detected from `libsilent/build/libsilent.so`)
