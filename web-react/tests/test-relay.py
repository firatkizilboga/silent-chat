"""Start a loopback-only relay backed by a disposable database for browser tests."""
import os
import secrets
import sys
import tempfile
from pathlib import Path

import uvicorn

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "backend"))
    os.environ.update(PROJECT_NAME="test", SECRET_KEY=secrets.token_urlsafe(32),
                      ALGORITHM="HS256", ACCESS_TOKEN_EXPIRE_MINUTES="10")
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        uvicorn.run("app.main:app", host="127.0.0.1", port=8187, log_level="warning")
