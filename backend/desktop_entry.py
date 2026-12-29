"""PyInstaller sidecar entrypoint for the Tauri desktop standalone backend."""

from __future__ import annotations

import os
import sys
import threading

import uvicorn

from app.main import app


def _watch_stdin_eof() -> None:
    """Exit promptly when the parent Tauri process closes stdin (no zombie sidecar)."""
    stdin = sys.stdin
    if stdin is None:
        return
    try:
        while True:
            chunk = stdin.readline()
            if chunk == "":
                break
    except Exception:
        pass
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except Exception:
        pass
    os._exit(0)


def main() -> None:
    host = os.environ.get("AHS_HOST", "127.0.0.1").strip() or "127.0.0.1"
    raw_port = os.environ.get("AHS_PORT", "8000").strip()
    try:
        port = int(raw_port)
    except ValueError:
        port = 8000

    watcher = threading.Thread(target=_watch_stdin_eof, name="stdin-eof-watcher", daemon=True)
    watcher.start()

    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
