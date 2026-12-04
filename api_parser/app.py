# app.py
"""Main Flask application entry point - minimal wrapper for compiled app factory."""
import io
import os
import sys
import threading
import time


class _StampedLog(io.TextIOBase):
    """Line-buffered writer that prefixes each line with the local time."""

    def __init__(self, raw) -> None:
        self._raw = raw
        self._lock = threading.Lock()
        self._partial = ""

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        with self._lock:
            lines = (self._partial + text).split("\n")
            self._partial = lines.pop()
            if lines:
                stamp = time.strftime("[%Y-%m-%d %H:%M:%S] ")
                self._raw.write("".join(stamp + line + "\n" for line in lines))
                self._raw.flush()
        return len(text)

    def flush(self) -> None:
        self._raw.flush()


_log_file = os.environ.get("ANGELOS_LOG_FILE", "").strip()
if _log_file:
    # O_APPEND: writes land at the end even after log_retention truncates the file.
    os.makedirs(os.path.dirname(_log_file), exist_ok=True)
    _fd = os.open(_log_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    os.dup2(_fd, 1)
    os.dup2(_fd, 2)
    os.close(_fd)
    _raw = open(1, "w", encoding="utf-8", errors="replace", closefd=False)
    sys.stdout = sys.stderr = _StampedLog(_raw)

import logging
from core.app_factory import create_app, initialize_app, cleanup_on_exit
import config

# Create the Flask app (logic is in compiled .so file)
app = create_app()
if not app.logger.handlers:
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s %(message)s" if _log_file
                        else "%(asctime)s %(levelname)s %(message)s")
app.logger.setLevel(logging.INFO)
        
if __name__ == '__main__':
    # No debugger (remote code execution on error pages) and no reloader (it
    # restarts the agent - wiping and re-syncing L4 lists - whenever a module
    # file changes on disk).
    initialize_app(start_workers=True)
    app.run(host=config.SERVER_IP, port=config.SERVER_PORT, debug=False,
            use_reloader=False, threaded=True)
    print("\n[API_PARSER] Shutting down...")
    cleanup_on_exit()
