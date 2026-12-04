# stamped_log.py
"""Redirect stdout/stderr to ANGELOS_LOG_FILE with a local-time prefix per line.

Shared by app.py (direct run) and gunicorn_conf.py (gunicorn master, inherited
by the forked worker). Plain .py on purpose: loaded before the Cython modules.
"""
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


def install_log_redirect() -> str:
    """Point fds 1/2 at ANGELOS_LOG_FILE once per process tree.

    Returns the log path ("" when unset). A forked gunicorn worker inherits
    the redirected fds and the _StampedLog objects, so a second call is a no-op.
    """
    log_file = os.environ.get("ANGELOS_LOG_FILE", "").strip()
    if not log_file or isinstance(sys.stdout, _StampedLog):
        return log_file
    # O_APPEND: writes land at the end even after log_retention truncates the file.
    os.makedirs(os.path.dirname(log_file), exist_ok=True)
    fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    os.dup2(fd, 1)
    os.dup2(fd, 2)
    os.close(fd)
    raw = open(1, "w", encoding="utf-8", errors="replace", closefd=False)
    sys.stdout = sys.stderr = _StampedLog(raw)
    return log_file
