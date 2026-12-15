"""Tamper-evident audit log.

Every alert is appended to a JSON-lines file where each entry contains the SHA-256 of the previous entry. Editing,
deleting or reordering any line breaks every hash after it, which `verify()` reports. This is *tamper-evident*, not
tamper-proof: an attacker with full control of the machine can rewrite the whole file consistently. The defence is to
also send alerts off the machine (remote alerts or SIEM export) so a copy exists that they cannot reach.
"""
import hashlib
import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path

from . import config

try:                                  # POSIX
    import fcntl
except ImportError:                   # Windows
    fcntl = None
    import msvcrt

GENESIS = "0" * 64


def _digest(prev, body):
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path=None):
        self.path = Path(path) if path else config.DATA_DIR / "audit.log"
        self._lock = threading.Lock()
        self.seq, self.last = self._tail()

    def _tail(self):
        seq, last = 0, GENESIS
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        e = json.loads(line)
                        seq, last = e["seq"], e["hash"]
                    except (ValueError, KeyError):
                        continue
        except OSError:
            pass
        return seq, last

    def _last_entry(self, f):
        """(seq, hash) of the final valid entry, reading only the end of the file; None if it cannot tell."""
        size = f.seek(0, os.SEEK_END)
        if size == 0:
            return 0, GENESIS
        block, data, pos = 65536, b"", size
        while pos > 0:
            step = min(block, pos)
            pos -= step
            f.seek(pos)
            data = f.read(step) + data
            lines = [x for x in data.split(b"\n") if x.strip()]
            # the first element may be a partial line unless we reached the start of the file
            usable = lines if pos == 0 else lines[1:]
            for raw in reversed(usable):
                try:
                    e = json.loads(raw.decode("utf-8"))
                    return e["seq"], e["hash"]
                except (ValueError, KeyError, UnicodeDecodeError):
                    continue
        return None

    @contextmanager
    def _file_lock(self):
        """Exclusive lock shared by every process that appends to this log (service, GUI, CLI, a second engine)."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(self.path) + ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if fcntl:
                fcntl.flock(fd, fcntl.LOCK_EX)
            else:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)           # blocks, retrying for ~10 s, then raises OSError
            yield
        finally:
            try:
                if fcntl:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                else:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except OSError:
                pass
            os.close(fd)

    def append(self, kind, data):
        with self._lock, self._file_lock():
            # another process may have appended since we last wrote: continue from the real end of the file
            fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)      # private: entries carry command lines and paths
            with os.fdopen(fd, "r+b") as f:
                tail = self._last_entry(f)
                if tail is None:
                    tail = self._tail()
                self.seq, self.last = tail
                body = json.dumps({"seq": self.seq + 1, "kind": kind, "data": data}, sort_keys=True, separators=(",", ":"))
                h = _digest(self.last, body)
                entry = json.dumps({"seq": self.seq + 1, "kind": kind, "data": data, "prev": self.last, "hash": h},
                                   sort_keys=True, separators=(",", ":"))
                f.seek(0, os.SEEK_END)
                if f.tell() and not self._ends_with_newline(f):
                    f.write(b"\n")                                  # a crash mid-write must not glue two entries together
                f.write((entry + "\n").encode("utf-8"))
                f.flush()
                os.fsync(f.fileno())                               # an acknowledged entry survives a crash
            self.seq, self.last = self.seq + 1, h

    @staticmethod
    def _ends_with_newline(f):
        pos = f.tell()
        f.seek(pos - 1)
        last = f.read(1)
        f.seek(pos)
        return last == b"\n"

    def handle(self, alert):
        self.append("alert", {"ts": round(alert.ts, 3), "severity": alert.severity, "source": alert.source,
                              "title": alert.title, "detail": alert.detail, "pid": alert.pid, "path": alert.path,
                              "remote_ip": alert.remote_ip, "technique": getattr(alert, "technique", None)})


def verify(path=None):
    """Return (ok, entries_checked, message). Detects edits, deletions, reordering and mid-file truncation."""
    p = Path(path) if path else config.DATA_DIR / "audit.log"
    if not p.exists():
        return True, 0, "No audit log yet."
    prev, expected, n = GENESIS, 1, 0
    with open(p, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                e = json.loads(line)
                body = json.dumps({"seq": e["seq"], "kind": e["kind"], "data": e["data"]},
                                  sort_keys=True, separators=(",", ":"))
            except (ValueError, KeyError, TypeError):
                return False, n, f"line {lineno}: not a valid audit entry"
            if e["seq"] != expected:
                return False, n, f"line {lineno}: expected entry {expected}, found {e['seq']} (entry removed or reordered)"
            if e["prev"] != prev or e["hash"] != _digest(prev, body):
                return False, n, f"line {lineno}: entry {e['seq']} was modified"
            prev, expected, n = e["hash"], expected + 1, n + 1
    return True, n, f"{n} entries, chain intact."
