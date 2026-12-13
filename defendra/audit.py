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
from pathlib import Path

from . import config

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

    def append(self, kind, data):
        with self._lock:
            body = json.dumps({"seq": self.seq + 1, "kind": kind, "data": data}, sort_keys=True, separators=(",", ":"))
            h = _digest(self.last, body)
            entry = json.dumps({"seq": self.seq + 1, "kind": kind, "data": data, "prev": self.last, "hash": h},
                               sort_keys=True, separators=(",", ":"))
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)      # private: entries carry command lines and paths
            with os.fdopen(fd, "a", encoding="utf-8") as f:
                f.write(entry + "\n")
                f.flush()
                os.fsync(f.fileno())                                                   # an acknowledged entry survives a crash
            self.seq, self.last = self.seq + 1, h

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
