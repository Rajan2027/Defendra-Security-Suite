"""Host IDS: file-integrity monitoring of critical paths + ransomware canary files."""
import hashlib
import json
import os
import threading
import time
from pathlib import Path

from . import config
from .alerts import Alert

CANARY_NAMES = ["~aaa_defendra_canary.docx", "~zzz_defendra_canary.xlsx"]
CANARY_CONTENT = b"DEFENDRA-CANARY-DO-NOT-EDIT\n" + b"0" * 2048


def _hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _snapshot(paths):
    snap = {}
    for p in map(Path, paths):
        try:
            files = [p] if p.is_file() else (x for x in p.rglob("*") if x.is_file()) if p.is_dir() else []
            for f in files:
                try:
                    st = f.stat()
                    snap[str(f)] = {"sha": _hash(f), "mtime": st.st_mtime, "size": st.st_size, "mode": st.st_mode & 0o7777}
                except (OSError, PermissionError):
                    continue
        except (OSError, PermissionError):
            continue
    return snap


class FileIntegrityMonitor:
    def __init__(self, cfg, alerts, responder=None):
        self.cfg, self.alerts, self.responder = cfg, alerts, responder
        self._stop = threading.Event()
        self.baseline = {}
        self.canaries = []

    # -- baseline ------------------------------------------------------
    def build_baseline(self):
        self.baseline = _snapshot(self.cfg["fim_watch_paths"])
        config.BASELINE_PATH.write_text(json.dumps(self.baseline))
        return len(self.baseline)

    def load_baseline(self):
        try:
            self.baseline = json.loads(config.BASELINE_PATH.read_text())
        except (OSError, json.JSONDecodeError):
            self.build_baseline()

    # -- canaries (ransomware tripwires) ------------------------------
    def plant_canaries(self):
        for d in self.cfg["canary_dirs"]:
            for name in CANARY_NAMES:
                p = Path(d) / name
                try:
                    p.parent.mkdir(parents=True, exist_ok=True)
                    if not p.exists():
                        p.write_bytes(CANARY_CONTENT)
                    self.canaries.append(str(p))
                except OSError:
                    continue

    def _check_canaries(self):
        for c in self.canaries:
            p = Path(c)
            try:
                if not p.exists():
                    self._raise("CRITICAL", "Ransomware canary file DELETED/RENAMED", c)
                elif p.read_bytes() != CANARY_CONTENT:
                    self._raise("CRITICAL", "Ransomware canary file MODIFIED (possible encryption in progress)", c)
            except OSError:
                self._raise("CRITICAL", "Ransomware canary file unreadable", c)

    def _raise(self, sev, title, path, detail=""):
        self.alerts.emit(Alert(sev, "HIDS", title, detail, path=path))
        if sev == "CRITICAL" and "canary" in title.lower() and self.responder:
            self.responder.on_ransomware_suspected(path)

    # -- scan loop -----------------------------------------------------
    def check_once(self):
        current = _snapshot(self.cfg["fim_watch_paths"])
        for path, meta in current.items():
            old = self.baseline.get(path)
            if old is None:
                backdoor_like = os.path.basename(path) in ("authorized_keys", "ld.so.preload", "sudoers")
                self._raise("HIGH" if backdoor_like else "MEDIUM", "New file in protected location", path)
            elif old["sha"] != meta["sha"]:
                self._raise("HIGH", "Protected file modified", path, f"{old['sha'][:12]} -> {meta['sha'][:12]}")
            elif old.get("mode") != meta["mode"]:
                self._raise("MEDIUM", "File permissions changed", path, f"{oct(old.get('mode', 0))} -> {oct(meta['mode'])}")
        for path in set(self.baseline) - set(current):
            self._raise("HIGH", "Protected file deleted", path)
        self.baseline = current
        config.BASELINE_PATH.write_text(json.dumps(self.baseline))

    def run(self):
        if not self.baseline:
            self.load_baseline()
        self.plant_canaries()
        last_full = 0
        while not self._stop.is_set():
            self._check_canaries()                   # cheap: every 2 s
            if time.time() - last_full >= self.cfg["fim_poll_seconds"]:
                self.check_once()
                last_full = time.time()
            self._stop.wait(2)

    def stop(self):
        self._stop.set()
