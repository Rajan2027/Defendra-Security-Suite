"""Host IDS: file-integrity monitoring of critical paths + ransomware canary files."""
import hashlib
import json
import os
import threading
import time
from pathlib import Path

from . import config
from .alerts import Alert
from .util import atomic_write_text

FULL_REHASH_SECONDS = 600       # unchanged-looking files are re-hashed at least this often (guards against forged timestamps)

CANARY_NAMES = ["~aaa_defendra_canary.docx", "~zzz_defendra_canary.xlsx"]
CANARY_CONTENT = b"DEFENDRA-CANARY-DO-NOT-EDIT\n" + b"0" * 2048


def _hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _snapshot(paths, previous=None):
    """{path: {sha, mtime, size, ctime, mode}} for every file under `paths`.

    With `previous` (the last snapshot), a file whose size, modification time and change time are all unchanged keeps its old
    hash instead of being read again. ctime cannot be set by ordinary tools, so a file edited with a forged mtime still
    differs. This keeps a 15-second poll from re-reading every protected file each time."""
    snap = {}
    for p in map(Path, paths):
        try:
            files = [p] if p.is_file() else (x for x in p.rglob("*") if x.is_file()) if p.is_dir() else []
            for f in files:
                try:
                    st = f.stat()
                    key = str(f)
                    old = previous.get(key) if previous else None
                    if (old and "sha" in old and old.get("size") == st.st_size and old.get("mtime") == st.st_mtime
                            and old.get("ctime") == st.st_ctime):
                        sha = old["sha"]
                    else:
                        sha = _hash(f)
                    snap[key] = {"sha": sha, "mtime": st.st_mtime, "size": st.st_size, "ctime": st.st_ctime,
                                 "mode": st.st_mode & 0o7777}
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
        self._last_full_hash = 0.0

    # -- baseline ------------------------------------------------------
    def build_baseline(self):
        self.baseline = _snapshot(self.cfg["fim_watch_paths"])
        self._last_full_hash = time.time()             # everything was just hashed, so the first poll can reuse those hashes
        self._save_baseline()
        return len(self.baseline)

    def _save_baseline(self):
        try:
            atomic_write_text(config.BASELINE_PATH, json.dumps(self.baseline))
        except OSError:
            self.limited = "Could not save the file-integrity baseline"

    limited = None

    def load_baseline(self):
        """Read the stored baseline. A missing file is a first run. A file that exists but cannot be read is different: rebuilding
        it silently would accept whatever changed while it was damaged, so that is reported."""
        try:
            data = json.loads(config.BASELINE_PATH.read_text())
            if not isinstance(data, dict):
                raise ValueError("not an object")
            self.baseline = data
        except FileNotFoundError:
            self.build_baseline()
        except (OSError, ValueError):                  # JSONDecodeError is a ValueError
            self.alerts.emit(Alert("MEDIUM", "HIDS", "File-integrity baseline was unreadable and has been rebuilt",
                                   "Changes made while it was damaged cannot be detected. Check who can write to ~/.defendra.",
                                   path=str(config.BASELINE_PATH)))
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
                    if str(p) not in self.canaries:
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
        fresh = self.alerts.emit(Alert(sev, "HIDS", title, detail, path=path))
        # A canary that stays deleted or changed raises this every 2 s. Respond (a scan of every process's open files) only for a
        # new alert, not for the repeats that the de-duplication already swallowed.
        if fresh is not False and sev == "CRITICAL" and "canary" in title.lower() and self.responder:
            self.responder.on_ransomware_suspected(path)

    # -- scan loop -----------------------------------------------------
    def check_once(self):
        now = time.time()
        full = now - self._last_full_hash >= FULL_REHASH_SECONDS
        current = _snapshot(self.cfg["fim_watch_paths"], None if full else self.baseline)
        if full:
            self._last_full_hash = now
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
        if current != self.baseline:                   # no disk write on the (usual) quiet poll
            self.baseline = current
            self._save_baseline()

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
