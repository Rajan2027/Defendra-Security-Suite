"""Ransomware behaviour detection.

The canary files in fim.py catch ransomware that happens to touch them. This module watches what ransomware *does* to
your real documents, whichever files it hits first:

* files whose recognisable header (PDF, Office, PNG, JPEG ...) disappears after a write        -> encrypted in place
* plain-text files that suddenly look like random data (high entropy)                           -> encrypted in place
* many files carrying a new, never-seen extension, or a known ransomware extension              -> encrypt-and-rename
* the same ransom-note file name appearing in several folders                                   -> note dropped everywhere
* a very large number of files modified in a short window                                       -> mass modification

It polls (default every 10 s), so it can miss very short bursts, and a single burst is judged only by what it left on
disk. Honest limits: backup, sync and build tools can modify many files (that is why plain mass modification is HIGH, not
CRITICAL, and never triggers automatic response); only the header/entropy evidence reaches CRITICAL.
"""
import os
import threading
import time
from collections import Counter, defaultdict, deque
from pathlib import Path

from .alerts import Alert
from .malware_scanner import RANSOM_EXT, RANSOM_NOTE_NAMES, entropy

MAGIC = [(b"%PDF", "pdf"), (b"PK\x03\x04", "zip"), (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpg"), (b"GIF8", "gif"),
         (b"\xd0\xcf\x11\xe0", "ole"), (b"Rar!", "rar"), (b"7z\xbc\xaf", "7z"), (b"SQLite format", "sqlite"),
         (b"RIFF", "riff"), (b"ID3", "mp3"), (b"%!PS", "ps")]
TEXT_EXTS = {".txt", ".csv", ".md", ".log", ".json", ".xml", ".html", ".htm", ".py", ".js", ".c", ".cpp", ".h", ".java",
             ".sql", ".ini", ".cfg", ".rtf", ".tex", ".yaml", ".yml"}
SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".cache", "venv", ".venv"}
HEAD = 4096
DEFAULTS = {"window_seconds": 120, "suspicious_files": 8, "mass_modified_files": 150, "new_extension_files": 15,
            "ransom_note_dirs": 3, "max_files": 50000, "cooldown_seconds": 300}


def magic_label(head):
    for sig, label in MAGIC:
        if head.startswith(sig):
            return label
    return None


def looks_random(head, ext):
    """Plain-text type whose first bytes now look like random data."""
    return ext in TEXT_EXTS and len(head) >= 512 and entropy(head) > 7.2


class RansomwareMonitor:
    def __init__(self, cfg, alerts, responder=None):
        self.cfg, self.alerts, self.responder = cfg, alerts, responder
        self.s = {**DEFAULTS, **cfg.get("ransomware", {})}
        self.dirs = [Path(d) for d in cfg.get("ransomware_watch_dirs", [])]
        self.poll = int(cfg.get("ransomware_poll_seconds", 10))
        self.snap = None                                  # path -> (size, mtime_ns)
        self.magic = {}                                   # path -> header label seen before
        self.exts = set()                                 # extensions present at baseline
        self.events = deque()                             # (ts, kind, path)
        self.notes = defaultdict(set)                     # new ransom-note name -> directories it appeared in
        self.cool = {}
        self.truncated = False
        self.limited = None if any(d.is_dir() for d in self.dirs) else "No watched document folders exist"
        self._stop = threading.Event()

    # ---- filesystem ------------------------------------------------------------------------------------
    def _scan(self):
        out, limit = {}, int(self.s["max_files"])
        self.truncated = False
        stack = [d for d in self.dirs if d.is_dir()]
        while stack:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            if e.is_symlink():
                                continue
                            if e.is_dir(follow_symlinks=False):
                                if e.name not in SKIP_DIRS:
                                    stack.append(e.path)
                            elif e.is_file(follow_symlinks=False):
                                if len(out) >= limit:
                                    self.truncated = True
                                    return out
                                st = e.stat(follow_symlinks=False)
                                out[e.path] = (st.st_size, st.st_mtime_ns)
                        except OSError:
                            continue
            except OSError:
                continue
        return out

    @staticmethod
    def _head(path):
        try:
            with open(path, "rb") as f:
                return f.read(HEAD)
        except OSError:
            return None

    # ---- analysis ----------------------------------------------------------------------------------------
    def check_once(self, now=None):
        now = now or time.time()
        cur = self._scan()
        self.limited = ("Watching only the first %d files" % self.s["max_files"]) if self.truncated else (
            None if self.dirs and any(d.is_dir() for d in self.dirs) else "No watched document folders exist")
        if self.snap is None:                              # first pass: learn what normal looks like
            for p in cur:
                h = self._head(p)
                self.magic[p] = magic_label(h) if h else None
                self.exts.add(os.path.splitext(p)[1].lower())
            self.snap = cur
            return
        old = self.snap
        changed = [p for p, m in cur.items() if p in old and old[p] != m]
        new = [p for p in cur if p not in old]
        suspicious = []
        for p in changed:
            h = self._head(p)
            if h is None:
                continue
            before, label = self.magic.get(p), magic_label(h)
            if (before is not None and label != before) or looks_random(h, os.path.splitext(p)[1].lower()):
                suspicious.append(p)
            self.magic[p] = label
        for p in new:
            h = self._head(p)
            self.magic[p] = magic_label(h) if h else None
        for p in changed:
            self.events.append((now, "changed", p))
        for p in suspicious:
            self.events.append((now, "suspicious", p))
        while self.events and now - self.events[0][0] > self.s["window_seconds"]:
            self.events.popleft()

        # new extensions and ransom extensions among files that just appeared
        ext_counts = Counter(os.path.splitext(p)[1].lower() for p in new)
        for ext, n in ext_counts.items():
            if ext in RANSOM_EXT and n >= 5:
                self._alert(now, "ext:" + ext, "HIGH", "Ransomware file extension spreading",
                            f"{n} new files ending {ext} appeared in your documents", [p for p in new if p.lower().endswith(ext)])
            elif ext and ext not in self.exts and n >= self.s["new_extension_files"]:
                self._alert(now, "newext:" + ext, "HIGH", "Ransomware file extension spreading",
                            f"{n} files with a never-seen extension {ext} appeared at once",
                            [p for p in new if p.lower().endswith(ext)])
        self.exts.update(ext_counts)

        # the same note name dropped into several folders
        for p in new:
            name = os.path.basename(p)
            if RANSOM_NOTE_NAMES.search(name):
                self.notes[name].add(os.path.dirname(p))
        for name, dirs in self.notes.items():
            if len(dirs) >= self.s["ransom_note_dirs"]:
                self._alert(now, "note:" + name, "CRITICAL", "Ransom note dropped in many folders",
                            f"{name} appeared in {len(dirs)} folders", [os.path.join(d, name) for d in dirs])

        window_susp = [p for t, k, p in self.events if k == "suspicious"]
        window_changed = {p for t, k, p in self.events if k == "changed"}
        if len(set(window_susp)) >= self.s["suspicious_files"]:
            self._alert(now, "encrypt", "CRITICAL", "Possible ransomware: files being encrypted",
                        f"{len(set(window_susp))} documents lost their file header or turned into random data in "
                        f"{self.s['window_seconds']} s", window_susp[-200:])
        elif len(window_changed) >= self.s["mass_modified_files"]:
            self._alert(now, "mass", "HIGH", "Mass file modification",
                        f"{len(window_changed)} documents changed in {self.s['window_seconds']} s "
                        "(could be a backup, sync or build tool)", None)
        self.snap = cur
        for p in [p for p in self.magic if p not in cur]:
            del self.magic[p]

    def _alert(self, now, key, sev, title, detail, paths):
        if now - self.cool.get(key, 0) < self.s["cooldown_seconds"]:
            return
        self.cool[key] = now
        sample = (paths or [None])[0]
        self.alerts.emit(Alert(sev, "HIDS", title, detail, path=sample))
        if sev == "CRITICAL" and paths and self.responder and key == "encrypt":
            self.responder.on_ransomware_behavior(paths)

    def run(self):
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception as e:                           # reported through health, never silent
                self.limited = f"{type(e).__name__}: {e}"
            self._stop.wait(self.poll)

    def stop(self):
        self._stop.set()
