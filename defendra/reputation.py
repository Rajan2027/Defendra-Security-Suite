"""File reputation: cut false alerts on software that is verifiably legitimate, and enrich real detections.

Known-good (used to *quiet weak heuristics only*)
    A file is "known good" if any of these holds:
      * its SHA-256 is in ~/.defendra/allowlist.txt (you put it there: `python main.py --allow FILE`)
      * Linux (Debian family): it belongs to an installed package and its MD5 still matches that package's record
      * Windows: it carries a valid Authenticode signature from a publisher in `trusted_publishers`
    Known-good only silences two weak findings, "High-entropy (packed/encrypted) executable" and "Process running from
    temp/download location", and only when nothing else was found about the file. It never silences a signature or YARA
    hit, a hash-blocklist match, a ransom note, ClamAV, Defender, or any command-line rule. There is deliberately no
    path allowlist: an attacker who can write to a folder could hide there.

VirusTotal enrichment (optional, off by default)
    For a file Defendra has *already flagged*, send its SHA-256 (never the file) to VirusTotal and raise a follow-up alert
    if many engines agree. Needs your own API key; free keys allow about 4 lookups a minute. Results are cached for a week.
"""
import hashlib
import json
import os
import queue
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from . import config
from .alerts import Alert
from .util import atomic_write_text, one_line

WEAK_FINDINGS = {"High-entropy (packed/encrypted) executable", "Process running from temp/download location"}
DEFAULT_PUBLISHERS = ["Microsoft Corporation", "Microsoft Windows", "Google LLC", "Mozilla Corporation"]
DPKG_INFO = Path("/var/lib/dpkg/info")
ALLOWLIST_PATH = config.DATA_DIR / "allowlist.txt"
VT_CACHE_PATH = config.DATA_DIR / "vt_cache.json"
VT_DEFAULT = {"enabled": False, "api_key": "", "min_engines": 5, "base_url": "https://www.virustotal.com/api/v3",
              "allow_insecure_http": False, "max_file_mb": 200, "cache_days": 7}


SYNC_HASH_BYTES = 4 * 1048576     # files up to this size are hashed inline (about a millisecond); bigger ones on the worker


def sha256_of(path, limit=None):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def load_allowlist(path=None):
    out = {}
    try:
        for line in Path(path or ALLOWLIST_PATH).read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            digest, _, note = line.partition("#")
            digest = digest.strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", digest):
                out[digest] = note.strip()
    except OSError:
        pass
    return out


def add_to_allowlist(file_path, note="", path=None):
    """Record a file's SHA-256 in the allowlist (a human decision). Returns the hash."""
    digest = sha256_of(file_path)
    if not digest:
        raise OSError("cannot read file")
    p = Path(path or ALLOWLIST_PATH)
    p.parent.mkdir(parents=True, exist_ok=True)
    # The note (or the file's own name, which an attacker chooses) goes on ONE line: a name containing a line break could
    # otherwise smuggle a second "<hash>  # ..." entry into the allowlist.
    label = one_line(note or os.path.basename(str(file_path)), 120).strip()
    with open(p, "a", encoding="utf-8") as f:
        f.write(f"{digest}  # {label}\n")
    return digest


# ----- Debian packages -----------------------------------------------------------------------------------------------------
def _dpkg_query(path):
    from .integrations import run
    code, out, _ = run(["dpkg-query", "-S", "--", path], timeout=10)
    if code != 0:
        return None
    for line in out.splitlines():
        if line.startswith("diversion"):
            continue
        pkg, sep, listed = line.partition(": ")
        if sep and "," not in pkg:
            return pkg.strip()
    return None


def _md5(path):
    h = hashlib.md5(usedforsecurity=False)
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def dpkg_verified(path):
    """Return the package name if `path` belongs to an installed Debian package and still matches its recorded MD5."""
    real = os.path.realpath(path)
    for candidate in dict.fromkeys([real, path] + ([real[4:]] if real.startswith("/usr/") else [])):
        pkg = _dpkg_query(candidate)
        if not pkg:
            continue
        rel = candidate.lstrip("/")
        base = pkg.split(":")[0]
        for name in (f"{pkg}.md5sums", f"{base}.md5sums"):
            try:
                for line in (DPKG_INFO / name).read_text(errors="ignore").splitlines():
                    digest, _, listed = line.partition("  ")
                    if listed == rel:
                        return base if _md5(real) == digest.lower() else None
            except OSError:
                continue
    return None


# ----- Windows signatures -------------------------------------------------------------------------------------------------
def parse_authenticode(text, trusted):
    """PowerShell `Get-AuthenticodeSignature | Select Status,Subject | ConvertTo-Json` -> publisher if valid and trusted."""
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        return None
    if not isinstance(d, dict) or str(d.get("Status")) not in ("Valid", "0"):
        return None
    m = re.search(r'CN=("([^"]+)"|[^,]+)', str(d.get("Subject") or ""))
    cn = (m.group(2) or m.group(1)).strip() if m else ""
    return cn if cn and cn.lower() in {t.lower() for t in trusted} else None


def authenticode_publisher(path, trusted):
    from .integrations import run
    script = ("Get-AuthenticodeSignature -LiteralPath $args[0] | Select-Object Status,"
              "@{n='Subject';e={$_.SignerCertificate.Subject}} | ConvertTo-Json")
    code, out, _ = run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script, str(path)], timeout=20)
    return parse_authenticode(out, trusted) if code == 0 else None


class Reputation:
    def __init__(self, cfg, allowlist_path=None):
        r = cfg.get("reputation", {})
        self.trusted = r.get("trusted_publishers", DEFAULT_PUBLISHERS)
        self.allow = load_allowlist(allowlist_path)
        self._cache = {}
        self.suppressed = 0

    def known_good(self, path):
        """Why this file is trusted ("allowlisted", "package X", "signed by Y"), or None. Cached by (path, mtime, size)."""
        try:
            st = os.stat(path)
        except OSError:
            return None
        key = (str(path), st.st_mtime_ns, st.st_size)
        if key in self._cache:
            return self._cache[key]
        reason = None
        if self.allow and sha256_of(path) in self.allow:
            reason = "allowlisted"
        elif config.IS_LINUX and (pkg := dpkg_verified(path)):
            reason = f"unmodified file of package {pkg}"
        elif config.IS_WINDOWS and (pub := authenticode_publisher(path, self.trusted)):
            reason = f"signed by {pub}"
        if len(self._cache) > 5000:
            self._cache.clear()
        self._cache[key] = reason
        return reason


# ----- VirusTotal -----------------------------------------------------------------------------------------------------------
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def parse_vt(obj):
    """VirusTotal v3 file object -> (malicious_or_suspicious, engines_total), or None if the shape is unexpected."""
    try:
        s = obj["data"]["attributes"]["last_analysis_stats"]
        total = sum(int(v) for v in s.values())
        return int(s.get("malicious", 0)) + int(s.get("suspicious", 0)), total
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def check_vt_url(url, allow_insecure=False):
    u = urlparse(url)
    if u.scheme == "https" and u.hostname:
        return None
    if u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1") and allow_insecure:
        return None
    return "VirusTotal base_url must be https (http only to localhost with allow_insecure_http)"


class VirusTotal:
    MIN_INTERVAL = 15.0                                         # seconds between lookups: free keys allow about 4 a minute

    def __init__(self, cfg, alerts, cache_path=None):
        self.s = {**VT_DEFAULT, **cfg.get("reputation", {}).get("virustotal", {})}
        self.alerts = alerts
        self.key = os.environ.get("DEFENDRA_VT_KEY") or self.s["api_key"]
        self.enabled = bool(self.s["enabled"])
        self.problem = None
        if self.enabled:
            self.problem = (check_vt_url(self.s["base_url"], self.s["allow_insecure_http"])
                            or (None if self.key else "VirusTotal is enabled but no API key is set (DEFENDRA_VT_KEY or reputation.virustotal.api_key)"))
        self.active = self.enabled and not self.problem
        self.cache_path = Path(cache_path) if cache_path else VT_CACHE_PATH
        self.cache = self._load_cache()
        self.q = queue.Queue(maxsize=100)
        self.pending = set()
        self.last_error = None
        self.lookups = 0
        self._stop = threading.Event()
        self._last = 0.0

    @property
    def limited(self):
        return self.problem or self.last_error

    def _load_cache(self):
        try:
            d = json.loads(self.cache_path.read_text())
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_cache(self):
        horizon = time.time() - self.s["cache_days"] * 86400
        self.cache = {k: v for k, v in self.cache.items() if isinstance(v, dict) and v.get("ts", 0) >= horizon}     # expired entries go
        try:
            atomic_write_text(self.cache_path, json.dumps(self.cache))
        except OSError:
            pass

    # alerts in
    def handle(self, alert):
        if not self.active or alert.source in ("REPUTATION", "RESPONSE", "REMOTE", "CORRELATION") or not alert.path:
            return
        if alert.level < 2:                                      # MEDIUM and above only
            return
        try:
            if not os.path.isfile(alert.path):
                return
            size = os.path.getsize(alert.path)
        except OSError:
            return
        if size > self.s["max_file_mb"] * 1048576:
            return
        if size > SYNC_HASH_BYTES:                               # hashing a big file here would stall every alert behind it
            self._enqueue(alert.path, None, ("file", alert.path))
            return
        digest = sha256_of(alert.path)
        if not digest or digest in self.pending:
            return
        if self._from_cache(alert.path, digest):
            return
        self._enqueue(alert.path, digest, digest)

    def _from_cache(self, path, digest):
        cached = self.cache.get(digest)
        if cached and time.time() - cached["ts"] < self.s["cache_days"] * 86400:
            self._conclude(path, digest, cached.get("result"))
            return True
        return False

    def _enqueue(self, path, digest, key):
        if key in self.pending:
            return
        try:
            self.q.put_nowait((path, digest))
            self.pending.add(key)
        except queue.Full:
            self.last_error = "VirusTotal queue full; some lookups were skipped"

    def _prepare(self, path, digest):
        """Worker side: finish the hashing that handle() deferred. Returns the digest to look up, or None if nothing is left to do."""
        if digest is not None:
            return digest
        self.pending.discard(("file", path))
        digest = sha256_of(path)
        if not digest or digest in self.pending or self._from_cache(path, digest):
            return None
        self.pending.add(digest)
        return digest

    # network
    def lookup(self, digest):
        """Return (flagged, total), or None when VirusTotal does not know the file. Raises on other failures."""
        req = urllib.request.Request(f"{self.s['base_url'].rstrip('/')}/files/{digest}", headers={"x-apikey": self.key})
        try:
            with urllib.request.build_opener(_NoRedirect()).open(req, timeout=15) as r:
                return parse_vt(json.loads(r.read(2_000_000)))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def _conclude(self, path, digest, result):
        if not result:
            return
        flagged, total = result
        if flagged >= self.s["min_engines"]:
            sev = "CRITICAL" if flagged >= 20 else "HIGH"
            self.alerts.emit(Alert(sev, "REPUTATION", f"VirusTotal: {flagged} of {total} engines flag this file",
                                   f"SHA-256 {digest[:16]}...", path=path))

    def process_one(self, path, digest):
        try:
            result = self.lookup(digest)
            self.lookups += 1
            self.last_error = None
        except urllib.error.HTTPError as e:
            self.last_error = f"VirusTotal returned HTTP {e.code}"
            if e.code in (401, 403):
                self.problem = "VirusTotal rejected the API key"
                self.active = False
            return
        except Exception as e:                                  # type only: never put keys or URLs in messages
            self.last_error = f"VirusTotal unreachable ({type(e).__name__})"
            return
        finally:
            self.pending.discard(digest)
        self.cache[digest] = {"ts": time.time(), "result": list(result) if result else None}
        self._save_cache()
        self._conclude(path, digest, result)

    def run(self):
        if not self.active:
            self._stop.wait()
            return
        while not self._stop.is_set():
            try:
                path, digest = self.q.get(timeout=1)
            except queue.Empty:
                continue
            digest = self._prepare(path, digest)
            if digest is None:
                continue
            wait = self.MIN_INTERVAL - (time.time() - self._last)
            if wait > 0 and self._stop.wait(wait):
                return
            self._last = time.time()
            self.process_one(path, digest)

    def stop(self):
        self._stop.set()
