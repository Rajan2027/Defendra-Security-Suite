"""Threat feeds: keep the bad-IP and bad-hash lists, and an optional YARA rule pack, up to date. OFF by default.

Downloads (only when you enable it, or run `python main.py --update-feeds`):
  * Feodo Tracker botnet C2 IP list (abuse.ch)       -> ~/.defendra/feeds/feodo.ips
  * MalwareBazaar recent hashes (abuse.ch)            -> ~/.defendra/feeds/malwarebazaar.hashes   (only if you set a free abuse.ch Auth-Key)
  * YARA Forge "core" rule pack (optional)            -> ~/.defendra/yara/feeds/yara-forge/
  * any extra lists you add under feeds.extra
Your own bad_ips.txt / bad_hashes.txt are never touched; feed files are separate and merged at load time.

Safeguards: HTTPS only, size caps, redirects must stay on HTTPS and never carry your key to another host, only public IPs are accepted,
well-known DNS resolvers and your never_block_ips are filtered out (so a poisoned feed cannot make Defendra block your DNS),
an empty or suspiciously smaller list never replaces a good one, and YARA rules are compiled and tested before they replace the old pack.
"""
import ipaddress
import json
import os
import re
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import quote, urlparse

from . import config
from .util import is_internet_host

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
HASH_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
V4_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):\d+$")
KINDS = {"ips": ".ips", "hashes": ".hashes"}
MAX_DOWNLOAD = 40 * 1024 * 1024
MAX_IPS = 200_000
MAX_HASHES = 2_000_000
MIN_SHRINK_BASE = 50                                          # only apply the shrink check to lists at least this big
MAX_YARA_ZIP = 60 * 1024 * 1024
MAX_YARA_TOTAL = 150 * 1024 * 1024
MAX_YARA_FILE = 20 * 1024 * 1024
MAX_YARA_FILES = 5000
SAFE_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
            "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844"}
DEFAULT_FEEDS = [
    {"name": "feodo", "kind": "ips", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"},
]
# MalwareBazaar exports need a free abuse.ch Auth-Key, passed in the URL path per abuse.ch's documentation. The exact file name was not
# verifiable without an account, so this feed is only used when you set a key, and a wrong URL shows up as a clear error on the dashboard.
BAZAAR = {"name": "malwarebazaar", "kind": "hashes", "url": "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv", "auth": "abusech"}
YARA_FORGE_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
DEFAULTS = {"enabled": False, "interval_hours": 24, "abusech_auth_key": "", "yara_forge": False,
            "yara_forge_url": YARA_FORGE_URL, "extra": [], "allow_insecure_http": False}


def feeds_dir():
    return config.DATA_DIR / "feeds"


# ----- merged readers used by the detectors ---------------------------------------------------------------------------------
def _read_set(path, lower=False):
    try:
        return {(ln.strip().lower() if lower else ln.strip()) for ln in Path(path).read_text().splitlines()
                if ln.strip() and not ln.startswith("#")}
    except OSError:
        return set()


def _feed_files(suffix):
    try:
        return sorted(p for p in feeds_dir().iterdir() if p.suffix == suffix and p.is_file())
    except OSError:
        return []


def ip_blocklist():
    out = _read_set(config.IP_BLOCKLIST_PATH)
    for p in _feed_files(".ips"):
        out |= _read_set(p)
    return out


def hash_blocklist():
    out = _read_set(config.HASH_LIST_PATH, lower=True)
    for p in _feed_files(".hashes"):
        out |= _read_set(p, lower=True)
    return out


# ----- parsing --------------------------------------------------------------------------------------------------------------
def parse_ip_list(text, never=()):
    """Public IP addresses only, from a text list (comments with # or ;, optional ip:port or CSV)."""
    skip = SAFE_IPS | {str(x) for x in never}
    out = set()
    for line in text.splitlines():
        line = re.split(r"[#;]", line, maxsplit=1)[0].strip()
        if not line:
            continue
        tok = re.split(r"[\s,|]+", line, maxsplit=1)[0].strip().strip('"')
        m = V4_PORT_RE.match(tok)
        if m:
            tok = m.group(1)
        try:
            ip = ipaddress.ip_address(tok)
        except ValueError:
            continue
        if not is_internet_host(ip):
            continue
        s = str(ip)
        if s not in skip:
            out.add(s)
    return out


def parse_hash_list(text):
    out = set()
    for line in text.splitlines():
        if line.lstrip().startswith(("#", ";")):
            continue
        m = HASH_RE.search(line)
        if m:
            out.add(m.group(0).lower())
    return out


# ----- download -------------------------------------------------------------------------------------------------------------
class _SafeRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def __init__(self, allow_local_http=False):
        self.allow_local_http = allow_local_http

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urlparse(req.full_url), urlparse(newurl)
        if new.scheme != "https" and not (self.allow_local_http and new.hostname in ("localhost", "127.0.0.1")):
            raise urllib.error.URLError("redirect to a non-HTTPS address refused")
        r = super().redirect_request(req, fp, code, msg, headers, newurl)
        if r is not None and new.hostname != old.hostname:          # never send your key to another host
            secret = {"auth-key", "authorization", "x-apikey", "cookie"}      # urllib re-cases header names, so compare lowercase
            for store in (r.headers, r.unredirected_hdrs):
                for h in [h for h in store if h.lower() in secret]:
                    del store[h]
        return r


def check_url(url, allow_insecure=False):
    u = urlparse(url)
    if u.scheme == "https" and u.hostname:
        return None
    if allow_insecure and u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1"):
        return None
    return "feed URL must be https"


def fetch(url, headers=None, max_bytes=MAX_DOWNLOAD, allow_insecure=False, timeout=60):
    problem = check_url(url, allow_insecure)
    if problem:
        raise ValueError(problem)
    req = urllib.request.Request(url, headers={"User-Agent": "Defendra/0.3", **(headers or {})})
    opener = urllib.request.build_opener(_SafeRedirect(allow_insecure))
    with opener.open(req, timeout=timeout) as r:
        data = r.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("download larger than the size limit")
    return data


def _atomic_write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".feed")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def apply_list(name, kind, entries):
    """Replace one feed's file, refusing empty, oversized or suspiciously shrunken lists. Returns the entry count."""
    if not NAME_RE.match(name) or kind not in KINDS:
        raise ValueError("bad feed name or kind")
    if not entries:
        raise ValueError("feed contained no usable entries; kept the previous list")
    if len(entries) > (MAX_IPS if kind == "ips" else MAX_HASHES):
        raise ValueError("feed is larger than the allowed maximum; kept the previous list")
    path = feeds_dir() / f"{name}{KINDS[kind]}"
    old = len(_read_set(path)) if path.exists() else 0
    if old >= MIN_SHRINK_BASE and len(entries) < old * 0.2:
        raise ValueError(f"feed shrank from {old} to {len(entries)} entries; kept the previous list")
    _atomic_write(path, "\n".join(sorted(entries)) + "\n")
    return len(entries)


# ----- YARA pack ------------------------------------------------------------------------------------------------------------
def install_yara_pack(zip_bytes, name, rules_dir, compiler):
    """Extract .yar/.yara files from a zip, keep those `compiler(path)` accepts, and swap them in as rules_dir/feeds/<name>/.
    Returns (installed, rejected). The old pack stays in place unless at least one rule file is good."""
    if not NAME_RE.match(name):
        raise ValueError("bad pack name")
    import io
    zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    members = [i for i in zf.infolist() if not i.is_dir() and i.filename.lower().endswith((".yar", ".yara"))]
    if len(members) > MAX_YARA_FILES:
        raise ValueError("pack has too many rule files")
    if sum(i.file_size for i in members) > MAX_YARA_TOTAL or any(i.file_size > MAX_YARA_FILE for i in members):
        raise ValueError("pack is larger than the allowed size")
    base = Path(rules_dir) / "feeds"
    base.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(dir=str(base), prefix=".stage"))
    good = bad = 0
    try:
        for i, m in enumerate(members):
            safe = re.sub(r"[^A-Za-z0-9._-]", "_", Path(m.filename).name)[:80]
            dest = stage / f"{i:04d}_{safe}"                      # our own name: the zip's paths are never used
            with zf.open(m) as src:
                blob = src.read(MAX_YARA_FILE + 1)               # trust the real size, not the one the zip declares
            if len(blob) > MAX_YARA_FILE:
                raise ValueError("a rule file is larger than the allowed size")
            dest.write_bytes(blob)
            try:
                compiler(str(dest))
                good += 1
            except Exception:
                dest.unlink(missing_ok=True)
                bad += 1
        if good == 0:
            raise ValueError("no rule file in the pack compiled; kept the previous pack")
        target, old = base / name, base / f".old-{name}"
        shutil.rmtree(old, ignore_errors=True)
        if target.exists():
            target.rename(old)
        stage.rename(target)
        shutil.rmtree(old, ignore_errors=True)
        stage = None
        return good, bad
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)


# ----- the updater module ---------------------------------------------------------------------------------------------------
class FeedUpdater:
    def __init__(self, cfg, alerts=None, on_update=None):
        self.s = {**DEFAULTS, **cfg.get("feeds", {})}
        self.cfg = cfg
        self.alerts = alerts
        self.on_update = on_update
        self.enabled = bool(self.s["enabled"])
        self.key = os.environ.get("DEFENDRA_ABUSECH_KEY") or self.s["abusech_auth_key"]
        self.results = {}                                          # feed name -> {"ts", "count", "error"}
        self.problem = self._validate()
        self._stop = threading.Event()

    def _valid_extra(self, e):
        return (isinstance(e, dict) and NAME_RE.match(str(e.get("name", ""))) and e.get("kind") in KINDS
                and not check_url(str(e.get("url", "")), self.s["allow_insecure_http"]))

    def _validate(self):
        bad = [f"{e.get('name') if isinstance(e, dict) else e!r}" for e in self.s["extra"] if not self._valid_extra(e)]
        return f"Invalid extra feed(s): {', '.join(bad)}" if bad else None

    @property
    def limited(self):
        errs = [f"{n}: {r['error']}" for n, r in self.results.items() if r.get("error")]
        return self.problem or ("; ".join(errs)[:300] if errs else None)

    def feeds(self):
        return DEFAULT_FEEDS + ([BAZAAR] if self.key else []) + [e for e in self.s["extra"] if self._valid_extra(e)]

    def update_feed(self, f):
        name = f["name"]
        try:
            url = f["url"].replace("{key}", quote(self.key, safe="")) if "{key}" in f["url"] else f["url"]     # a key cannot add path or query parts
            data = fetch(url, allow_insecure=self.s["allow_insecure_http"])
            text = data.decode("utf-8", errors="ignore")
            entries = parse_ip_list(text, self.cfg.get("never_block_ips", [])) if f["kind"] == "ips" else parse_hash_list(text)
            n = apply_list(name, f["kind"], entries)
            self.results[name] = {"ts": time.time(), "count": n, "error": None}
        except urllib.error.HTTPError as e:
            hint = " (check your abuse.ch Auth-Key: feeds.abusech_auth_key or DEFENDRA_ABUSECH_KEY)" if e.code in (401, 403, 404) and f.get("auth") else ""
            self.results[name] = {"ts": time.time(), "count": 0, "error": f"HTTP {e.code}{hint}"}
        except Exception as e:                                     # type only: never put URLs or keys in messages
            msg = str(e) if isinstance(e, ValueError) else type(e).__name__
            self.results[name] = {"ts": time.time(), "count": 0, "error": msg[:150]}
        return self.results[name]

    def update_yara(self):
        try:
            import yara
        except ImportError:
            self.results["yara-forge"] = {"ts": time.time(), "count": 0, "error": "yara-python is not installed"}
            return self.results["yara-forge"]
        try:
            data = fetch(self.s["yara_forge_url"], max_bytes=MAX_YARA_ZIP, allow_insecure=self.s["allow_insecure_http"], timeout=120)
            good, bad = install_yara_pack(data, "yara-forge", self.cfg.get("yara_rules_dir") or str(config.DATA_DIR / "yara"),
                                          lambda p: yara.compile(filepath=p))
            self.results["yara-forge"] = {"ts": time.time(), "count": good, "error": None, "rejected": bad}
        except Exception as e:
            msg = str(e) if isinstance(e, (ValueError, zipfile.BadZipFile)) else type(e).__name__
            self.results["yara-forge"] = {"ts": time.time(), "count": 0, "error": msg[:150]}
        return self.results["yara-forge"]

    def update_all(self):
        changed = False
        for f in self.feeds():
            if self.update_feed(f)["error"] is None:
                changed = True
        if self.s["yara_forge"] and self.update_yara()["error"] is None:
            changed = True
        self._save_meta()
        if changed and self.on_update:
            try:
                self.on_update()
            except Exception:
                pass
        return self.results

    def _save_meta(self):
        try:
            _atomic_write(feeds_dir() / "meta.json", json.dumps(self.results))
        except OSError:
            pass

    def run(self):
        if not self.enabled:
            self._stop.wait()
            return
        if self._stop.wait(60):                                    # let the other modules start first
            return
        while not self._stop.is_set():
            self.update_all()
            if self._stop.wait(max(1, float(self.s["interval_hours"])) * 3600):
                return

    def stop(self):
        self._stop.set()
