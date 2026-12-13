"""Self-protection: watches Defendra's own code, config and logs, and reports gaps in its own monitoring.

It can detect tampering and downtime; it cannot prevent a determined administrator from stopping Defendra.
"""
import hashlib
import time
from pathlib import Path

from . import audit, config
from .alerts import Alert

PKG_DIR = Path(__file__).resolve().parent


def _sha(path):
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return None


FULL_REHASH_SECONDS = 300           # an attacker can restore size/mtime, so everything is re-hashed this often


def _stat_key(path):
    try:
        st = Path(path).stat()
    except OSError:
        return None
    return (st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def code_fingerprint():
    return _fingerprint()[0]


def _fingerprint(previous=None):
    """Return (fingerprint, stat keys). With ``previous`` = (fingerprint, keys), unchanged files are not re-read."""
    prev_fp, prev_keys = previous if previous else ({}, {})
    keys = {}
    fp = {}
    for p in sorted(PKG_DIR.rglob("*.py")):
        name = str(p.relative_to(PKG_DIR))
        key = _stat_key(p)
        keys[name] = key
        fp[name] = prev_fp[name] if key is not None and prev_keys.get(name) == key and name in prev_fp else _sha(p)
    sums = PKG_DIR.parent / "SHA256SUMS.txt"            # the scanner trusts files listed here, so changes to it must be noticed
    if sums.exists():
        fp["../SHA256SUMS.txt"] = _sha(sums)
    return fp, keys


class SelfProtection:
    HEARTBEAT = "heartbeat"

    def __init__(self, cfg, alerts, audit_log=None, data_dir=None, responder=None):
        self.responder = responder
        self.cfg = cfg
        self.alerts = alerts
        self.audit_log = audit_log
        self.dir = Path(data_dir) if data_dir else config.DATA_DIR
        self.poll = int(cfg.get("selfprotect_poll_seconds", 15))
        self.gap = int(cfg.get("heartbeat_gap_seconds", 90))
        self._stop = False
        self.limited = None
        self.code, self._code_keys = _fingerprint()
        self._observed = dict(self.code)                  # what was last actually read from disk (the cache); self.code is the baseline
        self._last_full = time.time()
        self.conf = _sha(config.CONFIG_PATH)
        self._last_verify = 0.0
        self._broken = False

    # -- start-up check: was monitoring off for a while? --------------------------------------------
    def check_gap(self, now=None):
        hb = self.dir / self.HEARTBEAT
        now = now or time.time()
        try:
            last = float(hb.read_text().strip())
        except (OSError, ValueError):
            last = None
        if last and now - last > self.gap:
            mins = int((now - last) // 60)
            self.alerts.emit(Alert("MEDIUM", "RESPONSE", "Defendra was not running",
                                   f"No monitoring for about {mins} min before this start "
                                   f"(machine off, Defendra stopped, or someone stopped it)."))
        self._beat(now)

    def _beat(self, now=None):
        try:
            (self.dir / self.HEARTBEAT).write_text(str(now or time.time()))
        except OSError:
            pass

    # -- periodic checks ----------------------------------------------------------------------------------
    def check_once(self, now=None):
        now = now or time.time()
        self._beat(now)
        full = now - self._last_full >= FULL_REHASH_SECONDS
        now_code, self._code_keys = _fingerprint(None if full else (self._observed, self._code_keys))
        self._observed = now_code
        if full:
            self._last_full = now
        changed = [f for f in now_code if self.code.get(f) != now_code[f]]
        gone = [f for f in self.code if f not in now_code]
        if changed or gone:
            self.alerts.emit(Alert("CRITICAL", "RESPONSE", "Defendra program files changed while running",
                                   "Changed: " + ", ".join((changed + gone)[:6])))
            self.code = now_code
        conf = _sha(config.CONFIG_PATH)
        if conf != self.conf:
            self.alerts.emit(Alert("MEDIUM", "RESPONSE", "Defendra configuration changed",
                                   "config.json differs from when Defendra started. Restart to apply it."))
            self.conf = conf
        if self.responder:
            self.responder.expire_blocks(now)
        if not config.DB_PATH.exists():
            self.alerts.emit(Alert("HIGH", "RESPONSE", "Alert database was deleted", str(config.DB_PATH)))
        if self.audit_log and now - self._last_verify > 300:
            self._last_verify = now
            ok, _, msg = audit.verify(self.audit_log.path)
            if not ok and not self._broken:
                self.alerts.emit(Alert("CRITICAL", "RESPONSE", "Audit log failed verification", msg))
            self._broken = not ok

    def run(self):
        self.check_gap()
        while not self._stop:
            try:
                self.check_once()
            except Exception as e:                              # never die silently; engine reports crashes
                self.limited = f"{type(e).__name__}: {e}"
            for _ in range(self.poll):
                if self._stop:
                    return
                time.sleep(1)

    def stop(self):
        self._stop = True
