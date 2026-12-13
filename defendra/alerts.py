"""Central alert manager: stores alerts in SQLite, de-duplicates, notifies listeners and the desktop."""
import logging
import os
import shutil
import sqlite3
import subprocess
import threading
import time
from dataclasses import dataclass, field

from . import attack, config
from .triage import Triage

log = logging.getLogger("defendra")
MAX_RECENT_KEYS = 5000            # size of the de-duplication table before stale entries are pruned
PRUNE_EVERY = 500                 # inserts between retention sweeps

SEVERITIES = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class Alert:
    severity: str          # INFO / LOW / MEDIUM / HIGH / CRITICAL
    source: str            # EDR / HIDS / MALWARE / NETWORK / AUTH / RESPONSE / REMOTE / CORRELATION
    title: str
    detail: str = ""
    pid: int | None = None
    path: str | None = None
    remote_ip: str | None = None
    ts: float = field(default_factory=time.time)
    snoozed: bool = False          # set by triage: still stored and audited, but no desktop/remote notification
    technique: str | None = None   # MITRE ATT&CK technique id, filled in automatically when known

    @property
    def level(self):
        return SEVERITIES.get(self.severity, 0)

    def key(self):
        return f"{self.source}|{self.title}|{self.pid}|{self.path}|{self.remote_ip}"


class AlertManager:
    def __init__(self, cfg):
        self.cfg = cfg
        self._lock = threading.Lock()
        self._listeners = []
        self._recent = {}
        self.triage = Triage()
        self.listener_errors = 0                 # a subscriber (SIEM, audit, fleet...) raised; counted and logged, never hidden
        self.last_listener_error = None
        self._inserts = 0
        self._db = sqlite3.connect(str(config.DB_PATH), check_same_thread=False)
        self._db.execute(
            """CREATE TABLE IF NOT EXISTS alerts(
                 id INTEGER PRIMARY KEY, ts REAL, severity TEXT, source TEXT,
                 title TEXT, detail TEXT, pid INTEGER, path TEXT, remote_ip TEXT)"""
        )
        cols = [r[1] for r in self._db.execute("PRAGMA table_info(alerts)")]
        if "technique" not in cols:                                  # upgrade databases from earlier versions
            self._db.execute("ALTER TABLE alerts ADD COLUMN technique TEXT")
        self._db.commit()
        if not config.IS_WINDOWS:
            try:
                os.chmod(config.DB_PATH, 0o600)          # alert text can contain command lines and file names
            except OSError:
                pass

    def close(self):
        """Release the database file (Windows cannot delete or move a file that is still open)."""
        with self._lock:
            try:
                self._db.close()
            except Exception:
                pass

    def subscribe(self, fn):
        self._listeners.append(fn)

    def _prune_recent(self, now):
        window = self.cfg["alert_dedupe_seconds"]
        for k in [k for k, t in self._recent.items() if now - t >= window]:
            del self._recent[k]

    def _retention_sweep(self):
        """Keep the alert table bounded: drop rows older than alert_retention_days (0 = keep) and anything beyond alert_max_rows.
        The tamper-evident audit log and any SIEM/fleet copy are separate and untouched."""
        days = self.cfg.get("alert_retention_days", 90)
        rows = self.cfg.get("alert_max_rows", 500_000)
        if isinstance(days, (int, float)) and not isinstance(days, bool) and days > 0:
            self._db.execute("DELETE FROM alerts WHERE ts < ?", (time.time() - days * 86400,))
        if isinstance(rows, int) and not isinstance(rows, bool) and rows > 0:
            self._db.execute("DELETE FROM alerts WHERE id <= (SELECT MAX(id) FROM alerts) - ?", (rows,))

    def emit(self, alert: Alert):
        if alert.technique is None:
            alert.technique = attack.technique_for(alert.title)
        with self._lock:
            now = time.time()
            last = self._recent.get(alert.key())
            if last and now - last < self.cfg["alert_dedupe_seconds"]:
                return False
            if len(self._recent) >= MAX_RECENT_KEYS:             # attacker-chosen names must not grow this table forever
                self._prune_recent(now)
                if len(self._recent) >= MAX_RECENT_KEYS:
                    self._recent.clear()
            self._recent[alert.key()] = now
            try:
                self._db.execute(
                    "INSERT INTO alerts(ts,severity,source,title,detail,pid,path,remote_ip,technique) VALUES(?,?,?,?,?,?,?,?,?)",
                    (alert.ts, alert.severity, alert.source, alert.title, alert.detail,
                     alert.pid, alert.path, alert.remote_ip, alert.technique),
                )
                self._inserts += 1
                if self._inserts % PRUNE_EVERY == 0:
                    self._retention_sweep()
                self._db.commit()
            except sqlite3.Error as e:                           # closed during shutdown, disk full, ...: still tell the listeners
                log.warning("alert could not be stored: %s", type(e).__name__)
        alert.snoozed = self.triage.is_snoozed(alert)
        for fn in list(self._listeners):
            try:
                fn(alert)
            except Exception as e:
                self.listener_errors += 1
                self.last_listener_error = f"{getattr(fn, '__qualname__', repr(fn))}: {type(e).__name__}"
                log.warning("alert listener failed: %s", self.last_listener_error)
        if alert.level >= SEVERITIES["HIGH"] and self.cfg.get("desktop_notifications") and not alert.snoozed:
            self._notify(alert)
        return True

    def history(self, limit=500):
        with self._lock:
            rows = self._db.execute(
                "SELECT ts,severity,source,title,detail,pid,path,remote_ip,technique FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [Alert(severity=r[1], source=r[2], title=r[3], detail=r[4], pid=r[5],
                      path=r[6], remote_ip=r[7], ts=r[0], technique=r[8]) for r in rows]

    def history_since(self, since_ts, limit=100000):
        """Alerts raised at or after `since_ts`, newest first."""
        with self._lock:
            rows = self._db.execute(
                "SELECT ts,severity,source,title,detail,pid,path,remote_ip,technique FROM alerts WHERE ts>=? ORDER BY id DESC LIMIT ?",
                (since_ts, limit)).fetchall()
        return [Alert(severity=r[1], source=r[2], title=r[3], detail=r[4], pid=r[5],
                      path=r[6], remote_ip=r[7], ts=r[0], technique=r[8]) for r in rows]

    @staticmethod
    def _notification_text(alert: Alert):
        """(title, body) for a desktop notification. Alert text can contain names an attacker chose (files, processes),
        so it is only ever handed to the notifier as data, never pasted into a command, and is cleaned and shortened."""
        def clean(text, limit):
            return "".join(c if c.isprintable() else " " for c in str(text))[:limit]
        body = clean(alert.title, 200)
        name = os.path.basename(str(alert.path).replace("\\", "/")) if alert.path else ""
        if name and name not in body:
            body = clean(f"{body}: {name}", 240)
        return clean(f"Defendra [{alert.severity}] {alert.source}", 80), body

    @staticmethod
    def _notify(alert: Alert):
        """Best-effort native desktop notification (no extra dependencies)."""
        title, body = AlertManager._notification_text(alert)
        try:
            if config.IS_LINUX and shutil.which("notify-send"):
                subprocess.Popen(["notify-send", "-u", "critical", "--", title, body])
            elif config.IS_MAC:
                script = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"
                subprocess.Popen(["osascript", "-e", script, title, body])
            elif config.IS_WINDOWS:
                # The text travels in environment variables; the script itself is fixed and contains none of it.
                ps = ("[reflection.assembly]::loadwithpartialname('System.Windows.Forms')|Out-Null;"
                      "$n=New-Object System.Windows.Forms.NotifyIcon;$n.Icon=[System.Drawing.SystemIcons]::Warning;"
                      "$n.Visible=$true;$n.ShowBalloonTip(8000,$env:DEFENDRA_TITLE,$env:DEFENDRA_BODY,'Warning')")
                subprocess.Popen(["powershell", "-NoProfile", "-Command", ps], creationflags=0x08000000,
                                 env={**os.environ, "DEFENDRA_TITLE": title, "DEFENDRA_BODY": body})
        except Exception:
            pass
