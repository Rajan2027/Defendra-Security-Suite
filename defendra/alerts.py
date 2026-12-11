"""Central alert manager: stores alerts in SQLite, de-duplicates, notifies listeners and the desktop."""
import shutil
import sqlite3
import subprocess
import threading
import time
from dataclasses import dataclass, field

from . import attack, config
from .triage import Triage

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

    def close(self):
        """Release the database file (Windows cannot delete or move a file that is still open)."""
        with self._lock:
            try:
                self._db.close()
            except Exception:
                pass

    def subscribe(self, fn):
        self._listeners.append(fn)

    def emit(self, alert: Alert):
        if alert.technique is None:
            alert.technique = attack.technique_for(alert.title)
        with self._lock:
            now = time.time()
            last = self._recent.get(alert.key())
            if last and now - last < self.cfg["alert_dedupe_seconds"]:
                return False
            self._recent[alert.key()] = now
            self._db.execute(
                "INSERT INTO alerts(ts,severity,source,title,detail,pid,path,remote_ip,technique) VALUES(?,?,?,?,?,?,?,?,?)",
                (alert.ts, alert.severity, alert.source, alert.title, alert.detail,
                 alert.pid, alert.path, alert.remote_ip, alert.technique),
            )
            self._db.commit()
        alert.snoozed = self.triage.is_snoozed(alert)
        for fn in list(self._listeners):
            try:
                fn(alert)
            except Exception:
                pass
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
    def _notify(alert: Alert):
        """Best-effort native desktop notification (no extra dependencies)."""
        title = f"Defendra [{alert.severity}] {alert.source}"
        body = alert.title
        try:
            if config.IS_LINUX and shutil.which("notify-send"):
                subprocess.Popen(["notify-send", "-u", "critical", title, body])
            elif config.IS_MAC:
                script = f'display notification "{body}" with title "{title}"'
                subprocess.Popen(["osascript", "-e", script])
            elif config.IS_WINDOWS:
                ps = ("[reflection.assembly]::loadwithpartialname('System.Windows.Forms')|Out-Null;"
                      "$n=New-Object System.Windows.Forms.NotifyIcon;$n.Icon=[System.Drawing.SystemIcons]::Warning;"
                      f"$n.Visible=$true;$n.ShowBalloonTip(8000,'{title}','{body}','Warning')")
                subprocess.Popen(["powershell", "-NoProfile", "-Command", ps],
                                 creationflags=0x08000000)
        except Exception:
            pass
