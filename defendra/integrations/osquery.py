"""osquery: ask the operating system questions in SQL. Used here to catch new persistence on Windows.

Attackers who get in want to survive a reboot, so they add a startup item, a scheduled task or an
auto-start service. This adapter records what exists the first time it runs (the baseline, kept in
~/.defendra/osquery_baseline.json) and alerts when something new appears.

osqueryi is run as a normal command; nothing is installed or changed.
"""
import json
from pathlib import Path

from . import Integration, find_exe, program_dirs, run
from .. import config
from ..alerts import Alert

BASELINE_PATH = config.DATA_DIR / "osquery_baseline.json"

QUERIES = {
    "startup_items": ("New startup item",
                      "SELECT name, path, source, status FROM startup_items;"),
    "scheduled_tasks": ("New scheduled task",
                        "SELECT name, action, path, enabled, hidden FROM scheduled_tasks WHERE enabled = 1;"),
    "services": ("New auto-start service",
                 "SELECT name, display_name, path, start_type, user_account FROM services WHERE start_type = 'AUTO_START';"),
}


def parse_osquery_json(text):
    text = (text or "").strip()
    if not text:
        return []
    data = json.loads(text)
    return [r for r in data if isinstance(r, dict)] if isinstance(data, list) else []


def row_key(row):
    return json.dumps(row, sort_keys=True)


def new_rows(known, rows):
    """Rows whose key is not in `known` (a set of row_key strings)."""
    return [r for r in rows if row_key(r) not in known]


def severity_for(row, suspicious_dirs):
    text = " ".join(str(v) for v in row.values()).lower()
    return "HIGH" if any(d in text for d in suspicious_dirs) else "MEDIUM"


class Osquery(Integration):
    name = "OSQUERY"
    label = "osquery persistence watch"
    poll_seconds = 120

    def __init__(self, cfg, alerts, responder=None):
        super().__init__(cfg, alerts, responder)
        self.exe = find_exe(["osqueryi.exe", "osqueryi"], program_dirs("osquery"))
        self.baseline = self._load()

    @classmethod
    def detect(cls, cfg):
        if not config.IS_WINDOWS:
            return False, "Windows only"
        exe = find_exe(["osqueryi.exe", "osqueryi"], program_dirs("osquery"))
        return (True, exe) if exe else (False, "osqueryi not found")

    @staticmethod
    def _load():
        try:
            data = json.loads(Path(BASELINE_PATH).read_text())
            return {k: set(v) for k, v in data.items()}
        except (OSError, ValueError, AttributeError):
            return {}

    def _save(self):
        try:
            BASELINE_PATH.write_text(json.dumps({k: sorted(v) for k, v in self.baseline.items()}))
        except OSError:
            pass

    def poll(self):
        if not self.exe:
            self.note = "osqueryi not found"
            return
        self.note = None
        dirs = self.cfg.get("suspicious_exec_dirs", ())
        for qname, (title, sql) in QUERIES.items():
            code, out, err = run([self.exe, "--json", sql], timeout=90)
            if code != 0:
                raise RuntimeError(f"osqueryi {qname}: {(err or out).strip()[:100]}")
            rows = parse_osquery_json(out)
            if qname not in self.baseline:                      # first run: remember, do not alert
                self.baseline[qname] = {row_key(r) for r in rows}
                self._save()
                continue
            fresh = new_rows(self.baseline[qname], rows)
            for row in fresh:
                detail = " | ".join(f"{k}={v}" for k, v in row.items() if v not in ("", None))[:300]
                self.alerts.emit(Alert(severity_for(row, dirs), "HIDS", f"{title}: {row.get('name', '?')}", detail,
                                       path=row.get("path") or None))
                self.baseline[qname].add(row_key(row))
            if fresh:
                self._save()
