"""Alert triage: acknowledge, snooze and annotate repeats of an alert, without ever losing the record.

An alert's *fingerprint* is source + title + path + remote IP (the process id is left out, because it changes on every run).
Triage state is stored per fingerprint in ~/.defendra/triage.json.

What triage can and cannot do
  * A snoozed alert is still stored, written to the audit log, correlated, exported to SIEM and sent to the fleet server.
    Snoozing only silences the desktop notification, the remote alert and the "needs attention" count.
  * CRITICAL alerts can never be snoozed. Snoozes last at most 30 days and match one exact fingerprint only.
"""
import json
import os
import tempfile
import threading
import time

from . import config

MAX_SNOOZE_SECONDS = 30 * 86400
MAX_ENTRIES = 2000
MAX_NOTE = 500


def fingerprint(alert):
    return f"{alert.source}|{alert.title}|{alert.path or ''}|{alert.remote_ip or ''}"


class Triage:
    def __init__(self, path=None):
        self.path = path or (config.DATA_DIR / "triage.json")
        self._lock = threading.Lock()
        self.problem = None
        self.state = self._load()

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            self.problem = "Triage file unreadable; acknowledgements and snoozes were reset"
            return {}
        if not isinstance(d, dict):
            self.problem = "Triage file malformed; acknowledgements and snoozes were reset"
            return {}
        out = {}
        for k, v in d.items():
            if isinstance(k, str) and isinstance(v, dict):
                out[k] = {"ack": float(v["ack"]) if isinstance(v.get("ack"), (int, float)) else None,
                          "until": float(v["until"]) if isinstance(v.get("until"), (int, float)) else None,
                          "note": str(v.get("note") or "")[:MAX_NOTE]}
        return out

    def _save(self):
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), prefix=".triage")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self.state, f)
            os.replace(tmp, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
            return True
        except OSError:
            self.problem = "Could not save triage state"
            return False

    def _entry(self, fp):
        e = self.state.setdefault(fp, {"ack": None, "until": None, "note": ""})
        if len(self.state) > MAX_ENTRIES:
            now = time.time()
            for k in [k for k, v in self.state.items() if k != fp and not v["note"] and (v["until"] or 0) < now][:200]:
                del self.state[k]
            for k in list(self.state)[:max(0, len(self.state) - MAX_ENTRIES)]:
                if k != fp:
                    del self.state[k]
        return e

    def acknowledge(self, alert, now=None):
        with self._lock:
            self._entry(fingerprint(alert))["ack"] = now or time.time()
            return self._save()

    def snooze(self, alert, seconds, now=None):
        """Returns True if snoozed. CRITICAL alerts and non-positive durations are refused; long ones are capped."""
        if alert.level >= 4 or seconds <= 0:
            return False
        now = time.time() if now is None else now
        with self._lock:
            e = self._entry(fingerprint(alert))
            e["until"] = now + min(seconds, MAX_SNOOZE_SECONDS)
            e["ack"] = e["ack"] or now
            return self._save()

    def unsnooze(self, alert):
        with self._lock:
            e = self.state.get(fingerprint(alert))
            if e:
                e["until"] = None
                return self._save()
        return True

    def set_note(self, alert, note):
        with self._lock:
            e = self._entry(fingerprint(alert))
            e["note"] = (note or "").strip()[:MAX_NOTE]
            if not e["note"] and e["ack"] is None and e["until"] is None:
                self.state.pop(fingerprint(alert), None)
            return self._save()

    def is_snoozed(self, alert, now=None):
        e = self.state.get(fingerprint(alert))
        return bool(e and e["until"] and (time.time() if now is None else now) < e["until"] and alert.level < 4)

    def is_acknowledged(self, alert):
        """An alert is acknowledged if its fingerprint was acknowledged at or after the alert was raised."""
        e = self.state.get(fingerprint(alert))
        return bool(e and e["ack"] is not None and e["ack"] >= alert.ts)

    def note_for(self, alert):
        e = self.state.get(fingerprint(alert))
        return e["note"] if e else ""

    def label(self, alert, now=None):
        now = time.time() if now is None else now
        e = self.state.get(fingerprint(alert))
        if not e:
            return ""
        if e["until"] and now < e["until"] and alert.level < 4:
            return "Snoozed"
        if e["ack"] is not None and e["ack"] >= alert.ts:
            return "Acknowledged"
        return ""
