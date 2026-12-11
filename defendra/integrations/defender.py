"""Microsoft Defender Antivirus (built into Windows): surfaces its detections and warns when it is switched off.

Defendra does not scan with Defender. It reads what Defender already reports (event 1116 detection, 1117
action taken) and its protection status, so both tools' findings appear in one place.
"""
import json
import re
import time

from . import Integration, find_exe, run
from .. import config
from ..alerts import Alert

SEVERITY = {"severe": "CRITICAL", "high": "HIGH", "moderate": "MEDIUM", "low": "LOW"}

EVENTS_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue';"
    "Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';"
    "Id=1116,1117;StartTime=(Get-Date).AddSeconds(-__SECS__)} | "
    "ForEach-Object { [pscustomobject]@{RecordId=$_.RecordId;Id=$_.Id;Message=$_.Message;"
    "Epoch=([DateTimeOffset]$_.TimeCreated).ToUnixTimeSeconds()} } | ConvertTo-Json -Compress"
)
STATUS_SCRIPT = (
    "$ErrorActionPreference='SilentlyContinue';"
    "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json -Compress"
)


def parse_defender_message(message):
    """Pull the labelled fields out of a Defender event message."""
    info = {}
    for line in (message or "").splitlines():
        m = re.match(r"\s*(Name|Severity|Category|Path|Action)\s*:\s*(.+?)\s*$", line)
        if m and m.group(1).lower() not in info:
            info[m.group(1).lower()] = m.group(2)
    path = info.get("path", "")
    if path.lower().startswith("file:_"):
        path = path[len("file:_"):]
    info["path"] = path
    return info


def _event_time(record, now=None):
    """When Defender logged the event (epoch seconds), or None if the record has no sane time."""
    t = record.get("Epoch")
    now = time.time() if now is None else now
    if isinstance(t, bool) or not isinstance(t, (int, float)) or not (now - 7 * 86400 <= t <= now + 60):
        return None
    return float(t)


def _file_label(path):
    """The file name, for telling apart alerts about different files; control characters are dropped."""
    name = re.split(r"[\\/]", path or "")[-1]
    name = "".join(c for c in name if c.isprintable())[:60]
    return f" ({name})" if name else ""


def defender_alert(record):
    """Turn one event record ({'Id', 'Message', 'Epoch'}) into an Alert stamped with the time Defender logged it."""
    info = parse_defender_message(record.get("Message"))
    name = info.get("name", "an unknown threat")
    path = info.get("path") or None
    when = {"ts": t} if (t := _event_time(record)) is not None else {}
    label = _file_label(path)
    if record.get("Id") == 1116:
        severity = SEVERITY.get(info.get("severity", "").lower(), "HIGH")
        detail = " ".join(x for x in (info.get("category"), info.get("path")) if x)
        return Alert(severity, "MALWARE", f"Microsoft Defender detected {name}{label}", detail, path=path, **when)
    return Alert("LOW", "MALWARE", f"Microsoft Defender took action on {name}{label}", info.get("action", ""), path=path, **when)


def parse_json_records(text):
    text = (text or "").strip()
    if not text:
        return []
    data = json.loads(text)
    items = data if isinstance(data, list) else [data]
    return [x for x in items if isinstance(x, dict)]


class Defender(Integration):
    name = "DEFENDER"
    label = "Microsoft Defender"
    poll_seconds = 30
    WINDOW_SECONDS = 600                 # look back this far each poll; record ids prevent repeats

    def __init__(self, cfg, alerts, responder=None):
        super().__init__(cfg, alerts, responder)
        self._seen = set()

    @classmethod
    def detect(cls, cfg):
        if not config.IS_WINDOWS:
            return False, "Windows only"
        if not find_exe(["powershell.exe", "powershell"]):
            return False, "PowerShell not found"
        return True, "built into Windows"

    @staticmethod
    def _ps(script):
        code, out, err = run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], timeout=45)
        return out

    def poll(self):
        status = parse_json_records(self._ps(STATUS_SCRIPT))
        notes = []
        if status:
            s = status[0]
            if s.get("RealTimeProtectionEnabled") is False:
                notes.append("Real-time protection is off")
            age = s.get("AntivirusSignatureAge")
            if isinstance(age, int) and age > 7:
                notes.append(f"Signatures are {age} days old")
        else:
            notes.append("Could not read Defender status")
        self.note = "; ".join(notes) or None

        script = EVENTS_SCRIPT.replace("__SECS__", str(self.WINDOW_SECONDS))
        for rec in parse_json_records(self._ps(script)):
            rid = rec.get("RecordId")
            if rid in self._seen:
                continue
            self._seen.add(rid)
            self.alerts.emit(defender_alert(rec))
