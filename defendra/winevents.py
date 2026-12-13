"""Windows event-log detections (Windows only): things that happen in the Security, System, PowerShell and Defender logs that other
modules do not see. Needs no extra software; it reads the logs with the built-in `wevtutil`.

What it reports
  Security   1102  audit log cleared (CRITICAL)            4719  audit policy changed (HIGH)
             4720  user account created (MEDIUM)          4732  user added to local Administrators (HIGH)
             4697 / 4698  service / scheduled task created (MEDIUM, HIGH if it runs from a temp folder or runs encoded PowerShell)
             4624  Remote Desktop logon (type 10) from a public IP address (MEDIUM)
  System     104   system log cleared (HIGH)               7045  new service installed (same rules as 4697)
  Defender   5007  an exclusion was added or changed (HIGH)
  PowerShell 4104  script blocks that disable protection or load known attack tools (HIGH/CRITICAL). Windows only writes these if
                   PowerShell Script Block Logging is turned on, which it is not by default.
Reading the Security log needs administrator rights; without them the module says so on the dashboard instead of staying silent.
"""
import re
import subprocess
import threading
import xml.etree.ElementTree as ET

from . import config
from .alerts import Alert
from .ui_model import is_public_ip

SECURITY, SYSTEM = "Security", "System"
POWERSHELL = "Microsoft-Windows-PowerShell/Operational"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
CHANNEL_IDS = {SECURITY: [1102, 4719, 4720, 4732, 4697, 4698, 4624], SYSTEM: [104, 7045], DEFENDER: [5007], POWERSHELL: [4104]}
ADMIN_GROUP_SIDS = {"S-1-5-32-544"}
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
SUSPICIOUS_PATH = re.compile(r"(?i)(\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\|\\downloads\\|\\windows\\debug\\)")
SUSPICIOUS_CMD = re.compile(r"(?i)(-enc(odedcommand)?\s|powershell[^\n]{0,40}-w(indowstyle)?\s+h|cmd(\.exe)?\s+/c\s|%comspec%[^\n]{0,30}/c\s|mshta|regsvr32[^\n]{0,40}/i:http|"
                            r"rundll32[^\n]{0,60}javascript:|certutil[^\n]{0,60}-urlcache|bitsadmin[^\n]{0,40}/transfer)")
SCRIPT_RULES = [
    (re.compile(r"(?i)Invoke-Mimikatz|sekurlsa::|lsadump::"), "CRITICAL", "PowerShell script block loads a credential-dumping tool"),
    (re.compile(r"(?i)amsiInitFailed|AmsiUtils"), "HIGH", "PowerShell script block tampers with AMSI"),
    (re.compile(r"(?i)(Add|Set)-MpPreference[^\n]{0,80}(-ExclusionPath|-ExclusionProcess|-ExclusionExtension|-DisableRealtimeMonitoring\s+\$?true)"),
     "HIGH", "PowerShell script block weakens Defender"),
    (re.compile(r"(?i)((Net\.WebClient|DownloadString|Invoke-WebRequest|\biwr\b)[^\n]{0,200}(\biex\b|Invoke-Expression)|"
                r"(\biex\b|Invoke-Expression)[^\n]{0,200}(Net\.WebClient|DownloadString|Invoke-WebRequest|\biwr\b))"),
     "HIGH", "PowerShell script block downloads and runs code"),
]


def parse_events(xml_text):
    """wevtutil prints several <Event> elements with no root; wrap them. Returns a list of plain dicts."""
    out = []
    try:
        root = ET.fromstring("<Events>" + re.sub(r"<\?xml[^>]*\?>", "", xml_text) + "</Events>")
    except ET.ParseError:
        return out
    for ev in root.iter(NS + "Event"):
        sysn = ev.find(NS + "System")
        if sysn is None:
            continue
        eid = sysn.find(NS + "EventID")
        rec = sysn.find(NS + "EventRecordID")
        chan = sysn.find(NS + "Channel")
        prov = sysn.find(NS + "Provider")
        try:
            event_id = int((eid.text or "").strip())
        except (AttributeError, ValueError):
            continue
        data = {}
        for d in ev.iter(NS + "Data"):
            name = d.get("Name")
            if name:
                data[name] = (d.text or "").strip()
        ud = ev.find(NS + "UserData")
        if ud is not None:                                       # e.g. 1102 keeps its fields under UserData/LogFileCleared
            for child in ud.iter():
                if child is not ud and len(child) == 0 and child.text and child.text.strip():
                    data.setdefault(child.tag.split("}")[-1], child.text.strip())
        out.append({"id": event_id, "record": (rec.text or "").strip() if rec is not None else "",
                    "channel": (chan.text or "").strip() if chan is not None else "",
                    "provider": prov.get("Name", "") if prov is not None else "", "data": data})
    return out


def _who(d):
    dom, user = d.get("SubjectDomainName", ""), d.get("SubjectUserName", "")
    return f"{dom}\\{user}" if dom and user else (user or "unknown")


def _service_rating(image):
    if SUSPICIOUS_PATH.search(image or "") or SUSPICIOUS_CMD.search(image or ""):
        return "HIGH"
    return "MEDIUM"


def evaluate(ev):
    """One parsed event -> [(severity, title, detail, path)]. Pure function so it can be tested without Windows."""
    i, d, ch = ev["id"], ev["data"], ev["channel"]
    if i == 1102 and ch in ("Security", ""):
        return [("CRITICAL", "Security event log cleared", f"Cleared by {_who(d)}", None)]
    if i == 104 and ch in ("System", "") and ev["provider"] in ("Microsoft-Windows-Eventlog", ""):
        return [("HIGH", "System event log cleared", f"Cleared by {_who(d)}", None)]
    if i == 4719:
        return [("HIGH", "Audit policy changed", f"By {_who(d)}: {d.get('SubcategoryGuid', d.get('CategoryId', ''))}", None)]
    if i == 4720:
        return [("MEDIUM", "User account created", f"{d.get('TargetUserName', '?')} created by {_who(d)}", None)]
    if i == 4732 and (d.get("TargetSid") in ADMIN_GROUP_SIDS or d.get("TargetUserName", "").lower() == "administrators"):
        return [("HIGH", "User added to Administrators group", f"{d.get('MemberName') or d.get('MemberSid', '?')} added by {_who(d)}", None)]
    if i in (4697, 7045):
        image = d.get("ServiceFileName") or d.get("ImagePath") or ""
        name = d.get("ServiceName", "?")
        return [(_service_rating(image), f"Service installed: {name}", image[:300], None)]
    if i == 4698:
        content = d.get("TaskContent", "")
        cmds = " ".join(x.strip() for pair in re.findall(r"<Command>(.*?)</Command>|<Arguments>(.*?)</Arguments>", content, re.S)
                        for x in pair if x)
        return [(_service_rating(cmds), f"Scheduled task created (Windows event): {d.get('TaskName', '?')}", f"By {_who(d)}; {cmds[:250]}".strip(), None)]
    if i == 4624 and d.get("LogonType") == "10" and is_public_ip(d.get("IpAddress", "")):
        return [("MEDIUM", "Remote Desktop logon from a public IP", f"{d.get('TargetUserName', '?')} from {d.get('IpAddress')}", None)]
    if i == 5007 and ch in (DEFENDER, ""):
        text = " ".join(d.get(k, "") for k in ("New Value", "Old Value", "NewValue", "OldValue"))
        if re.search(r"(?i)Exclusions\\(Paths|Processes|Extensions|IpAddresses)", text):
            return [("HIGH", "Defender exclusion added or changed", text[:300], None)]
    if i == 4104 and ch in (POWERSHELL, ""):
        text = d.get("ScriptBlockText", "")
        for rx, sev, title in SCRIPT_RULES:
            if rx.search(text):
                return [(sev, title, text[:250].replace("\n", " "), None)]
    return []


class WinEventMonitor:
    def __init__(self, cfg, alerts, runner=None):
        self.cfg = cfg
        self.alerts = alerts
        self.poll = max(5, int(cfg.get("winevent_poll_seconds", 15)))
        self._run = runner or self._wevtutil
        self._seen = {}
        self._stop = threading.Event()
        self.denied = set()
        self.problem = None
        self.warmed = False

    @property
    def limited(self):
        if self.denied:
            return f"Cannot read: {', '.join(sorted(self.denied))} (run Defendra as administrator for the Security log)"
        return self.problem

    @staticmethod
    def _wevtutil(channel, query):
        r = subprocess.run(["wevtutil", "qe", channel, f"/q:{query}", "/f:xml", "/c:300"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=30, creationflags=0x08000000)
        return r.returncode, r.stdout, r.stderr

    def query_for(self, ids):
        ms = (self.poll * 3 + 5) * 1000                        # overlap between polls; record ids remove the duplicates
        cond = " or ".join(f"EventID={i}" for i in ids)
        return f"*[System[({cond}) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"

    def check_once(self):
        for channel, ids in CHANNEL_IDS.items():
            try:
                code, out, err = self._run(channel, self.query_for(ids))
            except (OSError, subprocess.SubprocessError) as e:
                self.problem = f"wevtutil failed ({type(e).__name__})"
                continue
            if code != 0:
                if "access" in (err or "").lower() or code == 5:
                    self.denied.add(channel)
                elif "not found" in (err or "").lower() or "specified channel" in (err or "").lower():
                    pass                                          # e.g. PowerShell log absent: nothing to read
                else:
                    self.problem = f"wevtutil error reading {channel}"
                continue
            self.denied.discard(channel)
            seen = self._seen.setdefault(channel, set())
            for ev in parse_events(out):
                key = ev["record"] or id(ev)
                if key in seen:
                    continue
                seen.add(key)
                if not self.warmed:                            # first poll after start: remember, do not alert on old events
                    continue
                for sev, title, detail, path in evaluate(ev):
                    self.alerts.emit(Alert(sev, "WINEVENT", title, detail, path=path))
            if len(seen) > 5000:
                seen.clear()
        self.warmed = True

    def run(self):
        if not config.IS_WINDOWS and self._run == self._wevtutil:
            self.problem = "Windows only"
            self._stop.wait()
            return
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception as e:                                 # a malformed event must not end the module; show it instead
                self.problem = f"Event log poll failed ({type(e).__name__})"
            self._stop.wait(self.poll)

    def stop(self):
        self._stop.set()
