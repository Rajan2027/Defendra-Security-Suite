"""Sysmon (Sysinternals System Monitor): real-time process and network telemetry from the Windows event log.

Defendra's own process monitor polls every couple of seconds and can miss short-lived processes. Sysmon
records every process start and outbound connection as it happens, so this adapter applies the same
detection rules to that complete record.

Reading the Sysmon log needs an elevated (Administrator) Defendra.
"""
import ntpath
import re
import xml.etree.ElementTree as ET

import psutil

from . import Integration, run
from .. import config, feeds
from ..alerts import Alert
from ..custom_rules import RuleSet
from ..process_monitor import BAD_TOOL_NAMES, CMDLINE_RULES, OFFICE_PARENTS, SHELL_CHILDREN
from ..ui_model import is_public_ip

CHANNEL = "Microsoft-Windows-Sysmon/Operational"
NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


def parse_sysmon_xml(text):
    """Parse `wevtutil qe ... /f:xml` output (a run of <Event> elements) into [{'id','record','data'}]."""
    text = re.sub(r"<\?xml[^>]*\?>", "", text or "").strip()
    if not text:
        return []
    root = ET.fromstring("<Events>" + text + "</Events>")
    events = []
    for ev in root.iter(NS + "Event"):
        system = ev.find(NS + "System")
        try:
            eid = int(system.find(NS + "EventID").text)
            record = int(system.find(NS + "EventRecordID").text)
        except (AttributeError, TypeError, ValueError):
            continue
        data = {d.get("Name"): (d.text or "") for d in ev.iter(NS + "Data") if d.get("Name")}
        events.append({"id": eid, "record": record, "data": data})
    return events


def _base(path):
    return ntpath.basename((path or "").replace("/", "\\")).lower()


def evaluate_process_event(data, suspicious_dirs=()):
    """Apply the process detection rules to a Sysmon event 1 (process created). Returns [(severity, title)]."""
    image = data.get("Image", "")
    name = _base(image)
    cmd = data.get("CommandLine", "")
    parent = _base(data.get("ParentImage", ""))
    hits = []
    if name in BAD_TOOL_NAMES:
        hits.append(("CRITICAL", "Known offensive/malicious tool executed"))
    for title, severity, rx in CMDLINE_RULES:
        if cmd and rx.search(cmd):
            hits.append((severity, title))
    low = image.lower()
    if low and any(d in low for d in suspicious_dirs):
        hits.append(("MEDIUM", "Process running from temp/download location"))
    if parent in OFFICE_PARENTS and name in SHELL_CHILDREN:
        hits.append(("HIGH", f"Document app spawned a shell ({parent} -> {name})"))
    return hits


def evaluate_network_event(data, suspicious_ports=(), blocklist=()):
    """Apply network rules to a Sysmon event 3 (network connection). Returns [(severity, title, ip)]."""
    if str(data.get("Initiated", "")).lower() != "true":
        return []
    ip = data.get("DestinationIp", "")
    if not is_public_ip(ip):
        return []
    try:
        port = int(data.get("DestinationPort") or 0)
    except ValueError:
        port = 0
    if ip in blocklist:
        return [("CRITICAL", "Connection to blocklisted IP", ip)]
    if port in suspicious_ports:
        return [("HIGH", f"Outbound connection to suspicious port {port}", ip)]
    return []


def _load_blocklist():
    return feeds.ip_blocklist()


class Sysmon(Integration):
    name = "SYSMON"
    label = "Sysmon telemetry"
    poll_seconds = 2

    def __init__(self, cfg, alerts, responder=None):
        super().__init__(cfg, alerts, responder)
        self.last = None
        self.blocklist = _load_blocklist()
        self.rules = RuleSet.load(config.RULES_DIR)

    @classmethod
    def detect(cls, cfg):
        if not config.IS_WINDOWS:
            return False, "Windows only"
        code, out, err = run(["wevtutil", "gl", CHANNEL], timeout=15)
        if code == 0:
            return True, "Sysmon event log found"
        return False, "Sysmon is not installed (its event log does not exist)"

    @staticmethod
    def _query(xpath, count, newest_first=False):
        cmd = ["wevtutil", "qe", CHANNEL, f"/q:{xpath}", f"/c:{count}", "/f:xml"]
        if newest_first:
            cmd.append("/rd:true")
        code, out, err = run(cmd, timeout=30)
        if code != 0:
            raise RuntimeError(((err or out).strip() or f"wevtutil exit {code}")[:120])
        return parse_sysmon_xml(out)

    def poll(self):
        if self.last is None:                                  # start from "now"; do not replay old history
            newest = self._query("*", 1, newest_first=True)
            self.last = newest[0]["record"] if newest else 0
            return
        xpath = f"*[System[(EventID=1 or EventID=3) and EventRecordID>{self.last}]]"
        for ev in self._query(xpath, 500):
            self.last = max(self.last, ev["record"])
            if ev["id"] == 1:
                self._process(ev["data"])
            elif ev["id"] == 3:
                self._network(ev["data"])

    @staticmethod
    def _still_that_process(pid, image):
        """Process ids are reused. Only act if the live process at this pid is the one Sysmon described."""
        try:
            live = psutil.Process(pid).exe()
        except (psutil.Error, OSError):
            return False
        return bool(live) and ntpath.normcase(live) == ntpath.normcase(image)

    def _process(self, data):
        hits = evaluate_process_event(data, self.cfg.get("suspicious_exec_dirs", ()))
        if self.rules.rules:
            image_l = ntpath.basename(data.get("Image") or "")
            parent = ntpath.basename(data.get("ParentImage") or "")
            fields = {"command_line": data.get("CommandLine", ""), "image": data.get("Image", ""), "name": image_l,
                      "parent_image": data.get("ParentImage", ""), "parent_name": parent, "user": data.get("User", "")}
            hits = hits + [(r.severity, r.title) for r in self.rules.match(fields)]
        if not hits:
            return
        image, cmd = data.get("Image", ""), data.get("CommandLine", "")
        try:
            pid = int(data.get("ProcessId") or 0) or None
        except ValueError:
            pid = None
        for severity, title in hits:
            detail = (f"{image} cmd: {cmd[:300]} | parent: {data.get('ParentImage', '')} | "
                      f"user: {data.get('User', '')} (seen by Sysmon)")
            self.alerts.emit(Alert(severity, "EDR", title, detail, pid=pid, path=image or None))
            if self.responder and severity in ("HIGH", "CRITICAL") and pid and self._still_that_process(pid, image):
                self.responder.on_malicious_process(pid, title, exe=image)

    def _network(self, data):
        for severity, title, ip in evaluate_network_event(data, self.cfg.get("suspicious_ports", ()), self.blocklist):
            try:
                pid = int(data.get("ProcessId") or 0) or None
            except ValueError:
                pid = None
            self.alerts.emit(Alert(severity, "NETWORK", title,
                                   f"{data.get('Image', '')} -> {ip}:{data.get('DestinationPort', '')} (seen by Sysmon)",
                                   pid=pid, remote_ip=ip))
            if self.responder and severity == "CRITICAL":
                self.responder.on_malicious_ip(ip, title)
