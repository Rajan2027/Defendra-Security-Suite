"""Suricata: open-source network intrusion detection. Defendra reads Suricata's EVE JSON log (eve.json).

Suricata does the packet inspection with its rule sets (for example Emerging Threats Open). This adapter
turns each `alert` event into a Defendra alert. It only raises alerts; it never blocks anything by itself,
because Suricata signatures produce false positives and a wrong automatic block can cut you off.

Suricata must be running with EVE output enabled:
https://docs.suricata.io/en/latest/output/eve/eve-json-output.html
"""
import json
import os

from . import Integration
from ..alerts import Alert
from ..ui_model import is_public_ip

SEVERITY = {1: "HIGH", 2: "MEDIUM", 3: "LOW"}          # Suricata: 1 is the most severe

MAX_CHUNK = 8 * 1024 * 1024        # read at most this much per poll: a big backlog or a huge line must not exhaust memory

CANDIDATES = [
    r"C:\Program Files\Suricata\log\eve.json",
    r"C:\Program Files (x86)\Suricata\log\eve.json",
    r"C:\Suricata\log\eve.json",
    "/var/log/suricata/eve.json",
]


def parse_eve_line(line):
    """Return an Alert for an EVE `alert` event, or None for anything else (flows, dns, stats, bad lines)."""
    try:
        ev = json.loads(line)
    except ValueError:
        return None
    if not isinstance(ev, dict) or ev.get("event_type") != "alert":
        return None
    a = ev.get("alert") or {}
    src, dst = ev.get("src_ip"), ev.get("dest_ip")
    remote = next((ip for ip in (src, dst) if ip and is_public_ip(ip)), None)
    detail = (f"{src}:{ev.get('src_port')} -> {dst}:{ev.get('dest_port')} {ev.get('proto', '')} "
              f"category={a.get('category', '')} sid={a.get('signature_id')} action={a.get('action', '')}")
    return Alert(SEVERITY.get(a.get("severity"), "MEDIUM"), "NETWORK",
                 f"Suricata: {a.get('signature', 'alert')}", detail, remote_ip=remote)


def find_eve(cfg):
    configured = cfg.get("suricata_eve_path")
    for p in ([configured] if configured else []) + CANDIDATES:
        if p and os.path.isfile(p):
            return p
    return None


class Suricata(Integration):
    name = "SURICATA"
    label = "Suricata network IDS"
    poll_seconds = 2

    def __init__(self, cfg, alerts, responder=None):
        super().__init__(cfg, alerts, responder)
        self.pos = None

    @classmethod
    def detect(cls, cfg):
        p = find_eve(cfg)
        if p:
            return True, f"reading {p}"
        return False, "eve.json not found (is Suricata installed and running with EVE output?)"

    def poll(self):
        path = find_eve(self.cfg)
        if not path:
            self.note = "eve.json not found; start Suricata with EVE output enabled"
            return
        self.note = None
        size = os.path.getsize(path)
        if self.pos is None:                       # start at the end: do not replay old alerts
            self.pos = size
            return
        if size < self.pos:                        # log was rotated
            self.pos = 0
        if size == self.pos:
            return
        with open(path, "rb") as f:
            f.seek(self.pos)
            data = f.read(MAX_CHUNK)
        end = data.rfind(b"\n")
        if end < 0:
            if len(data) >= MAX_CHUNK:             # one line longer than the cap is not an EVE event: skip it, do not stall forever
                self.pos += len(data)
            return                                 # otherwise a line is still being written
        self.pos += end + 1
        for line in data[:end].decode("utf-8", "replace").splitlines():
            alert = parse_eve_line(line)
            if alert:
                self.alerts.emit(alert)
