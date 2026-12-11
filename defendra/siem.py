"""SIEM export: ships alerts to a log collector as CEF over syslog and/or to a JSON-lines file.

Disabled by default. Unlike remote alerts, this is meant for a SIEM or log collector you run (Splunk, Wazuh,
Elastic, Graylog, rsyslog). Full alert detail is included because the destination is yours; keep it on a trusted
network. Plain syslog (UDP/TCP) is not encrypted.
"""
import json
import socket
import threading
from pathlib import Path
from queue import Empty, Full, Queue

from . import attack

CEF_SEV = {"INFO": 1, "LOW": 3, "MEDIUM": 5, "HIGH": 8, "CRITICAL": 10}
DEFAULT = {"enabled": False, "jsonl_path": "", "syslog_host": "", "syslog_port": 514, "syslog_proto": "udp"}


def _hdr(s):
    return str(s).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _ext(s):
    return str(s).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")


def to_cef(alert, host=None):
    host = host or socket.gethostname()
    tech = getattr(alert, "technique", None) or attack.technique_for(alert.title)
    ext = [f"rt={int(alert.ts * 1000)}", f"dvchost={_ext(host)}", f"cat={_ext(alert.source)}",
           f"msg={_ext(alert.detail)}"]
    if alert.remote_ip:
        ext.append(f"src={_ext(alert.remote_ip)}")
    if alert.pid is not None:
        ext.append(f"dvcpid={alert.pid}")
    if alert.path:
        ext.append(f"filePath={_ext(alert.path)}")
    if tech:
        ext.append(f"cs1Label=mitreTechnique cs1={_ext(tech)}")
    return (f"CEF:0|Defendra|Defendra|{_hdr(config_version())}|{_hdr(alert.source)}|{_hdr(alert.title)}|"
            f"{CEF_SEV.get(alert.severity, 1)}|" + " ".join(ext))


def config_version():
    from . import __version__
    return __version__


def to_json(alert, host=None):
    return json.dumps({"time": alert.ts, "host": host or socket.gethostname(), "severity": alert.severity,
                       "source": alert.source, "title": alert.title, "detail": alert.detail, "pid": alert.pid,
                       "path": alert.path, "remote_ip": alert.remote_ip,
                       "mitre_technique": getattr(alert, "technique", None) or attack.technique_for(alert.title)},
                      sort_keys=True)


def validate(s):
    problems = []
    if s.get("enabled") and not (s.get("jsonl_path") or s.get("syslog_host")):
        problems.append("SIEM export is enabled but has no jsonl_path or syslog_host")
    if s.get("syslog_proto", "udp") not in ("udp", "tcp"):
        problems.append("syslog_proto must be udp or tcp")
    return problems


class SiemExporter:
    def __init__(self, cfg):
        self.s = {**DEFAULT, **cfg.get("siem", {})}
        self.problems = validate(self.s) if self.s["enabled"] else []
        self.active = bool(self.s["enabled"]) and not self.problems
        self.q = Queue(maxsize=1000)
        self.last_error = None
        self._stop = False
        self._thread = None
        self._sock = None

    @property
    def limited(self):
        return self.last_error

    def handle(self, alert):
        if not self.active or alert.source == "SIEM":
            return
        try:
            self.q.put_nowait(alert)
        except Full:
            self.last_error = "SIEM export queue full; alerts are being dropped"

    def start(self):
        if self.active and not self._thread:
            self._thread = threading.Thread(target=self._work, name="defendra-siem", daemon=True)
            self._thread.start()

    def stop(self):
        self._stop = True

    def _work(self):
        while not self._stop:
            try:
                a = self.q.get(timeout=0.5)
            except Empty:
                continue
            self.send(a)

    def send(self, alert):
        try:
            if self.s["jsonl_path"]:
                p = Path(self.s["jsonl_path"])
                p.parent.mkdir(parents=True, exist_ok=True)
                with open(p, "a", encoding="utf-8") as f:
                    f.write(to_json(alert) + "\n")
            if self.s["syslog_host"]:
                self._syslog(to_cef(alert))
            self.last_error = None
        except Exception as e:                                  # report the type only; hosts/paths stay out of alerts
            self.last_error = f"SIEM export failed: {type(e).__name__}"

    def _syslog(self, cef):
        msg = f"<134>{socket.gethostname()} {cef}".encode("utf-8")[:8000]
        addr = (self.s["syslog_host"], int(self.s["syslog_port"]))
        if self.s["syslog_proto"] == "udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.sendto(msg, addr)
        else:
            with socket.create_connection(addr, timeout=5) as sock:
                sock.sendall(msg + b"\n")

