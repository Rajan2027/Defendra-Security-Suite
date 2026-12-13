"""Network security: new listeners (backdoors), suspicious outbound ports, blocklisted IPs, port scans, floods."""
import threading
from collections import defaultdict

import psutil

from . import config, feeds
from .alerts import Alert
from .util import is_internet_host


def _is_private(ip):
    return not is_internet_host(ip)                  # unparsable counts as private: never accuse what we cannot identify


class NetworkMonitor:
    def __init__(self, cfg, alerts, responder=None):
        self.cfg, self.alerts, self.responder = cfg, alerts, responder
        self._stop = threading.Event()
        self._listeners = None
        self._seen_conns = set()
        self.access_limited = False
        self._read_ok = True
        self.blocklist = self._load_ips()

    @staticmethod
    def _load_ips():
        return feeds.ip_blocklist()

    def _proc_name(self, pid):
        try:
            return psutil.Process(pid).name() if pid else "?"
        except psutil.Error:
            return "?"

    def connections(self):
        try:
            conns = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            self.access_limited = True
            self._read_ok = False
            return []
        self._read_ok = True
        self.access_limited = (not config.is_admin()) and any(c.pid is None for c in conns)
        return conns

    def check_once(self):
        conns = self.connections()
        if not self._read_ok:               # a failed read is not "no sockets": do not forget the listeners we already know
            return

        # --- new listening sockets (possible backdoor) ----------------
        listeners = {(c.laddr.port, c.pid) for c in conns if c.status == psutil.CONN_LISTEN and c.laddr}
        if self._listeners is not None:
            for port, pid in listeners - self._listeners:
                exposed = any(c.laddr.ip in ("0.0.0.0", "::") for c in conns
                              if c.status == psutil.CONN_LISTEN and c.laddr.port == port)
                sev = "HIGH" if exposed and port in self.cfg["suspicious_ports"] else ("MEDIUM" if exposed else "LOW")
                self.alerts.emit(Alert(sev, "NETWORK", f"New listening port {port}",
                                       f"process={self._proc_name(pid)} exposed_to_network={exposed}", pid=pid))
        self._listeners = listeners

        listening_ports = {port for port, _ in listeners}
        remote_ports_by_ip = defaultdict(set)
        count_by_ip = defaultdict(int)
        for c in conns:
            if not c.raddr:
                continue
            rip, rport = c.raddr.ip, c.raddr.port
            if _is_private(rip):
                if c.laddr and c.status in (psutil.CONN_SYN_RECV, psutil.CONN_ESTABLISHED) and c.laddr.port in listening_ports:
                    # inbound activity from LAN (a connection to a port we listen on): count for scan/flood detection.
                    # Our own outbound connections to a LAN server use ephemeral ports and are not evidence of anything.
                    remote_ports_by_ip[rip].add(c.laddr.port)
                    count_by_ip[rip] += 1
                continue
            if c.laddr and c.laddr.port in listening_ports:       # outbound connections use ephemeral local ports; only
                remote_ports_by_ip[rip].add(c.laddr.port)         # contact with ports we listen on is scan/flood evidence
                count_by_ip[rip] += 1
            key = (rip, rport, c.pid)
            if key in self._seen_conns:
                continue
            self._seen_conns.add(key)

            if rip in self.blocklist:
                self.alerts.emit(Alert("CRITICAL", "NETWORK", "Connection to blocklisted IP",
                                       f"{self._proc_name(c.pid)} -> {rip}:{rport}", pid=c.pid, remote_ip=rip))
                if self.responder:
                    self.responder.on_malicious_ip(rip, "blocklisted IP", pid=c.pid)
            elif rport in self.cfg["suspicious_ports"]:
                self.alerts.emit(Alert("HIGH", "NETWORK", f"Outbound connection to suspicious port {rport}",
                                       f"{self._proc_name(c.pid)} -> {rip}:{rport}", pid=c.pid, remote_ip=rip))

        # --- port scan / flood from a single remote host ---------------
        for ip, ports in remote_ports_by_ip.items():
            if len(ports) >= self.cfg["portscan_unique_ports"] and ip not in ("127.0.0.1", "::1"):
                self.alerts.emit(Alert("HIGH", "NETWORK", "Possible port scan against this machine",
                                       f"{ip} touched {len(ports)} distinct local ports", remote_ip=ip))
                if self.responder and not _is_private(ip):
                    self.responder.on_malicious_ip(ip, "port scan")
        for ip, n in count_by_ip.items():
            if n >= self.cfg["conn_flood_per_ip"]:
                self.alerts.emit(Alert("MEDIUM", "NETWORK", "Connection flood from single host",
                                       f"{ip} has {n} connections", remote_ip=ip))
        if len(self._seen_conns) > 20000:
            self._seen_conns.clear()

    @property
    def limited(self):
        return "Some connections hide their process; run elevated for full visibility" if self.access_limited else None

    def run(self):
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception as e:                      # never let the monitor die
                self.alerts.emit(Alert("INFO", "NETWORK", "Network monitor error", str(e)))
            self._stop.wait(self.cfg["network_poll_seconds"])

    def stop(self):
        self._stop.set()
