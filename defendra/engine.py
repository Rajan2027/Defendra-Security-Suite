"""Wires every Defendra module together, runs them on background threads and tracks their health."""
import threading
import time

from . import config
from .alerts import AlertManager, Alert
from .audit import AuditLog
from .auth_monitor import AuthMonitor
from .correlation import Correlator
from .fim import FileIntegrityMonitor
from .fleet import FleetClient
from .integrations import build as build_integrations
from .malware_scanner import MalwareScanner
from .network_monitor import NetworkMonitor
from .process_monitor import ProcessMonitor
from .remote_alerts import RemoteNotifier
from .persistence import PersistenceMonitor
from .reputation import Reputation, VirusTotal
from .feeds import FeedUpdater
from .winevents import WinEventMonitor
from .report import ReportScheduler
from .ransomware import RansomwareMonitor
from .response import ResponseEngine
from .selfprotect import SelfProtection
from .siem import SiemExporter


MAX_MODULE_RESTARTS = 3          # a crashed module is restarted this many times (with back-off) before it is left as "error"
RESTART_BACKOFF_SECONDS = 5


class DefendraEngine:
    def __init__(self):
        self.cfg = config.load()
        self.config_problem = config.LAST_PROBLEM       # a damaged config.json is reported at start-up, never silently ignored
        self._stopping = threading.Event()
        self.alerts = AlertManager(self.cfg)
        self.response = ResponseEngine(self.cfg, self.alerts)
        self.edr = ProcessMonitor(self.cfg, self.alerts, self.response)
        self.hids = FileIntegrityMonitor(self.cfg, self.alerts, self.response)
        self.reputation = Reputation(self.cfg)
        self.edr.reputation = self.reputation
        self.vt = VirusTotal(self.cfg, self.alerts)
        self.alerts.subscribe(self.vt.handle)
        self.feeds = FeedUpdater(self.cfg, self.alerts, on_update=self.reload_lists)
        self.ransom = RansomwareMonitor(self.cfg, self.alerts, self.response)
        self.persist = PersistenceMonitor(self.cfg, self.alerts, self.response)
        self.scanner = MalwareScanner(self.cfg, self.alerts, self.response)
        self.scanner.reputation = self.reputation
        self.network = NetworkMonitor(self.cfg, self.alerts, self.response)
        self.auth = AuthMonitor(self.cfg, self.alerts, self.response)
        self.remote = RemoteNotifier(self.cfg, self.alerts)
        self.alerts.subscribe(self.remote.handle)
        self.audit = AuditLog() if self.cfg.get("audit_log", True) else None
        if self.audit:
            self.alerts.subscribe(self.audit.handle)
        self.correlator = Correlator(self.cfg, self.alerts)
        self.alerts.subscribe(self.correlator.handle)
        self.siem = SiemExporter(self.cfg)
        self.alerts.subscribe(self.siem.handle)
        self.selfprotect = SelfProtection(self.cfg, self.alerts, self.audit, responder=self.response)
        self.fleet = FleetClient(self.cfg, self.alerts, health_fn=lambda: self.health(), responder=self.response)
        self.alerts.subscribe(self.fleet.handle)
        self._modules = {"EDR": self.edr, "HIDS": self.hids, "RANSOM": self.ransom, "PERSIST": self.persist, "MALWARE": self.scanner,
                         "NETWORK": self.network, "AUTH": self.auth, "SELF": self.selfprotect}
        if config.IS_WINDOWS and self.cfg.get("winevents", True):
            self.winevents = WinEventMonitor(self.cfg, self.alerts)
            self._modules["WINEVENT"] = self.winevents
        self.reports = ReportScheduler(self.cfg, self.alerts, health_fn=lambda: self.health())
        if self.reports.enabled:
            self._modules["REPORT"] = self.reports
        if self.feeds.enabled:
            self._modules["FEEDS"] = self.feeds
        if self.vt.enabled:
            self._modules["REPUTATION"] = self.vt
        if self.fleet.enabled:
            self._modules["FLEET"] = self.fleet
        # Real engines (Defender, Sysmon, Suricata, osquery run as modules; YARA and ClamAV plug into the scanner).
        extra, self.engines_active = build_integrations(self.cfg, self.alerts, self.response, self.scanner)
        self._modules.update(extra)
        self._threads = {}
        self._state = {n: {"state": "stopped", "detail": "Not started", "since": time.time()} for n in self._modules}
        self._lock = threading.Lock()
        self.started_at = time.time()

    def _set(self, name, state, detail=""):
        with self._lock:
            self._state[name] = {"state": state, "detail": detail, "since": time.time()}

    def _runner(self, name, module):
        """Run one module; if it crashes, say so loudly, then restart it a few times with back-off so one transient
        error (a log that vanished mid-read, a permission blip) does not leave a detector dead until the next reboot."""
        self._set(name, "running", "")
        restarts = 0
        while True:
            try:
                module.run()
                self._set(name, "stopped", "Stopped")
                return
            except Exception as e:                                 # a module must never die silently
                detail = f"{type(e).__name__}: {e}"
                self._set(name, "error", detail)
                self.alerts.emit(Alert("HIGH", "RESPONSE", f"{name} module crashed", detail))
                restarts += 1
                if restarts > MAX_MODULE_RESTARTS or self._stopping.is_set():
                    return
                if self._stopping.wait(RESTART_BACKOFF_SECONDS * 2 ** (restarts - 1)):
                    return
                self._set(name, "running", f"Restarted after a crash ({restarts}/{MAX_MODULE_RESTARTS})")

    def reload_lists(self):
        """Re-read blocklists and YARA rules after a feed update, without restarting."""
        from . import feeds
        self.network.blocklist = feeds.ip_blocklist()
        self.scanner.bad_hashes = feeds.hash_blocklist()
        for name, mod in self._modules.items():
            if hasattr(mod, "blocklist") and name != "NETWORK":
                mod.blocklist = feeds.ip_blocklist()
        for eng in list(self.scanner.extra_engines) + list(self.scanner.batch_engines):
            owner = getattr(eng, "__self__", None)
            if owner is not None and hasattr(owner, "rules") and hasattr(owner, "load"):
                owner.failed = []
                owner.load()

    def health(self):
        """Per-module state: running / limited / error / stopped, with a human-readable detail."""
        with self._lock:
            snap = {n: dict(h) for n, h in self._state.items()}
        for name, mod in self._modules.items():
            t = self._threads.get(name)
            if snap[name]["state"] == "running":
                if t is not None and not t.is_alive():
                    snap[name] = {"state": "error", "detail": "Thread exited unexpectedly", "since": snap[name]["since"]}
                elif getattr(mod, "limited", None):
                    snap[name] = {"state": "limited", "detail": mod.limited, "since": snap[name]["since"]}
        return snap

    def start(self):
        self.started_at = time.time()
        for name, mod in self._modules.items():
            t = threading.Thread(target=self._runner, args=(name, mod), name=f"defendra-{name}", daemon=True)
            self._threads[name] = t
            self._set(name, "running", "")
            t.start()
        self.remote.start()
        self.siem.start()
        if self.siem.problems:
            self.alerts.emit(Alert("MEDIUM", "RESPONSE", "SIEM export is misconfigured", "; ".join(self.siem.problems)))
        if self.cfg.get("remote_alerts", {}).get("enabled") and self.remote.problems:
            self.alerts.emit(Alert("MEDIUM", "REMOTE", "Remote alerts are enabled but misconfigured", "; ".join(self.remote.problems)))
        if self.engines_active:
            self.alerts.emit(Alert("INFO", "RESPONSE", "Real security engines active", ", ".join(self.engines_active)))
        if self.config_problem:
            self.alerts.emit(Alert("MEDIUM", "RESPONSE", "Configuration problem", self.config_problem))
        self.alerts.emit(Alert("INFO", "RESPONSE", "Defendra started",
                               f"mode={self.cfg['response_mode']}; modules: {', '.join(self._modules)}"))

    def stop(self, join_seconds=3.0):
        """Ask every module to stop, then wait briefly (at most `join_seconds` in total) for the threads to finish."""
        self._stopping.set()
        self.remote.stop()
        self.siem.stop()
        for mod in self._modules.values():
            try:
                mod.stop()
            except Exception as e:                                 # one misbehaving module must not block the rest of shutdown
                self.alerts.emit(Alert("LOW", "RESPONSE", "Module did not stop cleanly", f"{type(e).__name__}: {e}"))
        deadline = time.time() + join_seconds
        for t in list(self._threads.values()):
            t.join(max(0.0, deadline - time.time()))

    def set_mode(self, mode):
        if mode not in ("alert_only", "auto"):                     # not an assert: asserts vanish under python -O
            raise ValueError(f"unknown response mode {mode!r}")
        self.cfg["response_mode"] = mode
        self.alerts.emit(Alert("INFO", "RESPONSE", f"Response mode changed to {mode}"))
