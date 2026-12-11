"""Correlates single alerts into multi-stage incidents.

One alert is often noise; several different ATT&CK tactics within minutes, or a chain that starts with access and
ends with persistence or impact, is not. The correlator only reads alerts and raises its own; it never acts.
"""
import threading
import time
from collections import deque

from . import attack
from .alerts import Alert

# Tactics in rough kill-chain order; a chain needs one early stage and one late stage.
EARLY = {"Initial Access", "Execution", "Credential Access"}
LATE = {"Persistence", "Defense Evasion", "Command and Control", "Impact", "Privilege Escalation"}
IGNORED_SOURCES = {"CORRELATION", "RESPONSE", "REMOTE"}


class Correlator:
    def __init__(self, cfg, alerts):
        c = cfg.get("correlation", {})
        self.enabled = c.get("enabled", True)
        self.window = float(c.get("window_seconds", 600))
        self.min_tactics = int(c.get("min_tactics", 3))
        self.alerts = alerts
        self._events = deque()                 # (ts, tactic, technique, alert)
        self._lock = threading.Lock()
        self._reported = {}                    # incident key -> ts

    def handle(self, alert: Alert):
        if not self.enabled or alert.source in IGNORED_SOURCES or alert.level < 2:
            return
        hit = attack.lookup(alert.title)
        if not hit:
            return
        tid, _, tactic = hit
        now = alert.ts or time.time()
        with self._lock:
            self._events.append((now, tactic, tid, alert))
            while self._events and now - self._events[0][0] > self.window:
                self._events.popleft()
            incident = self._evaluate(now)
        if incident:
            self.alerts.emit(incident)

    def _evaluate(self, now):
        events = list(self._events)
        tactics = {t for _, t, _, _ in events}
        ips = {a.remote_ip for _, _, _, a in events if a.remote_ip}
        chain = bool(tactics & EARLY) and bool(tactics & LATE)
        wide = len(tactics) >= self.min_tactics
        if not (chain or wide):
            return None
        techniques = sorted({tid for _, _, tid, _ in events})
        key = ",".join(techniques)
        if now - self._reported.get(key, 0) < self.window:
            return None
        self._reported[key] = now
        steps = "; ".join(f"{attack.describe(tid)}" for tid in techniques)
        detail = f"{len(events)} alerts in {int(self.window // 60)} min. Techniques: {steps}."
        if ips:
            detail += f" Remote: {', '.join(sorted(ips))}."
        sev = "CRITICAL" if ("Impact" in tactics or len(tactics) >= self.min_tactics) else "HIGH"
        return Alert(sev, "CORRELATION", "Possible multi-stage intrusion", detail,
                     remote_ip=next(iter(sorted(ips)), None), technique=techniques[0])
