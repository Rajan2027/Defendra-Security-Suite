"""Remote response: a fleet administrator can ask an enrolled machine to kill a process, quarantine a file or block an address.

This is the most sensitive feature in Defendra, so it is deliberately narrow:
  * OFF on every machine until its owner sets fleet.accept_commands (separate from accept_policy).
  * Pull only: the machine asks the server for work; the server never connects in.
  * Only three actions. There is NO remote network isolation: it would cut the machine off from the server that could undo it.
  * Every command expires (15 minutes by default, 1 hour at most, measured on the machine's own clock from when it arrived).
  * The machine applies its own guard-rails first: protected and system processes are never killed, system and program files are never
    quarantined, private/loopback/Tailscale addresses are never blocked, a process is killed only if it is still the one the alert was about.
  * A command id runs at most once (remembered across restarts), and at most 10 commands run per hour.
  * Every command, run or refused, becomes an alert on the machine (and so enters its tamper-evident audit log).
A compromised fleet server can therefore do no more than an administrator could do through these guarded actions.
"""
import math
import ipaddress
import json
import os
import threading
import time
from collections import deque
from pathlib import Path

from . import config
from .alerts import Alert

ALLOWED = ("kill_process", "quarantine_file", "block_ip")
MAX_TTL = 3600
DEFAULT_TTL = 900
MAX_PER_HOUR = 10
MAX_PENDING_PER_AGENT = 5
MAX_PATH = 500


def validate_args(kind, args):
    """Shape check shared by the server (before queuing) and the agent (before running). Returns a clean dict or raises ValueError."""
    if kind not in ALLOWED:
        raise ValueError("unknown command")
    if not isinstance(args, dict):
        raise ValueError("bad arguments")
    if kind == "kill_process":
        pid, exe = args.get("pid"), args.get("exe")
        if isinstance(pid, bool) or not isinstance(pid, int) or not (1 < pid < 4_194_305):
            raise ValueError("bad process id")
        if not isinstance(exe, str) or not exe.strip() or len(exe) > MAX_PATH or "\x00" in exe:
            raise ValueError("a kill needs the program path the alert named, to be sure it is still the same process")
        return {"pid": pid, "exe": exe.strip()}
    if kind == "quarantine_file":
        path = args.get("path")
        if not isinstance(path, str) or not path.strip() or len(path) > MAX_PATH or "\x00" in path or not os.path.isabs(path.strip()):
            raise ValueError("bad file path (must be absolute)")
        return {"path": path.strip()}
    ip = args.get("ip")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise ValueError("bad IP address") from None
    return {"ip": str(ipaddress.ip_address(ip))}


def describe(kind, args):
    return {"kill_process": lambda a: f"Terminate process {a['pid']} ({a['exe']})",
            "quarantine_file": lambda a: f"Quarantine file {a['path']}",
            "block_ip": lambda a: f"Block IP address {a['ip']} (temporary)"}[kind](args)


def _same_path(a, b):
    na, nb = os.path.realpath(a), os.path.realpath(b)
    return na.lower() == nb.lower() if config.IS_WINDOWS else na == nb


class CommandRunner:
    def __init__(self, cfg, responder, alerts, state_path=None, now=time.time):
        self.cfg, self.responder, self.alerts, self._now = cfg, responder, alerts, now
        self.state_path = Path(state_path) if state_path else config.DATA_DIR / "fleet_commands.json"
        self.recent = deque(maxlen=MAX_PER_HOUR)
        self._lock = threading.Lock()
        self.done = self._load()

    def _load(self):
        try:
            d = json.loads(self.state_path.read_text())
            return deque([x for x in d if isinstance(x, str)][-200:], maxlen=200)
        except (OSError, ValueError, TypeError):
            return deque(maxlen=200)

    def _remember(self, cid):
        self.done.append(cid)
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            self.state_path.write_text(json.dumps(list(self.done)))
        except OSError:
            pass

    def _report(self, sev, title, cmd, detail):
        self.alerts.emit(Alert(sev, "RESPONSE", title, f"{detail} (command {str(cmd.get('id'))[:12]}, requested by {str(cmd.get('issued_by', '?'))[:40]})"))

    def execute(self, cmd, received_at=None):
        """Run one command. Returns (status, detail) with status 'ok', 'refused' or 'error'. Never raises."""
        try:
            return self._execute(cmd, received_at)
        except Exception as e:                                       # a bad command must never take the agent down
            return "error", f"unexpected failure ({type(e).__name__})"

    def _execute(self, cmd, received_at):
        if not isinstance(cmd, dict):
            return "refused", "malformed command"
        cid, kind = cmd.get("id"), cmd.get("type")
        if not isinstance(cid, str) or not (1 <= len(cid) <= 64) or not cid.isalnum():
            return "refused", "malformed command id"
        remaining = cmd.get("remaining")
        if isinstance(remaining, bool) or not isinstance(remaining, (int, float)) or not math.isfinite(remaining) or remaining <= 0:
            self._report("LOW", "Remote command refused: expired", cmd, f"{kind}")
            return "refused", "command expired"
        if remaining > MAX_TTL:
            return "refused", "command lifetime too long"
        with self._lock:
            if cid in self.done:
                return "refused", "command already handled"
            self._remember(cid)                                      # remembered before running: a crash mid-way never runs it twice
            now = self._now()
            while self.recent and now - self.recent[0] > 3600:
                self.recent.popleft()
            if len(self.recent) >= MAX_PER_HOUR:
                self._report("MEDIUM", "Remote command refused: rate limit", cmd, f"{kind}: more than {MAX_PER_HOUR} commands in an hour")
                return "refused", "too many commands this hour"
            self.recent.append(now)
        try:
            args = validate_args(kind, cmd.get("args"))
        except ValueError as e:
            self._report("MEDIUM", "Remote command refused: invalid", cmd, f"{str(kind)[:30]}: {e}")
            return "refused", str(e)
        status, detail = getattr(self, "_" + kind)(args)
        sev = "MEDIUM" if status == "ok" else "LOW"
        title = f"Remote command {'executed' if status == 'ok' else 'refused' if status == 'refused' else 'failed'}: {kind}"
        self._report(sev, title, cmd, f"{describe(kind, args)}: {detail}")
        return status, detail

    # ---- the three actions ---------------------------------------------------------------------------------------------
    def _kill_process(self, a):
        import psutil
        try:
            p = psutil.Process(a["pid"])
            exe = p.exe()
            created = p.create_time()
        except psutil.Error:
            return "refused", "that process no longer exists or cannot be inspected"
        if not exe or not _same_path(exe, a["exe"]):
            return "refused", "the process is no longer the one the alert named"
        ok = self.responder.kill_process(a["pid"], "remote command", force=True, create_time=created)
        return ("ok", "terminated") if ok else ("refused", "refused by this machine's safety rules or failed")

    def _quarantine_file(self, a):
        real = os.path.realpath(a["path"])
        try:
            if Path(real).is_relative_to(Path(config.DATA_DIR).resolve()):
                return "refused", "Defendra's own files are never moved"
        except (OSError, ValueError):
            pass
        if not self.responder.quarantine_allowed(real):
            return "refused", "system and program files are never quarantined remotely"
        if not os.path.isfile(real):
            return "refused", "no such file"
        dest = self.responder.quarantine_file(real, "remote command", force=True)
        return ("ok", "quarantined") if dest else ("error", "could not move the file")

    def _block_ip(self, a):
        ok = self.responder.block_ip(a["ip"], "remote command", force=True)
        return ("ok", "blocked for a limited time") if ok else ("refused", "address is private, protected, already blocked, or the firewall refused")
