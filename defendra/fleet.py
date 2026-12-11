"""Fleet agent: reports this machine's alerts and health to a Defendra fleet server.

Off unless the machine has been enrolled (`python main.py --enroll URL CODE`) and `fleet.enabled` is true.
* TLS is verified (optionally against your own CA file). Plain http is refused except to localhost with
  `fleet.allow_insecure_http`, because the bearer token would otherwise cross the network in the clear.
* Alerts are buffered in memory (last 5000) while the server is unreachable and re-sent with exponential back-off.
  They are not written to disk by this module, so a reboot while offline loses the buffer. The local alert database
  and audit log still have everything.
* The server can push at most one setting (`response_mode`), and only if `fleet.accept_policy` is true here. It can
  always switch a machine to `alert_only`, but switching to `auto` also needs `fleet.allow_remote_auto` on that machine.
"""
import json
import os
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
import uuid
from collections import deque
from pathlib import Path
from urllib.parse import urlparse

from . import __version__, attack, config

DEFAULT = {"enabled": False, "ca_file": "", "client_cert": "", "client_key": "", "accept_policy": False, "allow_remote_auto": False, "accept_commands": False, "command_poll_seconds": 15, "heartbeat_seconds": 60,
           "allow_insecure_http": False}
CRED_NAME = "fleet.json"


def cred_path():
    return config.DATA_DIR / CRED_NAME


def _is_local(url):
    return (urlparse(url).hostname or "") in ("localhost", "127.0.0.1", "::1")


def check_url(url, allow_insecure=False):
    u = urlparse(url)
    if u.scheme == "https" and u.hostname:
        return None
    if u.scheme == "http" and u.hostname and _is_local(url) and allow_insecure:
        return None
    return "Fleet URL must be https:// (plain http is allowed only to localhost with allow_insecure_http)"


def _ctx(ca_file, client_cert="", client_key=""):
    ctx = ssl.create_default_context(cafile=ca_file or None)
    if client_cert:                                              # mutual TLS: prove this machine's identity to the server
        ctx.load_cert_chain(client_cert, client_key or None)
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would re-send the bearer token to wherever it points (possibly another host, or plain http)."""

    def redirect_request(self, *a, **k):
        return None


def _request(url, method="GET", body=None, token=None, ca_file="", timeout=10, client_cert="", client_key=""):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    handlers = [_NoRedirect()]
    if url.startswith("https"):
        handlers.append(urllib.request.HTTPSHandler(context=_ctx(ca_file, client_cert, client_key)))
    with urllib.request.build_opener(*handlers).open(req, timeout=timeout) as r:
        data = json.loads(r.read(1_000_000) or b"{}")
    if not isinstance(data, dict):
        raise ValueError("unexpected response")
    return data


def enroll(url, code, name=None, ca_file="", allow_insecure=False, path=None, client_cert="", client_key=""):
    """Exchange a one-time code for a per-machine token and save it (mode 600 where supported)."""
    problem = check_url(url, allow_insecure)
    if problem:
        raise ValueError(problem)
    url = url.rstrip("/")
    res = _request(url + "/api/v1/enroll", "POST",
                   {"code": code, "name": name or socket.gethostname(), "host": socket.gethostname(), "version": __version__},
                   ca_file=ca_file, client_cert=client_cert, client_key=client_key)
    p = Path(path) if path else cred_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps({"url": url, "agent_id": res["agent_id"], "token": res["token"]})
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)   # private from the first byte, never world-readable
    with os.fdopen(fd, "w") as fh:
        fh.write(payload)
    os.replace(tmp, p)
    return res["agent_id"]


def load_credentials(path=None):
    try:
        c = json.loads(Path(path or cred_path()).read_text())
        return c if c.get("url") and c.get("token") else None
    except (OSError, ValueError):
        return None


class FleetClient:
    def __init__(self, cfg, alerts=None, health_fn=None, creds=None, responder=None, command_state=None):
        self.s = {**DEFAULT, **cfg.get("fleet", {})}
        self.cfg, self.alerts, self.health_fn = cfg, alerts, health_fn
        self.creds = creds if creds is not None else load_credentials()
        self.q = deque(maxlen=5000)
        self.lock = threading.Lock()
        self.last_error = None
        self.revoked = False
        self._stop = threading.Event()
        self.enabled = bool(self.s["enabled"])
        self.problem = None
        if self.enabled:
            if not self.creds:
                self.problem = "Fleet reporting is on but this machine is not enrolled (run --enroll URL CODE)"
            else:
                self.problem = check_url(self.creds["url"], self.s["allow_insecure_http"])
        self.active = self.enabled and not self.problem
        self.runner = None
        if self.active and self.s["accept_commands"] is True and responder is not None and alerts is not None:
            from .remote_commands import CommandRunner
            self.runner = CommandRunner(cfg, responder, alerts, state_path=command_state)

    @property
    def limited(self):
        if self.problem:
            return self.problem
        if self.revoked:
            return "This machine was revoked by the fleet server"
        return self.last_error

    def handle(self, alert):
        if not self.active or self.revoked:
            return
        item = {"uid": uuid.uuid4().hex, "ts": alert.ts, "severity": alert.severity, "source": alert.source,
                "title": alert.title, "detail": alert.detail, "pid": alert.pid, "path": alert.path,
                "remote_ip": alert.remote_ip, "technique": getattr(alert, "technique", None) or attack.technique_for(alert.title)}
        with self.lock:
            self.q.append(item)

    # ---- network operations (each returns True on success) -----------------------------------------
    def _call(self, path, method="GET", body=None):
        return _request(self.creds["url"] + path, method, body, self.creds["token"], self.s["ca_file"],
                         client_cert=self.s.get("client_cert", ""), client_key=self.s.get("client_key", ""))

    def flush(self, batch=200):
        with self.lock:
            items = [self.q.popleft() for _ in range(min(batch, len(self.q)))]
        if not items:
            return True
        try:
            self._call("/api/v1/alerts", "POST", {"alerts": items})
            self.last_error = None
            return True
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                self.revoked = True                              # stop sending; the token is no longer valid
                return False
            self.last_error = f"Fleet server returned HTTP {e.code}"
        except Exception as e:                                   # type only: never put URLs or tokens in messages
            self.last_error = f"Fleet server unreachable ({type(e).__name__})"
        with self.lock:
            self.q.extendleft(reversed(items))                   # put them back, in order
        return False

    def heartbeat(self):
        health = {}
        if self.health_fn:
            try:
                health = {k: v.get("state") for k, v in self.health_fn().items()}
            except Exception:
                pass
        try:
            self._call("/api/v1/heartbeat", "POST", {"health": health, "version": __version__, "accept_commands": self.runner is not None})
            return True
        except Exception:
            return False

    def pull_policy(self):
        if not self.s["accept_policy"]:
            return None
        try:
            pol = self._call("/api/v1/policy").get("policy", {})
        except Exception:
            return None
        if not isinstance(pol, dict):
            return None
        mode = pol.get("response_mode")
        if mode == "auto" and not self.s.get("allow_remote_auto"):
            if not getattr(self, "_auto_refused", False):                 # say it once, not on every poll
                self._auto_refused = True
                if self.alerts:
                    from .alerts import Alert
                    self.alerts.emit(Alert("MEDIUM", "RESPONSE", "Fleet server asked for automatic response: ignored",
                                           "This machine only accepts that if fleet.allow_remote_auto is set in its own config."))
            return pol
        if mode in ("alert_only", "auto") and self.cfg.get("response_mode") != mode:
            self.cfg["response_mode"] = mode
            if self.alerts:
                from .alerts import Alert
                self.alerts.emit(Alert("INFO", "RESPONSE", f"Response mode set to {mode} by fleet server"))
        return pol

    def poll_commands(self):
        """Fetch waiting commands, run each through the guarded runner, and report the outcome. Returns how many ran."""
        if self.runner is None:
            return 0
        try:
            cmds = self._call("/api/v1/commands").get("commands", [])
        except Exception:
            return 0
        if not isinstance(cmds, list):
            return 0
        n = 0
        for cmd in cmds[:5]:
            if not isinstance(cmd, dict) or not isinstance(cmd.get("id"), str):
                continue
            status, detail = self.runner.execute(cmd)
            n += 1
            try:
                self._call(f"/api/v1/commands/{cmd['id']}/result", "POST", {"status": status, "detail": detail})
            except Exception:
                pass                                              # the command id is already remembered, so it will not run again
        return n

    # ---- thread ------------------------------------------------------------------------------------------------
    def run(self):
        if not self.active:
            self._stop.wait()                                    # stay alive so the dashboard shows why it is limited
            return
        delay, last_hb, last_pol, last_cmd = 5, 0.0, 0.0, 0.0
        while not self._stop.is_set() and not self.revoked:
            ok = self.flush()
            now = time.time()
            if now - last_hb >= self.s["heartbeat_seconds"]:
                last_hb = now
                self.heartbeat()
            if now - last_pol >= 300:
                last_pol = now
                self.pull_policy()
            if self.runner is not None and now - last_cmd >= max(5, float(self.s["command_poll_seconds"])):
                last_cmd = now
                self.poll_commands()
            delay = 5 if ok else min(delay * 2, 300)
            self._stop.wait(delay)

    def stop(self):
        self._stop.set()
