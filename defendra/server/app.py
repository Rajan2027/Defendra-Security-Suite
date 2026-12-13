"""HTTP API (for agents) and web console (for the administrator).

Security notes:
* HTTPS is required unless the operator passes --insecure (meant for localhost testing only).
* Agents authenticate with a per-agent bearer token; the server stores only its hash. Tokens can be revoked.
* Enrollment uses one-time codes that expire. Login and enrollment are rate limited per client address.
* Everything shown in the console is HTML-escaped: alert text comes from endpoints and must be treated as hostile.
* State-changing console actions need a session cookie (HttpOnly, SameSite=Strict) and a per-session CSRF token.
* Console users have a role: "admin" (everything) or "viewer" (read-only: machines and alerts). Roles are re-read on every request,
  so disabling a user or changing a role takes effect immediately. Every login, failed login and change is written to a hash-chained audit trail.
* Optional mutual TLS (--client-ca): agents must present a certificate signed by your CA, and each agent token is bound to the certificate it enrolled with.
"""
import hashlib
import html
import json
import secrets
import ssl
import threading
import time
from collections import defaultdict, deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

from ..remote_commands import describe, validate_args
from .store import POLICY_ALLOWED, ROLES, SEVERITIES, Store

MAX_BODY = 1_000_000
MAX_SMALL_BODY = 4096                       # enrollment and login bodies are tiny; read at most this much before authenticating
REQUEST_TIMEOUT = 10                        # seconds a client may stall; frees threads held by slow or half-open connections
MAX_CONNECTIONS = 64
SESSION_SECONDS = 8 * 3600
SEV_COLOR = {"CRITICAL": "#ff8d83", "HIGH": "#e8a04f", "MEDIUM": "#e0c25a", "LOW": "#8fbf8f", "INFO": "#a9afb5"}

CSS = """body{background:#1c1f1e;color:#e6e8e7;font:15px system-ui,sans-serif;margin:0}
header{background:#161918;padding:14px 24px;display:flex;gap:24px;align-items:center}header b{font-size:18px}
a{color:#8cc4ff}main{padding:20px 24px;max-width:1200px}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #323836;vertical-align:top}th{color:#a9afb5;font-weight:600}
input,select,button{background:#262a29;color:#e6e8e7;border:1px solid #4a5250;padding:7px 10px;border-radius:4px;font:inherit}
button{cursor:pointer}.muted{color:#a9afb5}.bad{color:#ff8d83}.ok{color:#8fbf8f}code{background:#262a29;padding:2px 6px;border-radius:3px}
form.inline{display:inline}"""


class RateLimiter:
    def __init__(self, limit, per=60.0):
        self.limit, self.per, self.hits = limit, per, defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key, now=None):
        now = now or time.time()
        with self.lock:
            if len(self.hits) > 10000:                               # forget idle clients so the table cannot grow forever
                for k in [k for k, v in self.hits.items() if not v or now - v[-1] > self.per]:
                    del self.hits[k]
            q = self.hits[key]
            while q and now - q[0] > self.per:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


class Fleet:
    """Shared server state: storage, sessions, limiters."""

    def __init__(self, store: Store, tls=False, mtls=False):
        self.store, self.tls, self.mtls = store, tls, mtls
        self.login_user_limit = RateLimiter(8)                       # per user name too, so rotating source addresses does not help
        self.sessions = {}
        self.lock = threading.Lock()
        self.login_limit = RateLimiter(8)
        self.enroll_limit = RateLimiter(10)
        self.api_limit = RateLimiter(600)

    def new_session(self, user="admin", role="admin"):
        sid, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        with self.lock:
            if len(self.sessions) > 1000:                           # drop expired sessions so the table cannot grow without bound
                now = time.time()
                for k in [k for k, v in self.sessions.items() if v["exp"] < now]:
                    del self.sessions[k]
            self.sessions[sid] = {"csrf": csrf, "exp": time.time() + SESSION_SECONDS, "user": user, "role": role}
        return sid, csrf

    def drop_sessions(self, user, keep=None):
        """End every session of `user` except `keep` (used after a password change: a stolen cookie must not survive it)."""
        with self.lock:
            for k in [k for k, v in self.sessions.items() if v["user"] == user and k != keep]:
                del self.sessions[k]

    def session(self, sid):
        with self.lock:
            s = self.sessions.get(sid)
            if s and s["exp"] < time.time():
                del self.sessions[sid]
                return None
            return s


def esc(v):
    return html.escape("" if v is None else str(v), quote=True)


def ts_fmt(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "never"


def page(title, body, csrf=None, nav=True, role="admin", user=""):
    admin = '<a href="/enroll">Enroll a machine</a><a href="/policy">Policy</a><a href="/users">Users</a><a href="/audit">Audit</a>' if role == "admin" else ""
    links = ('<a href="/">Fleet</a><a href="/alerts">Alerts</a>' + admin + '<a href="/account">Account</a>'
             f'<form class="inline" method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(csrf)}">'
             f'<span class=muted>{esc(user)} ({esc(role)})</span> <button>Sign out</button></form>') if nav else ""
    return (f"<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{esc(title)} - Defendra fleet</title><style>{CSS}</style><header><b>DEFENDRA fleet</b>{links}</header>"
            f"<main><h1>{esc(title)}</h1>{body}</main>")


def make_handler(fleet: Fleet):
    class Handler(BaseHTTPRequestHandler):
        server_version = "DefendraFleet"
        sys_version = ""
        timeout = REQUEST_TIMEOUT

        def log_message(self, *a):                                  # no request logging: URLs and tokens never hit disk
            pass

        # ---- helpers ----------------------------------------------------------------------------------
        def ip(self):
            return self.client_address[0]

        def send(self, code, body, ctype="text/html; charset=utf-8", headers=()):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'")
            self.send_header("Cache-Control", "no-store")
            if fleet.tls:
                self.send_header("Strict-Transport-Security", "max-age=31536000")
            for k, v in headers:
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def json(self, code, obj):
            self.send(code, json.dumps(obj), "application/json")

        def body(self, limit=MAX_BODY):
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return None
            if n < 0 or n > limit:
                return None
            try:
                return self.rfile.read(n)
            except OSError:                                           # timeout or reset while the client was sending
                return None

        def json_body(self, limit=MAX_BODY):
            raw = self.body(limit)
            if raw is None:
                return None
            try:
                obj = json.loads(raw or b"{}")
            except (ValueError, RecursionError):
                return None
            return obj if isinstance(obj, dict) else None

        def peer_fp(self):
            """SHA-256 of the client certificate the TLS layer verified against --client-ca, or None."""
            try:
                der = self.connection.getpeercert(binary_form=True)
            except (AttributeError, ValueError, OSError):
                return None
            return hashlib.sha256(der).hexdigest() if der else None

        def agent(self):
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return None
            ag = fleet.store.agent_for_token(auth[7:].strip())
            if ag and fleet.mtls:                                   # the token only works together with the certificate it was issued to
                fp = self.peer_fp()
                if not fp or not ag.get("cert_fp") or not secrets.compare_digest(fp, ag["cert_fp"]):
                    return None
            return ag

        def sess(self):
            c = SimpleCookie(self.headers.get("Cookie", ""))
            s = fleet.session(c["dsess"].value) if "dsess" in c else None
            if not s:
                return None
            u = fleet.store.user(s["user"])                          # roles and disabling take effect immediately
            if not u or u["disabled"]:
                with fleet.lock:
                    fleet.sessions.pop(c["dsess"].value, None)
                return None
            s["role"] = u["role"]
            return s

        def need_admin(self, s, what):
            if s["role"] == "admin":
                return True
            fleet.store.audit(s["user"], "denied", what, self.ip())
            self.send(403, page("Not allowed", "<p>This needs an administrator account.</p>", s["csrf"], role=s["role"], user=s["user"]))
            return False

        def redirect(self, where, headers=()):
            self.send(303, "", headers=[("Location", where), *headers])

        # ---- routing -------------------------------------------------------------------------------------
        def do_POST(self):
            path = urlparse(self.path).path
            if path.startswith("/api/v1/"):
                return self.api_post(path)
            return self.console_post(path)

        def do_GET(self):
            u = urlparse(self.path)
            if u.path.startswith("/api/v1/") and not fleet.api_limit.allow(self.ip()):     # before authentication: slows token guessing
                return self.json(429, {"error": "rate limited"})
            if u.path == "/api/v1/policy":
                return self.api_policy()
            if u.path == "/api/v1/commands":
                return self.api_commands()
            if u.path == "/healthz":
                return self.send(200, "ok", "text/plain")
            return self.console_get(u.path, parse_qs(u.query))

        # ---- agent API ---------------------------------------------------------------------------------
        def api_post(self, path):
            if not fleet.api_limit.allow(self.ip()):
                return self.json(429, {"error": "rate limited"})
            if path == "/api/v1/enroll":
                if not fleet.enroll_limit.allow(self.ip()):
                    return self.json(429, {"error": "rate limited"})
                b = self.json_body(MAX_SMALL_BODY)
                if b is None:
                    return self.json(400, {"error": "bad request"})
                fp = self.peer_fp()
                if fleet.mtls and not fp:
                    return self.json(403, {"error": "a client certificate is required"})
                res = fleet.store.enroll(str(b.get("code", "")), b.get("name", "agent"), b.get("host", ""), b.get("version"), self.ip(), cert_fp=fp)
                if not res:
                    return self.json(403, {"error": "invalid or expired enrollment code"})
                return self.json(200, {"agent_id": res[0], "token": res[1]})
            ag = self.agent()
            if not ag:
                return self.json(401, {"error": "unauthorized"})
            b = self.json_body()
            if b is None:
                return self.json(400, {"error": "bad request"})
            if path == "/api/v1/alerts":
                items = b.get("alerts")
                if not isinstance(items, list):
                    return self.json(400, {"error": "alerts must be a list"})
                n = fleet.store.add_alerts(ag["id"], items)
                fleet.store.touch(ag["id"], self.ip())
                return self.json(200, {"accepted": n})
            if path == "/api/v1/heartbeat":
                health = b.get("health") if isinstance(b.get("health"), dict) else {}
                acc = b.get("accept_commands")
                fleet.store.touch(ag["id"], self.ip(), health=health, version=b.get("version"), accept_commands=acc if isinstance(acc, bool) else None)
                return self.json(200, {"ok": True})
            if path.startswith("/api/v1/commands/") and path.endswith("/result"):
                cid = path[len("/api/v1/commands/"):-len("/result")]
                ok = fleet.store.finish_command(ag["id"], cid, str(b.get("status", "")), str(b.get("detail", "")))
                if ok:
                    fleet.store.audit(ag["name"], "command result: " + str(b.get("status", ""))[:10], cid, self.ip())
                return self.json(200 if ok else 404, {"ok": ok})
            return self.json(404, {"error": "not found"})

        def api_commands(self):
            ag = self.agent()
            if not ag:
                return self.json(401, {"error": "unauthorized"})
            fleet.store.touch(ag["id"], self.ip())
            return self.json(200, {"commands": fleet.store.pending_for(ag["id"])})

        def api_policy(self):
            ag = self.agent()
            if not ag:
                return self.json(401, {"error": "unauthorized"})
            fleet.store.touch(ag["id"], self.ip())
            return self.json(200, {"policy": fleet.store.policy()})

        # ---- console ---------------------------------------------------------------------------------------
        def console_get(self, path, q):
            if path == "/login":
                return self.send(200, page("Sign in", self.login_form(), nav=False))
            s = self.sess()
            if not s:
                return self.redirect("/login")
            csrf = s["csrf"]
            role, who = s["role"], s["user"]
            st = fleet.store
            is_admin = role == "admin"
            if path == "/":
                rows = "".join(
                    f"<tr><td>{esc(a['name'])}<div class=muted>{esc(a['host'])}</div></td>"
                    f"<td class={'ok' if a['online'] else 'bad'}>{'Online' if a['online'] else ('Revoked' if a['revoked'] else 'Offline')}</td>"
                    f"<td>{esc(ts_fmt(a['last_seen']))}</td><td>{a['high_24h']}</td><td>{esc(a['version'])}</td>"
                    f"<td>{self.agent_health(a)}</td><td><a href='/alerts?agent={esc(a['id'])}'>Alerts</a> "
                    + ("" if a["revoked"] or not is_admin else f"<a href='/agent?id={esc(a['id'])}'>Respond</a> ")
                    + ("" if a["revoked"] or not is_admin else
                       f"<form class=inline method=post action=/revoke><input type=hidden name=csrf value='{esc(csrf)}'>"
                       f"<input type=hidden name=agent value='{esc(a['id'])}'><button>Revoke</button></form>")
                    + "</td></tr>" for a in st.agents())
                body = (f"<table><tr><th>Machine</th><th>Status</th><th>Last seen</th><th>High/Critical (24h)</th><th>Version</th><th>Modules</th><th></th></tr>"
                        f"{rows or '<tr><td colspan=7 class=muted>No machines enrolled yet. Use Enroll a machine.</td></tr>'}</table>")
                return self.send(200, page("Fleet", body, csrf, role=role, user=who))
            if path == "/alerts":
                sev = (q.get("severity") or [""])[0]
                rows = "".join(
                    f"<tr><td>{esc(ts_fmt(r[0]))}</td><td style='color:{SEV_COLOR.get(r[1], '#fff')}'>{esc(r[1])}</td><td>{esc(r[7])}</td>"
                    f"<td>{esc(r[2])}</td><td>{esc(r[3])}<div class=muted>{esc((r[4] or '')[:300])}</div></td><td>{esc(r[6])}</td><td>{esc(r[5])}</td></tr>"
                    for r in st.alerts(sev if sev in SEVERITIES else None, (q.get("agent") or [None])[0]))
                opts = "".join(f"<option{' selected' if sev == s else ''}>{s}</option>" for s in SEVERITIES)
                body = (f"<form method=get><select name=severity><option value=''>All severities</option>{opts}</select> <button>Filter</button></form><br>"
                        f"<table><tr><th>Time</th><th>Severity</th><th>Machine</th><th>Module</th><th>What happened</th><th>ATT&amp;CK</th><th>Remote IP</th></tr>"
                        f"{rows or '<tr><td colspan=7 class=muted>No alerts match.</td></tr>'}</table>")
                return self.send(200, page("Alerts", body, csrf, role=role, user=who))
            if path in ("/enroll", "/policy", "/users", "/audit", "/agent") and not self.need_admin(s, "view " + path):
                return
            if path == "/enroll":
                body = ("<p>Create a one-time code (valid 24 hours), then on the machine run:</p>"
                        "<p><code>python main.py --enroll https://THIS-SERVER:8443 CODE</code></p>"
                        f"<form method=post action=/enroll><input type=hidden name=csrf value='{esc(csrf)}'>"
                        "<input name=note placeholder='Label (optional)' maxlength=100> <button>Create code</button></form>")
                return self.send(200, page("Enroll a machine", body, csrf, role=role, user=who))
            if path == "/policy":
                cur = st.policy()
                body = (f"<p class=muted>Current: {esc(json.dumps(cur) if cur else 'nothing set')}. Agents only apply this if their own "
                        "config has <code>fleet.accept_policy</code> turned on.</p>"
                        f"<form method=post action=/policy><input type=hidden name=csrf value='{esc(csrf)}'>Response mode "
                        "<select name=value>" + "".join(f"<option>{esc(v)}</option>" for v in POLICY_ALLOWED["response_mode"]) +
                        "</select> <input type=hidden name=key value=response_mode> <button>Set for all machines</button></form>")
                return self.send(200, page("Policy", body, csrf, role=role, user=who))
            if path == "/users":
                rows = ""
                for u in st.users():
                    me = u["name"] == who
                    ctl = ""
                    if not me:
                        ctl = (f"<form class=inline method=post action=/users/role><input type=hidden name=csrf value='{esc(csrf)}'>"
                               f"<input type=hidden name=name value='{esc(u['name'])}'><select name=role>"
                               + "".join(f"<option{' selected' if u['role'] == r else ''}>{r}</option>" for r in ROLES) + "</select> <button>Set role</button></form> "
                               f"<form class=inline method=post action=/users/{'enable' if u['disabled'] else 'disable'}>"
                               f"<input type=hidden name=csrf value='{esc(csrf)}'><input type=hidden name=name value='{esc(u['name'])}'>"
                               f"<button>{'Enable' if u['disabled'] else 'Disable'}</button></form>")
                    rows += (f"<tr><td>{esc(u['name'])}{' (you)' if me else ''}</td><td>{esc(u['role'])}</td>"
                             f"<td class={'bad' if u['disabled'] else 'ok'}>{'Disabled' if u['disabled'] else 'Active'}</td><td>{ctl}</td></tr>")
                body = (f"<table><tr><th>User</th><th>Role</th><th>Status</th><th></th></tr>{rows}</table><h2>Add a user</h2>"
                        f"<form method=post action=/users/add><input type=hidden name=csrf value='{esc(csrf)}'>"
                        "<input name=name placeholder='User name' maxlength=32 required> <input type=password name=password placeholder='Password (12+ characters)' required> "
                        "<select name=role><option>viewer</option><option>admin</option></select> <button>Add user</button></form>"
                        "<p class=muted>Viewers can see machines and alerts. Only administrators can enroll or revoke machines, change policy or manage users.</p>")
                return self.send(200, page("Users", body, csrf, role=role, user=who))
            if path == "/audit":
                ok, n, bad = st.verify_audit()
                status = (f"<p class=ok>Audit trail intact: {n} entries verified.</p>" if ok else
                          f"<p class=bad>Audit trail altered: the chain breaks at entry {bad} of {n}. Treat this server as compromised.</p>")
                rows = "".join(f"<tr><td>{esc(ts_fmt(r[0]))}</td><td>{esc(r[1])}</td><td>{esc(r[2])}</td><td>{esc(r[3])}</td><td>{esc(r[4])}</td></tr>"
                               for r in st.audit_log())
                body = (status + f"<table><tr><th>Time</th><th>User</th><th>Action</th><th>Target</th><th>From</th></tr>"
                        f"{rows or '<tr><td colspan=5 class=muted>Nothing recorded yet.</td></tr>'}</table>")
                return self.send(200, page("Audit trail", body, csrf, role=role, user=who))
            if path == "/agent":
                info = st.agent_info((q.get("id") or [""])[0])
                if not info or info["revoked"]:
                    return self.send(404, page("Not found", "<p>No such machine.</p>", csrf, role=role, user=who))
                return self.send(200, page(f"Respond: {info['name']}", self.respond_page(info, csrf), csrf, role=role, user=who))
            if path == "/account":
                body = ("<p>Change your own password.</p>"
                        f"<form method=post action=/account/password><input type=hidden name=csrf value='{esc(csrf)}'>"
                        "<p><input type=password name=old placeholder='Current password' required></p>"
                        "<p><input type=password name=new placeholder='New password (12+ characters)' required></p><button>Change password</button></form>")
                return self.send(200, page("Account", body, csrf, role=role, user=who))
            return self.send(404, page("Not found", "<p>No such page.</p>", csrf, role=role, user=who))

        @staticmethod
        def action_form(csrf, agent_id, kind, label, **fields):
            hidden = "".join(f"<input type=hidden name={esc(k)} value='{esc(v)}'>" for k, v in fields.items())
            return (f"<form class=inline method=post action=/commands/new><input type=hidden name=csrf value='{esc(csrf)}'>"
                    f"<input type=hidden name=agent value='{esc(agent_id)}'><input type=hidden name=type value='{esc(kind)}'>{hidden}<button>{esc(label)}</button></form> ")

        def respond_page(self, info, csrf):
            st = fleet.store
            notice = ("" if info["accept_commands"] else
                      "<p class=bad>This machine has not turned on remote commands, so nothing can be sent. The owner enables it with "
                      "<code>fleet.accept_commands</code> in the agent's config.</p>")
            rows = ""
            for ts, sev, _source, title, pid, path, ip in st.recent_alerts_for(info["id"]):
                acts = ""
                if info["accept_commands"]:
                    if pid and path:
                        acts += self.action_form(csrf, info["id"], "kill_process", "Terminate process", pid=pid, exe=path)
                    if path:
                        acts += self.action_form(csrf, info["id"], "quarantine_file", "Quarantine file", path=path)
                    if ip:
                        acts += self.action_form(csrf, info["id"], "block_ip", "Block address", ip=ip)
                rows += (f"<tr><td>{esc(ts_fmt(ts))}</td><td style='color:{SEV_COLOR.get(sev, '#fff')}'>{esc(sev)}</td><td>{esc(title)}"
                         f"<div class=muted>{esc(path or ip or '')}</div></td><td>{acts}</td></tr>")
            hist = ""
            for c in st.commands_for(info["id"]):
                cancel = (f"<form class=inline method=post action=/commands/cancel><input type=hidden name=csrf value='{esc(csrf)}'>"
                          f"<input type=hidden name=cmd value='{esc(c['id'])}'><input type=hidden name=agent value='{esc(info['id'])}'><button>Cancel</button></form>"
                          if c["status"] == "pending" else "")
                hist += (f"<tr><td>{esc(ts_fmt(c['created']))}</td><td>{esc(c['issued_by'])}</td><td>{esc(c['text'])}</td>"
                         f"<td>{esc(c['status'])}</td><td>{esc(c['result'])}</td><td>{cancel}</td></tr>")
            return (f"{notice}<p class=muted>Commands run only if the machine's own safety rules allow them, expire after 15 minutes, and are recorded in the audit trail "
                    "on both sides. There is no remote network isolation.</p><h2>Recent high and critical alerts</h2>"
                    f"<table><tr><th>Time</th><th>Severity</th><th>What happened</th><th>Respond</th></tr>"
                    f"{rows or '<tr><td colspan=4 class=muted>None.</td></tr>'}</table><h2>Commands sent</h2>"
                    f"<table><tr><th>Sent</th><th>By</th><th>Action</th><th>Status</th><th>Result</th><th></th></tr>"
                    f"{hist or '<tr><td colspan=6 class=muted>None yet.</td></tr>'}</table>")

        @staticmethod
        def agent_health(a):
            bad = [k for k, v in a["health"].items() if isinstance(v, str) and v not in ("running",)]
            return "<span class=ok>all running</span>" if a["health"] and not bad else (
                esc(", ".join(f"{k}: {a['health'][k]}" for k in bad)) if bad else "<span class=muted>unknown</span>")

        @staticmethod
        def login_form():
            return ("<form method=post action=/login><p><input name=username placeholder='User name' value=admin maxlength=32 required></p>"
                    "<p><input type=password name=password placeholder=Password autofocus required></p>"
                    "<button>Sign in</button></form>")

        def form(self, limit=MAX_SMALL_BODY):
            raw = self.body(limit)
            if raw is None:
                return None
            return {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}

        def console_post(self, path):
            if path != "/login":                                        # authenticate before reading anything else
                s = self.sess()
                if not s:
                    return self.redirect("/login")
            f = self.form()
            if f is None:
                return self.send(400, "bad request", "text/plain")
            st = fleet.store
            if path == "/login":
                name = (f.get("username") or "admin").strip().lower()[:40]
                if not (fleet.login_limit.allow(self.ip()) and fleet.login_user_limit.allow(name)):
                    return self.send(429, page("Too many attempts", "<p>Wait a minute and try again.</p>", nav=False))
                u = st.login(name, f.get("password", ""))
                if not u:
                    st.audit(name, "login failed", "", self.ip())
                    return self.send(401, page("Sign in", "<p class=bad>Wrong user name or password.</p>" + self.login_form(), nav=False))
                sid, _ = fleet.new_session(u["name"], u["role"])
                st.audit(u["name"], "login", "", self.ip())
                flags = "; HttpOnly; SameSite=Strict; Path=/" + ("; Secure" if fleet.tls else "")
                return self.redirect("/", [("Set-Cookie", f"dsess={sid}{flags}")])
            if not secrets.compare_digest(f.get("csrf", "").encode("utf-8"), s["csrf"].encode("utf-8")):
                return self.send(403, "bad CSRF token", "text/plain")
            who, ip = s["user"], self.ip()
            if path == "/logout":
                with fleet.lock:
                    fleet.sessions.pop(SimpleCookie(self.headers.get("Cookie", ""))["dsess"].value, None)
                st.audit(who, "logout", "", ip)
                return self.redirect("/login", [("Set-Cookie", "dsess=; Max-Age=0; Path=/")])
            if path == "/account/password":
                if not st.login(who, f.get("old", "")):
                    st.audit(who, "password change failed", "", ip)
                    return self.send(403, page("Account", "<p class=bad>Current password is wrong.</p>", s["csrf"], role=s["role"], user=who))
                try:
                    st.set_password(who, f.get("new", ""))
                except ValueError as e:
                    return self.send(400, page("Account", f"<p class=bad>{esc(e)}</p>", s["csrf"], role=s["role"], user=who))
                st.audit(who, "password changed", who, ip)
                cookie = SimpleCookie(self.headers.get("Cookie", ""))
                fleet.drop_sessions(who, keep=cookie["dsess"].value if "dsess" in cookie else None)
                return self.redirect("/account")
            if not self.need_admin(s, "post " + path):
                return
            if path == "/revoke":
                if st.revoke(f.get("agent", "")):
                    st.audit(who, "revoked machine", f.get("agent", ""), ip)
                return self.redirect("/")
            if path == "/policy":
                if st.set_policy(f.get("key", ""), f.get("value", "")):
                    st.audit(who, "policy set", f"{f.get('key')}={f.get('value')}", ip)
                return self.redirect("/policy")
            if path == "/enroll":
                code = st.create_code(f.get("note", ""))
                st.audit(who, "enrollment code created", f.get("note", ""), ip)
                body = (f"<p>One-time code (shown once; valid 24 hours):</p><p><code>{esc(code)}</code></p>"
                        "<p>On the machine: <code>python main.py --enroll https://THIS-SERVER:8443 CODE</code></p>")
                return self.send(200, page("Enrollment code", body, s["csrf"], role=s["role"], user=who))
            if path == "/commands/cancel":
                if st.cancel_command(f.get("cmd", "")):
                    st.audit(who, "command cancelled", f.get("cmd", ""), ip)
                return self.redirect("/agent?id=" + quote(f.get("agent", ""), safe=""))     # form data must never reach a header unquoted
            if path == "/commands/new":
                info = st.agent_info(f.get("agent", ""))
                kind = f.get("type", "")
                try:
                    if not info:
                        raise ValueError("no such machine")
                    raw = {"kill_process": {"pid": int(f["pid"]) if str(f.get("pid", "")).isdigit() else None, "exe": f.get("exe", "")},
                           "quarantine_file": {"path": f.get("path", "")}, "block_ip": {"ip": f.get("ip", "")}}.get(kind)
                    args = validate_args(kind, raw)
                except ValueError as e:
                    return self.send(400, page("Cannot send", f"<p class=bad>{esc(e)}</p>", s["csrf"], role=s["role"], user=who))
                if f.get("confirm") != "yes":                           # first step: show exactly what will happen and where, ask again
                    hidden = "".join(f"<input type=hidden name={esc(k)} value='{esc(v)}'>" for k, v in {**f, "confirm": "yes"}.items() if k != "csrf")
                    body = (f"<p>You are about to send this to <b>{esc(info['name'])}</b> ({esc(info['host'])}):</p><p><b>{esc(describe(kind, args))}</b></p>"
                            "<p class=muted>The machine checks its own safety rules first and may refuse. This cannot be undone from here.</p>"
                            f"<form method=post action=/commands/new><input type=hidden name=csrf value='{esc(s['csrf'])}'>{hidden}<button>Send now</button></form> "
                            f"<a href='/agent?id={esc(info['id'])}'>Cancel</a>")
                    return self.send(200, page("Confirm", body, s["csrf"], role=s["role"], user=who))
                try:
                    cid = st.queue_command(info["id"], kind, args, who)
                except ValueError as e:
                    return self.send(400, page("Cannot send", f"<p class=bad>{esc(e)}</p>", s["csrf"], role=s["role"], user=who))
                st.audit(who, "command queued", f"{info['name']}: {describe(kind, args)} [{cid}]", ip)
                return self.redirect("/agent?id=" + quote(info["id"], safe=""))
            if path.startswith("/users/"):
                action, target = path.rsplit("/", 1)[-1], f.get("name", "")
                try:
                    if action == "add":
                        st.add_user(target, f.get("password", ""), f.get("role", ""))
                        st.audit(who, "user added", f"{target.strip().lower()} ({f.get('role')})", ip)
                    elif action == "role":
                        st.set_role(target, f.get("role", ""))
                        st.audit(who, "role changed", f"{target} -> {f.get('role')}", ip)
                    elif action in ("disable", "enable"):
                        if action == "disable" and target.strip().lower() == who:
                            raise ValueError("you cannot disable your own account")
                        st.set_disabled(target, action == "disable")
                        st.audit(who, f"user {action}d", target, ip)
                    else:
                        return self.send(404, "not found", "text/plain")
                except ValueError as e:
                    return self.send(400, page("Users", f"<p class=bad>{esc(e)}</p><p><a href=/users>Back</a></p>", s["csrf"], role=s["role"], user=who))
                return self.redirect("/users")
            return self.send(404, "not found", "text/plain")

    return Handler


class BoundedServer(ThreadingHTTPServer):
    """Threaded server with a cap on simultaneous connections, so a flood of slow clients cannot exhaust threads."""
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def serve(db_path, host="127.0.0.1", port=8443, cert=None, key=None, insecure=False, client_ca=None):
    if not (cert and key) and not insecure:
        raise SystemExit("Refusing to start without TLS. Provide --cert and --key, or --insecure for localhost testing only.")
    store = Store(db_path)
    if client_ca and not (cert and key):
        raise SystemExit("--client-ca needs TLS (--cert and --key).")
    fleet = Fleet(store, tls=bool(cert and key), mtls=bool(client_ca))
    httpd = BoundedServer((host, port), make_handler(fleet))
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(cert, key)
        if client_ca:
            ctx.load_verify_locations(client_ca)
            ctx.verify_mode = ssl.CERT_OPTIONAL                    # browsers may still reach the console; the agent API checks the certificate itself
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    return httpd, fleet
