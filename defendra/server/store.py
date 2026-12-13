"""SQLite storage for the fleet server. Secrets (agent tokens, enrollment codes, admin password) are stored hashed."""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time

from ..remote_commands import ALLOWED as COMMAND_TYPES, DEFAULT_TTL, MAX_PENDING_PER_AGENT, MAX_TTL, describe, validate_args

SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
ONLINE_SECONDS = 180
POLICY_ALLOWED = {"response_mode": ("alert_only", "auto")}
MAX_FIELD = 2000
MAX_HEALTH = 4000
KEEP_PER_AGENT = 100_000
ROLES = ("admin", "viewer")
USER_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
MIN_PASSWORD = 12
_DUMMY = None


def _h(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return salt.hex() + ":" + dk.hex()


def check_password(password, stored):
    try:
        salt_hex, dk_hex = stored.split(":")
        again = hash_password(password, bytes.fromhex(salt_hex)).split(":")[1]
        return hmac.compare_digest(again, dk_hex)
    except (ValueError, AttributeError):
        return False


def _loads_dict(text):
    try:
        v = json.loads(text) if text else {}
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _clip(v, n=MAX_FIELD):
    return None if v is None else str(v)[:n]


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        if os.name != "nt" and str(path) != ":memory:":
            try:
                os.chmod(path, 0o600)              # holds password and token hashes and every agent's alerts
            except OSError:
                pass
        with self.lock:
            self.db.executescript("""
              CREATE TABLE IF NOT EXISTS agents(id TEXT PRIMARY KEY, name TEXT, host TEXT, token_hash TEXT UNIQUE,
                created REAL, last_seen REAL, revoked INTEGER DEFAULT 0, version TEXT, last_ip TEXT, health TEXT);
              CREATE TABLE IF NOT EXISTS codes(code_hash TEXT PRIMARY KEY, created REAL, expires REAL, used INTEGER DEFAULT 0, note TEXT);
              CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, agent_id TEXT, uid TEXT, ts REAL, received REAL,
                severity TEXT, source TEXT, title TEXT, detail TEXT, pid INTEGER, path TEXT, remote_ip TEXT, technique TEXT,
                UNIQUE(agent_id, uid));
              CREATE INDEX IF NOT EXISTS alerts_ts ON alerts(ts);
              CREATE INDEX IF NOT EXISTS alerts_agent ON alerts(agent_id, id);
              CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);
              CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, pw TEXT NOT NULL, role TEXT NOT NULL, created REAL, disabled INTEGER DEFAULT 0);
              CREATE TABLE IF NOT EXISTS commands(id TEXT PRIMARY KEY, agent_id TEXT, type TEXT, args TEXT, issued_by TEXT, created REAL,
                expires REAL, status TEXT, result TEXT, finished REAL);
              CREATE INDEX IF NOT EXISTS commands_agent ON commands(agent_id, created);
              CREATE TABLE IF NOT EXISTS admin_audit(id INTEGER PRIMARY KEY, ts REAL, user TEXT, action TEXT, target TEXT, ip TEXT, prev TEXT, hash TEXT);
            """)
            cols = [r[1] for r in self.db.execute("PRAGMA table_info(agents)")]
            if "cert_fp" not in cols:
                self.db.execute("ALTER TABLE agents ADD COLUMN cert_fp TEXT")
            if "accept_commands" not in cols:
                self.db.execute("ALTER TABLE agents ADD COLUMN accept_commands INTEGER DEFAULT 0")
            old = self.db.execute("SELECT v FROM kv WHERE k='admin'").fetchone()           # single-password installs become user "admin"
            if old and not self.db.execute("SELECT 1 FROM users WHERE name='admin'").fetchone():
                self.db.execute("INSERT INTO users VALUES('admin',?,'admin',?,0)", (old[0], time.time()))
            self.db.commit()

    # --- users and roles -------------------------------------------------------------------------
    def close(self):
        with self.lock:
            try:
                self.db.close()
            except Exception:
                pass

    @staticmethod
    def _norm(name):
        return (name or "").strip().lower()

    def _dummy_check(self, password):
        global _DUMMY
        _DUMMY = _DUMMY or hash_password("not-a-real-password")
        check_password(password, _DUMMY)                           # same cost for unknown users: no user enumeration by timing

    def login(self, name, password):
        """Return {"name","role"} for a valid enabled user, else None."""
        name = self._norm(name)
        with self.lock:
            row = self.db.execute("SELECT pw,role,disabled FROM users WHERE name=?", (name,)).fetchone()
        if not row:
            self._dummy_check(password or "")
            return None
        ok = check_password(password or "", row[0])
        return {"name": name, "role": row[1]} if ok and not row[2] else None

    def user(self, name):
        with self.lock:
            row = self.db.execute("SELECT name,role,disabled,created FROM users WHERE name=?", (self._norm(name),)).fetchone()
        return {"name": row[0], "role": row[1], "disabled": bool(row[2]), "created": row[3]} if row else None

    def users(self):
        with self.lock:
            rows = self.db.execute("SELECT name,role,disabled,created FROM users ORDER BY name").fetchall()
        return [{"name": r[0], "role": r[1], "disabled": bool(r[2]), "created": r[3]} for r in rows]

    def _admins_left(self, excluding=None):
        rows = self.db.execute("SELECT name FROM users WHERE role='admin' AND disabled=0").fetchall()
        return [r[0] for r in rows if r[0] != excluding]

    def add_user(self, name, password, role):
        name = self._norm(name)
        if not USER_RE.match(name):
            raise ValueError("user name: 1-32 letters, digits, dot, dash or underscore")
        if role not in ROLES:
            raise ValueError("role must be admin or viewer")
        if len(password or "") < MIN_PASSWORD:
            raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
        with self.lock:
            if self.db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
                raise ValueError("that user already exists")
            self.db.execute("INSERT INTO users VALUES(?,?,?,?,0)", (name, hash_password(password), role, time.time()))
            self.db.commit()

    def set_password(self, name, password):
        if len(password or "") < MIN_PASSWORD:
            raise ValueError(f"password must be at least {MIN_PASSWORD} characters")
        with self.lock:
            cur = self.db.execute("UPDATE users SET pw=? WHERE name=?", (hash_password(password), self._norm(name)))
            self.db.commit()
            if cur.rowcount != 1:
                raise ValueError("no such user")

    def set_role(self, name, role):
        name = self._norm(name)
        if role not in ROLES:
            raise ValueError("role must be admin or viewer")
        with self.lock:
            if role != "admin" and not self._admins_left(excluding=name):
                raise ValueError("cannot remove the last administrator")
            cur = self.db.execute("UPDATE users SET role=? WHERE name=?", (role, name))
            self.db.commit()
            if cur.rowcount != 1:
                raise ValueError("no such user")

    def set_disabled(self, name, disabled):
        name = self._norm(name)
        with self.lock:
            if disabled and not self._admins_left(excluding=name) and (self.db.execute("SELECT role FROM users WHERE name=?", (name,)).fetchone() or [""])[0] == "admin":
                raise ValueError("cannot disable the last administrator")
            cur = self.db.execute("UPDATE users SET disabled=? WHERE name=?", (1 if disabled else 0, name))
            self.db.commit()
            if cur.rowcount != 1:
                raise ValueError("no such user")

    # compatibility with single-password installs: "the admin password" is the password of user "admin"
    def set_admin_password(self, password):
        if self.user("admin"):
            self.set_password("admin", password)
            self.set_disabled("admin", False)
        else:
            self.add_user("admin", password, "admin")

    def admin_ok(self, password):
        u = self.login("admin", password)
        return bool(u and u["role"] == "admin")

    def has_admin(self):
        with self.lock:
            return bool(self._admins_left())

    # --- audit trail of console actions (hash-chained, so editing or deleting a row is detectable) ---------------
    def audit(self, user, action, target="", ip=""):
        user, action, target, ip = _clip(user, 40), _clip(action, 60), _clip(target, 200), _clip(ip, 64)
        ts = time.time()
        with self.lock:
            row = self.db.execute("SELECT hash FROM admin_audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = row[0] if row else "0" * 64
            digest = _h("\x1f".join([prev, repr(ts), user, action, target, ip]))
            self.db.execute("INSERT INTO admin_audit(ts,user,action,target,ip,prev,hash) VALUES(?,?,?,?,?,?,?)",
                            (ts, user, action, target, ip, prev, digest))
            self.db.commit()

    def audit_log(self, limit=200):
        with self.lock:
            return self.db.execute("SELECT ts,user,action,target,ip FROM admin_audit ORDER BY id DESC LIMIT ?", (min(int(limit), 1000),)).fetchall()

    def verify_audit(self):
        """Return (ok, entries, first_bad_id)."""
        with self.lock:
            rows = self.db.execute("SELECT id,ts,user,action,target,ip,prev,hash FROM admin_audit ORDER BY id").fetchall()
        prev = "0" * 64
        for r in rows:
            expect = _h("\x1f".join([prev, repr(r[1]), r[2], r[3], r[4], r[5]]))
            if r[6] != prev or r[7] != expect:
                return False, len(rows), r[0]
            prev = r[7]
        return True, len(rows), None

    # --- enrollment ----------------------------------------------------------------------------------
    def create_code(self, note="", ttl=86400):
        code = secrets.token_urlsafe(18)
        now = time.time()
        with self.lock:
            self.db.execute("INSERT INTO codes VALUES(?,?,?,?,?)", (_h(code), now, now + ttl, 0, _clip(note, 100)))
            self.db.commit()
        return code

    def enroll(self, code, name, host, version, ip, cert_fp=None):
        """Consume a one-time code atomically; returns (agent_id, token) or None."""
        now = time.time()
        with self.lock:
            cur = self.db.execute("UPDATE codes SET used=1 WHERE code_hash=? AND used=0 AND expires>?", (_h(code or ""), now))
            if cur.rowcount != 1:
                self.db.rollback()
                return None
            agent_id, token = secrets.token_hex(8), secrets.token_urlsafe(32)
            self.db.execute("INSERT INTO agents(id,name,host,token_hash,created,last_seen,version,last_ip,cert_fp) VALUES(?,?,?,?,?,?,?,?,?)",
                            (agent_id, _clip(name, 80), _clip(host, 120), _h(token), now, now, _clip(version, 20), ip, cert_fp))
            self.db.commit()
        return agent_id, token

    def agent_for_token(self, token):
        if not token:
            return None
        with self.lock:
            row = self.db.execute("SELECT id,name,revoked,cert_fp FROM agents WHERE token_hash=?", (_h(token),)).fetchone()
        if not row or row[2]:
            return None
        return {"id": row[0], "name": row[1], "cert_fp": row[3]}

    def revoke(self, agent_id):
        with self.lock:
            cur = self.db.execute("UPDATE agents SET revoked=1 WHERE id=?", (agent_id,))
            self.db.commit()
            return cur.rowcount == 1

    def touch(self, agent_id, ip, health=None, version=None, accept_commands=None):
        encoded = None
        if health is not None:
            encoded = json.dumps(health)
            if len(encoded) > MAX_HEALTH:                              # never store truncated (invalid) JSON
                encoded = json.dumps({"_error": "health report too large"})
        with self.lock:
            self.db.execute("UPDATE agents SET last_seen=?, last_ip=?, health=COALESCE(?,health), version=COALESCE(?,version),"
                            " accept_commands=COALESCE(?,accept_commands) WHERE id=?",
                            (time.time(), ip, encoded, _clip(version, 20), None if accept_commands is None else (1 if accept_commands is True else 0), agent_id))
            self.db.commit()

    # --- alerts ----------------------------------------------------------------------------------------
    def add_alerts(self, agent_id, items):
        """Validate and insert a batch; duplicates (same agent+uid) are ignored. Returns accepted count."""
        now, n = time.time(), 0
        with self.lock:
            for a in items[:500]:
                if not isinstance(a, dict):
                    continue
                sev = str(a.get("severity", "")).upper()
                uid = _clip(a.get("uid"), 64)
                try:
                    ts = float(a.get("ts"))
                except (TypeError, ValueError):
                    continue
                if sev not in SEVERITIES or not uid or not (1e9 < ts < now + 86400):
                    continue
                pid = a.get("pid")
                pid = pid if isinstance(pid, int) and not isinstance(pid, bool) and -2 ** 31 < pid < 2 ** 31 else None
                ts = min(ts, now)                                      # a future timestamp must not pin an alert to the top
                cur = self.db.execute(
                    "INSERT OR IGNORE INTO alerts(agent_id,uid,ts,received,severity,source,title,detail,pid,path,remote_ip,technique)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    (agent_id, uid, ts, now, sev, _clip(a.get("source"), 30), _clip(a.get("title"), 300), _clip(a.get("detail")),
                     pid, _clip(a.get("path"), 500), _clip(a.get("remote_ip"), 64), _clip(a.get("technique"), 20)))
                n += cur.rowcount
            self._batches = getattr(self, "_batches", 0) + 1
            if n and self._batches % 50 == 0:                          # retention: keep the newest KEEP_PER_AGENT per machine
                self.db.execute("DELETE FROM alerts WHERE agent_id=? AND id NOT IN "
                                "(SELECT id FROM alerts WHERE agent_id=? ORDER BY id DESC LIMIT ?)", (agent_id, agent_id, KEEP_PER_AGENT))
            self.db.commit()
        return n

    def alerts(self, severity=None, agent_id=None, limit=200):
        q, args = "SELECT a.ts,a.severity,a.source,a.title,a.detail,a.remote_ip,a.technique,g.name FROM alerts a LEFT JOIN agents g ON g.id=a.agent_id WHERE 1=1", []
        if severity in SEVERITIES:
            q += " AND a.severity IN (%s)" % ",".join("?" * len(SEVERITIES[SEVERITIES.index(severity):]))
            args += list(SEVERITIES[SEVERITIES.index(severity):])
        if agent_id:
            q += " AND a.agent_id=?"
            args.append(agent_id)
        q += " ORDER BY a.ts DESC LIMIT ?"
        args.append(min(int(limit), 1000))
        with self.lock:
            return self.db.execute(q, args).fetchall()

    def agents(self):
        with self.lock:
            rows = self.db.execute("SELECT id,name,host,last_seen,revoked,version,last_ip,health FROM agents ORDER BY name").fetchall()
            counts = dict(self.db.execute("SELECT agent_id, COUNT(*) FROM alerts WHERE ts>? AND severity IN ('HIGH','CRITICAL') GROUP BY agent_id",
                                          (time.time() - 86400,)).fetchall())
        now = time.time()
        return [{"id": r[0], "name": r[1], "host": r[2], "last_seen": r[3], "revoked": bool(r[4]), "version": r[5], "ip": r[6],
                 "online": (not r[4]) and now - (r[3] or 0) < ONLINE_SECONDS, "high_24h": counts.get(r[0], 0),
                 "health": _loads_dict(r[7])} for r in rows]

    # --- remote commands ---------------------------------------------------------------------------------------------
    def agent_info(self, agent_id):
        with self.lock:
            r = self.db.execute("SELECT id,name,host,revoked,accept_commands,last_seen FROM agents WHERE id=?", (agent_id,)).fetchone()
        return {"id": r[0], "name": r[1], "host": r[2], "revoked": bool(r[3]), "accept_commands": bool(r[4]), "last_seen": r[5]} if r else None

    def queue_command(self, agent_id, kind, args, issued_by, ttl=DEFAULT_TTL):
        """Validate and queue a command for one machine. Raises ValueError with a message an administrator can act on."""
        if kind not in COMMAND_TYPES:
            raise ValueError("unknown command")
        args = validate_args(kind, args)
        ttl = max(60, min(int(ttl), MAX_TTL))
        info = self.agent_info(agent_id)
        if not info or info["revoked"]:
            raise ValueError("no such machine, or it was revoked")
        if not info["accept_commands"]:
            raise ValueError("this machine has not enabled remote commands (fleet.accept_commands)")
        now = time.time()
        with self.lock:
            self.db.execute("UPDATE commands SET status='expired' WHERE status='pending' AND expires<?", (now,))
            n = self.db.execute("SELECT COUNT(*) FROM commands WHERE agent_id=? AND status='pending'", (agent_id,)).fetchone()[0]
            if n >= MAX_PENDING_PER_AGENT:
                raise ValueError("too many commands are already waiting for this machine")
            cid = secrets.token_hex(12)
            self.db.execute("INSERT INTO commands VALUES(?,?,?,?,?,?,?,'pending','',NULL)",
                            (cid, agent_id, kind, json.dumps(args), _clip(issued_by, 40), now, now + ttl))
            self.db.commit()
        return cid

    def pending_for(self, agent_id):
        """What an agent collects: unexpired pending commands, with the seconds remaining (so no clock agreement is needed)."""
        now = time.time()
        with self.lock:
            self.db.execute("UPDATE commands SET status='expired' WHERE status='pending' AND expires<?", (now,))
            rows = self.db.execute("SELECT id,type,args,issued_by,expires FROM commands WHERE agent_id=? AND status='pending' ORDER BY created LIMIT 5",
                                   (agent_id,)).fetchall()
            self.db.commit()
        return [{"id": r[0], "type": r[1], "args": _loads_dict(r[2]), "issued_by": r[3], "remaining": int(r[4] - now)} for r in rows]

    def finish_command(self, agent_id, cmd_id, status, detail):
        if status not in ("ok", "refused", "error"):
            return False
        with self.lock:
            cur = self.db.execute("UPDATE commands SET status=?, result=?, finished=? WHERE id=? AND agent_id=? AND status='pending'",
                                  (status, _clip(detail, 300), time.time(), cmd_id, agent_id))
            self.db.commit()
            return cur.rowcount == 1

    def cancel_command(self, cmd_id):
        with self.lock:
            cur = self.db.execute("UPDATE commands SET status='cancelled', finished=? WHERE id=? AND status='pending'", (time.time(), cmd_id))
            self.db.commit()
            return cur.rowcount == 1

    def commands_for(self, agent_id, limit=30):
        with self.lock:
            self.db.execute("UPDATE commands SET status='expired' WHERE status='pending' AND expires<?", (time.time(),))
            self.db.commit()
            rows = self.db.execute("SELECT id,type,args,issued_by,created,status,result FROM commands WHERE agent_id=? ORDER BY created DESC LIMIT ?",
                                   (agent_id, limit)).fetchall()
        out = []
        for r in rows:
            args = _loads_dict(r[2])
            try:
                text = describe(r[1], args)
            except (KeyError, TypeError):
                text = r[1]
            out.append({"id": r[0], "type": r[1], "text": text, "issued_by": r[3], "created": r[4], "status": r[5], "result": r[6]})
        return out

    def recent_alerts_for(self, agent_id, limit=15):
        with self.lock:
            return self.db.execute("SELECT ts,severity,source,title,pid,path,remote_ip FROM alerts WHERE agent_id=? AND severity IN ('HIGH','CRITICAL')"
                                   " ORDER BY ts DESC LIMIT ?", (agent_id, limit)).fetchall()

    # --- policy ----------------------------------------------------------------------------------------
    def set_policy(self, key, value):
        if key not in POLICY_ALLOWED or value not in POLICY_ALLOWED[key]:
            return False
        with self.lock:
            cur = self.db.execute("SELECT v FROM kv WHERE k='policy'").fetchone()
            pol = json.loads(cur[0]) if cur else {}
            pol[key] = value
            self.db.execute("INSERT OR REPLACE INTO kv VALUES('policy',?)", (json.dumps(pol),))
            self.db.commit()
        return True

    def policy(self):
        with self.lock:
            row = self.db.execute("SELECT v FROM kv WHERE k='policy'").fetchone()
        return json.loads(row[0]) if row else {}
