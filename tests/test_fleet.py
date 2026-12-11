"""Fleet server and agent: real HTTP server on localhost, real sockets, a real TLS run."""
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.client import HTTPConnection
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import fleet
from defendra.alerts import Alert
from defendra.server import app
from defendra.server.store import Store, check_password, hash_password

PASSWORD = "correct horse battery"


class Server:
    def __init__(self, tmp, cert=None, key=None):
        self.httpd, self.fleet = app.serve(str(Path(tmp) / "f.db"), "127.0.0.1", 0, cert, key, insecure=not cert)
        self.fleet.store.set_admin_password(PASSWORD)
        self.port = self.httpd.server_address[1]
        self.scheme = "https" if cert else "http"
        self.url = f"{self.scheme}://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def raw(self, method, path, body=None, headers=None):
        c = HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse()
        data = r.read().decode("utf-8", "replace")
        hdrs = dict(r.getheaders())
        c.close()
        return r.status, data, hdrs

    def api(self, path, obj, token=None, method="POST"):
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = "Bearer " + token
        st, data, _ = self.raw(method, path, json.dumps(obj) if obj is not None else None, h)
        return st, (json.loads(data) if data.startswith("{") else data)

    def login(self):
        st, _, h = self.raw("POST", "/login", f"password={PASSWORD}", {"Content-Type": "application/x-www-form-urlencoded"})
        assert st == 303, st
        return h["Set-Cookie"].split(";")[0]

    def csrf(self, cookie):
        _, page, _ = self.raw("GET", "/enroll", headers={"Cookie": cookie})
        return page.split("name=csrf value='")[1].split("'")[0]


def good_alert(**kw):
    a = {"uid": "u1", "ts": time.time(), "severity": "HIGH", "source": "EDR", "title": "Encoded PowerShell command", "detail": "d"}
    a.update(kw)
    return a


class StoreTests(unittest.TestCase):
    def test_password_hashing(self):
        h = hash_password(PASSWORD)
        self.assertTrue(check_password(PASSWORD, h))
        self.assertFalse(check_password("wrong", h))
        self.assertNotIn(PASSWORD, h)
        self.assertFalse(check_password(PASSWORD, "garbage"))

    def test_secrets_are_stored_hashed(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            s = Store(str(Path(d) / "s.db"))
            code = s.create_code()
            aid, token = s.enroll(code, "pc", "pc", "1", "1.2.3.4")
            dump = "".join(str(r) for t in ("agents", "codes") for r in s.db.execute(f"SELECT * FROM {t}"))
            self.assertNotIn(token, dump)
            self.assertNotIn(code, dump)

    def test_code_is_one_time_and_expires(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            s = Store(str(Path(d) / "s.db"))
            c = s.create_code()
            self.assertIsNotNone(s.enroll(c, "a", "a", "1", "ip"))
            self.assertIsNone(s.enroll(c, "b", "b", "1", "ip"))
            self.assertIsNone(s.enroll("nope", "b", "b", "1", "ip"))
            self.assertIsNone(s.enroll(s.create_code(ttl=-1), "b", "b", "1", "ip"))

    def test_alert_validation(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            s = Store(str(Path(d) / "s.db"))
            now = time.time()
            batch = [good_alert(uid="ok"), good_alert(uid="ok"), good_alert(uid="a", severity="BOGUS"),
                     good_alert(uid="b", ts="x"), good_alert(uid="c", ts=5), good_alert(uid="d", ts=now + 10 ** 7),
                     good_alert(uid=""), "not a dict", good_alert(uid="e", title="T" * 5000, pid=True)]
            self.assertEqual(s.add_alerts("agent", batch), 2)          # "ok" once, and "e" (truncated)
            self.assertEqual(max(len(r[3]) for r in s.alerts()), 300)
            self.assertEqual(s.add_alerts("agent", [good_alert(uid="ok")]), 0)   # replay ignored

    def test_policy_allowlist(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            s = Store(str(Path(d) / "s.db"))
            self.assertTrue(s.set_policy("response_mode", "alert_only"))
            self.assertFalse(s.set_policy("response_mode", "rm -rf"))
            self.assertFalse(s.set_policy("protected_process_names", []))
            self.assertEqual(s.policy(), {"response_mode": "alert_only"})


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.srv = Server(self.d.name)

    def tearDown(self):
        self.srv.close()
        self.d.cleanup()

    def enroll(self):
        code = self.srv.fleet.store.create_code()
        st, res = self.srv.api("/api/v1/enroll", {"code": code, "name": "pc1", "host": "pc1"})
        self.assertEqual(st, 200)
        return res["token"], res["agent_id"]

    def test_https_required_unless_insecure_flag(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d, self.assertRaises(SystemExit):
            app.serve(str(Path(d) / "x.db"), "127.0.0.1", 0)

    def test_enroll_then_ingest_alerts(self):
        token, aid = self.enroll()
        st, res = self.srv.api("/api/v1/alerts", {"alerts": [good_alert()]}, token)
        self.assertEqual((st, res["accepted"]), (200, 1))
        self.assertEqual(self.srv.fleet.store.alerts()[0][3], "Encoded PowerShell command")

    def test_bad_code_and_missing_or_wrong_token_are_rejected(self):
        self.assertEqual(self.srv.api("/api/v1/enroll", {"code": "wrong"})[0], 403)
        self.assertEqual(self.srv.api("/api/v1/alerts", {"alerts": []})[0], 401)
        self.assertEqual(self.srv.api("/api/v1/alerts", {"alerts": []}, "forged")[0], 401)
        self.assertEqual(self.srv.api("/api/v1/policy", None, method="GET")[0], 401)

    def test_malformed_and_oversized_requests(self):
        token, _ = self.enroll()
        self.assertEqual(self.srv.raw("POST", "/api/v1/alerts", "{not json", {"Authorization": "Bearer " + token})[0], 400)
        self.assertEqual(self.srv.api("/api/v1/alerts", {"alerts": "x"}, token)[0], 400)
        big = "x" * (app.MAX_BODY + 10)
        try:                                                             # the server may answer 400 or drop the connection mid-upload
            self.assertEqual(self.srv.raw("POST", "/api/v1/alerts", big, {"Authorization": "Bearer " + token})[0], 400)
        except ConnectionError:               # reset, aborted or broken pipe, depending on the OS
            pass
        self.assertEqual(self.srv.fleet.store.alerts(), [])

    def test_revoked_agent_is_locked_out(self):
        token, aid = self.enroll()
        self.assertTrue(self.srv.fleet.store.revoke(aid))
        self.assertEqual(self.srv.api("/api/v1/alerts", {"alerts": [good_alert()]}, token)[0], 401)

    def test_enrollment_is_rate_limited(self):
        codes = [self.srv.api("/api/v1/enroll", {"code": "guess%d" % i})[0] for i in range(14)]
        self.assertIn(429, codes)

    def test_one_agent_cannot_overwrite_anothers_alerts(self):
        t1, a1 = self.enroll()
        t2, a2 = self.enroll()
        self.srv.api("/api/v1/alerts", {"alerts": [good_alert(uid="same", title="from one")]}, t1)
        self.srv.api("/api/v1/alerts", {"alerts": [good_alert(uid="same", title="from two")]}, t2)
        titles = sorted(r[3] for r in self.srv.fleet.store.alerts())
        self.assertEqual(titles, ["from one", "from two"])

    def test_heartbeat_marks_online_and_stores_health(self):
        token, aid = self.enroll()
        self.srv.api("/api/v1/heartbeat", {"health": {"EDR": "running", "NETWORK": "error"}, "version": "0.3.0"}, token)
        ag = self.srv.fleet.store.agents()[0]
        self.assertTrue(ag["online"])
        self.assertEqual(ag["health"]["NETWORK"], "error")


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.srv = Server(self.d.name)

    def tearDown(self):
        self.srv.close()
        self.d.cleanup()

    def test_pages_require_login(self):
        for p in ("/", "/alerts", "/enroll", "/policy"):
            st, _, h = self.srv.raw("GET", p)
            self.assertEqual((st, h.get("Location")), (303, "/login"), p)

    def test_wrong_password_and_login_rate_limit(self):
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        self.assertEqual(self.srv.raw("POST", "/login", "password=nope", form)[0], 401)
        codes = [self.srv.raw("POST", "/login", "password=nope", form)[0] for _ in range(12)]
        self.assertIn(429, codes)

    def test_cookie_flags_and_security_headers(self):
        st, _, h = self.srv.raw("POST", "/login", f"password={PASSWORD}", {"Content-Type": "application/x-www-form-urlencoded"})
        self.assertIn("HttpOnly", h["Set-Cookie"])
        self.assertIn("SameSite=Strict", h["Set-Cookie"])
        _, _, h2 = self.srv.raw("GET", "/login")
        self.assertIn("default-src 'none'", h2["Content-Security-Policy"])
        self.assertEqual(h2["X-Frame-Options"], "DENY")

    def test_hostile_alert_text_is_escaped_everywhere(self):
        code = self.srv.fleet.store.create_code()
        _, res = self.srv.api("/api/v1/enroll", {"code": code, "name": "<script>alert(1)</script>", "host": "<img src=x onerror=1>"})
        evil = "<script>alert('xss')</script>"
        self.srv.api("/api/v1/alerts", {"alerts": [good_alert(title=evil, detail=evil, remote_ip=evil, technique=evil)]}, res["token"])
        cookie = self.srv.login()
        for page in ("/", "/alerts"):
            _, body, _ = self.srv.raw("GET", page, headers={"Cookie": cookie})
            self.assertNotIn("<script>alert", body, page)
            self.assertNotIn("<img src=x", body, page)
        _, body, _ = self.srv.raw("GET", "/alerts", headers={"Cookie": cookie})
        self.assertIn("&lt;script&gt;", body)

    def test_post_actions_need_csrf_token(self):
        cookie = self.srv.login()
        form = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie}
        self.assertEqual(self.srv.raw("POST", "/enroll", "note=x", form)[0], 403)
        self.assertEqual(self.srv.raw("POST", "/enroll", "note=x&csrf=wrong", form)[0], 403)
        token = self.srv.csrf(cookie)
        st, body, _ = self.srv.raw("POST", "/enroll", f"note=x&csrf={token}", form)
        self.assertEqual(st, 200)
        self.assertIn("One-time code", body)

    def test_revoke_from_console(self):
        code = self.srv.fleet.store.create_code()
        _, res = self.srv.api("/api/v1/enroll", {"code": code})
        cookie = self.srv.login()
        form = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie}
        self.srv.raw("POST", "/revoke", f"csrf={self.srv.csrf(cookie)}&agent={res['agent_id']}", form)
        self.assertEqual(self.srv.api("/api/v1/alerts", {"alerts": []}, res["token"])[0], 401)

    def test_logout_ends_the_session(self):
        cookie = self.srv.login()
        form = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie}
        self.srv.raw("POST", "/logout", f"csrf={self.srv.csrf(cookie)}", form)
        self.assertEqual(self.srv.raw("GET", "/", headers={"Cookie": cookie})[0], 303)


class AgentTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.srv = Server(self.d.name)
        self.cred = Path(self.d.name) / "fleet.json"

    def tearDown(self):
        self.srv.close()
        self.d.cleanup()

    def client(self, **s):
        code = self.srv.fleet.store.create_code()
        fleet.enroll(self.srv.url, code, "pc1", allow_insecure=True, path=self.cred)
        cfg = {"response_mode": "alert_only", "fleet": {"enabled": True, "allow_insecure_http": True, **s}}
        return fleet.FleetClient(cfg, None, creds=fleet.load_credentials(self.cred)), cfg

    def test_enrollment_saves_a_private_credentials_file(self):
        self.client()
        self.assertTrue(json.loads(self.cred.read_text())["token"])
        if os.name != "nt":
            self.assertEqual(oct(self.cred.stat().st_mode & 0o777), "0o600")

    def test_plain_http_to_a_remote_host_is_refused(self):
        self.assertIsNotNone(fleet.check_url("http://example.com:8443", allow_insecure=True))
        self.assertIsNotNone(fleet.check_url("http://127.0.0.1:1", allow_insecure=False))
        self.assertIsNone(fleet.check_url("https://example.com"))
        with self.assertRaises(ValueError):
            fleet.enroll("http://example.com", "code", path=self.cred)

    def test_alerts_flow_to_the_server(self):
        c, _ = self.client()
        c.handle(Alert("CRITICAL", "AUTH", "Brute-force login attack detected", "d", remote_ip="8.8.8.8"))
        self.assertTrue(c.flush())
        row = self.srv.fleet.store.alerts()[0]
        self.assertEqual((row[1], row[3], row[6]), ("CRITICAL", "Brute-force login attack detected", "T1110"))

    def test_buffer_survives_an_outage_in_order_without_duplicates(self):
        c, _ = self.client()
        for i in range(3):
            c.handle(Alert("HIGH", "EDR", f"event {i}"))
        self.srv.close()
        self.assertFalse(c.flush())
        self.assertIn("unreachable", c.limited)
        self.assertEqual(len(c.q), 3)
        self.srv = Server(self.d.name)                                   # new port, same database
        c.creds["url"] = self.srv.url
        self.assertTrue(c.flush())
        self.assertEqual(sorted(r[3] for r in self.srv.fleet.store.alerts()), ["event 0", "event 1", "event 2"])
        self.assertIsNone(c.limited)

    def test_revoked_agent_stops_sending_and_says_so(self):
        c, _ = self.client()
        self.srv.fleet.store.revoke(self.srv.fleet.store.agents()[0]["id"])
        c.handle(Alert("HIGH", "EDR", "x"))
        self.assertFalse(c.flush())
        self.assertTrue(c.revoked)
        self.assertIn("revoked", c.limited)
        c.handle(Alert("HIGH", "EDR", "y"))
        self.assertEqual(len(c.q), 0)

    def test_policy_applied_only_when_accepted_and_only_response_mode(self):
        self.srv.fleet.store.set_policy("response_mode", "auto")
        c, cfg = self.client()
        c.pull_policy()
        self.assertEqual(cfg["response_mode"], "alert_only")            # accept_policy is off by default
        c2, cfg2 = self.client(accept_policy=True)
        c2.pull_policy()
        self.assertEqual(cfg2["response_mode"], "alert_only")            # a server can never switch a machine to auto by itself
        c3, cfg3 = self.client(accept_policy=True, allow_remote_auto=True)
        c3.pull_policy()
        self.assertEqual(cfg3["response_mode"], "auto")                  # only this machine's own config can allow that

    def test_refused_auto_is_reported_once_and_alert_only_is_always_accepted(self):
        from tests.test_response_actions import FakeAlerts
        c, cfg = self.client(accept_policy=True)
        c.alerts = FakeAlerts()
        self.srv.fleet.store.set_policy("response_mode", "auto")
        for _ in range(3):
            c.pull_policy()
        self.assertEqual([a.title for a in c.alerts.emitted], ["Fleet server asked for automatic response: ignored"])
        self.assertEqual(cfg["response_mode"], "alert_only")
        cfg["response_mode"] = "auto"                                    # the person turned it on locally
        self.srv.fleet.store.set_policy("response_mode", "alert_only")
        c.pull_policy()
        self.assertEqual(cfg["response_mode"], "alert_only")             # stepping down is always allowed

    def test_heartbeat_reports_module_states(self):
        c, _ = self.client()
        c.health_fn = lambda: {"EDR": {"state": "running"}, "NETWORK": {"state": "error"}}
        self.assertTrue(c.heartbeat())
        self.assertEqual(self.srv.fleet.store.agents()[0]["health"], {"EDR": "running", "NETWORK": "error"})

    def test_not_enrolled_or_disabled_is_reported_and_inert(self):
        c = fleet.FleetClient({"fleet": {"enabled": True}}, None, creds=None)
        self.assertFalse(c.active)
        self.assertIn("not enrolled", c.limited)
        c.handle(Alert("HIGH", "EDR", "x"))
        self.assertEqual(len(c.q), 0)
        self.assertFalse(fleet.FleetClient({}, None, creds=None).enabled)

    def test_queue_is_bounded(self):
        c, _ = self.client()
        for i in range(6000):
            c.handle(Alert("LOW", "EDR", f"e{i}"))
        self.assertEqual(len(c.q), 5000)


@unittest.skipUnless(shutil.which("openssl"), "openssl not available")
class TlsTests(unittest.TestCase):
    def test_agent_enrolls_over_verified_tls_and_rejects_an_untrusted_server(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            cert, key = f"{d}/c.pem", f"{d}/k.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
                           check=True, capture_output=True)
            srv = Server(d, cert, key)
            try:
                code = srv.fleet.store.create_code()
                with self.assertRaises(Exception) as cm:                   # system trust store does not know this CA
                    fleet.enroll(srv.url, code, path=f"{d}/f.json")
                self.assertTrue(isinstance(cm.exception, (urllib.error.URLError, ssl.SSLError)))
                self.assertFalse(Path(d, "f.json").exists())
                aid = fleet.enroll(srv.url, code, ca_file=cert, path=f"{d}/f.json")      # trusted when the CA file is given
                self.assertTrue(aid)
                ctx = ssl.create_default_context(cafile=cert)
                with urllib.request.urlopen(srv.url + "/login", context=ctx, timeout=5) as r:
                    self.assertIn("max-age", r.headers["Strict-Transport-Security"])
            finally:
                srv.close()


class EngineWiringTests(unittest.TestCase):
    def test_fleet_module_appears_only_when_enabled(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d, mock.patch("defendra.config.DATA_DIR", Path(d)), \
                mock.patch("defendra.config.DB_PATH", Path(d) / "x.db"), mock.patch("defendra.config.CONFIG_PATH", Path(d) / "c.json"), \
                mock.patch("defendra.config.QUARANTINE_DIR", Path(d) / "q"), mock.patch("defendra.audit.config.DATA_DIR", Path(d)):
            from defendra.engine import DefendraEngine
            e = DefendraEngine()
            self.assertNotIn("FLEET", e._modules)


if __name__ == "__main__":
    unittest.main()
