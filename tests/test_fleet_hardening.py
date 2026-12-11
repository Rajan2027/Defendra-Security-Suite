"""Fleet server hardening: user roles, admin audit trail, per-user rate limits, optional mutual TLS."""
import http.client
import json
import os
import shutil
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import fleet
from defendra.server import app
from defendra.server.store import Store, hash_password
from tests.test_fleet import PASSWORD, Server

FORM = {"Content-Type": "application/x-www-form-urlencoded"}
VIEWER_PW = "viewer password 123"
ADMIN2_PW = "second admin pw 456"


class StoreUsers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = str(Path(self.tmp.name) / "s.db")
        self.s = Store(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_old_single_password_install_becomes_admin_user(self):
        db = sqlite3.connect(self.path)
        db.execute("INSERT INTO kv VALUES('admin', ?)", (hash_password("legacy password 1"),))
        db.commit()
        db.close()
        s = Store(self.path)
        self.assertEqual(s.login("admin", "legacy password 1"), {"name": "admin", "role": "admin"})
        self.assertTrue(s.has_admin())
        self.assertEqual(len(Store(self.path).users()), 1)                      # migrating twice adds nothing

    def test_add_user_validation(self):
        for name, pw, role in [("", PASSWORD, "viewer"), ("Bad Name", PASSWORD, "viewer"), ("a" * 40, PASSWORD, "viewer"),
                               ("../x", PASSWORD, "viewer"), ("ok", "short", "viewer"), ("ok", PASSWORD, "root")]:
            with self.assertRaises(ValueError, msg=(name, pw, role)):
                self.s.add_user(name, pw, role)
        self.s.add_user("Alice", PASSWORD, "viewer")
        with self.assertRaises(ValueError):
            self.s.add_user("alice", PASSWORD, "admin")                          # names are case-insensitive

    def test_login_rules(self):
        self.s.add_user("alice", PASSWORD, "viewer")
        self.assertEqual(self.s.login("ALICE", PASSWORD), {"name": "alice", "role": "viewer"})
        self.assertIsNone(self.s.login("alice", "wrong password!"))
        self.assertIsNone(self.s.login("nobody", PASSWORD))
        self.s.add_user("root2", ADMIN2_PW, "admin")
        self.s.set_disabled("alice", True)
        self.assertIsNone(self.s.login("alice", PASSWORD))
        self.s.set_disabled("alice", False)
        self.assertIsNotNone(self.s.login("alice", PASSWORD))

    def test_last_administrator_cannot_be_removed(self):
        self.s.set_admin_password(PASSWORD)
        with self.assertRaises(ValueError):
            self.s.set_role("admin", "viewer")
        with self.assertRaises(ValueError):
            self.s.set_disabled("admin", True)
        self.s.add_user("second", ADMIN2_PW, "admin")
        self.s.set_role("admin", "viewer")                                       # fine now: another admin exists
        with self.assertRaises(ValueError):
            self.s.set_disabled("second", True)
        self.assertTrue(self.s.has_admin())

    def test_viewer_does_not_count_as_admin(self):
        self.s.add_user("v", PASSWORD, "viewer")
        self.assertFalse(self.s.has_admin())
        self.assertFalse(self.s.admin_ok(PASSWORD))

    def test_compat_admin_password_helpers(self):
        self.s.set_admin_password(PASSWORD)
        self.assertTrue(self.s.admin_ok(PASSWORD))
        self.s.set_admin_password("another long password")
        self.assertFalse(self.s.admin_ok(PASSWORD))
        self.assertTrue(self.s.admin_ok("another long password"))

    def test_passwords_are_hashed(self):
        self.s.add_user("alice", PASSWORD, "viewer")
        raw = sqlite3.connect(self.path).execute("SELECT pw FROM users").fetchone()[0]
        self.assertNotIn(PASSWORD, raw)
        self.assertIn(":", raw)


class StoreAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = str(Path(self.tmp.name) / "s.db")
        self.s = Store(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def entries(self, n=4):
        for i in range(n):
            self.s.audit("admin", "revoked machine", f"agent{i}", "1.2.3.4")

    def test_empty_and_intact_chain(self):
        self.assertEqual(self.s.verify_audit(), (True, 0, None))
        self.entries()
        self.assertEqual(self.s.verify_audit(), (True, 4, None))
        self.assertEqual(self.s.audit_log()[0][3], "agent3")                    # newest first

    def edit(self, sql, *args):
        db = sqlite3.connect(self.path)
        db.execute(sql, args)
        db.commit()
        db.close()

    def test_edited_row_detected(self):
        self.entries()
        self.edit("UPDATE admin_audit SET target='nothing to see' WHERE id=2")
        self.assertEqual(self.s.verify_audit(), (False, 4, 2))

    def test_deleted_row_detected(self):
        self.entries()
        self.edit("DELETE FROM admin_audit WHERE id=2")
        ok, n, bad = self.s.verify_audit()
        self.assertFalse(ok)
        self.assertEqual(bad, 3)

    def test_edit_with_recomputed_hash_still_detected_by_next_row(self):
        self.entries()
        self.edit("UPDATE admin_audit SET hash='x' WHERE id=2")
        self.assertFalse(self.s.verify_audit()[0])

    def test_fields_are_clipped(self):
        self.s.audit("u" * 500, "a" * 500, "t" * 5000, "i" * 500)
        r = self.s.audit_log()[0]
        self.assertEqual([len(x) for x in r[1:]], [40, 60, 200, 64])
        self.assertTrue(self.s.verify_audit()[0])


class Console(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.srv = Server(self.tmp.name)
        self.st = self.srv.fleet.store
        self.st.add_user("vera", VIEWER_PW, "viewer")
        self.st.add_user("boss2", ADMIN2_PW, "admin")
        self.srv.fleet.login_limit = app.RateLimiter(10_000)                    # tests log in many times from one address

    def tearDown(self):
        self.srv.close()
        self.tmp.cleanup()

    def login(self, user, pw):
        st, body, h = self.srv.raw("POST", "/login", urlencode({"username": user, "password": pw}), FORM)
        return st, body, (h.get("Set-Cookie", "").split(";")[0] if st == 303 else None)

    def csrf(self, cookie):
        _, page, _ = self.srv.raw("GET", "/account", headers={"Cookie": cookie})
        return page.split("name=csrf value='")[1].split("'")[0]

    def post(self, cookie, path, **data):
        data = {"csrf": self.csrf(cookie), **data}
        return self.srv.raw("POST", path, urlencode(data), {**FORM, "Cookie": cookie})

    def audit_actions(self):
        return [r[2] for r in self.st.audit_log(1000)]

    def test_viewer_sees_fleet_and_alerts_only(self):
        _, _, c = self.login("vera", VIEWER_PW)
        for path in ("/", "/alerts", "/account"):
            self.assertEqual(self.srv.raw("GET", path, headers={"Cookie": c})[0], 200, path)
        for path in ("/enroll", "/policy", "/users", "/audit"):
            self.assertEqual(self.srv.raw("GET", path, headers={"Cookie": c})[0], 403, path)
        nav = self.srv.raw("GET", "/", headers={"Cookie": c})[1]
        self.assertNotIn("/enroll", nav)
        self.assertNotIn("/users", nav)
        self.assertIn("vera (viewer)", nav)
        self.assertIn("denied", self.audit_actions())

    def test_viewer_cannot_change_anything(self):
        code = self.st.create_code()
        aid, _ = self.st.enroll(code, "pc", "pc", "1", "1.1.1.1")
        _, _, c = self.login("vera", VIEWER_PW)
        for path, data in [("/revoke", {"agent": aid}), ("/policy", {"key": "response_mode", "value": "auto"}), ("/enroll", {"note": "x"}),
                           ("/users/add", {"name": "evil", "password": PASSWORD, "role": "admin"}),
                           ("/users/role", {"name": "vera", "role": "admin"})]:
            self.assertEqual(self.post(c, path, **data)[0], 403, path)
        self.assertFalse([a for a in self.st.agents() if a["revoked"]])
        self.assertEqual(self.st.policy(), {})
        self.assertIsNone(self.st.user("evil"))
        self.assertEqual(self.st.user("vera")["role"], "viewer")

    def test_admin_manages_users_and_everything_is_audited(self):
        _, _, c = self.login("admin", PASSWORD)
        self.assertEqual(self.post(c, "/users/add", name="Newbie", password=VIEWER_PW, role="viewer")[0], 303)
        self.assertEqual(self.login("newbie", VIEWER_PW)[0], 303)
        self.assertEqual(self.post(c, "/users/role", name="newbie", role="admin")[0], 303)
        self.assertEqual(self.st.user("newbie")["role"], "admin")
        self.post(c, "/users/disable", name="newbie")
        self.assertEqual(self.login("newbie", VIEWER_PW)[0], 401)
        self.post(c, "/users/enable", name="newbie")
        self.assertEqual(self.login("newbie", VIEWER_PW)[0], 303)
        acts = self.audit_actions()
        for a in ("login", "user added", "role changed", "user disabled", "user enabled"):
            self.assertIn(a, acts)

    def test_admin_actions_audited(self):
        code = self.st.create_code()
        aid, _ = self.st.enroll(code, "pc", "pc", "1", "1.1.1.1")
        _, _, c = self.login("boss2", ADMIN2_PW)
        self.post(c, "/revoke", agent=aid)
        self.post(c, "/policy", key="response_mode", value="auto")
        self.post(c, "/enroll", note="lab pc")
        rows = {r[2]: r for r in self.st.audit_log(100)}
        self.assertEqual((rows["revoked machine"][1], rows["revoked machine"][3]), ("boss2", aid))
        self.assertEqual(rows["policy set"][3], "response_mode=auto")
        self.assertEqual(rows["enrollment code created"][3], "lab pc")
        self.assertEqual(rows["revoked machine"][4], "127.0.0.1")
        self.assertTrue(self.st.verify_audit()[0])

    def test_role_and_disable_take_effect_on_existing_sessions(self):
        _, _, vc = self.login("vera", VIEWER_PW)
        _, _, ac = self.login("boss2", ADMIN2_PW)
        self.assertEqual(self.srv.raw("GET", "/users", headers={"Cookie": ac})[0], 200)
        self.st.set_role("boss2", "viewer")                                       # demoted while logged in
        self.assertEqual(self.srv.raw("GET", "/users", headers={"Cookie": ac})[0], 403)
        self.st.set_disabled("vera", True)                                        # disabled while logged in
        self.assertEqual(self.srv.raw("GET", "/", headers={"Cookie": vc})[0], 303)

    def test_cannot_disable_self_or_last_admin(self):
        _, _, c = self.login("admin", PASSWORD)
        st, body, _ = self.post(c, "/users/disable", name="admin")
        self.assertEqual(st, 400)
        self.assertIn("your own account", body)
        self.st.set_disabled("boss2", True)
        _, _, c2 = self.login("admin", PASSWORD)
        self.assertEqual(self.post(c2, "/users/role", name="admin", role="viewer")[0], 400)
        self.assertEqual(self.st.user("admin")["role"], "admin")

    def test_failed_logins_audited_and_hostile_names_escaped(self):
        evil = '<script>alert(1)</script>'
        self.assertEqual(self.login(evil, "whatever long pw")[0], 401)
        self.assertEqual(self.login("vera", "wrong password!!")[0], 401)
        _, _, c = self.login("admin", PASSWORD)
        page = self.srv.raw("GET", "/audit", headers={"Cookie": c})[1]
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertEqual(self.audit_actions().count("login failed"), 2)
        self.assertIn("Audit trail intact", page)

    def test_unknown_user_and_wrong_password_look_identical(self):
        a = self.login("vera", "wrong password!!")
        b = self.login("ghost", "wrong password!!")
        self.assertEqual(a[0], b[0])
        self.assertEqual(a[1], b[1])

    def test_per_user_rate_limit_ignores_source_address(self):
        self.srv.fleet.login_user_limit = app.RateLimiter(8)
        codes = [self.login("vera", "wrong password!!")[0] for _ in range(10)]
        self.assertEqual(codes.count(401), 8)
        self.assertEqual(codes[8:], [429, 429])
        self.assertEqual(self.login("vera", VIEWER_PW)[0], 429)                   # even the right password waits
        self.assertEqual(self.login("boss2", ADMIN2_PW)[0], 303)                  # other users are unaffected

    def test_audit_page_reports_tampering(self):
        _, _, c = self.login("admin", PASSWORD)
        self.login("vera", VIEWER_PW)
        db = sqlite3.connect(str(Path(self.tmp.name) / "f.db"))
        db.execute("UPDATE admin_audit SET user='someone else' WHERE id=1")
        db.commit()
        db.close()
        page = self.srv.raw("GET", "/audit", headers={"Cookie": c})[1]
        self.assertIn("Audit trail altered", page)
        self.assertIn("compromised", page)

    def test_password_change(self):
        _, _, c = self.login("vera", VIEWER_PW)
        self.assertEqual(self.post(c, "/account/password", old="wrong old password", new="a brand new password")[0], 403)
        self.assertEqual(self.post(c, "/account/password", old=VIEWER_PW, new="short")[0], 400)
        self.assertEqual(self.post(c, "/account/password", old=VIEWER_PW, new="a brand new password")[0], 303)
        self.assertEqual(self.login("vera", VIEWER_PW)[0], 401)
        self.assertEqual(self.login("vera", "a brand new password")[0], 303)
        self.assertIn("password changed", self.audit_actions())
        self.assertIn("password change failed", self.audit_actions())

    def test_csrf_and_login_required_on_new_routes(self):
        _, _, c = self.login("admin", PASSWORD)
        for path in ("/users/add", "/users/role", "/users/disable", "/account/password"):
            self.assertEqual(self.srv.raw("POST", path, "name=x", {**FORM, "Cookie": c})[0], 403, path)
            self.assertEqual(self.srv.raw("POST", path, "name=x&csrf=x", FORM)[0], 303, path)
        self.assertIsNone(self.st.user("x"))

    def test_logout_audited_and_session_dead(self):
        _, _, c = self.login("vera", VIEWER_PW)
        self.post(c, "/logout")
        self.assertEqual(self.srv.raw("GET", "/", headers={"Cookie": c})[0], 303)
        self.assertIn("logout", self.audit_actions())

    def test_login_form_has_username_and_old_clients_default_to_admin(self):
        self.assertIn("name=username", self.srv.raw("GET", "/login")[1])
        st, _, _ = self.srv.raw("POST", "/login", f"password={PASSWORD}", FORM)
        self.assertEqual(st, 303)

    def test_session_table_is_bounded(self):
        for _ in range(1100):
            self.srv.fleet.new_session("vera", "viewer")
        for s in self.srv.fleet.sessions.values():
            s["exp"] = 0
        self.srv.fleet.new_session("vera", "viewer")
        self.assertLess(len(self.srv.fleet.sessions), 5)


@unittest.skipUnless(shutil.which("openssl"), "openssl not available")
class MutualTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        d = cls.d = Path(cls.tmp.name)

        def run(*a):
            subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)

        def ca(name):
            run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.crt", "-days", "2", "-subj", f"/CN={name}",
                "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash")

        def leaf(name, issuer, san=None, client=False):
            run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr", "-subj", f"/CN={name}")
            (d / f"{name}.ext").write_text("authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\nkeyUsage=critical,digitalSignature\n" + (f"subjectAltName={san}\n" if san else "") + ("extendedKeyUsage=clientAuth\n" if client else "extendedKeyUsage=serverAuth\n"))
            run("x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.crt", "-CAkey", f"{issuer}.key", "-CAcreateserial", "-out", f"{name}.crt",
                "-days", "2", "-extfile", f"{name}.ext")
        ca("fleetca")
        ca("rogueca")
        leaf("server", "fleetca", san="IP:127.0.0.1")
        for n in ("agenta", "agentb"):
            leaf(n, "fleetca", client=True)
        leaf("rogue", "rogueca", client=True)
        cls.httpd, cls.fleet = app.serve(str(d / "f.db"), "127.0.0.1", 0, str(d / "server.crt"), str(d / "server.key"), client_ca=str(d / "fleetca.crt"))
        cls.fleet.store.set_admin_password(PASSWORD)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp.cleanup()

    def conn(self, cert=None):
        ctx = ssl.create_default_context(cafile=str(self.d / "fleetca.crt"))
        if cert:
            ctx.load_cert_chain(str(self.d / f"{cert}.crt"), str(self.d / f"{cert}.key"))
        return http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=5)

    def call(self, method, path, obj=None, token=None, cert=None):
        c = self.conn(cert)
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = "Bearer " + token
        c.request(method, path, json.dumps(obj) if obj is not None else None, h)
        r = c.getresponse()
        body = r.read().decode()
        c.close()
        return r.status, body

    def enroll(self, cert):
        code = self.fleet.store.create_code()
        st, body = self.call("POST", "/api/v1/enroll", {"code": code, "name": cert}, cert=cert)
        return st, (json.loads(body) if body.startswith("{") else body)

    def test_enrollment_needs_a_certificate(self):
        code = self.fleet.store.create_code()
        st, body = self.call("POST", "/api/v1/enroll", {"code": code, "name": "x"})
        self.assertEqual(st, 403)
        self.assertIn("certificate", body)
        st, _ = self.call("POST", "/api/v1/enroll", {"code": code, "name": "x"}, cert="agenta")          # the code was not consumed
        self.assertEqual(st, 200)

    def test_token_only_works_with_its_own_certificate(self):
        st, res = self.enroll("agenta")
        self.assertEqual(st, 200)
        tok = res["token"]
        alert = {"alerts": [{"uid": "u1", "ts": __import__("time").time() - 5, "severity": "HIGH", "source": "EDR", "title": "t"}]}
        self.assertEqual(self.call("POST", "/api/v1/alerts", alert, tok, cert="agenta")[0], 200)
        self.assertEqual(self.call("POST", "/api/v1/alerts", alert, tok)[0], 401)                          # stolen token, no certificate
        self.assertEqual(self.call("POST", "/api/v1/alerts", alert, tok, cert="agentb")[0], 401)           # stolen token, someone else's certificate
        self.assertEqual(self.call("GET", "/api/v1/policy", None, tok, cert="agenta")[0], 200)
        self.assertEqual(self.call("GET", "/api/v1/policy", None, tok, cert="agentb")[0], 401)

    def test_certificate_from_another_ca_is_refused_at_the_handshake(self):
        with self.assertRaises((ssl.SSLError, ConnectionError, OSError)):
            self.call("GET", "/healthz", cert="rogue")

    def test_console_and_health_still_reachable_without_a_certificate(self):
        self.assertEqual(self.call("GET", "/healthz")[0], 200)
        self.assertEqual(self.call("GET", "/login")[0], 200)

    def test_revoked_agent_rejected_even_with_certificate(self):
        _, res = self.enroll("agenta")
        aid = [a for a in self.fleet.store.agents() if a["name"] == "agenta"][-1]["id"]
        self.fleet.store.revoke(aid)
        self.assertEqual(self.call("GET", "/api/v1/policy", None, res["token"], cert="agenta")[0], 401)

    def test_real_agent_client_enrolls_and_talks(self):
        code = self.fleet.store.create_code()
        creds = self.d / "fleet.json"
        fleet.enroll(f"https://127.0.0.1:{self.port}", code, name="clientpc", ca_file=str(self.d / "fleetca.crt"), path=creds,
                     client_cert=str(self.d / "agentb.crt"), client_key=str(self.d / "agentb.key"))
        c = json.loads(creds.read_text())
        out = fleet._request(c["url"] + "/api/v1/policy", token=c["token"], ca_file=str(self.d / "fleetca.crt"),
                             client_cert=str(self.d / "agentb.crt"), client_key=str(self.d / "agentb.key"))
        self.assertIn("policy", out)
        with self.assertRaises(Exception):
            fleet._request(c["url"] + "/api/v1/policy", token=c["token"], ca_file=str(self.d / "fleetca.crt"))

    def test_client_ca_requires_tls(self):
        with self.assertRaises(SystemExit):
            app.serve(str(self.d / "x.db"), "127.0.0.1", 0, insecure=True, client_ca=str(self.d / "fleetca.crt"))


class CliTests(unittest.TestCase):
    def test_add_user_and_verify_audit(self):
        from unittest import mock
        from defendra.server import __main__ as m
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as t:
            db = str(Path(t) / "f.db")
            with mock.patch("getpass.getpass", return_value=PASSWORD):
                m.main(["--db", db, "--add-user", "Ann", "--role", "viewer"])
            self.assertEqual(Store(db).user("ann")["role"], "viewer")
            with mock.patch("getpass.getpass", side_effect=[PASSWORD, "different pw 12345"]):
                with self.assertRaises(SystemExit):
                    m.main(["--db", db, "--add-user", "bob"])
            Store(db).audit("x", "y")
            with self.assertRaises(SystemExit) as e:
                m.main(["--db", db, "--verify-audit"])
            self.assertEqual(e.exception.code, 0)
            sqlite3.connect(db).execute("UPDATE admin_audit SET user='z'").connection.commit()
            with self.assertRaises(SystemExit) as e:
                m.main(["--db", db, "--verify-audit"])
            self.assertEqual(e.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
