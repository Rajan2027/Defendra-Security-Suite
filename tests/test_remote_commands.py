"""Remote response: the guarded command runner (real processes and files), the server queue, and a full client-to-server round trip."""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import fleet, remote_commands as RC
from defendra.response import ResponseEngine
from defendra.server import app
from defendra.server.store import Store
from tests.test_fleet import PASSWORD, Server
from tests.test_fleet_hardening import FORM, VIEWER_PW

# A harmless long-running child that exists on every OS: the running Python interpreter.
SLEEP = os.path.realpath(sys.executable)
SLEEP_CMD = [sys.executable, "-c", "import time; time.sleep(120)"]
IS_WIN = os.name == "nt"
# A real system file that must never be quarantined, whatever the OS.
SYSTEM_FILE = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts") if IS_WIN else "/etc/passwd"


def sandbox_move(root):
    """A shutil.move that refuses anything outside `root`: even with a broken guard, a test must never move a real system file."""
    real_move = shutil.move
    base = os.path.realpath(str(root)) + os.sep

    def safe_move(src, dst, *a, **k):
        if not os.path.realpath(str(src)).startswith(base):
            raise AssertionError(f"test tried to move a file outside its sandbox: {src}")
        return real_move(src, dst, *a, **k)
    return safe_move


class FakeAlerts:
    def __init__(self):
        self.emitted = []

    def emit(self, a):
        self.emitted.append(a)

    def titles(self):
        return [a.title for a in self.emitted]


def cmd(kind, args, cid=None, remaining=600, by="boss"):
    return {"id": cid or os.urandom(6).hex(), "type": kind, "args": args, "issued_by": by, "remaining": remaining}


class Validation(unittest.TestCase):
    def test_kill_arguments(self):
        self.assertEqual(RC.validate_args("kill_process", {"pid": 4242, "exe": " /usr/bin/x "}), {"pid": 4242, "exe": "/usr/bin/x"})
        for bad in ({}, {"pid": 4242}, {"exe": "/x"}, {"pid": True, "exe": "/x"}, {"pid": 1, "exe": "/x"}, {"pid": 0, "exe": "/x"},
                    {"pid": -5, "exe": "/x"}, {"pid": 99999999, "exe": "/x"}, {"pid": "12", "exe": "/x"}, {"pid": 5, "exe": ""},
                    {"pid": 5, "exe": "a\x00b"}, {"pid": 5, "exe": "x" * 600}):
            with self.assertRaises(ValueError, msg=bad):
                RC.validate_args("kill_process", bad)

    def test_quarantine_and_block_arguments(self):
        self.assertEqual(RC.validate_args("quarantine_file", {"path": "/tmp/a"}), {"path": "/tmp/a"})
        for bad in ({}, {"path": "relative/x"}, {"path": ""}, {"path": "/a\x00b"}, {"path": 5}):
            with self.assertRaises(ValueError):
                RC.validate_args("quarantine_file", bad)
        self.assertEqual(RC.validate_args("block_ip", {"ip": "8.8.4.4"}), {"ip": "8.8.4.4"})
        self.assertEqual(RC.validate_args("block_ip", {"ip": "2001:4860:4860:0:0:0:0:8844"}), {"ip": "2001:4860:4860::8844"})
        for bad in ({}, {"ip": "nope"}, {"ip": "8.8.4.4; rm -rf /"}, {"ip": None}, {"ip": "1.2.3"}):
            with self.assertRaises(ValueError):
                RC.validate_args("block_ip", bad)

    def test_unknown_and_dangerous_types_refused(self):
        for kind in ("isolate_network", "run", "shell", "restore_file", "", None, 5):
            with self.assertRaises(ValueError):
                RC.validate_args(kind, {})
        self.assertNotIn("isolate_network", RC.ALLOWED)
        with self.assertRaises(ValueError):
            RC.validate_args("block_ip", "8.8.4.4")


class RunnerBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.d = Path(self.tmp.name)
        (self.d / "data").mkdir()
        (self.d / "q").mkdir()
        self.work = self.d / "work"
        self.work.mkdir()
        self.patches = [mock.patch("defendra.config.DATA_DIR", self.d / "data"), mock.patch("defendra.config.QUARANTINE_DIR", self.d / "q"),
                        mock.patch("defendra.response.shutil.move", sandbox_move(self.tmp.name))]
        for p in self.patches:
            p.start()
        self.alerts = FakeAlerts()
        self.resp = ResponseEngine({"response_mode": "alert_only", "never_block_ips": ["9.9.9.9"], "protected_process_names": ["systemd", "init", "sshd"]}, self.alerts)
        self.clock = [1_000_000.0]
        self.runner = RC.CommandRunner({}, self.resp, self.alerts, state_path=self.d / "data" / "cmds.json", now=lambda: self.clock[0])
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            p.kill()
            p.wait()
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def make_symlink(self, link, target):
        try:
            link.symlink_to(target)
        except OSError:                                              # Windows needs a special privilege to create symlinks
            self.skipTest("this account cannot create symbolic links")

    def spawn(self):
        p = subprocess.Popen(SLEEP_CMD)
        self.procs.append(p)
        time.sleep(0.2)
        return p

    def alive(self, p):
        return p.poll() is None


class KillTests(RunnerBase):
    def test_kills_the_named_process(self):
        p = self.spawn()
        st, _ = self.runner.execute(cmd("kill_process", {"pid": p.pid, "exe": SLEEP}))
        self.assertEqual(st, "ok")
        p.wait(5)
        self.assertFalse(self.alive(p))
        self.assertIn("Remote command executed: kill_process", self.alerts.titles())

    def test_refuses_when_the_process_is_not_the_one_named(self):
        p = self.spawn()
        st, detail = self.runner.execute(cmd("kill_process", {"pid": p.pid, "exe": "/usr/bin/somethingelse"}))
        self.assertEqual(st, "refused")
        self.assertIn("no longer the one", detail)
        self.assertTrue(self.alive(p))

    def test_refuses_missing_process(self):
        p = self.spawn()
        p.kill()
        p.wait()
        st, _ = self.runner.execute(cmd("kill_process", {"pid": p.pid, "exe": SLEEP}))
        self.assertEqual(st, "refused")

    def test_never_kills_itself(self):
        st, detail = self.runner.execute(cmd("kill_process", {"pid": os.getpid(), "exe": os.path.realpath(sys.executable)}))
        self.assertEqual(st, "refused")
        self.assertTrue(any("protected" in a.title.lower() for a in self.alerts.emitted))

    def test_symlinked_exe_path_matches_real_binary(self):
        link = self.work / "mysleep"
        self.make_symlink(link, SLEEP)
        p = self.spawn()
        st, _ = self.runner.execute(cmd("kill_process", {"pid": p.pid, "exe": str(link)}))
        self.assertEqual(st, "ok")


class QuarantineTests(RunnerBase):
    def test_moves_an_ordinary_file(self):
        f = self.work / "dropper.bin"
        f.write_bytes(b"x")
        st, _ = self.runner.execute(cmd("quarantine_file", {"path": str(f)}))
        self.assertEqual(st, "ok")
        self.assertFalse(f.exists())
        self.assertEqual(len(list((self.d / "q").iterdir())), 1)

    def test_never_moves_system_or_defendra_files(self):
        victim = SYSTEM_FILE if IS_WIN or not os.path.exists("/etc/hostname") else "/etc/hostname"
        extra = [] if IS_WIN else ["/usr/bin/env"]
        for path in (victim, str(self.d / "data" / "config.json"), os.path.realpath(sys.executable), *extra):
            if path == str(self.d / "data" / "config.json"):
                Path(path).write_text("{}")
            st, detail = self.runner.execute(cmd("quarantine_file", {"path": path}))
            self.assertEqual(st, "refused", path)
            self.assertTrue(os.path.exists(path), path)

    def test_symlink_cannot_smuggle_a_protected_target(self):
        link = self.work / "innocent.txt"
        self.make_symlink(link, SYSTEM_FILE)
        st, _ = self.runner.execute(cmd("quarantine_file", {"path": str(link)}))
        self.assertEqual(st, "refused")
        self.assertTrue(os.path.exists(SYSTEM_FILE))

    def test_relative_and_missing_paths_refused(self):
        self.assertEqual(self.runner.execute(cmd("quarantine_file", {"path": "dropper.bin"}))[0], "refused")
        self.assertEqual(self.runner.execute(cmd("quarantine_file", {"path": str(self.work / "gone")}))[0], "refused")


class BlockTests(RunnerBase):
    def test_blocks_a_public_address(self):
        with mock.patch.object(self.resp, "_run_all", return_value=True) as run:
            st, _ = self.runner.execute(cmd("block_ip", {"ip": "8.8.4.4"}))
        self.assertEqual(st, "ok")
        self.assertTrue(run.called)

    def test_refuses_private_loopback_and_protected_addresses(self):
        for ip in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "100.64.0.1", "169.254.1.1", "224.0.0.1", "9.9.9.9"):
            with mock.patch.object(self.resp, "_run_all", return_value=True) as run:
                st, _ = self.runner.execute(cmd("block_ip", {"ip": ip}))
            self.assertEqual(st, "refused", ip)
            self.assertFalse(run.called, ip)


class ProtocolTests(RunnerBase):
    def test_expired_or_odd_lifetimes_do_not_run(self):
        for rem in (0, -1, None, "600", True, float("nan")):
            with mock.patch.object(self.resp, "_run_all", return_value=True) as run:
                st, _ = self.runner.execute(cmd("block_ip", {"ip": "8.8.4.4"}, remaining=rem))
            self.assertEqual(st, "refused", rem)
            self.assertFalse(run.called, rem)
        st, detail = self.runner.execute(cmd("block_ip", {"ip": "8.8.4.4"}, remaining=RC.MAX_TTL + 1))
        self.assertEqual((st, detail), ("refused", "command lifetime too long"))

    def test_a_command_runs_once_even_across_restarts(self):
        c = cmd("block_ip", {"ip": "8.8.4.4"}, cid="abc123")
        with mock.patch.object(self.resp, "_run_all", return_value=True) as run:
            self.assertEqual(self.runner.execute(c)[0], "ok")
            self.assertEqual(self.runner.execute(c), ("refused", "command already handled"))
            again = RC.CommandRunner({}, self.resp, self.alerts, state_path=self.d / "data" / "cmds.json", now=lambda: self.clock[0])
            self.assertEqual(again.execute(c), ("refused", "command already handled"))
        self.assertEqual(run.call_count, 1)

    def test_a_crash_while_running_still_counts_as_handled(self):
        c = cmd("block_ip", {"ip": "8.8.4.4"}, cid="crash1")
        with mock.patch.object(RC.CommandRunner, "_block_ip", side_effect=RuntimeError("boom")):
            self.assertEqual(self.runner.execute(c)[0], "error")
        self.assertEqual(self.runner.execute(c), ("refused", "command already handled"))

    def test_rate_limit_per_hour(self):
        with mock.patch.object(self.resp, "_run_all", return_value=True):
            results = [self.runner.execute(cmd("block_ip", {"ip": f"8.8.4.{i + 10}"}))[0] for i in range(12)]
            self.assertEqual(results, ["ok"] * 10 + ["refused"] * 2)
            self.clock[0] += 3601
            self.assertEqual(self.runner.execute(cmd("block_ip", {"ip": "8.8.4.99"}))[0], "ok")

    def test_malformed_commands_are_refused_without_crashing(self):
        for bad in (None, "x", 5, [], {}, {"id": "ok1", "type": "block_ip"}, {"id": "ok2", "type": "kill_process", "remaining": 60, "args": "x"},
                    {"id": "../../x", "type": "block_ip", "remaining": 60, "args": {"ip": "8.8.4.4"}},
                    {"id": "a" * 100, "type": "block_ip", "remaining": 60, "args": {"ip": "8.8.4.4"}},
                    {"id": "ok3", "type": "isolate_network", "remaining": 60, "args": {}}, {"id": "ok4", "type": "rm", "remaining": 60, "args": {}}):
            st, _ = self.runner.execute(bad)
            self.assertIn(st, ("refused", "error"), bad)

    def test_every_command_becomes_an_alert_naming_the_requester(self):
        with mock.patch.object(self.resp, "_run_all", return_value=True):
            self.runner.execute(cmd("block_ip", {"ip": "8.8.4.4"}, by="alice"))
        self.runner.execute(cmd("block_ip", {"ip": "10.0.0.1"}, by="mallory"))
        self.runner.execute(cmd("kill_process", {"pid": 5, "exe": ""}, by="eve"))
        details = " ".join(a.detail for a in self.alerts.emitted if a.source == "RESPONSE")
        for who in ("alice", "mallory", "eve"):
            self.assertIn(who, details)
        self.assertIn("Remote command executed: block_ip", self.alerts.titles())
        self.assertIn("Remote command refused: invalid", self.alerts.titles())


class StoreQueue(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.s = Store(str(Path(self.tmp.name) / "s.db"))
        code = self.s.create_code()
        self.aid, self.tok = self.s.enroll(code, "pc1", "pc1", "1", "1.1.1.1")
        self.s.touch(self.aid, "1.1.1.1", accept_commands=True)

    def tearDown(self):
        self.tmp.cleanup()

    def q(self, **kw):
        return self.s.queue_command(self.aid, kw.get("kind", "block_ip"), kw.get("args", {"ip": "8.8.4.4"}), "boss", **({"ttl": kw["ttl"]} if "ttl" in kw else {}))

    def test_rules_for_queueing(self):
        for kind, args in (("isolate_network", {}), ("block_ip", {"ip": "x"}), ("kill_process", {"pid": 3})):
            with self.assertRaises(ValueError):
                self.s.queue_command(self.aid, kind, args, "boss")
        with self.assertRaises(ValueError):
            self.s.queue_command("nope", "block_ip", {"ip": "8.8.4.4"}, "boss")
        self.s.touch(self.aid, "1.1.1.1", accept_commands=False)
        with self.assertRaises(ValueError) as e:
            self.q()
        self.assertIn("accept_commands", str(e.exception))
        self.s.touch(self.aid, "1.1.1.1", accept_commands=True)
        self.q()
        self.s.revoke(self.aid)
        with self.assertRaises(ValueError):
            self.q()

    def test_pending_cap_and_delivery_with_remaining_seconds(self):
        ids = [self.q() for _ in range(5)]
        with self.assertRaises(ValueError):
            self.q()
        got = self.s.pending_for(self.aid)
        self.assertEqual([c["id"] for c in got], ids)
        self.assertTrue(all(0 < c["remaining"] <= RC.DEFAULT_TTL for c in got))
        self.assertEqual(got[0]["issued_by"], "boss")

    def test_lifetime_is_clamped(self):
        self.q(ttl=10 ** 9)
        self.q(ttl=1)
        rem = sorted(c["remaining"] for c in self.s.pending_for(self.aid))
        self.assertLessEqual(rem[1], RC.MAX_TTL)
        self.assertGreaterEqual(rem[0], 55)

    def test_expired_commands_are_never_delivered(self):
        cid = self.q()
        db = self.s.db
        db.execute("UPDATE commands SET expires=? WHERE id=?", (time.time() - 5, cid))
        db.commit()
        self.assertEqual(self.s.pending_for(self.aid), [])
        self.assertEqual(self.s.commands_for(self.aid)[0]["status"], "expired")

    def test_results_only_by_the_owner_and_only_once(self):
        cid = self.q()
        other, _ = self.s.enroll(self.s.create_code(), "pc2", "pc2", "1", "2.2.2.2")
        self.assertFalse(self.s.finish_command(other, cid, "ok", "x"))
        self.assertFalse(self.s.finish_command(self.aid, cid, "weird", "x"))
        self.assertTrue(self.s.finish_command(self.aid, cid, "ok", "done" * 200))
        self.assertFalse(self.s.finish_command(self.aid, cid, "refused", "again"))
        c = self.s.commands_for(self.aid)[0]
        self.assertEqual((c["status"], len(c["result"])), ("ok", 300))
        self.assertEqual(self.s.pending_for(self.aid), [])

    def test_cancel(self):
        cid = self.q()
        self.assertTrue(self.s.cancel_command(cid))
        self.assertFalse(self.s.cancel_command(cid))
        self.assertEqual(self.s.pending_for(self.aid), [])


class ConsoleAndRoundTrip(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        d = Path(self.tmp.name)
        (d / "data").mkdir()
        self.patches = [mock.patch("defendra.config.DATA_DIR", d / "data"), mock.patch("defendra.config.QUARANTINE_DIR", d / "q"),
                        mock.patch("defendra.response.shutil.move", sandbox_move(d))]
        for p in self.patches:
            p.start()
        self.srv = Server(self.tmp.name)
        self.srv.fleet.login_limit = app.RateLimiter(10_000)
        self.st = self.srv.fleet.store
        self.st.add_user("vera", VIEWER_PW, "viewer")
        code = self.st.create_code()
        self.aid, self.token = self.st.enroll(code, "pc1", "pc1", "1", "1.1.1.1")
        self.alerts = FakeAlerts()
        self.resp = ResponseEngine({"response_mode": "alert_only", "protected_process_names": ["systemd", "init", "sshd"]}, self.alerts)
        cfg = {"fleet": {"enabled": True, "accept_commands": True, "allow_insecure_http": True}, "response_mode": "alert_only"}
        self.client = fleet.FleetClient(cfg, self.alerts, creds={"url": self.srv.url, "agent_id": self.aid, "token": self.token},
                                        responder=self.resp, command_state=d / "data" / "cmds.json")
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            p.kill()
            p.wait()
        self.srv.close()
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def login(self, user="admin", pw=PASSWORD):
        st, _, h = self.srv.raw("POST", "/login", urlencode({"username": user, "password": pw}), FORM)
        self.assertEqual(st, 303)
        return h["Set-Cookie"].split(";")[0]

    def csrf(self, c):
        return self.srv.raw("GET", "/account", headers={"Cookie": c})[1].split("name=csrf value='")[1].split("'")[0]

    def post(self, c, url, **data):
        return self.srv.raw("POST", url, urlencode({"csrf": self.csrf(c), **data}), {**FORM, "Cookie": c})

    def enable(self):
        self.assertTrue(self.client.heartbeat())

    def test_heartbeat_reports_whether_commands_are_accepted(self):
        self.assertFalse(self.st.agent_info(self.aid)["accept_commands"])
        self.enable()
        self.assertTrue(self.st.agent_info(self.aid)["accept_commands"])
        off = fleet.FleetClient({"fleet": {"enabled": True, "allow_insecure_http": True}}, self.alerts,
                                creds={"url": self.srv.url, "agent_id": self.aid, "token": self.token}, responder=self.resp)
        self.assertIsNone(off.runner)
        off.heartbeat()
        self.assertFalse(self.st.agent_info(self.aid)["accept_commands"])
        self.assertEqual(off.poll_commands(), 0)

    def test_full_round_trip_kill_and_refusal(self):
        self.enable()
        p = subprocess.Popen(SLEEP_CMD)
        self.procs.append(p)
        time.sleep(0.2)
        c = self.login()
        self.assertEqual(self.post(c, "/commands/new", agent=self.aid, type="kill_process", pid=p.pid, exe=SLEEP, confirm="yes")[0], 303)
        self.assertEqual(self.post(c, "/commands/new", agent=self.aid, type="quarantine_file", path=SYSTEM_FILE, confirm="yes")[0], 303)
        self.assertEqual(self.client.poll_commands(), 2)
        p.wait(5)
        self.assertIsNotNone(p.poll())
        self.assertTrue(os.path.exists(SYSTEM_FILE))
        page = self.srv.raw("GET", f"/agent?id={self.aid}", headers={"Cookie": c})[1]
        self.assertIn("terminated", page)
        self.assertIn("system and program files are never quarantined remotely", page)
        res = {x["type"]: x["status"] for x in self.st.commands_for(self.aid)}
        self.assertEqual(res, {"kill_process": "ok", "quarantine_file": "refused"})
        self.assertEqual(self.client.poll_commands(), 0)                          # nothing is delivered twice
        acts = [r[2] for r in self.st.audit_log(100)]
        self.assertIn("command queued", acts)
        self.assertTrue(any(a.startswith("command result") for a in acts))
        self.assertIn("Remote command executed: kill_process", self.alerts.titles())

    def test_confirmation_step_queues_nothing(self):
        self.enable()
        c = self.login()
        st, body, _ = self.post(c, "/commands/new", agent=self.aid, type="block_ip", ip="8.8.4.4")
        self.assertEqual(st, 200)
        self.assertIn("You are about to send this to", body)
        self.assertIn("Block IP address 8.8.4.4", body)
        self.assertEqual(self.st.commands_for(self.aid), [])
        self.assertEqual(self.post(c, "/commands/new", agent=self.aid, type="block_ip", ip="8.8.4.4", confirm="yes")[0], 303)
        self.assertEqual(len(self.st.commands_for(self.aid)), 1)

    def test_cancel_prevents_delivery(self):
        self.enable()
        c = self.login()
        self.post(c, "/commands/new", agent=self.aid, type="block_ip", ip="8.8.4.4", confirm="yes")
        cid = self.st.commands_for(self.aid)[0]["id"]
        self.post(c, "/commands/cancel", cmd=cid, agent=self.aid)
        self.assertEqual(self.client.poll_commands(), 0)
        self.assertEqual(self.st.commands_for(self.aid)[0]["status"], "cancelled")
        self.assertIn("command cancelled", [r[2] for r in self.st.audit_log(100)])

    def test_viewers_cannot_see_or_send(self):
        self.enable()
        v = self.login("vera", VIEWER_PW)
        self.assertEqual(self.srv.raw("GET", f"/agent?id={self.aid}", headers={"Cookie": v})[0], 403)
        for path, data in (("/commands/new", {"agent": self.aid, "type": "block_ip", "ip": "8.8.4.4", "confirm": "yes"}),
                           ("/commands/cancel", {"cmd": "x", "agent": self.aid})):
            self.assertEqual(self.post(v, path, **data)[0], 403)
        self.assertEqual(self.st.commands_for(self.aid), [])
        self.assertNotIn("Respond", self.srv.raw("GET", "/", headers={"Cookie": v})[1])

    def test_unknown_or_dangerous_types_are_rejected_by_the_console(self):
        self.enable()
        c = self.login()
        for kind in ("isolate_network", "shell", ""):
            self.assertEqual(self.post(c, "/commands/new", agent=self.aid, type=kind, confirm="yes")[0], 400, kind)
        self.assertEqual(self.post(c, "/commands/new", agent=self.aid, type="kill_process", pid="12; id", exe="/x", confirm="yes")[0], 400)
        self.assertEqual(self.post(c, "/commands/new", agent="nope", type="block_ip", ip="8.8.4.4", confirm="yes")[0], 400)
        self.assertEqual(self.st.commands_for(self.aid), [])

    def test_machine_that_has_not_opted_in_cannot_be_sent_commands(self):
        c = self.login()
        st, body, _ = self.post(c, "/commands/new", agent=self.aid, type="block_ip", ip="8.8.4.4", confirm="yes")
        self.assertEqual(st, 400)
        self.assertIn("accept_commands", body)
        page = self.srv.raw("GET", f"/agent?id={self.aid}", headers={"Cookie": c})[1]
        self.assertIn("has not turned on remote commands", page)

    def test_respond_page_escapes_hostile_alert_text_and_offers_matching_buttons(self):
        self.enable()
        evil = "<script>alert(1)</script>'\""
        self.st.add_alerts(self.aid, [{"uid": "a1", "ts": time.time() - 5, "severity": "HIGH", "source": "EDR", "title": evil,
                                       "pid": 4321, "path": "/tmp/" + evil, "remote_ip": "8.8.4.4"},
                                      {"uid": "a2", "ts": time.time() - 6, "severity": "CRITICAL", "source": "AUTH", "title": "login", "remote_ip": "8.8.4.5"}])
        c = self.login()
        page = self.srv.raw("GET", f"/agent?id={self.aid}", headers={"Cookie": c})[1]
        self.assertNotIn("<script>alert", page)
        self.assertIn("Terminate process", page)
        self.assertIn("Quarantine file", page)
        self.assertEqual(page.count("Block address"), 2)
        self.assertEqual(page.count("Terminate process"), 1)                      # the alert with no program path gets no kill button

    def test_agent_api_requires_a_valid_token(self):
        for method, path in (("GET", "/api/v1/commands"), ("POST", "/api/v1/commands/abc/result")):
            st, _ = self.srv.api(path, {"status": "ok"} if method == "POST" else None, token="nope", method=method)
            self.assertEqual(st, 401)
        st, _ = self.srv.api("/api/v1/commands/unknown/result", {"status": "ok"}, token=self.token)
        self.assertEqual(st, 404)

    def test_revoked_machine_gets_nothing(self):
        self.enable()
        c = self.login()
        self.post(c, "/commands/new", agent=self.aid, type="block_ip", ip="8.8.4.4", confirm="yes")
        self.st.revoke(self.aid)
        self.assertEqual(self.client.poll_commands(), 0)
        self.assertEqual(self.srv.raw("GET", f"/agent?id={self.aid}", headers={"Cookie": c})[0], 404)

    def test_server_cannot_run_a_command_the_agent_refuses_to_trust(self):
        """A hostile server hand-crafts a command: the agent still applies its own rules."""
        self.enable()
        for kind, args in (("quarantine_file", {"path": SYSTEM_FILE}), ("block_ip", {"ip": "192.168.0.1"}), ("kill_process", {"pid": os.getpid(), "exe": sys.executable})):
            with mock.patch.object(fleet.FleetClient, "_call", side_effect=[{"commands": [cmd(kind, args)]}, {}]):
                self.assertEqual(self.client.poll_commands(), 1)
        self.assertTrue(os.path.exists(SYSTEM_FILE))


if __name__ == "__main__":
    unittest.main()
