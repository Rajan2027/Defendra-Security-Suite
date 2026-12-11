"""Behavioural tests for the response engine: what it will and, more importantly, will NOT do."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import psutil

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import config
from defendra.response import ResponseEngine


class FakeAlerts:
    def __init__(self):
        self.emitted = []

    def emit(self, a):
        self.emitted.append(a)


def engine(mode="auto", protected=()):
    fa = FakeAlerts()
    return ResponseEngine({"response_mode": mode, "protected_process_names": list(protected)}, fa), fa


def spawn(code="import time; time.sleep(60)"):
    return subprocess.Popen([sys.executable, "-c", code])


class KillTests(unittest.TestCase):
    def setUp(self):
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            try:
                p.kill()
                p.wait(2)
            except Exception:
                pass

    def child(self, code="import time; time.sleep(60)"):
        p = spawn(code)
        self.procs.append(p)
        time.sleep(0.3)
        return p

    def test_alert_only_never_kills_even_when_asked_automatically(self):
        eng, _ = engine("alert_only")
        p = self.child()
        self.assertFalse(eng.kill_process(p.pid, "test"))
        self.assertIsNone(p.poll())

    def test_auto_mode_kills_the_process_and_its_children(self):
        eng, fa = engine("auto")
        p = self.child("import subprocess,sys,time;"
                       "subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);time.sleep(60)")
        kids = psutil.Process(p.pid).children(recursive=True)
        self.assertTrue(kids)
        # the test child runs the same interpreter name as Defendra's protected list default; use an empty list here
        self.assertTrue(eng.kill_process(p.pid, "test"))
        p.wait(3)
        time.sleep(0.3)
        self.assertTrue(all(not k.is_running() or k.status() == psutil.STATUS_ZOMBIE for k in kids))
        self.assertEqual(fa.emitted[-1].title, "Process terminated")

    def test_manual_force_works_in_alert_only_mode(self):
        eng, _ = engine("alert_only")
        p = self.child()
        self.assertTrue(eng.kill_process(p.pid, "analyst clicked", force=True))
        p.wait(3)

    def test_never_kills_itself_its_parent_or_pid_1(self):
        eng, fa = engine("auto")
        pids = [os.getpid(), os.getppid()] + ([] if os.name == "nt" else [1])        # Windows has no process 1
        for pid in pids:
            self.assertFalse(eng.kill_process(pid, "test"), pid)
        self.assertTrue(all(a.title == "Refused to kill protected process" for a in fa.emitted if a.pid in pids))

    def test_protected_names_are_respected_case_insensitively(self):
        eng, fa = engine("auto", protected=[Path(sys.executable).resolve().name.upper()])
        p = self.child()
        name = psutil.Process(p.pid).name()
        eng.cfg["protected_process_names"] = [name.upper()]
        self.assertFalse(eng.kill_process(p.pid, "test"))
        self.assertIsNone(p.poll())

    def test_missing_process_is_reported_not_raised(self):
        eng, fa = engine("auto")
        p = self.child("pass")
        p.wait(3)
        time.sleep(0.2)
        self.assertFalse(eng.kill_process(p.pid, "gone"))
        self.assertEqual(fa.emitted[-1].title, "Failed to terminate process")


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.qdir = Path(self.d.name) / "q"
        self.qdir.mkdir()
        self.patch = mock.patch.object(config, "QUARANTINE_DIR", self.qdir)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        for f in self.qdir.glob("*"):
            os.chmod(f, 0o600)
        self.d.cleanup()

    def test_quarantine_moves_locks_and_restore_round_trips(self):
        eng, fa = engine("auto")
        src = Path(self.d.name) / "evil.exe"
        src.write_bytes(b"payload")
        dest = eng.quarantine_file(str(src), "test")
        self.assertFalse(src.exists())
        self.assertTrue(dest.exists())
        if os.name != "nt":
            self.assertEqual(oct(dest.stat().st_mode & 0o777), "0o0")
        back = Path(self.d.name) / "restored"
        back.mkdir()
        target = eng.restore_file(dest, back)
        self.assertEqual(target.read_bytes(), b"payload")
        self.assertEqual(target.name, "evil.exe")

    def test_alert_only_leaves_files_alone_but_force_works(self):
        eng, _ = engine("alert_only")
        src = Path(self.d.name) / "a.bin"
        src.write_bytes(b"x")
        self.assertIsNone(eng.quarantine_file(str(src), "t"))
        self.assertTrue(src.exists())
        self.assertIsNotNone(eng.quarantine_file(str(src), "t", force=True))

    def test_missing_file_and_directory_are_ignored(self):
        eng, _ = engine("auto")
        self.assertIsNone(eng.quarantine_file(os.path.join(self.d.name, "nope"), "t"))
        self.assertIsNone(eng.quarantine_file(self.d.name, "t"))

    def test_on_malicious_file_quarantines_user_files_only(self):
        eng, _ = engine("auto")
        src = Path(self.d.name) / "dropper.exe"
        src.write_bytes(b"x")
        eng.on_malicious_file(str(src), "sig")
        self.assertFalse(src.exists())


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self._p = mock.patch.object(config, "DATA_DIR", Path(self._d.name))
        self._p.start()

    def tearDown(self):
        self._p.stop()
        self._d.cleanup()

    def run_block(self, ip, mode="auto", force=False, **patches):
        eng, fa = engine(mode)
        ok = mock.Mock(returncode=0, stderr="")
        with mock.patch("subprocess.run", return_value=ok) as run, mock.patch("shutil.which", return_value="/usr/sbin/nft"):
            res = eng.block_ip(ip, "test", force=force)
        return eng, fa, res, run

    def test_private_loopback_and_invalid_addresses_are_never_blocked(self):
        for ip in ("192.168.1.1", "10.0.0.5", "172.16.0.9", "127.0.0.1", "::1", "not-an-ip", ""):
            _, _, res, run = self.run_block(ip)
            self.assertFalse(res, ip)
            run.assert_not_called()

    def test_alert_only_does_not_touch_the_firewall(self):
        _, _, res, run = self.run_block("8.8.8.8", mode="alert_only")
        self.assertFalse(res)
        run.assert_not_called()

    @unittest.skipUnless(config.IS_LINUX, "Linux firewall commands")
    def test_public_ip_is_blocked_once(self):
        eng, fa, res, run = self.run_block("8.8.4.4")
        self.assertTrue(res)
        flat = [" ".join(c.args[0]) for c in run.call_args_list]
        self.assertTrue(any("add element" in c and "8.8.4.4" in c and "timeout 86400s" in c for c in flat))
        self.assertTrue(any("saddr @blocked4 drop" in c for c in flat))
        with mock.patch("subprocess.run") as run2:
            self.assertFalse(eng.block_ip("8.8.4.4", "again"))         # already blocked: no duplicate rule
            run2.assert_not_called()
        self.assertEqual(fa.emitted[-1].title, "IP blocked at firewall")

    @unittest.skipUnless(config.IS_LINUX, "Linux firewall commands")
    def test_failed_firewall_command_is_reported_not_claimed_as_success(self):
        eng, fa = engine("auto")
        bad = mock.Mock(returncode=1, stderr="permission denied")
        with mock.patch("subprocess.run", return_value=bad), mock.patch("shutil.which", return_value="/usr/sbin/nft"):
            self.assertFalse(eng.block_ip("8.8.4.4", "t"))
        self.assertEqual(fa.emitted[-1].title, "IP block failed (need root/admin?)")
        self.assertNotIn("8.8.4.4", eng._blocked)

    def test_malicious_ip_hook_blocks_and_kills_the_connection_owner(self):
        eng, _ = engine("auto")
        with mock.patch.object(eng, "block_ip") as blk, mock.patch.object(eng, "kill_process") as kill:
            eng.on_malicious_ip("8.8.4.4", "c2", pid=77)
        blk.assert_called_once()
        kill.assert_called_once()
        eng2, _ = engine("alert_only")
        with mock.patch.object(eng2, "block_ip") as blk2:
            eng2.on_malicious_ip("8.8.4.4", "c2", pid=77)
        blk2.assert_not_called()


class RansomwareTests(unittest.TestCase):
    def test_writer_holding_the_canary_is_killed(self):
        eng, _ = engine("auto")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            canary = os.path.join(d, "~aaa_defendra_canary.docx")
            code = f"import time; f=open({canary!r},'w'); time.sleep(60)"
            p = spawn(code)
            try:
                time.sleep(0.6)
                eng.on_ransomware_suspected(canary)
                p.wait(3)
                self.assertIsNotNone(p.poll())
            finally:
                p.kill()

    def test_two_programs_holding_the_canary_means_alert_not_kill(self):
        eng, fa = engine("auto")                                         # e.g. a backup tool and an indexer both have it open
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            canary = os.path.join(d, "~aaa_defendra_canary.docx")
            Path(canary).write_text("x")
            code = f"import time; f=open({canary!r}); time.sleep(60)"
            procs = [spawn(code), spawn(code)]
            try:
                time.sleep(0.8)
                eng.on_ransomware_suspected(canary)
                self.assertTrue(all(p.poll() is None for p in procs))     # neither was stopped
                self.assertEqual(fa.emitted[-1].title, "Ransomware suspected but writer not identified")
                self.assertIn("2 programs", fa.emitted[-1].detail)
            finally:
                for p in procs:
                    p.kill()

    def test_unidentified_writer_raises_a_critical_alert(self):
        eng, fa = engine("auto")
        eng.on_ransomware_suspected("/nonexistent/canary.docx")
        self.assertEqual((fa.emitted[-1].severity, fa.emitted[-1].title),
                         ("CRITICAL", "Ransomware suspected but writer not identified"))

    def test_alert_only_does_nothing(self):
        eng, fa = engine("alert_only")
        eng.on_ransomware_suspected("/x")
        self.assertEqual(fa.emitted, [])


class IsolationTests(unittest.TestCase):
    def test_isolation_requires_auto_or_force(self):
        eng, fa = engine("alert_only")
        with mock.patch("subprocess.run") as run:
            eng.isolate_network()
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
