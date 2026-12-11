"""Regression tests for the worst bug found so far: automatic quarantine moved the system shell.

A process flagged for its command line (for example `sh -c "... vssadmin delete shadows ..."` or encoded
PowerShell) has a perfectly legitimate executable. Moving that executable breaks the operating system.
An earlier version of Defendra did exactly that during an end-to-end test and removed /usr/bin/dash.
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra.response import ResponseEngine


class FakeAlerts:
    def __init__(self):
        self.emitted = []

    def emit(self, a):
        self.emitted.append(a)


def engine(mode="auto"):
    fa = FakeAlerts()
    return ResponseEngine({"response_mode": mode, "protected_process_names": []}, fa), fa


class QuarantineAllowedTests(unittest.TestCase):
    def test_running_interpreter_and_defendra_folder_are_protected(self):
        self.assertFalse(ResponseEngine.quarantine_allowed(sys.executable))
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.assertFalse(ResponseEngine.quarantine_allowed(os.path.join(here, "defendra", "response.py")))

    @unittest.skipIf(os.name == "nt", "POSIX system paths")
    def test_posix_system_binaries_are_protected(self):
        for p in ("/usr/bin/env", "/bin/sh", "/usr/bin/dash", "/etc/passwd", "/usr/lib/anything"):
            self.assertFalse(ResponseEngine.quarantine_allowed(p), p)

    @unittest.skipUnless(os.name == "nt", "Windows system paths")
    def test_windows_system_binaries_are_protected(self):
        root = os.environ.get("SystemRoot", r"C:\Windows")
        for p in (os.path.join(root, "System32", "cmd.exe"),
                  os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
                  os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "App", "app.exe")):
            self.assertFalse(ResponseEngine.quarantine_allowed(p), p)

    def test_ordinary_user_file_is_allowed(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            path = f.name
        try:
            self.assertTrue(ResponseEngine.quarantine_allowed(path))
        finally:
            os.unlink(path)

    def test_symlink_into_system_folder_cannot_be_used_to_smuggle_a_system_file(self):
        if os.name == "nt":
            self.skipTest("POSIX symlinks")
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            link = os.path.join(d, "innocent.exe")
            os.symlink("/usr/bin/env", link)
            self.assertFalse(ResponseEngine.quarantine_allowed(link))


class HookTests(unittest.TestCase):
    def test_flagged_process_with_system_exe_is_stopped_but_exe_is_never_moved(self):
        eng, fa = engine()
        with mock.patch.object(eng, "kill_process", return_value=True) as kill, \
                mock.patch.object(eng, "quarantine_file") as quarantine:
            eng.on_malicious_process(4242, "Encoded PowerShell command", exe=sys.executable)
        kill.assert_called_once()
        quarantine.assert_not_called()
        self.assertTrue(any(a.title == "Executable left in place" for a in fa.emitted))

    def test_dropped_malware_in_user_folder_is_still_quarantined(self):
        eng, _ = engine()
        with tempfile.NamedTemporaryFile(delete=False) as f:
            path = f.name
        try:
            with mock.patch.object(eng, "kill_process"), mock.patch.object(eng, "quarantine_file") as quarantine:
                eng.on_malicious_process(4242, "Process running from temp/download location", exe=path)
            quarantine.assert_called_once()
        finally:
            os.unlink(path)

    def test_flagged_file_in_system_folder_is_left_alone(self):
        if os.name == "nt":
            self.skipTest("POSIX path")
        eng, fa = engine()
        with mock.patch.object(eng, "quarantine_file") as quarantine:
            eng.on_malicious_file("/usr/bin/env", "signature")
        quarantine.assert_not_called()
        self.assertTrue(any(a.title == "File left in place" for a in fa.emitted))

    def test_alert_only_mode_does_nothing_at_all(self):
        eng, fa = engine("alert_only")
        with mock.patch.object(eng, "kill_process") as kill, mock.patch.object(eng, "quarantine_file") as q:
            eng.on_malicious_process(1, "x", exe="/tmp/x")
            eng.on_malicious_file("/tmp/x", "x")
        kill.assert_not_called()
        q.assert_not_called()
        self.assertEqual(fa.emitted, [])


if __name__ == "__main__":
    unittest.main()
