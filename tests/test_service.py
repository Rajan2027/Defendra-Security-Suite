import os, sys, plistlib, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import service


class ServiceTests(unittest.TestCase):
    def test_unit_runs_headless_and_restarts(self):
        u = service.systemd_unit()
        self.assertIn("--headless", u)
        self.assertNotIn("--auto", u)
        self.assertIn("Restart=always", u)
        self.assertIn("--auto", service.systemd_unit(auto=True))

    def test_exec_uses_absolute_paths(self):
        a = service._exec_args(False)
        self.assertTrue(os.path.isabs(a[0]) and os.path.isabs(a[1]) and os.path.exists(a[1]))

    def test_plist_valid(self):
        d = plistlib.loads(service.launchd_plist(True).encode())
        self.assertTrue(d["KeepAlive"] and d["RunAtLoad"])
        self.assertIn("--auto", d["ProgramArguments"])

    def test_dry_run_changes_nothing(self):
        actions, files = service.install(dry_run=True)
        self.assertTrue(actions)
        for p in files:
            self.assertFalse(p.exists())
        self.assertTrue(service.uninstall(dry_run=True))


if __name__ == "__main__":
    unittest.main()
