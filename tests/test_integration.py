import json, os, subprocess, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
            env = dict(os.environ, HOME=home, USERPROFILE=home)
            r = subprocess.run([sys.executable, os.path.join(HERE, "_integration_runner.py")], env=env,
                               capture_output=True, text=True, timeout=120)
        line = next((l for l in r.stdout.splitlines() if l.startswith("RESULT=")), None)
        if line is None:
            raise AssertionError(f"runner produced no result.\nstdout:\n{r.stdout}\nstderr:\n{r.stderr[-2000:]}")
        cls.res = json.loads(line[7:])
        cls.titles = cls.res["titles"]

    def has(self, source, severity, fragment):
        self.assertTrue(any(t.startswith(f"{source}|{severity}|") and fragment in t for t in self.titles),
                        f"missing {source}/{severity}/{fragment!r} in:\n" + "\n".join(self.titles))

    def skip_if_antivirus_took_the_file(self):
        if self.res.get("av_interferes"):
            self.skipTest("another antivirus deleted or blocked the EICAR test file before Defendra could scan it")

    def test_malware_scanner(self):
        self.skip_if_antivirus_took_the_file()
        self.has("MALWARE", "HIGH", "EICAR")
    def test_malware_scanner_pattern_rule(self):          # works on every OS: no antivirus deletes a plain text file
        self.has("MALWARE", "CRITICAL", "Reverse shell")

    def test_edr_ransomware_command(self):   self.has("EDR", "CRITICAL", "Shadow copy")
    def test_new_exposed_port(self):         self.has("NETWORK", "HIGH", "New listening port 4444")
    def test_file_integrity(self):           self.has("HIDS", "HIGH", "Protected file modified")
    def test_ransomware_canary(self):        self.has("HIDS", "CRITICAL", "canary file MODIFIED")
    def test_brute_force(self):              self.has("AUTH", "CRITICAL", "Brute-force")
    def test_login_after_failures(self):     self.has("AUTH", "CRITICAL", "Remote login succeeded")

    def test_alert_only_mode_changes_nothing(self):
        self.assertTrue(self.res["alive_in_alert_only"], "a process was killed while in alert_only mode")
        self.assertTrue(self.res["file_in_place_in_alert_only"], "a file was moved while in alert_only mode")

    def test_auto_mode_contains_threats(self):
        self.assertTrue(self.res["auto_killed"], "malicious process survived in auto mode")
        self.skip_if_antivirus_took_the_file()
        self.assertTrue(self.res["auto_quarantined"], "malicious file was not quarantined in auto mode")

    def test_auto_mode_never_moves_system_binaries(self):
        self.assertTrue(self.res["system_shell_intact"], "auto mode removed a system binary (sh or sleep)")

    def test_all_modules_healthy(self):
        self.assertTrue(all(s in ("running", "limited") for s in self.res["health"].values()), self.res["health"])


if __name__ == "__main__":
    unittest.main()
