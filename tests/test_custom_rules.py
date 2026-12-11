import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import attack
from defendra.alerts import AlertManager
from defendra.custom_rules import Rule, RuleError, RuleSet
from defendra.correlation import Correlator
from defendra.process_monitor import ProcessMonitor

CERTUTIL = {"title": "Certutil downloading a file", "severity": "high", "technique": "T1105", "tactic": "Command and Control",
            "all": [{"field": "name", "op": "equals", "value": "certutil.exe"},
                    {"field": "command_line", "op": "contains", "value": ["-urlcache", "-split"]}],
            "not": [{"field": "user", "op": "equals", "value": "SYSTEM"}]}


class FakeAlerts:
    def __init__(self):
        self.emitted = []

    def emit(self, a):
        self.emitted.append(a)


def write(d, name, obj):
    (Path(d) / name).write_text(obj if isinstance(obj, str) else json.dumps(obj))


class MatchTests(unittest.TestCase):
    def test_all_any_not_logic_and_case_insensitivity(self):
        r = Rule(CERTUTIL)
        f = {"name": "CertUtil.EXE", "command_line": "certutil -URLCACHE -f http://x/a a.exe", "user": "bob"}
        self.assertTrue(r.matches(f))
        self.assertFalse(r.matches({**f, "user": "system"}))                  # 'not' excludes
        self.assertFalse(r.matches({**f, "name": "notepad.exe"}))             # 'all' needs every condition
        self.assertFalse(r.matches({**f, "command_line": "certutil -hashfile a sha256"}))
        any_rule = Rule({"title": "t", "severity": "LOW", "any": [{"field": "name", "op": "equals", "value": "a"},
                                                                  {"field": "name", "op": "equals", "value": "b"}]})
        self.assertTrue(any_rule.matches({"name": "b"}))
        self.assertFalse(any_rule.matches({"name": "c"}))

    def test_every_operator(self):
        cases = [("contains", "evil", "an evil thing", True), ("startswith", "an", "an evil thing", True),
                 ("endswith", "thing", "an evil thing", True), ("equals", "x", "x", True), ("equals", "x", "xy", False),
                 ("regex", r"ev[il]+l", "an evil thing", True), ("regex", r"^evil", "an evil thing", False)]
        for op, val, hay, expected in cases:
            r = Rule({"title": "t", "severity": "LOW", "all": [{"field": "command_line", "op": op, "value": val}]})
            self.assertEqual(r.matches({"command_line": hay}), expected, (op, val))

    def test_missing_field_does_not_match_and_does_not_crash(self):
        r = Rule({"title": "t", "severity": "LOW", "all": [{"field": "parent_name", "op": "contains", "value": "x"}]})
        self.assertFalse(r.matches({}))


class ValidationTests(unittest.TestCase):
    def bad(self, **over):
        raw = {"title": "t", "severity": "HIGH", "all": [{"field": "name", "op": "equals", "value": "a"}]}
        raw.update(over)
        with self.assertRaises(RuleError):
            Rule(raw)

    def test_rejects_malformed_rules(self):
        self.bad(title="")
        self.bad(severity="URGENT")
        self.bad(severity="INFO")
        self.bad(all=[])
        self.bad(all=[{"field": "nope", "op": "equals", "value": "a"}])
        self.bad(all=[{"field": "name", "op": "like", "value": "a"}])
        self.bad(all=[{"field": "name", "op": "equals", "value": ""}])
        self.bad(all=[{"field": "name", "op": "equals", "value": ["a", 5]}])
        self.bad(all=[{"field": "name", "op": "equals", "value": "x" * 301}])
        self.bad(technique="1059")
        self.bad(all=[{"field": "name", "op": "regex", "value": "(unclosed"}])
        with self.assertRaises(RuleError):
            Rule("not a dict")

    def test_catastrophic_backtracking_pattern_is_refused(self):
        for pat in (r"(a+)+$", r"(\w*)*x", r"(.+)+"):
            self.bad(all=[{"field": "command_line", "op": "regex", "value": pat}])

    def test_long_input_is_truncated_so_matching_stays_fast(self):
        rs = RuleSet([Rule({"title": "t", "severity": "LOW", "all": [{"field": "command_line", "op": "regex", "value": r"a.*b.*z"}]})])
        start = time.time()
        rs.match({"command_line": "a" * 5_000_000})
        self.assertLess(time.time() - start, 1.0)


class LoadingTests(unittest.TestCase):
    def test_good_rules_load_and_bad_ones_are_reported_not_hidden(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            write(d, "a.json", [CERTUTIL, {"title": "", "severity": "HIGH"}])
            write(d, "broken.json", "{ not json")
            write(d, "wrongtype.json", {"title": "x"})
            write(d, "readme.txt", "ignored")
            rs = RuleSet.load(d)
            self.assertEqual([r.title for r in rs.rules], ["Certutil downloading a file"])
            self.assertEqual(len(rs.problems), 3)
            self.assertTrue(any("broken.json" in x for x in rs.problems))
            self.assertTrue(any("wrongtype.json" in x for x in rs.problems))
            self.assertIn("3 custom rule problem", rs.note)

    def test_missing_directory_is_fine(self):
        rs = RuleSet.load("/nonexistent/rules")
        self.assertEqual((rs.rules, rs.problems, rs.note), ([], [], None))

    def test_rule_count_is_capped(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            write(d, "many.json", [{"title": f"r{i}", "severity": "LOW", "all": [{"field": "name", "op": "equals", "value": "a"}]}
                                   for i in range(520)])
            rs = RuleSet.load(d)
            self.assertEqual(len(rs.rules), 500)
            self.assertTrue(any("more than 500" in p for p in rs.problems))

    def test_technique_is_registered_for_attack_mapping_and_correlation(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            write(d, "a.json", [{**CERTUTIL, "title": "Custom Rule Unique Title 1", "technique": "T1059", "tactic": "Execution"}])
            RuleSet.load(d)
        self.assertEqual(attack.technique_for("Custom Rule Unique Title 1"), "T1059")
        fa = FakeAlerts()
        c = Correlator({"correlation": {}}, fa)
        from defendra.alerts import Alert
        c.handle(Alert("HIGH", "EDR", "Custom Rule Unique Title 1"))
        c.handle(Alert("MEDIUM", "HIDS", "New startup item: x"))
        self.assertEqual(len(fa.emitted), 1)                                   # execution + persistence chain, from a custom rule


class ProcessMonitorIntegrationTests(unittest.TestCase):
    def test_custom_rule_fires_through_the_monitor_and_is_tagged(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            write(d, "r.json", [{**CERTUTIL, "title": "Custom Rule Unique Title 2"}])
            with mock.patch("defendra.config.RULES_DIR", Path(d)), mock.patch("defendra.config.DB_PATH", Path(d) / "a.db"):
                am = AlertManager({"alert_dedupe_seconds": 0, "desktop_notifications": False})
                m = ProcessMonitor({"suspicious_exec_dirs": [], "cpu_miner_threshold": 85, "cpu_miner_seconds": 60}, am, None)
                m.inspect({"pid": 999999, "name": "certutil.exe", "exe": "C:\\Windows\\System32\\certutil.exe",
                           "cmdline": ["certutil", "-urlcache", "-f", "http://x/a", "a.exe"], "username": "bob"})
                hist = am.history()
                self.assertEqual([(a.severity, a.title, a.technique) for a in hist],
                                 [("HIGH", "Custom Rule Unique Title 2", "T1105")])
                m.inspect({"pid": 999998, "name": "certutil.exe", "exe": "x", "cmdline": ["certutil", "-hashfile", "a"], "username": "bob"})
                self.assertEqual(len(am.history()), 1)
                self.assertIsNone(m.limited)

    def test_bad_rules_make_the_monitor_report_limited(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            write(d, "r.json", [{"title": "x", "severity": "HIGH"}])
            with mock.patch("defendra.config.RULES_DIR", Path(d)):
                m = ProcessMonitor({"suspicious_exec_dirs": []}, FakeAlerts(), None)
            self.assertIn("custom rule problem", m.limited)

    def test_high_custom_rule_calls_the_responder_with_its_guard_rails(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            write(d, "r.json", [{**CERTUTIL, "title": "Custom Rule Unique Title 3"}])
            resp = mock.MagicMock()
            with mock.patch("defendra.config.RULES_DIR", Path(d)):
                m = ProcessMonitor({"suspicious_exec_dirs": []}, FakeAlerts(), resp)
            m.inspect({"pid": 999999, "name": "certutil.exe", "exe": "C:\\Windows\\System32\\certutil.exe",
                       "cmdline": ["certutil", "-urlcache", "x"], "username": "bob"})
            resp.on_malicious_process.assert_called_once()                    # response engine then refuses to move system files


if __name__ == "__main__":
    unittest.main()
