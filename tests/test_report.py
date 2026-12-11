import json
import os
import sys
import tempfile
import time
import unittest
from html.parser import HTMLParser
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import report as R
from defendra.alerts import Alert, AlertManager
from defendra.triage import Triage

NOW = 1_800_000_000.0
DAY = 86400


def A(sev="HIGH", title="Thing", ago_days=0.5, source="EDR", **kw):
    a = Alert(sev, source, title, kw.pop("detail", ""), ts=NOW - ago_days * DAY, **kw)
    return a


class BuildTests(unittest.TestCase):
    def test_counts_period_and_previous_comparison(self):
        al = [A("CRITICAL", "c"), A("HIGH", "h"), A("HIGH", "h2", ago_days=3), A("LOW", "l", ago_days=6.5),
              A("HIGH", "old", ago_days=8), A("HIGH", "older", ago_days=9), A("HIGH", "tooold", ago_days=30)]
        r = R.build_report(al, now=NOW, days=7, host="pc")
        self.assertEqual(r["total"], 4)
        self.assertEqual(r["by_severity"], {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 1, "INFO": 0})
        self.assertEqual(r["previous"], {"total": 2, "high": 2})
        self.assertEqual(len(r["daily"]), 7)
        self.assertEqual(sum(d["total"] for d in r["daily"]), 4)

    def test_startup_notices_are_not_findings(self):
        al = [A("INFO", "Defendra started", source="RESPONSE"), A("INFO", "Real engines active", source="RESPONSE"),
              A("MEDIUM", "Something", source="RESPONSE"), A("INFO", "fyi", source="EDR")]
        self.assertEqual(R.build_report(al, now=NOW)["total"], 2)

    def test_techniques_tactics_and_highest_severity(self):
        al = [A("MEDIUM", "x", technique="T1059.001"), A("CRITICAL", "y", technique="T1059.001"), A("LOW", "z", technique="T1486")]
        t = R.build_report(al, now=NOW)["top_techniques"]
        self.assertEqual((t[0]["id"], t[0]["count"], t[0]["severity"]), ("T1059.001", 2, "CRITICAL"))
        self.assertEqual(t[0]["name"], "PowerShell")
        self.assertEqual(t[0]["tactic"], "Execution")
        self.assertEqual(t[1]["id"], "T1486")

    def test_top_alerts_group_and_rank_by_severity_then_count(self):
        al = [A("LOW", "noisy") for _ in range(9)] + [A("HIGH", "rare", remote_ip="8.8.4.4"), A("HIGH", "rare", remote_ip="8.8.8.9"),
                                                      A("CRITICAL", "worst", path="/tmp/x")]
        top = R.build_report(al, now=NOW)["top_alerts"]
        self.assertEqual([g["title"] for g in top], ["worst", "rare", "noisy"])
        self.assertEqual(top[1]["count"], 2)
        self.assertEqual(top[1]["where"], ["8.8.4.4", "8.8.8.9"])

    def test_where_is_truncated(self):
        al = [A("HIGH", "scan", remote_ip=f"8.8.4.{i}") for i in range(1, 8)]
        g = R.build_report(al, now=NOW)["top_alerts"][0]
        self.assertEqual((len(g["where"]), g["more"]), (3, 4))

    def test_ips_notable_incidents(self):
        al = [A("HIGH", "a", remote_ip="8.8.4.4"), A("MEDIUM", "b", remote_ip="8.8.4.4"), A("LOW", "c", remote_ip="1.2.3.4"),
              A("HIGH", "Possible multi-stage intrusion", source="CORRELATION", detail="exec then persistence")]
        r = R.build_report(al, now=NOW)
        self.assertEqual(r["top_ips"], [{"ip": "8.8.4.4", "count": 2}])           # LOW alerts do not make an address "involved"
        self.assertEqual(len(r["incidents"]), 1)
        self.assertEqual(r["notable"][0]["severity"], "HIGH")

    def test_notable_limited_and_sorted(self):
        al = [A("HIGH", f"h{i}", ago_days=i / 10) for i in range(20)] + [A("CRITICAL", "c", ago_days=5)]
        n = R.build_report(al, now=NOW)["notable"]
        self.assertEqual((len(n), n[0]["title"]), (15, "c"))

    def test_observations(self):
        quiet = R.build_report([A("LOW", "x")], now=NOW)["observations"]
        self.assertEqual(quiet, ["Nothing needing attention was detected in this period."])
        al = [A("CRITICAL", "c")] + [A("HIGH", f"h{i}") for i in range(10)] + [A("HIGH", "p", ago_days=8)]
        obs = " ".join(R.build_report(al, now=NOW)["observations"])
        self.assertIn("1 critical alert", obs)
        self.assertIn("rose from 1 to 11", obs)
        noisy = R.build_report([A("LOW", "spam") for _ in range(25)], now=NOW)["observations"]
        self.assertIn("fired 25 times", noisy[0])
        down = R.build_report([], {"EDR": {"state": "error", "detail": "x"}, "NETWORK": {"state": "running", "detail": ""}}, now=NOW)["observations"]
        self.assertIn("Reduced coverage: Process monitor (error)", down[0])

    def test_triage_counts(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            t = Triage(Path(d) / "t.json")
            a, b, c = A("HIGH", "a"), A("HIGH", "b"), A("HIGH", "c")
            t.acknowledge(Alert("HIGH", "EDR", "a", ts=NOW - 0.1 * DAY), now=NOW - 0.05 * DAY)
            t.snooze(b, 3600, now=NOW - 60)
            r = R.build_report([a, a, b, c], now=NOW, triage=t)
            self.assertEqual(r["triage"], {"acknowledged": 1, "snoozed": 1})

    def test_days_clamped_and_empty_report(self):
        self.assertEqual(R.build_report([], now=NOW, days=0)["days"], 1)
        self.assertEqual(R.build_report([], now=NOW, days=9999)["days"], 365)
        r = R.build_report([], now=NOW)
        self.assertEqual((r["total"], r["top_alerts"], r["health"]), (0, [], None))

    def test_health_rows_labelled(self):
        r = R.build_report([], {"EDR": {"state": "running", "detail": ""}}, now=NOW)
        self.assertEqual(r["health"], [{"name": "EDR", "label": "Process monitor", "state": "running", "detail": ""}])


EVIL = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'


class Collector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.attrs = [], []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        self.attrs += [k for k, _ in attrs]


class RenderTests(unittest.TestCase):
    def rep(self):
        al = [A("CRITICAL", EVIL, source="MALWARE", path="C:\\x\\" + EVIL, detail=EVIL, technique="T1059.001"),
              A("HIGH", "Port scan", remote_ip="8.8.4.4", technique="T1046"),
              A("HIGH", "Possible multi-stage intrusion", source="CORRELATION", detail=EVIL)]
        return R.build_report(al, {"EDR": {"state": "limited", "detail": EVIL}}, now=NOW, host=EVIL)

    def test_html_escapes_everything_attacker_controlled(self):
        out = R.render_html(self.rep())
        self.assertNotIn("<script>alert", out)
        self.assertNotIn("<img", out)
        c = Collector()
        c.feed(out)
        self.assertNotIn("script", [t for t in c.tags if t != "style"])
        self.assertFalse([a for a in c.attrs if a.startswith("on")])
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("Content-Security-Policy", out)
        self.assertNotIn("http://", out.replace("http-equiv", ""))             # nothing is fetched from outside

    def test_html_is_self_contained_and_has_the_sections(self):
        out = R.render_html(self.rep())
        for needle in ("Summary", "Alerts per day", "Top ATT&amp;CK techniques", "Most frequent alerts", "High and critical alerts",
                       "Possible incidents", "Module health at generation time", "Limits", "8.8.4.4", "T1059.001"):
            self.assertIn(needle, out)
        self.assertNotIn("<link", out)
        self.assertNotIn("src=", out.replace("src=x", ""))

    def test_markdown_escapes_pipes_and_newlines(self):
        r = R.build_report([A("HIGH", "a|b\nc", technique="T1046")], now=NOW)
        md = R.render_markdown(r)
        self.assertIn("a\\|b c", md)
        self.assertIn("# Defendra security report", md)
        self.assertIn("| High | a\\|b c | 1 |", md)

    def test_json_round_trips(self):
        r = self.rep()
        d = json.loads(R.render_json(r))
        self.assertEqual(d["total"], r["total"])
        self.assertEqual(d["by_severity"]["CRITICAL"], 1)

    def test_empty_report_renders_in_all_formats(self):
        r = R.build_report([], now=NOW, host="pc")
        for fmt in ("html", "md", "json"):
            self.assertIn("Nothing needing attention", R.render(r, fmt))

    def test_format_selection_and_write(self):
        self.assertEqual([R.format_for(p) for p in ("a.HTML", "a.md", "a.json", "a.txt", "a")], ["html", "md", "json", None, None])
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            r = R.build_report([A("HIGH", "x")], now=NOW)
            p = R.write_report(r, Path(d) / "sub" / "r.md")
            self.assertTrue(p.read_text().startswith("# Defendra"))
            self.assertEqual([x.name for x in p.parent.iterdir()], ["r.md"])           # no temp file left
            if os.name == "posix":
                self.assertEqual(oct(p.stat().st_mode & 0o777), "0o600")
            with self.assertRaises(ValueError):
                R.write_report(r, Path(d) / "r.txt")


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        d = Path(self.tmp.name)
        self.patches = [mock.patch("defendra.config.DB_PATH", d / "a.db"), mock.patch("defendra.config.DATA_DIR", d)]
        for p in self.patches:
            p.start()
        self.m = AlertManager({"alert_dedupe_seconds": 0, "desktop_notifications": False})

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def test_history_since_filters_and_orders(self):
        now = time.time()
        for i, ago in enumerate((10 * DAY, 2 * DAY, 1 * DAY)):
            self.m.emit(Alert("HIGH", "EDR", f"t{i}", ts=now - ago))
        got = self.m.history_since(now - 3 * DAY)
        self.assertEqual([a.title for a in got], ["t2", "t1"])

    def test_scheduler_writes_prunes_and_respects_interval(self):
        now = time.time()
        self.m.emit(Alert("HIGH", "EDR", "x", ts=now - 100))
        s = R.ReportScheduler({"report": {"weekly": True, "every_days": 7, "keep": 2}}, self.m, health_fn=lambda: {"EDR": {"state": "running", "detail": ""}})
        self.assertTrue(s.enabled)
        p1 = s.run_once(now)
        self.assertTrue(p1.exists())
        self.assertIn("Module health", p1.read_text())
        self.assertIsNone(s.run_once(now + DAY))                                      # not due yet
        p2 = s.run_once(now + 8 * DAY)
        p3 = s.run_once(now + 16 * DAY)
        names = sorted(x.name for x in R.reports_dir().iterdir())
        self.assertEqual(len(names), 2)                                                # keep=2 prunes the oldest
        self.assertTrue(p2.exists() or p3.exists())
        self.assertTrue(any(a.title == "Scheduled security report written" for a in self.m.history()))

    def test_scheduler_reports_failures_visibly(self):
        s = R.ReportScheduler({"report": {"weekly": True}}, self.m)
        with mock.patch.object(R, "write_report", side_effect=OSError("disk full")):
            self.assertIsNone(s.run_once(time.time()))
        self.assertIn("Could not write", s.limited)

    def test_disabled_by_default_and_engine_registration(self):
        self.assertFalse(R.ReportScheduler({}, self.m).enabled)
        d = Path(self.tmp.name)
        with mock.patch("defendra.config.CONFIG_PATH", d / "c.json"), mock.patch("defendra.config.QUARANTINE_DIR", d / "q"), \
                mock.patch("defendra.audit.config.DATA_DIR", d):
            from defendra.engine import DefendraEngine
            self.assertNotIn("REPORT", DefendraEngine()._modules)
            (d / "c.json").write_text('{"report": {"weekly": true}}')
            self.assertIn("REPORT", DefendraEngine()._modules)

    def test_cli_writes_a_report_from_the_database(self):
        self.m.emit(Alert("CRITICAL", "MALWARE", "Reverse shell one-liner", "x", path="/tmp/x", ts=time.time() - 60))
        out = Path(self.tmp.name) / "out.html"
        from defendra import cli
        with mock.patch.object(sys, "argv", ["defendra", "--report", str(out), "--report-days", "3"]), \
                mock.patch("defendra.config.CONFIG_PATH", Path(self.tmp.name) / "c.json"):
            cli.main()
        text = out.read_text()
        self.assertIn("Reverse shell one-liner", text)
        self.assertIn("T1059", text)
        with mock.patch.object(sys, "argv", ["defendra", "--report", str(Path(self.tmp.name) / "bad.txt")]), \
                mock.patch("defendra.config.CONFIG_PATH", Path(self.tmp.name) / "c.json"):
            with self.assertRaises(SystemExit):
                cli.main()


if __name__ == "__main__":
    unittest.main()
