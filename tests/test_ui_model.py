import os, sys, time, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra.alerts import Alert
from defendra import ui_model as U


def A(sev, src="EDR", title="t", detail="", **kw):
    return Alert(sev, src, title, detail, **kw)


def health(**states):
    base = {n: {"state": "running", "detail": "", "since": 0} for n in U.MODULE_LABELS}
    for n, s in states.items():
        base[n] = {"state": s, "detail": "x", "since": 0}
    return base


class FilterTests(unittest.TestCase):
    def setUp(self):
        self.alerts = [A("CRITICAL", "AUTH", "Brute force", remote_ip="203.0.113.5"), A("LOW", "NETWORK", "New port"),
                       A("HIGH", "EDR", "Encoded PowerShell", "powershell -enc AAA"), A("INFO", "RESPONSE", "Started")]

    def test_severity_filter(self):
        self.assertEqual(len(U.filter_alerts(self.alerts, "High and above")), 2)
        self.assertEqual(len(U.filter_alerts(self.alerts, "Critical only")), 1)
        self.assertEqual(len(U.filter_alerts(self.alerts, "All")), 4)

    def test_source_and_text(self):
        self.assertEqual([a.title for a in U.filter_alerts(self.alerts, source="EDR")], ["Encoded PowerShell"])
        self.assertEqual(len(U.filter_alerts(self.alerts, text="203.0.113")), 1)
        self.assertEqual(len(U.filter_alerts(self.alerts, text="nothing matches this")), 0)

    def test_counts_respect_window(self):
        old = A("HIGH"); old.ts = time.time() - 90000
        c = U.severity_counts(self.alerts + [old], since=time.time() - 86400)
        self.assertEqual(c["HIGH"], 1)
        self.assertEqual(c["CRITICAL"], 1)


class StatusTests(unittest.TestCase):
    def test_healthy_is_monitoring(self):
        self.assertEqual(U.overall_status(health(), [], 0)[0], "Monitoring")

    def test_unacknowledged_high_alert_needs_action(self):
        head, reason, tone = U.overall_status(health(), [A("CRITICAL"), A("HIGH")], ack_ts=0)
        self.assertEqual((head, tone), ("Action needed", "critical"))
        self.assertIn("2 unacknowledged alerts (1 critical)", reason)

    def test_acknowledged_alert_clears(self):
        self.assertEqual(U.overall_status(health(), [A("CRITICAL")], ack_ts=time.time() + 5)[0], "Monitoring")

    def test_crashed_module_is_degraded(self):
        head, reason, _ = U.overall_status(health(NETWORK="error"), [], 0)
        self.assertEqual(head, "Degraded")
        self.assertIn("Network monitor", reason)

    def test_limited_module_reported_not_hidden(self):
        self.assertEqual(U.overall_status(health(AUTH="limited"), [], 0)[0], "Limited coverage")

    def test_alert_outranks_degraded(self):
        self.assertEqual(U.overall_status(health(EDR="error"), [A("HIGH")], 0)[0], "Action needed")

    def test_real_engine_modules_have_dashboard_names(self):
        for key in ("DEFENDER", "SYSMON", "SURICATA", "OSQUERY"):
            self.assertIn(key, U.MODULE_LABELS)
        head, reason, _ = U.overall_status(health(SYSMON="limited"), [], 0)
        self.assertEqual(head, "Limited coverage")
        self.assertIn("Sysmon telemetry", reason)


class ActionTests(unittest.TestCase):
    def test_actions_follow_alert_fields(self):
        with tempfile.NamedTemporaryFile() as f:
            acts = U.available_actions(A("HIGH", "MALWARE", pid=5, path=f.name, remote_ip="8.8.8.8"))
            self.assertEqual(acts, ["kill", "quarantine", "block"])
        self.assertEqual(U.available_actions(A("HIGH", "NETWORK", remote_ip="192.168.1.9")), [])
        self.assertEqual(U.available_actions(A("HIGH", "MALWARE", path="/nonexistent/file")), [])
        self.assertEqual(U.available_actions(None), [])

    def test_public_ip(self):
        self.assertTrue(U.is_public_ip("8.8.8.8"))
        for ip in ("10.0.0.1", "127.0.0.1", "192.168.0.4", "169.254.1.1", "not-an-ip", ""):
            self.assertFalse(U.is_public_ip(ip))


class EmptyStateTests(unittest.TestCase):
    def test_messages(self):
        self.assertEqual(U.alerts_empty_message(5, 3, False), "")
        self.assertEqual(U.alerts_empty_message(5, 0, True), "No alerts match these filters.")
        self.assertTrue(U.alerts_empty_message(0, 0, False).startswith("No alerts recorded yet."))
        self.assertIn("not fully running", U.alerts_empty_message(0, 0, False, health_ok=False))

    def test_process_filter_sorts_and_limits(self):
        rows = [{"pid": i, "name": f"p{i}", "username": "u", "exe": "/x", "cpu_percent": float(i)} for i in range(500)]
        out = U.filter_processes(rows)
        self.assertEqual(len(out), 300)
        self.assertEqual(out[0]["pid"], 499)
        self.assertEqual(len(U.filter_processes(rows, "p42")), 11)


class ThemeTests(unittest.TestCase):
    @staticmethod
    def lum(h):
        c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
        return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]

    def ratio(self, a, b):
        la, lb = sorted((self.lum(a), self.lum(b)), reverse=True)
        return (la + 0.05) / (lb + 0.05)

    def test_text_contrast_meets_wcag_aa(self):
        T = U.THEME
        for key in ("text", "muted", "critical", "high", "medium", "low", "ok", "info"):
            for bg in ("panel", "bg", "side"):
                self.assertGreaterEqual(self.ratio(T[key], T[bg]), 4.5, f"{key} on {bg}")
        self.assertGreaterEqual(self.ratio(T["on_accent"], T["accent"]), 4.5)


if __name__ == "__main__":
    unittest.main()
