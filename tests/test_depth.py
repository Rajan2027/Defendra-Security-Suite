"""Tests for ATT&CK mapping, correlation, the tamper-evident audit log, self-protection and SIEM export."""
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import attack, audit, selfprotect, siem
from defendra.alerts import Alert, AlertManager
from defendra.correlation import Correlator
from defendra import process_monitor


class FakeAlerts:
    def __init__(self):
        self.emitted = []

    def emit(self, a):
        self.emitted.append(a)
        return True


# ----------------------------------------------------------------------------------------- ATT&CK
class AttackTests(unittest.TestCase):
    def test_every_builtin_command_line_rule_is_mapped(self):
        for title, _, _ in process_monitor.CMDLINE_RULES:
            self.assertIsNotNone(attack.lookup(title), f"no ATT&CK mapping for: {title}")

    def test_known_titles(self):
        self.assertEqual(attack.technique_for("Encoded PowerShell command"), "T1059.001")
        self.assertEqual(attack.technique_for("Brute-force login attack detected"), "T1110")
        self.assertEqual(attack.technique_for("Ransomware canary file MODIFIED (possible encryption in progress)"), "T1486")
        self.assertEqual(attack.tactic_of("T1486"), "Impact")
        self.assertIn("Impact", attack.describe("T1490"))

    def test_unknown_title_is_not_guessed(self):
        self.assertIsNone(attack.technique_for("Defendra started"))
        self.assertIsNone(attack.technique_for(""))

    def test_alert_manager_tags_and_persists_technique(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d, mock.patch("defendra.config.DB_PATH", Path(d) / "a.db"):
            m = AlertManager({"alert_dedupe_seconds": 0, "desktop_notifications": False})
            m.emit(Alert("HIGH", "EDR", "Credential dumping"))
            self.assertEqual(m.history()[0].technique, "T1003")

    def test_old_database_is_upgraded_in_place(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            db = Path(d) / "old.db"
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE alerts(id INTEGER PRIMARY KEY, ts REAL, severity TEXT, source TEXT, title TEXT, "
                        "detail TEXT, pid INTEGER, path TEXT, remote_ip TEXT)")
            con.execute("INSERT INTO alerts(ts,severity,source,title,detail) VALUES(1,'HIGH','EDR','old alert','')")
            con.commit()
            con.close()
            with mock.patch("defendra.config.DB_PATH", db):
                m = AlertManager({"alert_dedupe_seconds": 0, "desktop_notifications": False})
                self.assertEqual(m.history()[0].title, "old alert")
                self.assertIsNone(m.history()[0].technique)


# ----------------------------------------------------------------------------------------- correlation
class CorrelationTests(unittest.TestCase):
    def make(self, **c):
        fa = FakeAlerts()
        return Correlator({"correlation": {"window_seconds": 600, **c}}, fa), fa

    def test_single_alert_is_not_an_incident(self):
        c, fa = self.make()
        c.handle(Alert("HIGH", "EDR", "Encoded PowerShell command"))
        self.assertEqual(fa.emitted, [])

    def test_access_then_persistence_is_an_incident(self):
        c, fa = self.make()
        c.handle(Alert("HIGH", "EDR", "Encoded PowerShell command"))
        c.handle(Alert("MEDIUM", "HIDS", "New startup item: Updater"))
        self.assertEqual(len(fa.emitted), 1)
        inc = fa.emitted[0]
        self.assertEqual((inc.source, inc.title), ("CORRELATION", "Possible multi-stage intrusion"))
        self.assertIn("T1059.001", inc.detail)
        self.assertIn("T1547", inc.detail)

    def test_impact_in_chain_is_critical_and_carries_remote_ip(self):
        c, fa = self.make()
        c.handle(Alert("HIGH", "AUTH", "Brute-force login attack detected", remote_ip="203.0.113.9"))
        c.handle(Alert("CRITICAL", "HIDS", "Ransomware canary file DELETED/RENAMED"))
        self.assertEqual(fa.emitted[0].severity, "CRITICAL")
        self.assertEqual(fa.emitted[0].remote_ip, "203.0.113.9")

    def test_events_outside_the_window_do_not_correlate(self):
        c, fa = self.make(window_seconds=60)
        old = Alert("HIGH", "EDR", "Encoded PowerShell command")
        old.ts = time.time() - 3600
        c.handle(old)
        c.handle(Alert("MEDIUM", "HIDS", "New startup item: Updater"))
        self.assertEqual(fa.emitted, [])

    def test_same_incident_is_reported_once_and_never_loops(self):
        c, fa = self.make()
        for _ in range(3):
            c.handle(Alert("HIGH", "EDR", "Encoded PowerShell command"))
            c.handle(Alert("MEDIUM", "HIDS", "New startup item: Updater"))
        self.assertEqual(len(fa.emitted), 1)
        c.handle(fa.emitted[0])                       # its own output must be ignored
        self.assertEqual(len(fa.emitted), 1)

    def test_low_severity_and_unmapped_alerts_are_ignored(self):
        c, fa = self.make()
        c.handle(Alert("LOW", "AUTH", "Failed login attempt"))
        c.handle(Alert("HIGH", "EDR", "Totally unmapped title"))
        c.handle(Alert("MEDIUM", "HIDS", "New startup item: x"))
        self.assertEqual(fa.emitted, [])

    def test_disabled(self):
        c, fa = self.make(enabled=False)
        c.handle(Alert("HIGH", "EDR", "Encoded PowerShell command"))
        c.handle(Alert("MEDIUM", "HIDS", "New startup item: x"))
        self.assertEqual(fa.emitted, [])


# ----------------------------------------------------------------------------------------- audit log
class AuditTests(unittest.TestCase):
    def build(self, d, n=5):
        log = audit.AuditLog(Path(d) / "audit.log")
        for i in range(n):
            log.handle(Alert("HIGH", "EDR", f"event {i}", pid=i))
        return log

    def test_intact_chain_verifies_and_survives_restart(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            self.build(d)
            again = audit.AuditLog(Path(d) / "audit.log")          # a restarted Defendra continues the chain
            again.handle(Alert("LOW", "AUTH", "after restart"))
            ok, n, _ = audit.verify(Path(d) / "audit.log")
            self.assertEqual((ok, n), (True, 6))

    def test_edited_entry_is_detected(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            self.build(d)
            p = Path(d) / "audit.log"
            p.write_text(p.read_text().replace("event 2", "event X"))
            ok, _, msg = audit.verify(p)
            self.assertFalse(ok)
            self.assertIn("modified", msg)

    def test_deleted_and_reordered_entries_are_detected(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            self.build(d)
            p = Path(d) / "audit.log"
            lines = p.read_text().splitlines()
            p.write_text("\n".join(lines[:2] + lines[3:]) + "\n")
            self.assertFalse(audit.verify(p)[0])
            p.write_text("\n".join([lines[1], lines[0]] + lines[2:]) + "\n")
            self.assertFalse(audit.verify(p)[0])

    def test_garbage_line_is_detected_and_missing_log_is_fine(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            self.assertTrue(audit.verify(Path(d) / "nope.log")[0])
            self.build(d, 2)
            p = Path(d) / "audit.log"
            p.write_text(p.read_text() + "not json\n")
            self.assertFalse(audit.verify(p)[0])

    def test_concurrent_writers_keep_the_chain_valid(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            log = audit.AuditLog(Path(d) / "audit.log")
            ts = [threading.Thread(target=lambda: [log.handle(Alert("LOW", "EDR", "x")) for _ in range(25)])
                  for _ in range(4)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertEqual(audit.verify(Path(d) / "audit.log")[:2], (True, 100))


# ----------------------------------------------------------------------------------------- self-protection
class SelfProtectTests(unittest.TestCase):
    def make(self, d):
        fa = FakeAlerts()
        with mock.patch("defendra.config.CONFIG_PATH", Path(d) / "config.json"), \
                mock.patch("defendra.config.DB_PATH", Path(d) / "x.db"):
            (Path(d) / "config.json").write_text("{}")
            (Path(d) / "x.db").write_text("")
            sp = selfprotect.SelfProtection({}, fa, None, data_dir=d)
        return sp, fa

    def run_check(self, sp, d, **kw):
        with mock.patch("defendra.config.CONFIG_PATH", Path(d) / "config.json"), \
                mock.patch("defendra.config.DB_PATH", Path(d) / "x.db"):
            sp.check_once(**kw)

    def test_no_alerts_when_nothing_changed(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sp, fa = self.make(d)
            self.run_check(sp, d)
            self.assertEqual(fa.emitted, [])

    def test_config_change_and_database_deletion(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sp, fa = self.make(d)
            (Path(d) / "config.json").write_text('{"response_mode":"auto"}')
            self.run_check(sp, d)
            self.assertEqual(fa.emitted[-1].title, "Defendra configuration changed")
            (Path(d) / "x.db").unlink()
            self.run_check(sp, d)
            self.assertEqual(fa.emitted[-1].title, "Alert database was deleted")

    def test_changed_program_file_is_critical(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sp, fa = self.make(d)
            first = next(iter(sp.code))
            sp.code[first] = "0" * 64                        # simulate the file having been different at start-up
            self.run_check(sp, d)
            a = fa.emitted[-1]
            self.assertEqual((a.severity, a.title), ("CRITICAL", "Defendra program files changed while running"))
            self.assertIn(first, a.detail)

    def test_downtime_gap_is_reported_once_then_heartbeat_resumes(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sp, fa = self.make(d)
            (Path(d) / "heartbeat").write_text(str(time.time() - 3600))
            sp.check_gap()
            self.assertEqual(fa.emitted[0].title, "Defendra was not running")
            self.assertIn("60 min", fa.emitted[0].detail)
            sp.check_gap()                                   # heartbeat was refreshed; no second alert
            self.assertEqual(len(fa.emitted), 1)

    def test_first_ever_start_is_not_a_gap(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sp, fa = self.make(d)
            sp.check_gap()
            self.assertEqual(fa.emitted, [])

    def test_audit_tamper_is_reported(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            sp, fa = self.make(d)
            log = audit.AuditLog(Path(d) / "audit.log")
            log.handle(Alert("HIGH", "EDR", "e"))
            log.handle(Alert("HIGH", "EDR", "f"))
            sp.audit_log = log
            Path(log.path).write_text(Path(log.path).read_text().replace('"e"', '"z"'))
            self.run_check(sp, d, now=time.time() + 1000)
            self.assertEqual(fa.emitted[-1].title, "Audit log failed verification")


# ----------------------------------------------------------------------------------------- SIEM export
class SiemTests(unittest.TestCase):
    def alert(self):
        return Alert("CRITICAL", "EDR", "Encoded PowerShell command", "cmd | with=equals\nnewline",
                     pid=42, path="C:\\x.exe", remote_ip="203.0.113.5")

    def test_cef_format_and_escaping(self):
        line = siem.to_cef(self.alert(), host="pc1")
        self.assertTrue(line.startswith("CEF:0|Defendra|Defendra|"))
        header = line.split("|")
        self.assertEqual(header[6], "10")                           # CRITICAL
        self.assertIn("dvchost=pc1", line)
        self.assertIn("src=203.0.113.5", line)
        self.assertIn("cs1=T1059.001", line)
        self.assertIn("\\=equals", line)                            # '=' escaped in extension values
        self.assertNotIn("\n", line)
        self.assertEqual(siem._hdr("a|b"), "a\\|b")

    def test_json_line(self):
        j = json.loads(siem.to_json(self.alert(), host="pc1"))
        self.assertEqual((j["host"], j["mitre_technique"], j["severity"]), ("pc1", "T1059.001", "CRITICAL"))

    def test_disabled_and_misconfigured(self):
        self.assertFalse(siem.SiemExporter({}).active)
        s = siem.SiemExporter({"siem": {"enabled": True}})
        self.assertFalse(s.active)
        self.assertTrue(s.problems)
        self.assertTrue(siem.validate({"enabled": True, "jsonl_path": "x", "syslog_proto": "ftp"}))

    def test_jsonl_file_export(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            s = siem.SiemExporter({"siem": {"enabled": True, "jsonl_path": str(Path(d) / "sub" / "out.jsonl")}})
            s.send(self.alert())
            s.send(self.alert())
            lines = (Path(d) / "sub" / "out.jsonl").read_text().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIsNone(s.limited)

    def test_syslog_udp_delivers_cef(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        srv.settimeout(3)
        s = siem.SiemExporter({"siem": {"enabled": True, "syslog_host": "127.0.0.1", "syslog_port": srv.getsockname()[1]}})
        s.start()
        s.handle(self.alert())
        data, _ = srv.recvfrom(9000)
        srv.close()
        s.stop()
        self.assertTrue(data.startswith(b"<134>"))
        self.assertIn(b"CEF:0|Defendra", data)

    def test_failure_is_reported_as_type_only(self):
        s = siem.SiemExporter({"siem": {"enabled": True, "syslog_host": "secret-collector.internal", "syslog_proto": "tcp",
                                        "syslog_port": 1}})
        with mock.patch("socket.create_connection", side_effect=OSError("secret-collector.internal refused")):
            s.send(self.alert())
        self.assertEqual(s.limited, "SIEM export failed: OSError")
        self.assertNotIn("secret-collector", s.limited)

    def test_full_queue_never_blocks(self):
        s = siem.SiemExporter({"siem": {"enabled": True, "jsonl_path": "x"}})
        start = time.time()
        for _ in range(2000):
            s.handle(self.alert())                                   # worker not started
        self.assertLess(time.time() - start, 1.0)
        self.assertIn("queue full", s.limited)


if __name__ == "__main__":
    unittest.main()
