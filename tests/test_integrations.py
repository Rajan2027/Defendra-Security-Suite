"""Tests for the real-engine adapters. The tools themselves (ClamAV, Sysmon, ...) are not needed: each adapter's
parsing and decision logic is tested on realistic sample output, and the plumbing with small fakes."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import integrations
from defendra.integrations import clamav, defender, osquery, suricata, sysmon, yara_engine
from defendra.malware_scanner import MalwareScanner


class FakeAlerts:
    def __init__(self):
        self.emitted = []

    def emit(self, a):
        self.emitted.append(a)
        return True


# --------------------------------------------------------------------------------------------- ClamAV
class ClamAVTests(unittest.TestCase):
    OUT = ("C:\\Users\\bob\\Downloads\\eicar.com: Win.Test.EICAR_HDB-1 FOUND\n"
           "/home/bob/dl/tool.exe: PUA.Win.Packer.Upx FOUND\n"
           "/home/bob/dl/clean.txt: OK\n")

    def test_parse_handles_windows_paths_and_ignores_clean_lines(self):
        self.assertEqual(clamav.parse_clamscan(self.OUT), [
            ("C:\\Users\\bob\\Downloads\\eicar.com", "Win.Test.EICAR_HDB-1"),
            ("/home/bob/dl/tool.exe", "PUA.Win.Packer.Upx")])
        self.assertEqual(clamav.parse_clamscan(""), [])

    def test_severity_pua_and_heuristics_are_weaker(self):
        self.assertEqual(clamav.severity_for("Win.Test.EICAR_HDB-1"), "HIGH")
        self.assertEqual(clamav.severity_for("PUA.Win.Packer.Upx"), "MEDIUM")
        self.assertEqual(clamav.severity_for("Heuristics.Broken.Executable"), "MEDIUM")

    def test_scan_files_uses_one_batch_call_and_returns_findings(self):
        with mock.patch.object(clamav, "find_exe", return_value="clamscan"):
            c = clamav.ClamAV({})
        with mock.patch.object(clamav, "run", return_value=(1, self.OUT, "")) as run:
            findings = c.scan_files([Path("a"), Path("b"), Path("c")])
        self.assertEqual(run.call_count, 1)                       # never one process per file
        self.assertTrue(any(a.startswith("--file-list=") for a in run.call_args.args[0]))
        self.assertEqual([f.severity for f in findings], ["HIGH", "MEDIUM"])
        self.assertTrue(findings[0].name.startswith("ClamAV: "))
        self.assertIsNone(c.note)

    def test_missing_database_is_reported_not_hidden(self):
        with mock.patch.object(clamav, "find_exe", return_value="clamscan"):
            c = clamav.ClamAV({})
        with mock.patch.object(clamav, "run", return_value=(2, "", "ERROR: No supported database files found")):
            self.assertEqual(c.scan_files([Path("a")]), [])
        self.assertIn("could not scan", c.note)

    def test_not_installed_does_nothing(self):
        with mock.patch.object(clamav, "find_exe", return_value=None):
            c = clamav.ClamAV({})
        self.assertEqual(c.scan_files([Path("a")]), [])

    def test_scanner_surfaces_a_batch_engine_note_as_limited(self):
        with mock.patch.object(clamav, "find_exe", return_value="clamscan"):
            c = clamav.ClamAV({})
        c.note = "ClamAV could not scan: no database"
        sc = MalwareScanner({"max_scan_size_mb": 1, "scan_dirs": [], "entropy_threshold": 7.4}, FakeAlerts())
        self.assertIsNone(sc.limited)
        sc.batch_engines.append(c.scan_files)
        self.assertIn("no database", sc.limited)


# --------------------------------------------------------------------------------------------- YARA
class YaraTests(unittest.TestCase):
    def test_severity_from_name_or_score(self):
        r = yara_engine.rule_severity
        self.assertEqual(r({"severity": "critical"}), "CRITICAL")
        self.assertEqual(r({"score": 95}), "CRITICAL")
        self.assertEqual(r({"score": "75"}), "HIGH")
        self.assertEqual(r({"score": 50}), "MEDIUM")
        self.assertEqual(r({"score": 10}), "LOW")
        self.assertEqual(r({}), "HIGH")
        self.assertEqual(r({"severity": "nonsense", "score": "x"}), "HIGH")

    @unittest.skipIf(yara_engine.yara is None, "yara-python not installed")
    def test_real_rules_match_and_a_broken_rule_does_not_disable_the_rest(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            (Path(d) / "good.yar").write_text('rule Demo_Marker { meta: severity = "high" description = "demo" '
                                              'strings: $a = "DEFENDRA-YARA-DEMO" condition: $a }')
            (Path(d) / "broken.yar").write_text("rule Broken { this is not valid yara }")
            target = Path(d) / "sample.bin"
            target.write_bytes(b"xx DEFENDRA-YARA-DEMO xx")
            clean = Path(d) / "clean.bin"
            clean.write_bytes(b"nothing here")
            eng = yara_engine.YaraEngine({"yara_rules_dir": d})
            self.assertEqual(eng.count, 1)
            self.assertEqual(eng.failed, ["broken.yar"])
            hits = eng.scan_file(target)
            self.assertEqual([(h.severity, h.name) for h in hits], [("HIGH", "YARA: Demo_Marker")])
            self.assertEqual(eng.scan_file(clean), [])

    def test_missing_rules_folder_is_a_note_not_an_error(self):
        eng = yara_engine.YaraEngine({"yara_rules_dir": "/nonexistent/rules"})
        self.assertIsNone(eng.rules)
        self.assertTrue(eng.note)


# --------------------------------------------------------------------------------------------- Defender
class DefenderTests(unittest.TestCase):
    MSG = ("Microsoft Defender Antivirus has detected malware or other potentially unwanted software.\n"
           "For more information please see the following:\n"
           "https://go.microsoft.com/fwlink/?linkid=37020&name=Virus:DOS/EICAR_Test_File\n"
           "\tName: Virus:DOS/EICAR_Test_File\n\tID: 2147519003\n\tSeverity: Severe\n\tCategory: Virus\n"
           "\tPath: file:_C:\\Users\\bob\\Downloads\\eicar.com\n\tDetection Origin: Local machine\n")

    def test_message_parsing(self):
        info = defender.parse_defender_message(self.MSG)
        self.assertEqual(info["name"], "Virus:DOS/EICAR_Test_File")
        self.assertEqual(info["severity"], "Severe")
        self.assertEqual(info["path"], "C:\\Users\\bob\\Downloads\\eicar.com")

    def test_detection_becomes_a_critical_malware_alert_with_the_path(self):
        a = defender.defender_alert({"Id": 1116, "Message": self.MSG})
        self.assertEqual((a.severity, a.source), ("CRITICAL", "MALWARE"))
        self.assertIn("EICAR_Test_File", a.title)
        self.assertEqual(a.path, "C:\\Users\\bob\\Downloads\\eicar.com")

    def test_alert_carries_the_time_defender_logged_it_and_the_file_name(self):
        import time as _t
        when = _t.time() - 300
        a = defender.defender_alert({"Id": 1116, "Message": self.MSG, "Epoch": int(when)})
        self.assertAlmostEqual(a.ts, int(when), delta=1)                    # not the moment Defendra happened to read it
        self.assertTrue(a.title.endswith("(eicar.com)"), a.title)           # two detections of different files read differently
        b = defender.defender_alert({"Id": 1116, "Message": self.MSG.replace("eicar.com", "other.exe"), "Epoch": int(when)})
        self.assertNotEqual(a.title, b.title)

    def test_missing_or_absurd_event_times_fall_back_to_now(self):
        import time as _t
        for bad in (None, "x", True, -5, 0, _t.time() + 10_000, _t.time() - 30 * 86400):
            a = defender.defender_alert({"Id": 1116, "Message": self.MSG, "Epoch": bad})
            self.assertAlmostEqual(a.ts, _t.time(), delta=5, msg=bad)

    def test_file_name_label_is_safe(self):
        self.assertEqual(defender._file_label(""), "")
        self.assertEqual(defender._file_label(None), "")
        self.assertEqual(defender._file_label("C:\\a\\b\\x\u202ey.exe\x00\n"), " (xy.exe)")   # control and direction-override characters dropped
        self.assertLessEqual(len(defender._file_label("/tmp/" + "a" * 500)), 70)

    def test_severity_mapping_and_action_event(self):
        for word, sev in (("High", "HIGH"), ("Moderate", "MEDIUM"), ("Low", "LOW")):
            self.assertEqual(defender.defender_alert({"Id": 1116, "Message": f"Name: X\nSeverity: {word}"}).severity, sev)
        a = defender.defender_alert({"Id": 1117, "Message": "Name: X\nAction: Quarantine"})
        self.assertEqual((a.severity, a.detail), ("LOW", "Quarantine"))

    def test_powershell_json_shapes(self):
        self.assertEqual(defender.parse_json_records(""), [])
        self.assertEqual(defender.parse_json_records('{"RecordId":1}'), [{"RecordId": 1}])
        self.assertEqual(len(defender.parse_json_records('[{"RecordId":1},{"RecordId":2}]')), 2)

    def test_poll_alerts_once_and_reports_protection_off(self):
        fa = FakeAlerts()
        d = defender.Defender({}, fa)
        events = json.dumps({"RecordId": 7, "Id": 1116, "Message": self.MSG})
        status = json.dumps({"RealTimeProtectionEnabled": False, "AntivirusSignatureAge": 12})
        with mock.patch.object(defender.Defender, "_ps", side_effect=lambda s: events if "Get-WinEvent" in s else status):
            d.poll()
            d.poll()                                          # same record id again: no duplicate alert
        self.assertEqual(len(fa.emitted), 1)
        self.assertIn("Real-time protection is off", d.limited)
        self.assertIn("12 days old", d.limited)

    def test_not_windows_is_not_found(self):
        with mock.patch.object(defender.config, "IS_WINDOWS", False):
            self.assertFalse(defender.Defender.detect({})[0])


# --------------------------------------------------------------------------------------------- Sysmon
XML_PROC = (r'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            r'<Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><EventRecordID>101</EventRecordID></System>'
            r'<EventData><Data Name="ProcessId">4242</Data>'
            r'<Data Name="Image">C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe</Data>'
            r'<Data Name="CommandLine">powershell.exe -NoP -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA</Data>'
            r'<Data Name="User">PC\bob</Data>'
            r'<Data Name="ParentImage">C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE</Data></EventData></Event>')
XML_NET = (r'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
           r'<EventID>3</EventID><EventRecordID>102</EventRecordID></System><EventData>'
           r'<Data Name="ProcessId">77</Data><Data Name="Image">C:\Users\bob\AppData\Local\Temp\x.exe</Data>'
           r'<Data Name="Initiated">true</Data><Data Name="DestinationIp">8.8.8.8</Data>'
           r'<Data Name="DestinationPort">4444</Data></EventData></Event>')


class SysmonTests(unittest.TestCase):
    def test_xml_parsing_handles_multiple_events_and_declaration(self):
        events = sysmon.parse_sysmon_xml('<?xml version="1.0"?>' + XML_PROC + "\n" + XML_NET)
        self.assertEqual([(e["id"], e["record"]) for e in events], [(1, 101), (3, 102)])
        self.assertEqual(events[0]["data"]["ProcessId"], "4242")
        self.assertEqual(sysmon.parse_sysmon_xml(""), [])

    def test_encoded_powershell_from_word_is_flagged_twice(self):
        data = sysmon.parse_sysmon_xml(XML_PROC)[0]["data"]
        hits = sysmon.evaluate_process_event(data, ("\\temp\\",))
        titles = [t for _, t in hits]
        self.assertIn("Encoded PowerShell command", titles)
        self.assertTrue(any(t.startswith("Document app spawned a shell") for t in titles))

    def test_ordinary_process_is_not_flagged(self):
        data = {"Image": r"C:\Windows\System32\notepad.exe", "CommandLine": "notepad.exe notes.txt",
                "ParentImage": r"C:\Windows\explorer.exe"}
        self.assertEqual(sysmon.evaluate_process_event(data, ("\\temp\\",)), [])

    def test_process_from_temp_folder(self):
        data = {"Image": r"C:\Users\bob\AppData\Local\Temp\x.exe", "CommandLine": "x.exe"}
        self.assertEqual(sysmon.evaluate_process_event(data, ("\\appdata\\local\\temp",)),
                         [("MEDIUM", "Process running from temp/download location")])

    def test_network_rules(self):
        data = sysmon.parse_sysmon_xml(XML_NET)[0]["data"]
        self.assertEqual(sysmon.evaluate_network_event(data, (4444,), ()), [("HIGH", "Outbound connection to suspicious port 4444", "8.8.8.8")])
        self.assertEqual(sysmon.evaluate_network_event(data, (), {"8.8.8.8"})[0][0], "CRITICAL")
        self.assertEqual(sysmon.evaluate_network_event({**data, "DestinationIp": "192.168.1.5"}, (4444,), ()), [])
        self.assertEqual(sysmon.evaluate_network_event({**data, "Initiated": "false"}, (4444,), ()), [])

    def test_poll_starts_from_now_then_alerts_only_on_new_events(self):
        fa = FakeAlerts()
        s = sysmon.Sysmon({"suspicious_exec_dirs": [], "suspicious_ports": [4444]}, fa, responder=None)
        calls = []

        def fake_query(xpath, count, newest_first=False):
            calls.append(xpath)
            if newest_first:
                return [{"id": 1, "record": 100, "data": {}}]
            return sysmon.parse_sysmon_xml(XML_PROC)
        with mock.patch.object(sysmon.Sysmon, "_query", side_effect=fake_query):
            s.poll()                                           # establishes the high-water mark, no alerts
            self.assertEqual(fa.emitted, [])
            s.poll()
        self.assertIn("EventRecordID>100", calls[1])
        self.assertEqual(s.last, 101)
        self.assertTrue(fa.emitted and fa.emitted[0].pid == 4242)

    def test_no_response_against_a_reused_process_id(self):
        fa = FakeAlerts()
        resp = mock.MagicMock()
        s = sysmon.Sysmon({"suspicious_exec_dirs": []}, fa, responder=resp)
        data = sysmon.parse_sysmon_xml(XML_PROC)[0]["data"]
        with mock.patch.object(sysmon.Sysmon, "_still_that_process", return_value=False):
            s._process(data)
        resp.on_malicious_process.assert_not_called()          # alerts yes, kill no: the pid may belong to someone else
        self.assertTrue(fa.emitted)
        with mock.patch.object(sysmon.Sysmon, "_still_that_process", return_value=True):
            s._process(data)
        resp.on_malicious_process.assert_called()


# --------------------------------------------------------------------------------------------- Suricata
EVE_ALERT = json.dumps({"timestamp": "2026-12-06T10:00:00.000000+0530", "event_type": "alert", "src_ip": "8.8.8.8",
                        "src_port": 4444, "dest_ip": "192.168.1.10", "dest_port": 445, "proto": "TCP",
                        "alert": {"action": "allowed", "signature_id": 2024897, "signature": "ET MALWARE Suspicious SMB",
                                  "category": "A Network Trojan was detected", "severity": 1}})


class SuricataTests(unittest.TestCase):
    def test_alert_line(self):
        a = suricata.parse_eve_line(EVE_ALERT)
        self.assertEqual((a.severity, a.source, a.remote_ip), ("HIGH", "NETWORK", "8.8.8.8"))
        self.assertEqual(a.title, "Suricata: ET MALWARE Suspicious SMB")
        self.assertIn("sid=2024897", a.detail)

    def test_other_events_and_garbage_are_ignored(self):
        self.assertIsNone(suricata.parse_eve_line(json.dumps({"event_type": "dns"})))
        self.assertIsNone(suricata.parse_eve_line("not json"))
        self.assertIsNone(suricata.parse_eve_line("[1,2]"))

    def test_severity_mapping(self):
        for n, sev in ((1, "HIGH"), (2, "MEDIUM"), (3, "LOW"), (9, "MEDIUM")):
            ev = json.dumps({"event_type": "alert", "alert": {"severity": n, "signature": "x"}})
            self.assertEqual(suricata.parse_eve_line(ev).severity, sev)

    def test_tail_skips_old_history_handles_partial_lines_and_rotation(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            log = Path(d) / "eve.json"
            log.write_text(EVE_ALERT + "\n")                   # old alert from before Defendra started
            fa = FakeAlerts()
            s = suricata.Suricata({"suricata_eve_path": str(log)}, fa)
            s.poll()
            self.assertEqual(fa.emitted, [])                   # history is not replayed
            with open(log, "a") as f:
                f.write(EVE_ALERT)                             # a line still being written (no newline yet)
            s.poll()
            self.assertEqual(fa.emitted, [])
            with open(log, "a") as f:
                f.write("\n")
            s.poll()
            self.assertEqual(len(fa.emitted), 1)
            log.write_text(EVE_ALERT.replace("2024897", "1") + "\n")   # rotated: file is now shorter or different
            s.poll()
            self.assertEqual(len(fa.emitted), 2)

    def test_missing_log_is_a_visible_note(self):
        s = suricata.Suricata({"suricata_eve_path": "/nonexistent/eve.json"}, FakeAlerts())
        with mock.patch.object(suricata, "CANDIDATES", []):
            s.poll()
        self.assertIn("eve.json not found", s.limited)


# --------------------------------------------------------------------------------------------- osquery
class OsqueryTests(unittest.TestCase):
    def test_parse_and_diff(self):
        rows = osquery.parse_osquery_json('[{"name":"a","path":"C:\\\\a.exe"},{"name":"b","path":"C:\\\\b.exe"}]')
        known = {osquery.row_key(rows[0])}
        self.assertEqual(osquery.new_rows(known, rows), [rows[1]])
        self.assertEqual(osquery.parse_osquery_json(""), [])
        self.assertEqual(osquery.parse_osquery_json('{"not":"a list"}'), [])

    def test_severity_is_higher_for_temp_and_download_locations(self):
        self.assertEqual(osquery.severity_for({"path": r"C:\Users\bob\AppData\Roaming\x.exe"}, ("\\appdata\\roaming\\",)), "HIGH")
        self.assertEqual(osquery.severity_for({"path": r"C:\Program Files\App\a.exe"}, ("\\appdata\\roaming\\",)), "MEDIUM")

    def test_first_run_is_baseline_second_run_alerts_on_new_item(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d, mock.patch.object(osquery, "BASELINE_PATH", Path(d) / "b.json"), \
                mock.patch.object(osquery, "find_exe", return_value="osqueryi"):
            fa = FakeAlerts()
            o = osquery.Osquery({"suspicious_exec_dirs": ["\\temp\\"]}, fa)
            state = {"rows": [{"name": "OneDrive", "path": r"C:\Program Files\OneDrive\od.exe"}]}

            def fake_run(cmd, timeout=0):
                sql = cmd[-1]
                rows = state["rows"] if "startup_items" in sql else []
                return 0, json.dumps(rows), ""
            with mock.patch.object(osquery, "run", side_effect=fake_run):
                o.poll()
                self.assertEqual(fa.emitted, [])               # baseline only
                state["rows"].append({"name": "Updater", "path": r"C:\Users\bob\AppData\Local\Temp\u.exe"})
                o.poll()
                o.poll()                                       # the same new item must not alert twice
            self.assertEqual(len(fa.emitted), 1)
            a = fa.emitted[0]
            self.assertEqual((a.severity, a.source, a.title), ("HIGH", "HIDS", "New startup item: Updater"))
            o2 = osquery.Osquery({"suspicious_exec_dirs": []}, FakeAlerts())     # baseline survives a restart
            self.assertIn("startup_items", o2.baseline)

    def test_a_failing_query_is_reported_through_limited(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d, mock.patch.object(osquery, "BASELINE_PATH", Path(d) / "b.json"), \
                mock.patch.object(osquery, "find_exe", return_value="osqueryi"):
            o = osquery.Osquery({}, FakeAlerts())
            with mock.patch.object(osquery, "run", return_value=(1, "", "no such table")):
                with self.assertRaises(RuntimeError):
                    o.poll()


# --------------------------------------------------------------------------------------------- wiring
class WiringTests(unittest.TestCase):
    def scanner(self):
        return MalwareScanner({"max_scan_size_mb": 1, "scan_dirs": [], "entropy_threshold": 7.4}, FakeAlerts())

    def test_missing_tools_are_silent_by_default(self):
        with mock.patch.object(integrations.config, "IS_WINDOWS", False):
            modules, active = integrations.build({"integrations": {}, "yara_rules_dir": "/nonexistent",
                                                  "suricata_eve_path": "/nonexistent/eve.json"},
                                                 FakeAlerts(), None, self.scanner())
        self.assertNotIn("DEFENDER", modules)
        self.assertNotIn("SYSMON", modules)
        self.assertNotIn("OSQUERY", modules)

    def test_off_wins_and_on_shows_the_module_as_limited(self):
        cfg = {"integrations": {"defender": "on", "suricata": "off", "sysmon": "off", "osquery": "off",
                                "yara": "off", "clamav": "off"}}
        with mock.patch.object(integrations.config, "IS_WINDOWS", False):
            modules, active = integrations.build(cfg, FakeAlerts(), None, self.scanner())
        self.assertEqual(list(modules), ["DEFENDER"])
        self.assertEqual(modules["DEFENDER"].limited, "Windows only")

    def test_check_tools_reports_every_engine_with_a_source_when_missing(self):
        with mock.patch.object(integrations.config, "IS_WINDOWS", False):
            rows = integrations.check_tools({"yara_rules_dir": "/nonexistent", "suricata_eve_path": "/nonexistent/x"})
        names = [r[0] for r in rows]
        for expected in ("Microsoft Defender", "Sysmon telemetry", "Suricata network IDS", "osquery persistence watch", "YARA", "ClamAV"):
            self.assertIn(expected, names)
        for name, found, detail, hint in rows:
            if not found:
                self.assertTrue(hint, f"{name} is missing but gives no way to get it")


if __name__ == "__main__":
    unittest.main()
