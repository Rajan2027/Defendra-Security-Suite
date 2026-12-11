import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import ui_model
from defendra.alerts import Alert, AlertManager
from defendra.triage import Triage, fingerprint, MAX_SNOOZE_SECONDS, MAX_NOTE
from defendra.remote_alerts import RemoteNotifier


def A(sev="HIGH", title="Thing", ts=None, **kw):
    return Alert(sev, kw.pop("source", "EDR"), title, kw.pop("detail", ""), ts=ts or time.time(), **kw)


class TriageUnit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.path = Path(self.tmp.name) / "triage.json"
        self.t = Triage(self.path)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fingerprint_ignores_pid_and_time(self):
        self.assertEqual(fingerprint(A(pid=1, path="/x")), fingerprint(A(pid=2, path="/x", ts=5)))
        self.assertNotEqual(fingerprint(A(path="/x")), fingerprint(A(path="/y")))
        self.assertNotEqual(fingerprint(A(title="a")), fingerprint(A(title="b")))
        self.assertNotEqual(fingerprint(A(source="EDR")), fingerprint(A(source="HIDS")))

    def test_acknowledge_covers_earlier_not_later_alerts(self):
        old = A(ts=time.time() - 100)
        self.t.acknowledge(old)
        self.assertTrue(self.t.is_acknowledged(old))
        self.assertFalse(self.t.is_acknowledged(A(ts=time.time() + 50)))      # a new occurrence counts again
        self.assertEqual(self.t.label(old), "Acknowledged")

    def test_snooze_window(self):
        a = A()
        self.assertTrue(self.t.snooze(a, 3600, now=1000))
        self.assertTrue(self.t.is_snoozed(a, now=1000 + 3599))
        self.assertFalse(self.t.is_snoozed(a, now=1000 + 3601))

    def test_critical_can_never_be_snoozed(self):
        c = A("CRITICAL")
        self.assertFalse(self.t.snooze(c, 3600))
        self.assertFalse(self.t.is_snoozed(c))
        self.t.state[fingerprint(c)] = {"ack": None, "until": time.time() + 999, "note": ""}   # even a hand-edited file
        self.assertFalse(self.t.is_snoozed(c))
        self.assertNotEqual(self.t.label(c), "Snoozed")

    def test_snooze_is_capped_and_validated(self):
        a = A()
        self.t.snooze(a, 10 ** 12, now=0)
        self.assertEqual(self.t.state[fingerprint(a)]["until"], MAX_SNOOZE_SECONDS)
        for bad in (0, -5):
            self.assertFalse(self.t.snooze(A(title="other"), bad))

    def test_snooze_matches_one_fingerprint_only(self):
        self.t.snooze(A(title="Thing", path="/a"), 3600)
        self.assertFalse(self.t.is_snoozed(A(title="Thing", path="/b")))
        self.assertFalse(self.t.is_snoozed(A(title="Other", path="/a")))

    def test_unsnooze(self):
        a = A()
        self.t.snooze(a, 3600)
        self.t.unsnooze(a)
        self.assertFalse(self.t.is_snoozed(a))

    def test_notes_limited_and_removable(self):
        a = A()
        self.t.set_note(a, "x" * 5000)
        self.assertEqual(len(self.t.note_for(a)), MAX_NOTE)
        self.t.set_note(a, "")
        self.assertEqual(self.t.note_for(a), "")
        self.assertNotIn(fingerprint(a), self.t.state)

    def test_persists_across_restart_and_file_is_private(self):
        a = A(path="/p")
        self.t.snooze(a, 3600)
        self.t.set_note(a, "known backup job")
        t2 = Triage(self.path)
        self.assertTrue(t2.is_snoozed(a))
        self.assertEqual(t2.note_for(a), "known backup job")
        if os.name == "posix":
            self.assertEqual(oct(self.path.stat().st_mode & 0o777), "0o600")

    def test_corrupt_file_resets_visibly_not_silently(self):
        for junk in ("{not json", "[1,2]", '"str"'):
            self.path.write_text(junk)
            t = Triage(self.path)
            self.assertEqual(t.state, {})
            self.assertTrue(t.problem)

    def test_hand_edited_garbage_values_are_cleaned(self):
        self.path.write_text(json.dumps({"EDR|x||": {"ack": "yes", "until": [1], "note": 7}, 5: 1, "k": "v"}))
        t = Triage(self.path)
        self.assertEqual(t.state, {"EDR|x||": {"ack": None, "until": None, "note": "7"}})

    def test_unwritable_location_reports_failure(self):
        t = Triage(Path(self.tmp.name) / "file" / "triage.json")
        (Path(self.tmp.name) / "file").write_text("x")                       # parent is a file
        self.assertFalse(t.acknowledge(A()))
        self.assertTrue(t.problem)

    def test_entry_count_is_bounded(self):
        for i in range(2300):
            self.t.state[f"k{i}"] = {"ack": 1.0, "until": None, "note": ""}
        self.t.acknowledge(A(title="fresh"))
        self.assertLessEqual(len(self.t.state), 2000)
        self.assertIn(fingerprint(A(title="fresh")), self.t.state)


class ManagerIntegration(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        d = Path(self.tmp.name)
        self.patches = [mock.patch("defendra.config.DB_PATH", d / "a.db"), mock.patch("defendra.config.DATA_DIR", d)]
        for p in self.patches:
            p.start()
        self.m = AlertManager({"alert_dedupe_seconds": 0, "desktop_notifications": True})
        self.seen = []
        self.m.subscribe(self.seen.append)

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def test_snoozed_alert_is_flagged_but_still_stored_and_delivered(self):
        self.m.triage.snooze(A(title="Noisy"), 3600)
        with mock.patch.object(AlertManager, "_notify") as notify:
            self.m.emit(A(title="Noisy"))
            self.m.emit(A(title="Quiet"))
        self.assertEqual([x.snoozed for x in self.seen], [True, False])      # audit/SIEM/fleet subscribers still receive it
        self.assertEqual(notify.call_count, 1)                                # only the non-snoozed one notified
        self.assertEqual(len(self.m.history()), 2)                            # and both are in the database

    def test_critical_is_never_snoozed_through_the_manager(self):
        self.m.triage.state[fingerprint(A("CRITICAL", "Bad"))] = {"ack": None, "until": time.time() + 9999, "note": ""}
        with mock.patch.object(AlertManager, "_notify") as notify:
            self.m.emit(A("CRITICAL", "Bad"))
        self.assertFalse(self.seen[0].snoozed)
        self.assertEqual(notify.call_count, 1)

    def test_remote_notifier_skips_snoozed_only(self):
        rn = RemoteNotifier({"remote_alerts": {"enabled": False}}, self.m)
        rn.active = True
        rn.s = {"min_severity": "LOW"}
        self.m.triage.snooze(A(title="Noisy"), 3600)
        with mock.patch.object(AlertManager, "_notify"):
            self.m.emit(A(title="Noisy"))
            self.m.emit(A(title="Loud"))
        for a in self.seen:
            rn.handle(a)
        self.assertEqual([x.title for x in list(rn.q.queue)], ["Loud"])


class ModelTests(unittest.TestCase):
    def test_open_alerts_respects_triage(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            t = Triage(Path(d) / "t.json")
            now = time.time()
            ack, snz, plain = A(title="a", ts=now - 5), A(title="s", ts=now - 4), A(title="p", ts=now - 3)
            t.acknowledge(ack)
            t.snooze(snz, 3600)
            got = ui_model.open_alerts([ack, snz, plain], 0, t)
            self.assertEqual([x.title for x in got], ["p"])
            self.assertEqual(len(ui_model.open_alerts([ack, snz, plain], 0)), 3)      # no triage object: unchanged behaviour

    def test_status_goes_quiet_when_everything_is_triaged_but_critical_stays(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            t = Triage(Path(d) / "t.json")
            crit = A("CRITICAL", "c", ts=time.time() - 5)
            high = A("HIGH", "h", ts=time.time() - 5)
            t.snooze(high, 3600)
            t.snooze(crit, 3600)                                                      # refused
            head, reason, _ = ui_model.overall_status({}, [high, crit], 0, t)
            self.assertEqual(head, "Action needed")
            self.assertIn("1 unacknowledged", reason)

    def test_group_alerts_collapses_repeats_within_window(self):
        now = 10000.0
        al = [A("MEDIUM", "Scan", ts=now, remote_ip="1.1.1.1"), A("HIGH", "Scan", ts=now - 60, remote_ip="1.1.1.1"),
              A("MEDIUM", "Scan", ts=now - 120, remote_ip="1.1.1.1"), A("MEDIUM", "Scan", ts=now - 99999, remote_ip="1.1.1.1")]
        al.insert(1, A("LOW", "Scan", ts=now - 30, remote_ip="2.2.2.2"))                  # newest first, as the dashboard keeps them
        g = ui_model.group_alerts(al)
        self.assertEqual([(x["count"], x["severity"], x["alert"].remote_ip) for x in g],
                         [(3, "HIGH", "1.1.1.1"), (1, "LOW", "2.2.2.2"), (1, "MEDIUM", "1.1.1.1")])
        self.assertEqual((g[0]["first_ts"], g[0]["last_ts"]), (now - 120, now))
        self.assertEqual(sum(x["count"] for x in g), len(al))                           # nothing is lost

    def test_group_empty(self):
        self.assertEqual(ui_model.group_alerts([]), [])


if __name__ == "__main__":
    unittest.main()
