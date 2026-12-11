"""Behavioural ransomware detection, exercised with real files: harmless simulations only (random bytes, renames, notes)."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock


sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import attack
from defendra.ransomware import RansomwareMonitor, looks_random, magic_label
from defendra.response import ResponseEngine

PDF = b"%PDF-1.7\n" + b"hello world, this is a normal pdf body. " * 60
DOCX = b"PK\x03\x04" + b"\x14\x00\x06\x00" + b"word/document.xml " * 80
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" * 50
TEXT = (b"Meeting notes for the quarter. Action items and decisions follow. " * 40)


class FakeAlerts:
    def __init__(self):
        self.emitted = []

    def emit(self, a):
        self.emitted.append(a)

    def titles(self):
        return [a.title for a in self.emitted]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.root = Path(self.tmp.name)
        self.docs = self.root / "Documents"
        for sub in ("a", "b", "c", "d"):
            (self.docs / sub).mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def populate(self, n=40):
        files = []
        for i in range(n):
            kind = [("pdf", PDF), ("docx", DOCX), ("png", PNG), ("txt", TEXT)][i % 4]
            p = self.docs / "abcd"[i % 4] / f"file{i}.{kind[0]}"
            p.write_bytes(kind[1])
            files.append(p)
        return files

    def monitor(self, responder=None, **s):
        fa = FakeAlerts()
        m = RansomwareMonitor({"ransomware_watch_dirs": [str(self.docs)], "ransomware": s}, fa, responder)
        m.check_once(now=1000.0)                         # baseline
        return m, fa

    @staticmethod
    def bump(p):                                         # make sure mtime differs even on coarse filesystems
        st = p.stat()
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000_000))


class EncryptionInPlaceTests(Base):
    def test_documents_overwritten_with_random_data_are_critical(self):
        files = self.populate()
        resp = mock.MagicMock()
        m, fa = self.monitor(resp)
        for p in files[:20]:
            p.write_bytes(os.urandom(len(p.read_bytes()) or 4096))
            self.bump(p)
        m.check_once(now=1010.0)
        self.assertIn("Possible ransomware: files being encrypted", fa.titles())
        crit = [a for a in fa.emitted if a.severity == "CRITICAL"][0]
        self.assertEqual((crit.source, attack.technique_for(crit.title)), ("HIDS", "T1486"))
        resp.on_ransomware_behavior.assert_called_once()
        self.assertTrue(set(resp.on_ransomware_behavior.call_args.args[0]) <= {str(p) for p in files})

    def test_plain_text_files_turning_to_random_are_detected_even_without_a_magic_header(self):
        files = [self.docs / "a" / f"n{i}.txt" for i in range(12)]
        for p in files:
            p.write_bytes(TEXT)
        m, fa = self.monitor()
        for p in files:
            p.write_bytes(os.urandom(4096))
            self.bump(p)
        m.check_once(now=1010.0)
        self.assertIn("Possible ransomware: files being encrypted", fa.titles())

    def test_a_few_corrupted_files_are_not_enough(self):
        files = self.populate()
        m, fa = self.monitor()
        for p in files[:3]:
            p.write_bytes(os.urandom(2000))
            self.bump(p)
        m.check_once(now=1010.0)
        self.assertEqual(fa.emitted, [])

    def test_evidence_across_several_polls_adds_up_inside_the_window(self):
        files = self.populate()
        m, fa = self.monitor()
        for i, p in enumerate(files[:12]):
            p.write_bytes(os.urandom(3000))
            self.bump(p)
            if i % 4 == 3:
                m.check_once(now=1010.0 + i)
        self.assertIn("Possible ransomware: files being encrypted", fa.titles())

    def test_old_evidence_outside_the_window_is_forgotten(self):
        files = self.populate()
        m, fa = self.monitor(window_seconds=60)
        for p in files[:5]:
            p.write_bytes(os.urandom(3000))
            self.bump(p)
        m.check_once(now=1010.0)
        for p in files[5:10]:
            p.write_bytes(os.urandom(3000))
            self.bump(p)
        m.check_once(now=5000.0)
        self.assertEqual(fa.emitted, [])

    def test_cooldown_prevents_alert_storms(self):
        files = self.populate()
        m, fa = self.monitor()
        for round_ in range(3):
            for p in files[round_ * 10:(round_ + 1) * 10]:
                p.write_bytes(os.urandom(3000))
                self.bump(p)
            m.check_once(now=1010.0 + round_ * 10)
        self.assertEqual(fa.titles().count("Possible ransomware: files being encrypted"), 1)


class LegitimateActivityTests(Base):
    def test_normal_saves_with_intact_headers_are_quiet(self):
        files = self.populate()
        m, fa = self.monitor()
        for p in files:                                   # everyone edits: same formats, new content
            p.write_bytes(p.read_bytes() + b" edited")
            self.bump(p)
        m.check_once(now=1010.0)
        self.assertEqual([t for t in fa.titles() if "ransomware" in t.lower()], [])

    def test_compressed_formats_are_not_judged_by_entropy_alone(self):
        zips = [self.docs / "a" / f"z{i}.zip" for i in range(12)]
        for p in zips:
            p.write_bytes(b"PK\x03\x04" + os.urandom(3000))
        m, fa = self.monitor()
        for p in zips:
            p.write_bytes(b"PK\x03\x04" + os.urandom(3500))            # re-compressed, header intact
            self.bump(p)
        m.check_once(now=1010.0)
        self.assertEqual(fa.emitted, [])

    def test_mass_modification_alone_is_high_not_critical_and_never_triggers_response(self):
        files = [self.docs / "a" / f"f{i}.txt" for i in range(160)]
        for p in files:
            p.write_bytes(TEXT)
        resp = mock.MagicMock()
        m, fa = self.monitor(resp, mass_modified_files=150)
        for p in files:
            p.write_bytes(TEXT + b"x")                                  # a sync/backup tool touching everything
            self.bump(p)
        m.check_once(now=1010.0)
        self.assertEqual([(a.severity, a.title) for a in fa.emitted], [("HIGH", "Mass file modification")])
        resp.on_ransomware_behavior.assert_not_called()

    def test_new_files_with_a_normal_extension_are_fine(self):
        self.populate()
        m, fa = self.monitor()
        for i in range(40):
            (self.docs / "a" / f"new{i}.pdf").write_bytes(PDF)
        m.check_once(now=1010.0)
        self.assertEqual(fa.emitted, [])


class EncryptAndRenameTests(Base):
    def test_known_ransomware_extension(self):
        self.populate()
        m, fa = self.monitor()
        for i in range(6):
            (self.docs / "a" / f"report{i}.docx.locked").write_bytes(os.urandom(500))
        m.check_once(now=1010.0)
        self.assertEqual(fa.titles(), ["Ransomware file extension spreading"])

    def test_never_seen_extension_appearing_en_masse(self):
        self.populate()
        m, fa = self.monitor()
        for i in range(20):
            (self.docs / "b" / f"x{i}.q9z7k").write_bytes(os.urandom(500))
        m.check_once(now=1010.0)
        self.assertEqual(fa.titles(), ["Ransomware file extension spreading"])
        self.assertIn(".q9z7k", fa.emitted[0].detail)

    def test_ransom_note_in_several_folders_is_critical(self):
        self.populate()
        m, fa = self.monitor()
        for sub in "abc":
            (self.docs / sub / "HOW_TO_DECRYPT_FILES.txt").write_text("Your files are encrypted. Pay bitcoin.")
        m.check_once(now=1010.0)
        self.assertEqual([(a.severity, a.title) for a in fa.emitted], [("CRITICAL", "Ransom note dropped in many folders")])

    def test_a_readme_in_one_folder_is_not_a_ransom_note(self):
        self.populate()
        m, fa = self.monitor()
        (self.docs / "a" / "README_how_to_files.txt").write_text("project readme")
        m.check_once(now=1010.0)
        self.assertEqual(fa.emitted, [])


class RobustnessTests(Base):
    def test_unreadable_missing_and_symlinked_content_does_not_crash(self):
        files = self.populate(8)
        try:
            os.symlink(files[0], self.docs / "a" / "link.pdf")
        except OSError:                                              # Windows needs a special privilege to create symlinks
            self.skipTest("this account cannot create symbolic links")
        m, fa = self.monitor()
        files[1].unlink()
        m.check_once(now=1010.0)
        self.assertEqual(fa.emitted, [])

    def test_no_watched_folders_is_reported_as_limited(self):
        fa = FakeAlerts()
        m = RansomwareMonitor({"ransomware_watch_dirs": [str(self.root / "nope")]}, fa)
        self.assertIn("No watched document folders", m.limited)
        m.check_once()
        m.check_once()
        self.assertEqual(fa.emitted, [])

    def test_file_cap_is_reported(self):
        self.populate(20)
        m, fa = self.monitor(max_files=10)
        self.assertIn("first 10 files", m.limited)

    def test_scan_cost_stays_small_for_thousands_of_files(self):
        for i in range(4000):
            (self.docs / "abcd"[i % 4] / f"f{i}.txt").write_bytes(b"x" * 64)
        m, fa = self.monitor()
        start = time.time()
        m.check_once(now=1010.0)
        self.assertLess(time.time() - start, 3.0)

    def test_helpers(self):
        self.assertEqual(magic_label(PDF), "pdf")
        self.assertIsNone(magic_label(b"plain"))
        self.assertTrue(looks_random(os.urandom(4096), ".txt"))
        self.assertFalse(looks_random(os.urandom(4096), ".zip"))
        self.assertFalse(looks_random(TEXT, ".txt"))
        self.assertFalse(looks_random(b"short", ".txt"))

    def test_engine_reports_the_module(self):
        from defendra import ui_model
        self.assertIn("RANSOM", ui_model.MODULE_LABELS)


class ResponseHookTests(unittest.TestCase):
    def setUp(self):
        self.procs = []
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)

    def tearDown(self):
        for p in self.procs:
            p.kill()
        self.tmp.cleanup()

    def holder(self, path):
        p = subprocess.Popen([sys.executable, "-c", f"import time; f=open({str(path)!r},'wb'); time.sleep(60)"])
        self.procs.append(p)
        time.sleep(0.5)
        return p

    def eng(self, mode="auto"):
        fa = FakeAlerts()
        return ResponseEngine({"response_mode": mode, "protected_process_names": []}, fa), fa

    def test_exactly_one_holder_is_stopped(self):
        f = Path(self.tmp.name) / "victim.docx"
        p = self.holder(f)
        eng, fa = self.eng()
        eng.on_ransomware_behavior([str(f)])
        p.wait(3)
        self.assertIsNotNone(p.poll())
        self.assertEqual(fa.emitted[-1].title, "Process terminated")

    def test_two_holders_means_alert_only(self):
        f1, f2 = Path(self.tmp.name) / "a.docx", Path(self.tmp.name) / "b.docx"
        p1, p2 = self.holder(f1), self.holder(f2)
        eng, fa = self.eng()
        eng.on_ransomware_behavior([str(f1), str(f2)])
        self.assertIsNone(p1.poll())
        self.assertIsNone(p2.poll())
        self.assertEqual(fa.emitted[-1].title, "Ransomware suspected but writer not identified")
        self.assertIn("2 programs", fa.emitted[-1].detail)

    def test_nobody_holding_the_files_means_alert_only(self):
        eng, fa = self.eng()
        eng.on_ransomware_behavior(["/nonexistent/x.docx"])
        self.assertEqual(fa.emitted[-1].title, "Ransomware suspected but writer not identified")

    def test_alert_only_mode_touches_nothing(self):
        f = Path(self.tmp.name) / "victim.docx"
        p = self.holder(f)
        eng, fa = self.eng("alert_only")
        eng.on_ransomware_behavior([str(f)])
        self.assertIsNone(p.poll())
        self.assertEqual(fa.emitted, [])


if __name__ == "__main__":
    unittest.main()
