import http.server
import io
import os
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import feeds as F

try:
    import yara
except ImportError:
    yara = None

FEODO = """################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist
################################################################
# dst_ip
203.0.112.5
45.9.148.1
bad line
10.0.0.5
192.168.1.1
2001:db8::1
8.8.8.8
45.9.148.1
"""
HASHES = "# sha256\n" + "a" * 64 + "\n" + "B" * 64 + "\nnotahash\n" + ("c" * 64) + ",extra,columns\n"


class ParserTests(unittest.TestCase):
    def test_ip_list_keeps_only_public_addresses(self):
        got = F.parse_ip_list(FEODO)
        self.assertEqual(got, {"203.0.112.5", "45.9.148.1"})

    def test_poisoned_feed_cannot_list_resolvers_or_user_safe_ips(self):
        text = "8.8.8.8\n1.1.1.1\n9.9.9.9\n2606:4700:4700::1111\n45.9.148.1\n77.88.99.1\n"
        self.assertEqual(F.parse_ip_list(text, never=["77.88.99.1"]), {"45.9.148.1"})

    def test_ip_with_port_comments_and_csv(self):
        self.assertEqual(F.parse_ip_list('45.9.148.1:443\n"46.9.148.2",x,y\n47.9.148.3 # note\n; x\n'),
                         {"45.9.148.1", "46.9.148.2", "47.9.148.3"})

    def test_private_loopback_multicast_ignored(self):
        self.assertEqual(F.parse_ip_list("127.0.0.1\n169.254.1.1\n224.0.0.1\n100.64.0.1\n0.0.0.0\n::1\nfe80::1\n"), set())

    def test_hash_list(self):
        self.assertEqual(F.parse_hash_list(HASHES), {"a" * 64, "b" * 64, "c" * 64})
        self.assertEqual(F.parse_hash_list("# " + "d" * 64 + "\n"), set())
        self.assertEqual(F.parse_hash_list("d" * 63 + "\n" + "e" * 65 + "\n"), set())


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        d = Path(self.tmp.name)
        self.patches = [mock.patch("defendra.config.DATA_DIR", d), mock.patch("defendra.config.IP_BLOCKLIST_PATH", d / "bad_ips.txt"),
                        mock.patch("defendra.config.HASH_LIST_PATH", d / "bad_hashes.txt")]
        for p in self.patches:
            p.start()
        self.d = d

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def test_apply_and_merge_with_user_lists_without_touching_them(self):
        (self.d / "bad_ips.txt").write_text("# mine\n9.9.9.10\n")
        (self.d / "bad_hashes.txt").write_text("D" * 64 + "\n")
        F.apply_list("feodo", "ips", {"45.9.148.1"})
        F.apply_list("bazaar", "hashes", {"a" * 64})
        self.assertEqual(F.ip_blocklist(), {"9.9.9.10", "45.9.148.1"})
        self.assertEqual(F.hash_blocklist(), {"d" * 64, "a" * 64})
        self.assertEqual((self.d / "bad_ips.txt").read_text(), "# mine\n9.9.9.10\n")

    def test_empty_feed_never_replaces_a_good_list(self):
        F.apply_list("feodo", "ips", {"45.9.148.1"})
        with self.assertRaises(ValueError):
            F.apply_list("feodo", "ips", set())
        self.assertEqual(F.ip_blocklist(), {"45.9.148.1"})

    def test_suspicious_shrink_refused_but_normal_change_allowed(self):
        big = {f"45.9.{i // 250}.{i % 250 + 1}" for i in range(400)}
        F.apply_list("feodo", "ips", big)
        with self.assertRaises(ValueError):
            F.apply_list("feodo", "ips", set(list(big)[:10]))
        self.assertEqual(len(F.ip_blocklist()), 400)
        self.assertEqual(F.apply_list("feodo", "ips", set(list(big)[:300])), 300)

    def test_bad_names_and_kinds_refused(self):
        for name in ("../evil", "A", "", "a b", "x" * 50):
            with self.assertRaises(ValueError):
                F.apply_list(name, "ips", {"45.9.148.1"})
        with self.assertRaises(ValueError):
            F.apply_list("ok", "exe", {"x"})

    def test_missing_dir_is_fine(self):
        self.assertEqual(F.ip_blocklist(), set())
        self.assertEqual(F.hash_blocklist(), set())


class Handler(http.server.BaseHTTPRequestHandler):
    routes = {}
    seen = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        Handler.seen.append((self.path, self.headers.get("Auth-Key")))
        r = Handler.routes.get(self.path)
        if r is None:
            self.send_response(404)
            self.end_headers()
        elif isinstance(r, int):
            self.send_response(r)
            self.end_headers()
        elif isinstance(r, tuple):                                         # redirect
            self.send_response(302)
            self.send_header("Location", r[0])
            self.end_headers()
        else:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(r)


class NetTests(StoreTests):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.other = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        for s in (cls.srv, cls.other):
            threading.Thread(target=s.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.base2 = f"http://localhost:{cls.other.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.other.shutdown()

    def setUp(self):
        super().setUp()
        Handler.routes, Handler.seen = {}, []

    def updater(self, **over):
        s = {"enabled": True, "allow_insecure_http": True, "abusech_auth_key": "SECRETKEY", **over}
        u = F.FeedUpdater({"feeds": s, "never_block_ips": []})
        u.feeds = lambda: [{"name": "feodo", "kind": "ips", "url": self.base + "/ips"},
                           {"name": "bazaar", "kind": "hashes", "url": self.base + "/hashes/{key}", "auth": "abusech"}] + \
                          [e for e in u.s["extra"]]
        return u

    def test_https_required_by_default(self):
        with self.assertRaises(ValueError):
            F.fetch("http://example.com/x")
        with self.assertRaises(ValueError):
            F.fetch("http://127.0.0.1:1/x")                                 # localhost http only in test mode
        with self.assertRaises(ValueError):
            F.fetch("file:///etc/passwd", allow_insecure=True)

    def test_update_all_end_to_end_and_reload_callback(self):
        Handler.routes = {"/ips": FEODO.encode(), "/hashes/SECRETKEY": HASHES.encode()}
        called = []
        u = self.updater()
        u.on_update = lambda: called.append(1)
        res = u.update_all()
        self.assertEqual((res["feodo"]["count"], res["bazaar"]["count"]), (2, 3))
        self.assertEqual(F.ip_blocklist(), {"203.0.112.5", "45.9.148.1"})
        self.assertEqual(called, [1])
        self.assertIsNone(u.limited)
        self.assertTrue((self.d / "feeds" / "meta.json").exists())

    def test_key_goes_only_to_the_feed_that_uses_it(self):
        Handler.routes = {"/ips": FEODO.encode(), "/hashes/SECRETKEY": HASHES.encode()}
        self.updater().update_all()
        self.assertEqual(sorted(p for p, _ in Handler.seen), ["/hashes/SECRETKEY", "/ips"])

    def test_bazaar_feed_only_when_key_set(self):
        self.assertNotIn("malwarebazaar", [f["name"] for f in F.FeedUpdater({"feeds": {}}).feeds()])
        self.assertIn("malwarebazaar", [f["name"] for f in F.FeedUpdater({"feeds": {"abusech_auth_key": "k"}}).feeds()])

    def test_secret_headers_not_forwarded_to_another_host_on_redirect(self):
        Handler.routes = {"/start": (self.base2 + "/final",), "/final": b"ok"}
        F.fetch(self.base + "/start", headers={"Auth-Key": "SECRETKEY"}, allow_insecure=True)
        self.assertEqual([h for p, h in Handler.seen if p == "/start"], ["SECRETKEY"])
        self.assertEqual([h for p, h in Handler.seen if p == "/final"], [None])

    def test_redirect_to_non_https_refused_in_normal_mode(self):
        Handler.routes = {"/ips": ("http://example.com/x",)}
        u = self.updater(allow_insecure_http=False)
        u.s["allow_insecure_http"] = False
        r = u.update_feed({"name": "feodo", "kind": "ips", "url": "https://127.0.0.1:1/x"})
        self.assertTrue(r["error"])

    def test_http_errors_are_reported_without_secrets(self):
        Handler.routes = {"/ips": FEODO.encode(), "/hashes/SECRETKEY": 401}
        u = self.updater()
        u.update_all()
        self.assertIn("abuse.ch Auth-Key", u.limited)
        self.assertNotIn("SECRETKEY", u.limited)
        self.assertEqual(F.ip_blocklist(), {"203.0.112.5", "45.9.148.1"})  # the working feed still updated

    def test_unreachable_reports_type_only(self):
        u = self.updater()
        r = u.update_feed({"name": "feodo", "kind": "ips", "url": "http://127.0.0.1:1/x"})
        self.assertNotIn("127.0.0.1", r["error"])

    def test_oversize_download_refused(self):
        Handler.routes = {"/big": b"x" * 5000}
        with self.assertRaises(ValueError):
            F.fetch(self.base + "/big", max_bytes=1000, allow_insecure=True)

    def test_garbage_feed_keeps_previous_list(self):
        F.apply_list("feodo", "ips", {"45.9.148.1"})
        Handler.routes = {"/ips": b"<html>login page</html>", "/hashes/SECRETKEY": HASHES.encode()}
        u = self.updater()
        u.update_all()
        self.assertIn("no usable", u.results["feodo"]["error"])
        self.assertEqual(F.ip_blocklist(), {"45.9.148.1"})

    def test_extra_feed_validation(self):
        u = F.FeedUpdater({"feeds": {"extra": [{"name": "../x", "kind": "ips", "url": "https://a.b/c"},
                                               {"name": "good", "kind": "ips", "url": "https://a.b/c"},
                                               {"name": "bad2", "kind": "ips", "url": "http://a.b/c"}]}})
        self.assertIn("'../x'", u.problem)
        self.assertEqual([f["name"] for f in u.feeds()][-1], "good")
        self.assertNotIn("../x", [f["name"] for f in u.feeds()])
        self.assertEqual(u.limited, u.problem)

    def test_disabled_updater_does_nothing(self):
        u = F.FeedUpdater({"feeds": {}})
        self.assertFalse(u.enabled)
        t = threading.Thread(target=u.run, daemon=True)
        t.start()
        u.stop()
        t.join(2)
        self.assertFalse(t.is_alive())
        self.assertEqual(Handler.seen, [])


def make_zip(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, c in files.items():
            z.writestr(n, c)
    return b.getvalue()


GOOD_RULE = 'rule Evil_Marker { strings: $a = "EVIL-MARKER-XYZ" condition: $a }\n'


@unittest.skipIf(yara is None, "yara-python not installed")
class YaraPackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.rules = Path(self.tmp.name) / "yara"

    def tearDown(self):
        self.tmp.cleanup()

    def comp(self, p):
        return yara.compile(filepath=p)

    def test_good_rules_installed_bad_rejected_and_paths_ignored(self):
        z = make_zip({"../../evil.yar": GOOD_RULE, "pack/ok.yar": GOOD_RULE.replace("Evil_Marker", "Other"),
                      "pack/broken.yar": "rule {{ nope", "readme.txt": "hi", "/abs/x.yara": GOOD_RULE.replace("Evil_Marker", "Third")})
        good, bad = F.install_yara_pack(z, "yara-forge", self.rules, self.comp)
        self.assertEqual((good, bad), (3, 1))
        files = sorted(p.name for p in (self.rules / "feeds" / "yara-forge").iterdir())
        self.assertEqual(len(files), 3)
        self.assertTrue(all(n[:4].isdigit() for n in files))
        self.assertFalse((Path(self.tmp.name) / "evil.yar").exists())
        self.assertEqual([p.name for p in (self.rules / "feeds").iterdir()], ["yara-forge"])    # no staging leftovers

    def test_all_bad_keeps_previous_pack(self):
        F.install_yara_pack(make_zip({"a.yar": GOOD_RULE}), "yara-forge", self.rules, self.comp)
        with self.assertRaises(ValueError):
            F.install_yara_pack(make_zip({"a.yar": "garbage"}), "yara-forge", self.rules, self.comp)
        self.assertEqual(len(list((self.rules / "feeds" / "yara-forge").iterdir())), 1)
        self.assertEqual([p.name for p in (self.rules / "feeds").iterdir()], ["yara-forge"])

    def test_update_replaces_old_rules(self):
        F.install_yara_pack(make_zip({"a.yar": GOOD_RULE, "b.yar": GOOD_RULE.replace("Evil_Marker", "B")}), "yara-forge", self.rules, self.comp)
        F.install_yara_pack(make_zip({"c.yar": GOOD_RULE}), "yara-forge", self.rules, self.comp)
        self.assertEqual(len(list((self.rules / "feeds" / "yara-forge").iterdir())), 1)

    def test_limits(self):
        with mock.patch.object(F, "MAX_YARA_FILES", 2):
            with self.assertRaises(ValueError):
                F.install_yara_pack(make_zip({f"{i}.yar": GOOD_RULE for i in range(3)}), "yara-forge", self.rules, self.comp)
        with mock.patch.object(F, "MAX_YARA_FILE", 10):
            with self.assertRaises(ValueError):
                F.install_yara_pack(make_zip({"a.yar": GOOD_RULE}), "yara-forge", self.rules, self.comp)
        with self.assertRaises(zipfile.BadZipFile):
            F.install_yara_pack(b"not a zip", "yara-forge", self.rules, self.comp)
        with self.assertRaises(ValueError):
            F.install_yara_pack(make_zip({"a.yar": GOOD_RULE}), "../x", self.rules, self.comp)

    def test_installed_pack_detects_through_the_real_engine(self):
        from defendra.integrations.yara_engine import YaraEngine
        F.install_yara_pack(make_zip({"a.yar": GOOD_RULE}), "yara-forge", self.rules, self.comp)
        eng = YaraEngine({"yara_rules_dir": str(self.rules)})
        sample = Path(self.tmp.name) / "s.bin"
        sample.write_bytes(b"junk EVIL-MARKER-XYZ junk")
        self.assertEqual([f.name for f in eng.scan_file(sample)], ["YARA: Evil_Marker"])


class ConsumerTests(StoreTests):
    def test_network_monitor_scanner_and_engine_reload_use_feed_lists(self):
        from defendra.network_monitor import NetworkMonitor
        from defendra.malware_scanner import MalwareScanner
        F.apply_list("feodo", "ips", {"45.9.148.1"})
        F.apply_list("bazaar", "hashes", {"a" * 64})
        nm = NetworkMonitor({}, mock.Mock(), mock.Mock())
        self.assertIn("45.9.148.1", nm.blocklist)
        ms = MalwareScanner({"entropy_threshold": 7.2}, mock.Mock(), mock.Mock())
        self.assertIn("a" * 64, ms.bad_hashes)


class EngineTests(unittest.TestCase):
    def test_engine_has_feeds_module_only_when_enabled_and_reload_picks_up_lists(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as t:
            d = Path(t)
            with mock.patch("defendra.config.DATA_DIR", d), mock.patch("defendra.config.DB_PATH", d / "x.db"), \
                    mock.patch("defendra.config.CONFIG_PATH", d / "c.json"), mock.patch("defendra.config.QUARANTINE_DIR", d / "q"), \
                    mock.patch("defendra.config.IP_BLOCKLIST_PATH", d / "bad_ips.txt"), mock.patch("defendra.config.HASH_LIST_PATH", d / "bad_hashes.txt"), \
                    mock.patch("defendra.audit.config.DATA_DIR", d):
                from defendra.engine import DefendraEngine
                e = DefendraEngine()
                self.assertNotIn("FEEDS", e._modules)
                self.assertNotIn("45.9.148.1", e.network.blocklist)
                F.apply_list("feodo", "ips", {"45.9.148.1"})
                F.apply_list("bazaar", "hashes", {"a" * 64})
                e.reload_lists()
                self.assertIn("45.9.148.1", e.network.blocklist)
                self.assertIn("a" * 64, e.scanner.bad_hashes)
                (d / "c.json").write_text('{"feeds": {"enabled": true}}')
                self.assertIn("FEEDS", DefendraEngine()._modules)


if __name__ == "__main__":
    unittest.main()
