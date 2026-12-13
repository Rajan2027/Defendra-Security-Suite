"""Defendra entry point.

  python main.py                   launch the desktop dashboard
  python main.py --tray            dashboard with a system-tray icon (closing the window keeps it running)
  python main.py --headless        run as a background service, print alerts to the console
  python main.py --scan PATH       one-off malware scan of a file or folder
  python main.py --baseline        rebuild the file-integrity baseline and exit
  python main.py --check-tools     show which real security engines (Defender, Sysmon, ...) were found
  python main.py --test-remote     send a test message through the configured remote alert channels
  python main.py --install-service / --uninstall-service [--dry-run]
"""
import argparse
import sys
import time

from .engine import DefendraEngine


def _setup_logging(eng):
    """Rotating JSON-lines log of every alert (1 MB x 5 files) in ~/.defendra/defendra.log."""
    import json
    import logging
    from logging.handlers import RotatingFileHandler
    from . import config
    try:
        h = RotatingFileHandler(config.LOG_PATH, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    except OSError:
        return
    log = logging.getLogger("defendra")
    log.setLevel(logging.INFO)
    log.addHandler(h)
    eng.alerts.subscribe(lambda a: log.info(json.dumps(
        {"ts": round(a.ts, 3), "severity": a.severity, "source": a.source, "title": a.title,
         "technique": a.technique, "remote_ip": a.remote_ip, "pid": a.pid, "path": a.path}, sort_keys=True)))


def main():
    ap = argparse.ArgumentParser(description="Defendra endpoint security")
    ap.add_argument("--headless", action="store_true")
    ap.add_argument("--scan", metavar="PATH")
    ap.add_argument("--baseline", action="store_true")
    ap.add_argument("--auto", action="store_true", help="enable automated response (kill/quarantine/block)")
    ap.add_argument("--tray", action="store_true", help="show a system-tray icon; closing the window keeps Defendra running")
    ap.add_argument("--check-tools", action="store_true", help="report which real security engines are installed")
    ap.add_argument("--install-service", action="store_true", help="start Defendra at boot and restart it if it stops")
    ap.add_argument("--allow-user-writable", action="store_true",
                    help="with --install-service: install a root/SYSTEM service even though non-administrators can edit Defendra's files (unsafe)")
    ap.add_argument("--uninstall-service", action="store_true", help="remove the startup service")
    ap.add_argument("--enroll", nargs=2, metavar=("URL", "CODE"), help="enroll this machine with a Defendra fleet server")
    ap.add_argument("--client-cert", default="", help="this machine's certificate for mutual TLS (with --enroll)")
    ap.add_argument("--client-key", default="", help="private key for --client-cert")
    ap.add_argument("--ca-file", default="", help="with --enroll: PEM file of the CA that signed the server certificate")
    ap.add_argument("--report", nargs="?", const="", metavar="FILE", help="write a security report (.html, .md or .json; default: reports folder)")
    ap.add_argument("--report-days", type=int, default=7, help="days the report covers (default 7)")
    ap.add_argument("--update-feeds", action="store_true", help="download the threat feeds once now and print the result")
    ap.add_argument("--allow", metavar="FILE", help="mark a file as known-good by its SHA-256 (quiets weak heuristics only)")
    ap.add_argument("--verify-log", action="store_true", help="check the tamper-evident audit log and exit")
    ap.add_argument("--test-remote", action="store_true", help="send a test message through the configured remote alert channels")
    ap.add_argument("--dry-run", action="store_true", help="with the service options: show what would happen, change nothing")
    args = ap.parse_args()

    if args.check_tools:
        from . import config
        from .integrations import check_tools
        for name, found, detail, hint in check_tools(config.load()):
            print(f"{'found    ' if found else 'missing  '}{name}: {detail}")
            if hint:
                print(f"           get it: {hint}")
        return

    if args.install_service or args.uninstall_service:
        from . import service
        try:
            if args.install_service:
                actions, _ = service.install(auto=args.auto, dry_run=args.dry_run, allow_user_writable=args.allow_user_writable)
            else:
                actions = service.uninstall(dry_run=args.dry_run)
        except (PermissionError, RuntimeError) as e:
            sys.exit(f"Service setup failed: {e}")
        print("Would do:" if args.dry_run else "Done:")
        for a in actions:
            print("  " + a)
        return

    if args.enroll:
        from . import fleet
        try:
            aid = fleet.enroll(args.enroll[0], args.enroll[1], ca_file=args.ca_file, client_cert=args.client_cert, client_key=args.client_key)
        except Exception as e:
            sys.exit(f"Enrollment failed ({type(e).__name__}): {e}" if isinstance(e, ValueError) else f"Enrollment failed ({type(e).__name__}). Check the URL, the code (one-time, 24 h) and the server certificate.")
        print(f"Enrolled as agent {aid}. Set fleet.enabled to true in {fleet.config.DATA_DIR / 'config.json'} (and fleet.ca_file / fleet.client_cert / fleet.client_key if you used them), then restart.")
        return
    if args.report is not None:
        import time as _t
        from datetime import datetime
        from . import config, report
        from .alerts import AlertManager
        days = max(1, min(args.report_days, 365))
        out = args.report or str(report.reports_dir() / f"report-{datetime.now():%Y-%m-%d}.html")
        if report.format_for(out) is None:
            sys.exit("Use a .html, .md or .json file name.")
        am = AlertManager(config.load())
        rep = report.build_report(am.history_since(_t.time() - 2 * days * 86400), None, days, triage=am.triage)
        print("Report written:", report.write_report(rep, out))
        return
    if args.update_feeds:
        from . import config
        from .feeds import FeedUpdater
        up = FeedUpdater(config.load())
        for name, r in up.update_all().items():
            print(f"{name}: " + (f"{r['count']} entries" if not r["error"] else f"FAILED ({r['error']})"))
        return
    if args.allow:
        from . import reputation
        try:
            print("Allowlisted", reputation.add_to_allowlist(args.allow), "in", reputation.ALLOWLIST_PATH)
        except OSError as e:
            sys.exit(f"Cannot read {args.allow}: {type(e).__name__}")
        return
    if args.verify_log:
        from . import audit
        ok, n, msg = audit.verify()
        print(("OK: " if ok else "TAMPERED: ") + msg)
        sys.exit(0 if ok else 2)

    eng = DefendraEngine()
    _setup_logging(eng)
    if args.test_remote:
        results = eng.remote.send_test()
        for ch, err in results.items():
            print(f"{ch}: {'sent' if err is None else 'FAILED (' + err + ')'}")
        sys.exit(0 if results and all(v is None for v in results.values()) else 1)
    if args.auto:
        eng.cfg["response_mode"] = "auto"

    if args.baseline:
        print(f"Baseline built: {eng.hids.build_baseline()} files")
        return
    if args.scan:
        hits = eng.scanner.scan_path(args.scan)
        for h in hits:
            print(f"[{h.severity}] {h.name} ({h.category}) - {h.path} {h.detail}")
        print(f"{len(hits)} detection(s)")
        sys.exit(1 if hits else 0)

    eng.start()
    if args.headless:
        eng.alerts.subscribe(lambda a: print(f"[{time.strftime('%H:%M:%S')}] [{a.severity}] {a.source}: {a.title} | {a.detail}", flush=True))
        print("Defendra running (Ctrl+C to stop)")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            eng.stop()
        return

    try:
        from .gui import DefendraGUI
    except ImportError:
        sys.exit("tkinter is not installed. Linux: sudo apt install python3-tk  |  or run: python main.py --headless")
    DefendraGUI(eng, use_tray=args.tray).run()
