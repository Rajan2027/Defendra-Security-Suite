"""python -m defendra.server ...   (see README: Fleet server)"""
import argparse
import getpass
import sys
from pathlib import Path

from .app import serve
from .store import Store


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m defendra.server", description="Defendra fleet server")
    ap.add_argument("--db", default=str(Path.home() / ".defendra-server" / "fleet.db"))
    ap.add_argument("--set-admin-password", action="store_true", help="set or change the console password, then exit")
    ap.add_argument("--create-code", action="store_true", help="print a one-time enrollment code (valid 24 h), then exit")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert", help="TLS certificate (PEM)")
    ap.add_argument("--key", help="TLS private key (PEM)")
    ap.add_argument("--client-ca", help="require agents to present a certificate signed by this CA (PEM); tokens are bound to the certificate")
    ap.add_argument("--add-user", metavar="NAME", help="add a console user, then exit (use --role)")
    ap.add_argument("--role", choices=("admin", "viewer"), default="viewer")
    ap.add_argument("--verify-audit", action="store_true", help="check the admin audit trail for tampering, then exit")
    ap.add_argument("--insecure", action="store_true", help="serve plain HTTP (localhost testing only)")
    a = ap.parse_args(argv)
    Path(a.db).parent.mkdir(parents=True, exist_ok=True)
    if a.set_admin_password:
        pw = getpass.getpass("New console password (12+ characters): ")
        if len(pw) < 12 or pw != getpass.getpass("Repeat: "):
            sys.exit("Password too short or does not match.")
        Store(a.db).set_admin_password(pw)
        print("Password set.")
        return
    if a.add_user:
        pw = getpass.getpass(f"Password for {a.add_user} (12+ characters): ")
        if pw != getpass.getpass("Repeat: "):
            sys.exit("Passwords do not match.")
        try:
            Store(a.db).add_user(a.add_user, pw, a.role)
        except ValueError as e:
            sys.exit(str(e))
        print(f"User {a.add_user.lower()} added as {a.role}.")
        return
    if a.verify_audit:
        ok, n, bad = Store(a.db).verify_audit()
        print(f"Audit trail OK: {n} entries." if ok else f"AUDIT TRAIL ALTERED: chain breaks at entry {bad} of {n}.")
        sys.exit(0 if ok else 1)
    if a.create_code:
        print(Store(a.db).create_code())
        return
    if not Store(a.db).has_admin():
        sys.exit("No console password yet. Run with --set-admin-password first.")
    httpd, _ = serve(a.db, a.host, a.port, a.cert, a.key, a.insecure, a.client_ca)
    print(f"Defendra fleet server on {'https' if a.cert else 'http'}://{a.host}:{a.port}  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
