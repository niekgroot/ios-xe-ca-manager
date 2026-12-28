import argparse
import getpass
import os
import sys
from pathlib import Path

from .config import make
from .interactive import clean, sn
from .service import ERRORS, Service, WorkflowError

COMMANDS = """commands (none: the interactive app):
  scan                         status, waiting requests and every certificate
  issue CSR_FILE               sign a CSR; the certificate and CA are written next to it
  grant|reject REQUEST FINGERPRINT
  revoke SERIAL [--reason R]   serial numbers are hex, as the router lists them
  dismiss SERIAL [--note N]    stop reporting a certificate you will not renew
  undismiss SERIAL
  forget SERIAL... | --all     delete stored certificates, keeping their CSRs
  expiring                     what needs renewal, and a revocation list that is out of date;
                               exit code 1 if anything does (for cron)"""


def parser():
    ap = argparse.ArgumentParser(
        prog="iosca", formatter_class=argparse.RawDescriptionHelpFormatter, epilog=COMMANDS,
        description="Manage certificates on a Cisco IOS-XE certificate server. Give the router's address; "
                    "the rest is read from the router or has a default.")
    ap.add_argument("host", nargs="?", help="the router, as a DNS name or IP address")
    ap.add_argument("--demo", action="store_true", help="the interactive app on a simulated CA, no router needed")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="don't show the SSH session (it is still written to the logs folder)")
    o = ap.add_argument_group("connection (defaults: what ssh would use)")
    o.add_argument("--user", help="login name (default: yours)")
    o.add_argument("--port", type=int, default=22)
    o.add_argument("--key", dest="key_file", help="private key file (default: ssh-agent, then ~/.ssh/id_*)")
    o.add_argument("--password-env", metavar="VAR", help="log in with the password in this environment variable")
    o.add_argument("--enable-env", metavar="VAR", help="enable password, if login does not land in privilege 15")
    o.add_argument("--known-hosts", metavar="FILE", help="host keys to trust (default: ~/.ssh/known_hosts)")
    o.add_argument("--server", metavar="LABEL", help="certificate server, if the router has several")
    o = ap.add_argument_group("certificates")
    o.add_argument("--warn-days", type=int, default=30, help="flag certificates this long before they expire (30)")
    o.add_argument("--ignore-expired-days", type=int, default=30,
                   help="stop reporting certificates that expired longer ago (30)")
    o.add_argument("--subject", default="", help="C/ST/O/OU for keys the app makes (default: the CA certificate's)")
    o.add_argument("--enroll-url", help="SCEP address for IOS devices (default: http://HOST)")
    o = ap.add_argument_group("files")
    o.add_argument("--data", dest="data_dir", help="program data folder (default: data/ in the app folder)")
    o.add_argument("--logs", dest="log_dir", help="SSH transcripts folder (default: logs/ in the app folder)")
    o.add_argument("--out", metavar="DIR", default=".",
                   help="folder for the key and certificate files written for devices (default: the current folder)")
    ap.add_argument("command", nargs="?", help=argparse.SUPPRESS)
    ap.add_argument("args", nargs="*", help=argparse.SUPPRESS)
    ap.add_argument("--reason", default="", help=argparse.SUPPRESS)
    ap.add_argument("--note", default="", help=argparse.SUPPRESS)
    ap.add_argument("--all", action="store_true", help=argparse.SUPPRESS)
    return ap


def main(argv=None):
    ap = parser()
    a = ap.parse_intermixed_args(argv)
    by = f"cli:{getpass.getuser()}"
    try:
        from .interactive import App
        out = Path(a.out).expanduser()
        if not out.is_dir():
            raise WorkflowError(f"--out {a.out}: no such folder")
        if a.demo:
            from .demo import demo_service
            return App(demo_service(echo=None if a.quiet else echo), "demo", outdir=out, demo=True).run()
        if not a.host:
            ap.print_usage(sys.stderr)
            print("iosca: give the router's address, or --demo", file=sys.stderr)
            return 2
        cfg = make(a.host, a.data_dir, a.log_dir, a.user, a.port, a.key_file, a.password_env, a.enable_env,
                   a.known_hosts, a.server, a.warn_days, a.ignore_expired_days, a.subject, a.enroll_url)
        svc = Service(cfg, echo=None if a.quiet else echo)
        if a.command is None:
            return App(svc, by, outdir=out).run()
        return run(svc, next(iter(cfg.cas)), a, by)
    except (*ERRORS, OSError) as e:
        print(clean(f"error: {e}"), file=sys.stderr)
        return 2


def echo(text):
    """Show the SSH session as it happens, on stderr so stdout stays clean for scripts."""
    text = clean(text)
    sys.stdout.flush()                  # keep it in order with what the app printed before it
    if sys.stderr.isatty() and not os.environ.get("NO_COLOR") and (sys.platform != "win32" or "WT_SESSION" in os.environ):
        text = f"\x1b[2m{text}\x1b[0m"
    sys.stderr.write(text)
    sys.stderr.flush()


def line(c):
    end = c["expires"].strftime("%Y-%m-%d") if c["expires"] else "?"
    mark = "!" if c.get("attention") else "-" if c.get("dismissed") else " "
    return clean(f"{mark}{sn(c['serial']):>6}  {c['state']:18} {end:11} {c['subject']}")


def need(a, n, usage):
    if len(a.args) != n:
        raise WorkflowError(f"usage: iosca HOST {a.command} {usage}")
    return a.args


def run(svc, name, a, by):
    cmd = a.command
    if cmd == "scan":
        need(a, 0, "")
        svc.scan(name)
        v = svc.view(name)
        if not v["status"]:
            print("There is no certificate server on this router.")
            return 0
        print(clean(f"{v['ca'].server}: {v['status']['status']}, granting {v['status']['grant']}"))
        for w in v["warnings"]:
            print(clean(f"! {w}"))
        for r in v["pending"]:
            print(clean(f"waiting: {r['id']}  {r['fingerprint']}  {r['subject']}"))
        for c in v["certs"]:
            print(line(c))
        print(f"\n! needs renewal   - dismissed   (expired over {v['ca'].ignore_expired_days} days ago is not reported)")
    elif cmd == "issue":
        path = Path(need(a, 1, "CSR_FILE")[0])
        r = svc.record(name, svc.issue(name, path.read_text(encoding="utf-8"), by))
        out = path.with_suffix(".pem")
        with open(out, "x", encoding="utf-8") as f:
            f.write(r["cert"] + svc.store.scan(name)["ca_pem"])
        print(f"serial {sn(r['serial'])} written to {out}" + (f"\n! {r['notes']}" if r["notes"] else ""))
    elif cmd in ("grant", "reject"):
        request, fingerprint = need(a, 2, "REQUEST FINGERPRINT")
        getattr(svc, cmd)(name, int(request), fingerprint.upper(), by)
        print("done")
    elif cmd in ("revoke", "dismiss", "undismiss"):
        (serial,) = need(a, 1, "SERIAL")
        svc.scan(name)                        # act on the router's current state
        if cmd == "revoke":
            svc.revoke(name, serial, a.reason, by)
            print("revoked")
        elif cmd == "dismiss":
            svc.dismiss(name, serial, a.note, by)
            print("dismissed: no longer reported for renewal")
        else:
            svc.undismiss(name, serial, by)
            print("reported for renewal again")
    elif cmd == "forget":
        serials = [r["serial"] for r in svc.store.records(name) if r["serial"] and r["cert"]] if a.all else a.args
        if not serials:
            raise WorkflowError("give serial numbers, or --all")
        for serial in serials:
            svc.forget(name, serial, by)
        print(f"removed {len(serials)} stored certificate(s); their CSRs are kept")
    elif cmd == "expiring":
        need(a, 0, "")
        try:
            svc.scan(name)
        except ERRORS as e:
            print(clean(f"{a.host}: {e}"))
            return 2
        v, code = svc.view(name), 0
        for c in v["attention"]:
            print(f"{a.host}: {line(c)}")
            code = 1
        if v["crl_due"]:          # devices that check the CRL may refuse every certificate from this CA
            print(f"{a.host}: ! revocation list out of date since {v['crl_due'][:16].replace('T', ' ')} UTC")
            code = 1
        return code
    else:
        raise WorkflowError(f"unknown command {cmd!r}; see iosca -h")
    return 0
