"""Interactive terminal app: numbered lists, one-letter commands, plain prompts.

Everything is printed as plain lines, so the terminal's scrollback is the
history. Text that came from outside (subjects from CSRs or the router, router
messages) is cleaned of control characters before it reaches the terminal.
"""
import getpass
import glob
import os
import re
import sys
import time
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from . import csr as C
from .service import ERRORS

try:
    from . import tftp as TFTP           # optional: needs tftpy; without it, no TFTP offers
except ImportError:
    TFTP = None

TFTP_MINUTES = 15                        # how long to offer files at most
NAMED = r"(-chain|-with-key)?(-\d+)?\.(key|p12|pem|csr)"   # files named after a certificate

CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def sn(serial):
    """A serial as shown and typed: hex, at least two digits (06, 0C), so it never looks like a command."""
    return str(serial).upper().zfill(2)


def clean(text):
    """Text safe to print: no escape sequences or other control characters."""
    return CONTROL.sub("?", str(text))


SECRET = {"key": "private key", "p12": ".p12 with key", "pem+key": ".pem with key"}
LABELS = {**SECRET, "cert": "certificate", "csr": "CSR", "ca": "CA certificate", None: "file"}


def common_name(subject):
    """The CN from a subject as the router lists it: 'cn=a ou=b', 'cn=a,o=b' or 'x=1+hostname=y cn=a'."""
    m = re.search(r"(?:^|[\s,+])cn=([^\s,+]+)", subject or "", re.I)
    return m[1] if m else None


def file_kind(filename):
    """What a file the app writes holds, from its name (write() may add -1, -2... before the extension)."""
    n = filename.lower()
    for kind, pattern in (("key", r"\.key"), ("p12", r"\.p12"), ("pem+key", r"-with-key(-\d+)?\.pem"),
                          ("csr", r"\.csr"), ("ca", r"-ca(-\d+)?\.pem"), ("cert", r"\.pem")):
        if re.search(pattern + "$", n):
            return kind
    return None


COLOURS = {"valid": "32", "ok": "32", "expiring": "33", "warn": "33", "expired": "31", "bad": "31", "dim": "2"}


class Quit(Exception):
    pass


class App:
    def __init__(self, svc, by, ask=input, secret=getpass.getpass, out=print, outdir=".", colour=None, demo=False,
                 tftp_port=69):
        self.svc, self.by, self._ask, self._secret, self._out = svc, by, ask, secret, out
        self.outdir = Path(outdir)
        if colour is None:
            # Colours need a terminal that understands them; on Windows that means Windows Terminal.
            colour = (sys.stdout.isatty() and not os.environ.get("NO_COLOR")
                      and (sys.platform != "win32" or "WT_SESSION" in os.environ))
        self.colour = colour
        self.demo, self.certs, self.shown, self.pending, self.filter = demo, [], [], [], ""
        self.tftp_port, self.just_written = tftp_port, []

    # ---- input and output
    def say(self, text="", style=None):
        text = clean(text)
        if style and self.colour:
            text = f"\x1b[{COLOURS[style]}m{text}\x1b[0m"
        self._out(text)

    def ask(self, prompt):
        try:
            return self._ask(prompt).strip()
        except EOFError:
            raise Quit

    def yes(self, prompt, default=False):
        a = self.ask(f"{prompt} [{'Y/n' if default else 'y/N'}] ").lower()
        return default if not a else a.startswith("y")

    def attempt(self, fn, done=None):
        try:
            result = fn()
        except (*ERRORS, OSError) as e:
            self.say(f"Not done: {e}", "bad")
            return None
        if done:
            self.say(done, "ok")
        return result if result is not None else True

    # ---- main loop
    def run(self):
        if self.demo:
            self.say("Demo: simulated router, nothing here is real.", "warn")
        name = next(iter(self.svc.cfg.cas))
        try:
            if not self.connect(name):
                return 2
            self.ca_loop(name)
        except (Quit, KeyboardInterrupt):
            pass
        return 0

    def connect(self, name):
        """Every session starts from the router's current state. Without it nothing
        can be shown or done, so the app stops."""
        self.say(f"Connecting to {self.svc.ca(name).host}...", "dim")
        try:
            self.svc.scan(name)
            return True
        except ERRORS as e:
            self.say(f"Cannot read {name}: {e}", "bad")
            self.say("Without the router's current state nothing can be shown or changed. Exiting.", "bad")
            return False

    def label(self, name):
        """What to call the router: its own hostname once read, else the address given."""
        data = (self.svc.store.scan(name) or {}).get("data") or {}
        return data.get("hostname") or self.svc.ca(name).host

    def ca_loop(self, name):
        self.overview(name, hint=False)
        self.say()
        self.help()                      # the commands, once at the start; h shows them again
        while True:
            try:
                a = self.ask(f"\n{self.label(name)}> ")
            except KeyboardInterrupt:          # Ctrl-C at the prompt: leave
                raise Quit
            try:
                if a in ("", "t"):
                    self.overview(name)
                elif a == "q":
                    raise Quit
                elif a in ("h", "?"):
                    self.help()
                elif a == "s":
                    self.say("Reading the CA...", "dim")
                    if self.attempt(lambda: self.svc.scan(name), "Scan complete"):
                        self.overview(name)
                elif re.fullmatch(r"[rR]\d+", a):
                    r = next((r for r in self.pending if str(r["id"]) == str(int(a[1:]))), None)
                    if r:
                        self.request(name, r)
                    else:
                        self.say("No such waiting request.", "warn")
                elif a == "n":
                    self.new_request(name)
                elif a == "e":
                    self.enroll(name)
                elif a == "c":
                    self.save_ca(name)
                elif a == "r":
                    self.revocation_list(name)
                elif a == "l":
                    self.log(name)
                elif a == "w":
                    self.files(name)
                elif a.startswith("/"):
                    self.filter = a[1:].strip()
                    self.overview(name)
                elif re.fullmatch(r"#?[0-9A-Fa-f]{1,40}", a):
                    c = self.find(a.lstrip("#"))
                    if c:
                        self.certificate(name, c)
                    else:
                        self.say("No certificate with that serial. Scan (s) if it is new.", "warn")
                else:
                    self.say("Unknown command. h for help.", "warn")
            except KeyboardInterrupt:          # Ctrl-C anywhere else: back to the prompt
                self.say("\nCancelled. If it was talking to the router, scan (s) to see where things stand.", "warn")

    def help(self):
        self.say("  <serial>  a certificate: details, files, renew, revoke, remove stored copy\n"
                 "  r<number> a waiting request (pending): approve or reject\n"
                 "  s scan the CA       n new certificate request: the device's CSR, or a key made here\n"
                 "  e enroll an IOS device   c save the CA certificate   r router's revocation list\n"
                 "  w files for devices in the output folder (keys, bundles, certificates): list and delete\n"
                 "  l activity log      /text show only matching certificates (/ alone: all)\n"
                 "  t or Enter: show the list again   q quit")

    # ---- the overview
    def overview(self, name, hint=True):
        v = self.svc.view(name)
        ca, s, scan = v["ca"], v["status"], v["scan"]
        read = f"read {scan['at'][:16].replace('T', ' ')} UTC" if scan and scan["data"] else "not read yet: s to scan"
        self.say()
        where = self.label(name) + (f" ({ca.host})" if self.label(name) != ca.host else "")
        self.say(f"{where}: {ca.server or 'no certificate server'} · {read}")
        if scan and scan["error"]:
            self.say(scan["error"], "bad")
        if not s:
            self.certs, self.shown, self.pending = [], [], []
            if scan and scan["data"]:
                self.say("There is no certificate server on this router. Configure one there (crypto pki server),\n"
                         "then run this again.")
            return
        self.say(f"{s['status']} · granting {s['grant']} · issuer {s['issuer']} · CA valid to "
                 f"{(s['ca_expires'] or '?')[:10]}", "ok" if s["status"].lower().startswith("enabled") else "bad")
        for w in v["warnings"]:
            self.say(f"! {w}", "warn")
        q = self.filter.lower()
        self.pending = v["pending"]
        self.certs = v["certs"]
        self.shown = [c for c in v["certs"] if not q or q in c["subject"].lower() or q.upper() == sn(c["serial"])]
        waiting = [r for r in self.pending if not q or q in r["subject"].lower()]
        self.say(f"\nCertificates{f' matching {self.filter!r}' if q else ''}, newest first: {len(v['attention'])} to "
                 f"renew (!), {len(self.pending)} waiting for approval (?). Expired over {ca.ignore_expired_days} "
                 f"days ago is not reported.")
        self.say(f"    {'serial':<7} {'state':<18} {'expires':<11} subject", "dim")
        for r in waiting:
            self.say(f"  ? {'r' + str(r['id']):<7} {'pending':<18} {'':<11} {r['subject']}", "expiring")
        for c in self.shown:
            mark = "!" if c["attention"] else " "
            end = f"{c['expires']:%Y-%m-%d}" if c["expires"] else "?"
            state = "CA itself" if c["state"] == "ca" else c["state"]
            style = ({"valid": "valid", "expiring": "expiring", "expired": "expired"}.get(c["state"])
                     if c["attention"] or c["state"] == "valid" else "dim")
            self.say(f"  {mark} {sn(c['serial']):<7} {state:<18} {end:<11} {c['subject']}", style)
        if not self.shown and not waiting:
            self.say("  none" + (" match" if q else " listed"), "dim")
        due = [f"to renew: {', '.join(sn(c['serial']) for c in v['attention'])}"] if v["attention"] else []
        due += [f"waiting for approval: {', '.join('r' + str(r['id']) for r in self.pending)}"] if self.pending else []
        if due:
            line = " · ".join(due)
            self.say(line[0].upper() + line[1:], "warn")
        if hint:
            self.say("Type a serial for a certificate, r<number> for a request, h for all commands.", "dim")

    def find(self, serial):
        """The certificate with this serial (hex, leading zeros ignored), from the last list read."""
        n = int(serial, 16)
        return next((c for c in self.certs if int(c["serial"], 16) == n), None)

    # ---- one certificate
    def certificate(self, name, c):
        while True:
            r = c["record"] and self.svc.record(name, c["record"]["id"])
            days = c["days"]
            when = "" if days is None else f" ({days} days left)" if days >= 0 else f" ({-days} days ago)"
            self.say()
            self.say(f"Serial {sn(c['serial'])} · {c['state']} · expires "
                     f"{c['expires']:%Y-%m-%d %H:%M} UTC{when}" if c["expires"] else f"Serial {sn(c['serial'])} · {c['state']}")
            self.say(f"  {c['subject']}")
            if r and r["by"].startswith("import"):
                self.say(f"  Imported ({r['by']}); issued {r['created'][:10]}" + ("" if r["cert"] else " · certificate not stored, CSR kept"))
            elif r:
                self.say(f"  Issued through this app, requested by {r['by']} on {r['created'][:10]}"
                         + ("" if r["cert"] else " · certificate not stored, CSR kept"))
                for note in filter(None, (r["notes"] or "").split("; ")):
                    self.say(f"  ! {note}", "warn")
            acts = []
            device = c["state"] != "ca"              # a device's certificate, not the CA's own
            label = r["name"] if r else common_name(c["subject"]) or f"serial-{sn(c['serial'])}"
            if device:
                acts.append("f save files")
            if r and r["csr"]:
                acts += ["n renew with a new key", "s renew with the same key"]
            if r and r["cert"]:
                acts.append("x remove stored certificate (keeps the CSR)")
            if device and TFTP:
                acts.append("t offer its files over TFTP")
            if c["state"] == "ca":           # the CA's own certificate: what devices install to trust it
                acts.append("c save it")
                if TFTP:
                    acts.append("t offer it over TFTP")
            if c["state"] in ("valid", "expiring", "replaced"):
                acts.append("v revoke")
            mine = ({p: k for p, k in self.on_disk(name).items() if k == "ca"} if not device
                    else self.on_disk(name, label))      # its files in the output folder
            if mine:
                acts.append(f"d delete its file{'s' if len(mine) > 1 else ''}")
            if not acts:
                self.say("  Nothing to do with this one.", "dim")
                return
            a = self.ask(f"  {' · '.join(acts)} · Enter to go back: ")
            if a == "":
                return
            if a == "f" and device:
                cert_pem = self.certificate_pem(name, c, r)
                if cert_pem:
                    self.save_cert(name, label, cert_pem, "  ")     # indented like this screen's menu
            elif a == "n" and r and r["csr"]:
                self.say("  A new key with the same name and extensions as before. It is written to a file for the\n"
                         "  device; the app does not store it.")
                out = self.choose_output(self.guess_format(r["csr"]))
                if out and self.yes("  Ask the CA for the new certificate?", True):
                    self.say("  Talking to the router...", "dim")
                    got = self.attempt(lambda: self.svc.renew_new_key(name, r["id"], self.by))
                    if got:
                        self.deliver(name, *got, *out)
                        return
                    self.say("  The new key was discarded. If a request for it is now waiting, reject it and start again.", "warn")
            elif a == "s" and r and r["csr"]:
                self.say("  For devices that keep their key and take a new certificate on its own.")
                if self.yes("  Ask the CA for a new certificate for the same CSR?"):
                    self.say("  Talking to the router...", "dim")
                    new = self.attempt(lambda: self.svc.renew(name, r["id"], self.by), "Renewed. Install the new certificate on the device.")
                    if new:
                        self.save_files(self.svc.record(name, new), "  ")
                        self.open_certificate(name, new)     # the new certificate's own screen
                        return
            elif a == "c" and c["state"] == "ca":
                self.save_ca(name, "  ")
            elif a == "t" and c["state"] == "ca" and TFTP:
                found = sorted(p for p, kind in self.on_disk(name).items() if kind == "ca")[:1]
                if not found:                          # not on disk yet: save it first
                    self.just_written = []
                    self.save_ca(name, "  ")
                    found = list(self.just_written)
                if found:
                    self.serve_tftp(name, found, "  ")
            elif a == "t" and device and TFTP:
                found = sorted(self.on_disk(name, label))
                if not found:                          # nothing on disk: save the certificate first
                    cert_pem = self.certificate_pem(name, c, r)
                    if cert_pem:
                        self.just_written = []
                        self.save_cert(name, label, cert_pem, "  ")
                        found = list(self.just_written)
                if found:
                    self.say("  Files for it on disk:")
                    for p in found:
                        self.say(f"    {LABELS.get(file_kind(p.name), 'file'):<14} {p}")
                    self.serve_tftp(name, found, "  ")
            elif a == "x" and r and r["cert"]:
                if self.yes("  Delete the stored certificate? The CSR stays, so it can still be renewed."):
                    self.attempt(lambda: self.svc.forget(name, c["serial"], self.by), "  Stored certificate removed; the CSR is kept.")
            elif a == "v" and c["state"] in ("valid", "expiring", "replaced"):
                self.say("  Revoking cannot be undone. Peers that check the revocation list will refuse this device.", "warn")
                reason = self.ask("  Reason (kept in the activity log): ")
                typed = self.ask(f"  Type the serial number ({sn(c['serial'])}) to revoke: ")
                if not re.fullmatch(r"[0-9A-Fa-f]{1,40}", typed) or int(typed, 16) != int(c["serial"], 16):
                    self.say("  Not revoked.")
                    continue
                self.say("  Talking to the router...", "dim")
                if self.attempt(lambda: self.svc.revoke(name, c["serial"], reason, self.by), f"Serial {sn(c['serial'])} revoked"):
                    return
            elif a == "d" and mine:
                self.delete_files(name, mine, "  ")
            else:
                self.say("  Not one of the choices.", "warn")

    # ---- files
    def write(self, filename, body, mode=0o644):
        """Write a new file in the output directory; never overwrite one."""
        stem = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
        base, ext = os.path.splitext(stem)
        for i in range(100):
            path = self.outdir / (stem if i == 0 else f"{base}-{i}{ext}")
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
            except FileExistsError:
                continue
            with os.fdopen(fd, "wb") as f:
                f.write(body if isinstance(body, bytes) else body.encode())
            self.just_written.append(path)
            return path
        raise OSError(f"too many files called {stem} already")

    def save_files(self, r, indent=""):
        self.save_cert(r["ca"], r["name"], r["cert"], indent)

    def save_cert(self, name, label, cert_pem, indent=""):
        """LABEL.pem: the certificate followed by the CA certificate."""
        ca_pem = (self.svc.store.scan(name) or {}).get("ca_pem") or ""
        p = self.attempt(lambda: self.write(f"{label}.pem", cert_pem + ca_pem))
        if p:
            self.say(f"{indent}Saved {p}: certificate followed by the CA certificate.", "ok")

    def certificate_pem(self, name, c, r):
        """A certificate: the app's stored copy, or else the router's own."""
        if r and r["cert"]:
            return r["cert"]
        self.say("  Fetching it from the router...", "dim")
        return self.attempt(lambda: self.svc.fetch_certificate(name, c["serial"]))

    def save_ca(self, name, indent=""):
        """The CA certificate alone, for devices that must trust certificates from this CA."""
        ca_pem = (self.svc.store.scan(name) or {}).get("ca_pem")
        if not ca_pem:
            self.say(f"{indent}Scan the CA first.", "warn")
            return
        p = self.attempt(lambda: self.write(f"{name}-ca.pem", ca_pem))
        if p:
            self.say(f"{indent}Saved {p}: the CA certificate, for devices that need to trust this CA.", "ok")

    # ---- issuing
    def new_request(self, name):
        self.say("\nNew certificate request:")
        self.say("  1 the device made a CSR: paste it or give its file (best: the key never leaves the device)")
        self.say("  2 generate a CSR alongside a private key here")
        a = self.ask("Choice (Enter to cancel): ")
        if a == "1":
            self.issue_csr(name)
        elif a == "2":
            self.new_key(name, "server")
        elif a:
            self.say("Not one of the choices.", "warn")

    def issue_csr(self, name):
        a = self.ask("Paste the CSR, or give the path to its file (Enter to cancel): ")
        if not a:
            return
        if a.startswith("-----BEGIN"):
            self.say("(reading until the -----END line)", "dim")
            lines = [a]
            while not lines[-1].startswith("-----END"):
                lines.append(self.ask(""))
            text = "\n".join(lines) + "\n"
        elif re.fullmatch(r"[A-Za-z0-9+/=]{16,}", a) and not Path(a).expanduser().exists():
            # base64 without the BEGIN/END lines, as IOS prints it: read to a blank or ---End line
            self.say("(reading until a blank line)", "dim")
            lines = [a]
            while (more := self.ask("")) and not more.startswith("---"):
                lines.append(more)
            text = "-----BEGIN CERTIFICATE REQUEST-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE REQUEST-----\n"
        else:
            text = self.attempt(lambda: Path(a).expanduser().read_text(encoding="utf-8"))
            if not text:
                return
        self.say("Talking to the router...", "dim")
        cid = self.attempt(lambda: self.svc.issue(name, text, self.by))
        if cid:
            self.issued(name, cid)

    def new_key(self, name, profile):
        self.say("The key is written to a file for the device; the app does not store it.", "dim")
        cn = self.ask("Device name: its DNS name (host.example.net) or IP address (Enter to cancel): ")
        if not cn:
            return
        dns = [n for n in re.split(r"[\s,]+", self.ask("More DNS names (optional, separated by spaces): ")) if n]
        ips = [n for n in re.split(r"[\s,]+", self.ask("IP addresses (optional, separated by spaces): ")) if n]
        try:                                    # check the names before anything is sent
            self.svc.new_key(name, cn, profile, dns, ips)
        except ERRORS as e:
            self.say(f"Not done: {e}", "bad")
            return
        out = self.choose_output("pem", csr_only=True)
        if not out:
            return
        if out[0] == "csr":
            got = self.attempt(lambda: self.svc.new_key(name, cn, profile, dns, ips))
            if got:
                key, req = got
                for fname, body, mode in ((f"{cn}.key", C.key_pem(key), 0o600), (f"{cn}.csr", C.pem(req), 0o644)):
                    p = self.attempt(lambda: self.write(fname, body, mode))
                    if p:
                        self.say(f"Saved {p}", "ok")
                self.say("Nothing was sent to the router. Submit the CSR later with n, then 1. Delete the .key file once the\n"
                         "device has it.", "dim")
            return
        self.say("Talking to the router...", "dim")
        got = self.attempt(lambda: self.svc.issue_new_key(name, cn, profile, dns, ips, self.by))
        if got:
            self.deliver(name, *got, *out)
        else:
            self.say("The new key was discarded. If a request for it is now waiting, reject it and start again.", "warn")

    def guess_format(self, csr_pem):
        """.p12 for client certificates (phones, laptops), .key + .pem for everything else."""
        try:
            eku = x509.load_pem_x509_csr(csr_pem.encode()).extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            return "p12" if list(eku) == [ExtendedKeyUsageOID.CLIENT_AUTH] else "pem"
        except (x509.ExtensionNotFound, ValueError):
            return "pem"

    def choose_output(self, default, csr_only=False):
        """Ask how the device takes its key. Returns (format, password) or None."""
        opts = {"1": "p12", "2": "pem", "3": "pem+key"}
        self.say("How does the device take it?")
        self.say("  1 one .p12 file: key, certificate and CA, password-protected")
        self.say("  2 .key and .pem files")
        self.say("  3 one .pem file: certificate, CA and the key, optionally encrypted with a password")
        if csr_only:
            self.say("  4 only make the key and CSR files; nothing is sent to the router")
            opts["4"] = "csr"
        d = next(k for k, v in opts.items() if v == default)
        fmt = opts.get(self.ask(f"Choice [{d}]: ") or d)
        if not fmt:
            self.say("Not one of the choices.", "warn")
            return None
        if fmt not in ("p12", "pem+key"):
            return fmt, None
        try:
            if fmt == "pem+key":
                pw = self._secret("Password for the key in the .pem file (10+ characters, Enter for none): ")
                if not pw:
                    self.say("No password: the key will not be encrypted, so anyone who gets the file can use it.", "warn")
                    return fmt, None
            else:
                pw = self._secret("Password for the .p12 file (10+ characters): ")
            if len(pw) < 10:
                self.say("Choose at least 10 characters. Not done.", "bad")
                return None
            if pw != self._secret("Same password again: "):
                self.say("The passwords differ. Not done.", "bad")
                return None
        except EOFError:
            raise Quit
        return fmt, pw

    def deliver(self, name, cid, key, fmt, pw):
        """Write the new key out for the device, with its certificate. The file is the only copy of the key."""
        self.just_written = []
        r = self.svc.record(name, cid)
        self.say(f"Issued serial {sn(r['serial'])} to {r['name']}, valid to {r['expires'][:10]}.", "ok")
        for note in filter(None, (r["notes"] or "").split("; ")):
            self.say(f"! {note}", "warn")
        cert = x509.load_pem_x509_certificate(r["cert"].encode())
        if fmt == "p12":
            body = C.bundle(r["name"], key, cert, self.svc.ca_certs(r["ca"]), pw)
            p = self.attempt(lambda: self.write(f"{r['name']}.p12", body, 0o600))
            if p:
                self.say(f"Saved {p}: the private key, certificate and CA certificate, protected by your password.", "ok")
        elif fmt == "pem+key":
            ca_pem = (self.svc.store.scan(r["ca"]) or {}).get("ca_pem") or ""
            body = r["cert"] + ca_pem + (C.key_pem_encrypted(key, pw) if pw else C.key_pem(key)).decode()
            p = self.attempt(lambda: self.write(f"{r['name']}-with-key.pem", body, 0o600))
            if p and pw:
                self.say(f"Saved {p}: certificate, CA certificate and the private key, encrypted with your password.\n"
                         "On the device, give the same password as the certificate (or key) password.", "ok")
            elif p:
                self.say(f"Saved {p}: certificate, CA certificate and the private key, unencrypted.", "ok")
        else:
            p = self.attempt(lambda: self.write(f"{r['name']}.key", C.key_pem(key), 0o600))
            if p:
                self.say(f"Saved {p}: the private key, unencrypted.", "ok")
            self.save_files(r)
        self.say("The .key file is the private key! Delete it once the device has it (d)." if fmt == "pem" else
                 "This file includes the private key! Delete the file once the device has it (d).", "warn")
        self.open_certificate(name, cid)

    def issued(self, name, cid):
        self.just_written = []
        r = self.svc.record(name, cid)
        self.say(f"Issued serial {sn(r['serial'])} to {r['name']}, valid to {r['expires'][:10]}.", "ok")
        for note in filter(None, (r["notes"] or "").split("; ")):
            self.say(f"! {note}", "warn")
        self.save_files(r)
        self.open_certificate(name, cid)

    def open_certificate(self, name, cid):
        """After issuing: the new certificate's screen, as if it had been picked from the list
        (save files, offer them over TFTP, and the rest)."""
        serial = self.svc.record(name, cid)["serial"]
        c = next((c for c in self.svc.view(name)["certs"] if c["serial"] == serial), None)
        if c:
            self.certificate(name, c)

    def enroll(self, name):
        self.say("\nThe device makes its own key, requests a certificate over SCEP, and renews by itself at 80%\n"
                 "of the lifetime.")
        host = self.ask("Device DNS name (Enter to cancel): ")
        if not host:
            return
        text = self.attempt(lambda: self.svc.client_config(name, host))
        if not text:
            return
        self.say("\nPaste on the device:\n")
        self.say(text)
        self.say("\nThe last command asks for a challenge password (press Enter twice if you have none) and whether\n"
                 "to request the certificate (yes). Once it arrives, run 'end' and 'write memory'. Then scan the CA\n"
                 "and approve the request after comparing fingerprints.", "dim")
        if self.yes("\nAlso generate a one-time challenge password (valid 60 minutes; replaces any earlier one)?"):
            self.say("Talking to the router...", "dim")
            otp = self.attempt(lambda: self.svc.one_time_password(name, 60, self.by))
            if otp:
                self.say(f"\n{otp}\n\nShown only now. Enter it when the device asks for a challenge password.")

    # ---- the request queue
    def request(self, name, r):
        self.say(f"\nRequest {r['id']} ({r['state']}): {r['subject']}\nFingerprint: {r['fingerprint']}")
        a = self.ask("Compare the fingerprint with the device. a approve · x reject · Enter to go back: ")
        verb = {"a": "grant", "x": "reject"}.get(a)
        if not verb:
            return
        self.say("Talking to the router...", "dim")
        if self.attempt(lambda: getattr(self.svc, verb)(name, r["id"], r["fingerprint"], self.by),
                        f"Request {r['id']} {'approved' if verb == 'grant' else 'rejected'}"):
            self.overview(name)

    # ---- history
    def revocation_list(self, name):
        crl = self.svc.view(name)["crl"]
        self.say(crl or "No revocation list read. Scan the CA first.")

    def files(self, name):
        """Files for devices in the output folder (named after a certificate the app knows, or the
        CA certificate): list them, and delete those holding a key, or all."""
        found = self.on_disk(name)
        if not found:
            self.say(f"No files for devices in {self.outdir.resolve()} (files named after a certificate, "
                     "or the CA certificate).")
            return
        self.say(f"\nFiles for devices in {self.outdir.resolve()}:")
        self.delete_files(name, found)

    def delete_files(self, name, found, indent=""):
        """List files {path: kind}, then delete those holding a private key (k), or all (d)."""
        files = sorted(found.items(), key=lambda kv: (kv[1] not in SECRET, str(kv[0])))
        secret = [p for p, k in files if k in SECRET]
        plural = lambda n: f"{n} file{'s' if n != 1 else ''}"
        for p, k in files:
            self.say(f"{indent}  {LABELS.get(k, k):<14} {p}", "warn" if k in SECRET else None)
        acts = ([f"k delete the {plural(len(secret))} holding a private key"] if secret else []) + \
               [f"d delete {'it' if len(files) == 1 else f'all {len(files)}'}"]
        a = self.ask(f"{indent}{' · '.join(acts)} · Enter to go back: ")
        doomed = secret if a == "k" and secret else [p for p, _ in files] if a == "d" else None
        if not doomed:
            if a:
                self.say(f"{indent}Not one of the choices.", "warn")
            return
        if any(found[p] in SECRET for p in doomed):
            self.say(f"{indent}A deleted key cannot be recovered. If a device needs it again later, make a new one\n"
                     f"{indent}(n on its certificate renews it with a new key). Certificate files without a key can\n"
                     f"{indent}be saved again with f.", "warn")
        if not self.yes(f"{indent}Delete {plural(len(doomed))}?"):
            return
        gone = [p for p in doomed if self.attempt(lambda p=p: os.remove(p))]
        self.svc.store.log(self.by, name, f"deleted {plural(len(gone))} for devices: " + ", ".join(p.name for p in gone))
        self.say(f"{indent}Deleted {plural(len(gone))}.", "ok")

    def on_disk(self, name, only=None):
        """Files for devices in the output folder, {path: kind}: those named after a certificate the
        app knows (NAME.key, NAME.pem, NAME-with-key.pem, NAME.p12, NAME.csr...) and the CA
        certificate it saves. Only those, so unrelated files in a shared folder (Downloads) are
        never listed or deleted. only: just the files for that certificate name."""
        safe = lambda s: re.sub(r"[^A-Za-z0-9._-]", "_", s)
        if only is not None:
            stems = {safe(only)}
        else:                            # every certificate the app or the router's list knows
            stems = {safe(r["name"]) for r in self.svc.store.records(name)}
            stems |= {safe(cn) for c in self.svc.view(name)["certs"] if (cn := common_name(c["subject"]))}
        found = {}
        if only is None:
            for p in self.outdir.glob(glob.escape(re.sub(r"[^A-Za-z0-9._-]", "_", name)) + "-ca*.pem"):
                if p.is_file() and file_kind(p.name) == "ca":
                    found[p.resolve()] = "ca"
        for stem in stems:
            for p in self.outdir.glob(glob.escape(stem) + "*"):
                if p.is_file() and re.fullmatch(re.escape(stem) + NAMED, p.name):
                    found.setdefault(p.resolve(), file_kind(p.name))
        return found

    def serve_tftp(self, name, paths, indent=""):
        """Serve these files over TFTP until each has been fetched, Ctrl-C, or TFTP_MINUTES."""
        # the address facing the router (devices are usually on that network), else the default route's
        here = (TFTP.address_towards(self.svc.ca(name).host) or TFTP.address_towards("192.0.2.1")
                or "this machine's address")
        share = TFTP.Share(paths, self.tftp_port,
                           on_fetch=lambda n, who: self.say(f"{indent}Fetched {n} (by {who})", "ok"))
        try:
            share.start()
        except OSError as e:
            self.say(f"{indent}Cannot use UDP port {self.tftp_port}: {e}. "
                     "On Linux, port 69 needs root: try --tftp-port with a port above 1023.", "bad")
            return
        port = "" if self.tftp_port == 69 else f":{self.tftp_port}"
        self.say(f"{indent}TFTP is on until {'the file has' if len(paths) == 1 else 'each file has'} been fetched "
                 f"(at most {TFTP_MINUTES} minutes; Ctrl-C stops it):")
        for p in paths:
            self.say(f"{indent}  tftp://{here}{port}/{p.name}")
        self.say(f"{indent}On the device: server {here}{'' if not port else ', port ' + port[1:]}, and the file name "
                 "(any path in front of it works).", "dim")
        end = time.monotonic() + TFTP_MINUTES * 60
        try:
            while not share.wait(0.5) and time.monotonic() < end:     # short waits, so Ctrl-C works on Windows too
                pass
        except KeyboardInterrupt:
            pass
        finally:
            share.stop()
        got = [f"{n} by {who}" for n, who in share.fetched.items()]
        self.svc.store.log(self.by, name, f"offered over TFTP: {', '.join(p.name for p in paths)}; "
                                          f"fetched: {', '.join(got) or 'nothing'}")
        complete = share.done.is_set()
        self.say(f"{indent}{'All fetched. ' if complete else ''}TFTP stopped.", "ok" if complete else "warn")

    def log(self, name):
        rows = self.svc.store.activity(name, 25)
        self.say()
        for e in reversed(rows):
            self.say(f"  {e['at'][:16].replace('T', ' ')}  {e['by']:<14} {e['message']}")
        if not rows:
            self.say("  Nothing yet.", "dim")


def run(svc, by, demo=False):
    return App(svc, by, demo=demo).run()
