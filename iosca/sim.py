"""A simulated IOS-XE certificate server, for tests and demo mode.

It follows Cisco's documented commands and output. It is not a router: passing
against it does not prove a given IOS-XE release behaves the same way.
"""
import re
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def ios_name(name, sep=","):
    return sep.join(a.rfc4514_string().replace("CN=", "cn=").replace("O=", "o=") for a in name.rdns)


class SimCA:
    def __init__(self, label="CORP-CA", running=True):
        self.label, self.sent, self.reqs, self.issued, self.revoked = label, [], {}, [], []
        self.grant, self.level, self.armour, self.copy_san, self.drop_on_grant = "manual", "Complete - all issued certs written as <serialnum>.cer", True, True, False
        self.can_list = True
        # Router time zone, and the issued-list style: "documented" (Cisco's
        # docs) or "asn1" (IOS-XE 26.x: 241012155124Z in local time, subject
        # parts separated by spaces).
        self.zone, self.tz, self.listing = "UTC", timedelta(0), "documented"
        self.http, self.otp, self.ca = True, None, None
        self.crl_hours = 6               # the CRL's next update, from now; negative: out of date
        self.clock = lambda: datetime.now(timezone.utc)
        if running:
            self.start("Corp Device CA", 3650)

    def start(self, cn, days):
        self.key = rsa.generate_private_key(65537, 2048)
        name, t = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]), datetime.now(timezone.utc)
        self.ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(self.key.public_key())
                   .serial_number(1).not_valid_before(t).not_valid_after(t + timedelta(days=days))
                   .add_extension(x509.BasicConstraints(True, None), True).sign(self.key, hashes.SHA256()))
        self.issued = [self.ca]

    def add(self, csr):
        rid = max(self.reqs, default=0) + 1
        self.reqs[rid] = {"state": "pending", "csr": csr}
        return rid

    def sign(self, csr, days=365, age=0):
        t = datetime.now(timezone.utc) - timedelta(days=age)
        b = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(self.ca.subject).public_key(csr.public_key())
             .serial_number(len(self.issued) + 1).not_valid_before(t).not_valid_after(t + timedelta(days=days)))
        if self.copy_san:
            for e in csr.extensions:
                b = b.add_extension(e.value, e.critical)
        c = b.sign(self.key, hashes.SHA256())
        self.issued.append(c)
        return c

    def channel(self, _ca=None):
        return Channel(self)

    def stamp(self, t, utc=False):
        """A time as the router prints it. CRL times stay UTC but still get the local zone name."""
        t = t if utc else t + self.tz
        return f"{t:%H:%M:%S} {self.zone} {t:%b} {t.day} {t.year}"

    def row(self, c):
        if self.listing == "asn1":
            a, b = ((t + self.tz).strftime("%y%m%d%H%M%SZ") for t in (c.not_valid_before_utc, c.not_valid_after_utc))
            return f"{c.serial_number:<8X}{a:<29}{b:<30}{ios_name(c.subject, ' ')}"
        return f"{c.serial_number:<7X}{self.stamp(c.not_valid_before_utc):<27} {self.stamp(c.not_valid_after_utc):<26} {ios_name(c.subject)}"


class Channel:
    def __init__(self, r):
        self.r, self.mode, self.out, self.part, self.wait = r, "", "", "", None
        self.done()

    def p(self, t):
        self.out += "\r\n" + t.replace("\n", "\r\n")

    def done(self, t=""):
        if t:
            self.p(t)
        self.out += f"\r\nca-rtr-01{self.mode}#"

    def recv(self, timeout):
        o, self.out = self.out[:700], self.out[700:]
        return o

    def close(self):
        pass

    def send(self, text):
        self.part += text
        while "\n" in self.part:
            line, self.part = self.part.split("\n", 1)
            self.r.sent.append(line)
            if self.wait:
                f, self.wait = self.wait, None
                f(line)
            else:
                self.out += line
                self.run(line.strip().replace("\x16", ""))

    def ask(self, q, f):
        self.out += "\r\n" + q + " "
        self.wait = f

    def cert_text(self, c):
        t = c.public_bytes(serialization.Encoding.PEM).decode()
        return "% Granted certificate:\n" + (t if self.r.armour else "\n".join(t.splitlines()[1:-1]) + "\n")

    def run(self, c):
        r, base = self.r, f"crypto pki server {self.r.label}"
        exists = bool(r.ca)
        if c == "configure terminal":
            self.mode = "(config)"
            return self.done()
        if c in ("end", "exit"):
            self.mode = "" if c == "end" else "(config)"
            return self.done()
        if c.startswith("terminal "):
            return self.done()
        if c == "show clock":
            t = r.clock() + r.tz
            return self.done(f"{t:%H:%M:%S}.123 {r.zone} {t:%a} {t:%b} {t.day} {t.year}")
        if c == "show running-config | include ^crypto pki server":
            return self.done(base if exists else "")
        if c == "show running-config | include ^ip http server":
            return self.done("ip http server" if r.http else "")
        if self.mode:
            return self.configure(c, base)
        if not exists:
            return self.done("% Invalid input detected at '^' marker.")
        if c == "show " + base:
            fp = r.ca.fingerprint(hashes.MD5()).hex().upper()
            return self.done(f"Certificate Server {r.label}:\n    Status: enabled\n    State: enabled\n    Server's configuration is locked  (enter \"shut\" to unlock it)\n"
                             f"    Issuer name: {ios_name(r.ca.subject)}\n    CA cert fingerprint: {' '.join(fp[i:i + 8] for i in range(0, 32, 8))}\n"
                             f"    Granting mode is: {r.grant}\n    Last certificate issued serial number (hex): {len(r.issued):X}\n"
                             f"    CA certificate expiration timer: {r.stamp(r.ca.not_valid_after_utc)}\n    CRL NextUpdate timer: {r.stamp(datetime.now(timezone.utc) + timedelta(hours=r.crl_hours), utc=True)}\n"
                             f"    Current primary storage dir: flash:/pki/\n    Database Level: {r.level}")
        if c == f"show {base} requests":
            rows = "\n".join(f"{i:<6}{q['state']:<10}{self.fp(q['csr'])}   {ios_name(q['csr'].subject)}" for i, q in r.reqs.items())
            return self.done("Enrollment Request Database:\n\nReqID State     Fingerprint                        SubjectName\n" + "-" * 62 + "\n" + rows)
        if c == f"show {base} certificates" and not r.can_list:
            return self.done("% Invalid input detected at '^' marker.")
        if c == f"show {base} certificates":
            return self.done("Serial Issued date                 Expire date                Subject Name\n" + "\n".join(map(r.row, r.issued)))
        if c == f"show {base} crl":
            entries = "".join(f"\n    Serial Number (hex): {n:02X}\n    Revocation Date: {r.stamp(datetime.now(timezone.utc))}" for n in r.revoked)
            return self.done(f"Certificate Revocation List:\n    Issuer: {ios_name(r.ca.subject)}\n    Number of CRL entries: {len(r.revoked)}{entries}")
        if m := re.fullmatch(re.escape(base) + r" request pkcs10 terminal pem", c):
            return self.read()
        if m := re.fullmatch(re.escape(base) + r" (grant|reject) (\d+)", c):
            q = r.reqs.get(int(m[2]))
            if not q:
                return self.done("% Enrollment request not found")
            q["state"] = "granted" if m[1] == "grant" else "denied"
            if m[1] == "reject":
                return self.done()
            cert = r.sign(q["csr"])
            if r.drop_on_grant:
                r.drop_on_grant = False
                raise_lost()
            return self.done(self.cert_text(cert))
        if m := re.fullmatch(re.escape(base) + r" revoke 0x([0-9A-F]+)", c):
            n = int(m[1], 16)
            if n > len(r.issued):
                return self.done(f"% Certificate {m[1]} not found")
            r.revoked.append(n)
            return self.done(f"% Certificate {m[1]} succesfully revoked.")
        if m := re.fullmatch(r"more /binary flash:/pki/([0-9A-F]+)\.crt", c):
            n = int(m[1], 16)
            if not 1 <= n <= len(r.issued) or "minim" in r.level.lower():
                return self.done(f"%Error opening flash:/pki/{m[1]}.crt (No such file or directory)")
            return self.done(self.hexdump(r.issued[n - 1].public_bytes(serialization.Encoding.DER)))
        if m := re.fullmatch(re.escape(base) + r" password generate (\d+)", c):
            r.otp = "9F3C1B77A0D24E58"
            return self.done(f"% New password is {r.otp}, valid for {m[1]} minutes")
        self.done("% Invalid input detected at '^' marker.")

    @staticmethod
    def hexdump(data):
        """As IOS 'more /binary' prints a file."""
        lines = []
        for off in range(0, len(data), 16):
            chunk = data[off:off + 16].hex().upper().ljust(32, "X")
            groups = " ".join(chunk[i:i + 8] for i in range(0, 32, 8))
            text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[off:off + 16])
            lines.append(f"{off:08X}:  {groups}    {text}")
        return "\n".join(lines)

    @staticmethod
    def fp(csr):
        h = hashes.Hash(hashes.MD5())
        h.update(csr.public_bytes(serialization.Encoding.DER))
        return h.finalize().hex().upper()

    def read(self):
        rows = []
        self.p('PKCS10 request in base64 or pem\n\n% Enter Base64 encoded or PEM formatted PKCS10 enrollment request.\n% End with a blank line or "quit" on a line by itself.\n')

        def take(line):
            self.out += line + "\r\n"
            if line.strip() not in ("quit", ""):
                rows.append(line)
                self.wait = take
                return
            try:
                csr = x509.load_pem_x509_csr("\n".join(rows).encode())
            except ValueError:
                return self.done("% Failed to parse PKCS10 request")
            if self.r.grant == "auto":
                return self.done(self.cert_text(self.r.sign(csr)))
            self.done(f"% Enrollment request pending, reqId={self.r.add(csr)}")
        self.wait = take

    def configure(self, c, base):
        r = self.r
        if c == f"crypto pki export {r.label} pem terminal":
            return self.done("% The specified trustpoint is not enrolled (" + r.label + ").\n% Only export the CA certificate in PEM format.\n% CA certificate:\n" + r.ca.public_bytes(serialization.Encoding.PEM).decode())
        self.done("% Invalid input detected at '^' marker.")


def raise_lost():
    from .session import DeviceError
    raise DeviceError("router closed the SSH session")
