"""What the interactive app and CLI commands do: scan, issue, approve, renew, revoke."""
import os
import re
from contextlib import contextmanager
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature

from . import csr as C
from .config import ConfigError
from .server import Server, servers
from .session import DeviceError, Session, SSHChannel
from .store import Store


class WorkflowError(Exception):
    pass


ERRORS = (DeviceError, C.CsrError, WorkflowError, ConfigError)


def same_subject(s):
    """Compare subjects however the router separates the parts: 'cn=a,o=b',
    'cn=a o=b' (IOS-XE 26.x) or 'ipaddress=x+hostname=y'."""
    parts = re.split(r"\s*[,+]\s*|\s+(?=[A-Za-z][\w.-]*=)", s)
    return tuple(sorted(p.strip().lower() for p in parts if p.strip()))


class Shown:
    """The SSH session as the user sees it: no blank lines before the router's first line, no
    '>>> command' markers (the router echoes each command itself), and a blank line after it, so
    what the app prints next starts on a line of its own."""

    def __init__(self, out):
        self.out, self.started, self.last = out, False, "\n"

    def __call__(self, text):
        if text.startswith("\n>>> "):
            return
        if not self.started:
            text = text.lstrip("\r\n")
            if not text:
                return
            self.started = True
        self.out(text)
        self.last = text[-1]

    def end(self):
        if self.started:
            self.out("\n" if self.last == "\n" else "\n\n")


class Service:
    def __init__(self, cfg, channel=SSHChannel, paste_delay=0.02, echo=None):
        """echo, if given, also gets the transcript as it is written: to show the SSH session."""
        self.cfg, self.channel, self.delay, self.echo = cfg, channel, paste_delay, echo
        self.store = Store(cfg.data_dir)

    def ca(self, name):
        if name not in self.cfg.cas:
            raise WorkflowError(f"no CA called {name}")
        return self.cfg.cas[name]

    @contextmanager
    def device(self, name):
        """An SSH session to the CA's router, with a transcript in log_dir.

        Nothing stops two copies of the app from using the same router at once:
        that is left to the user.
        """
        ca = self.ca(name)
        logs = self.cfg.log_dir
        logs.mkdir(parents=True, exist_ok=True)
        os.chmod(logs, 0o700)
        path = logs / f"{name}-{datetime.now():%Y%m%d-%H%M%S-%f}.log"
        with open(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600), "w", encoding="utf-8") as log:
            s, ch, shown = None, self.channel(ca), Shown(self.echo) if self.echo else None
            try:
                write = log.write if not shown else lambda text: (log.write(text), shown(text))
                s = Session(ch, ca.enable, write, self.delay)
                if ca.server is None:           # not given: the router's own, if it has exactly one
                    found = servers(s)
                    if len(found) > 1:
                        raise ConfigError(f"this router has several certificate servers ({', '.join(found)}); "
                                          "choose one with --server")
                    ca.server = found[0] if found else None
                yield Server(s, ca.server)
            finally:
                (s or ch).close()
                if shown:
                    shown.end()

    # ---- reading
    def scan(self, name):
        try:
            with self.device(name) as d:
                return self._scan(d, name)
        except ERRORS as e:
            self.store.scan_failed(name, str(e))
            raise

    def _scan(self, d, name):
        data = d.snapshot()
        old = self.store.scan(name)
        same = old and old["data"] and old["data"]["status"] and data["status"] and \
            old["data"]["status"]["fingerprint"] == data["status"]["fingerprint"]
        ca_pem = old["ca_pem"] if same and old["ca_pem"] else ""
        if data["status"] and not ca_pem:
            ca_pem = "".join(C.pem(c) for c in d.ca_certs())
        self.store.save_scan(name, data, ca_pem)
        return data

    def _rescan(self, d, name):
        """After a change: a failed re-read must not look like a failed change."""
        try:
            self._scan(d, name)
        except ERRORS as e:
            self.store.scan_failed(name, f"the last change worked, but re-reading the CA failed: {e}")

    def ca_certs(self, name):
        r = self.store.scan(name)
        return x509.load_pem_x509_certificates(r["ca_pem"].encode()) if r and r["ca_pem"] else []

    def view(self, name):
        """Everything known about a CA from the last scan, without connecting."""
        ca, scan = self.ca(name), self.store.scan(name)
        data = (scan or {}).get("data") or {"status": None, "requests": [], "issued": [], "crl": "", "http": False}
        t = datetime.now(timezone.utc)
        revoked = set(data.get("revoked") or [])            # the router's revocation list
        ours = {r["serial"]: r for r in self.store.records(name) if r["serial"]}
        own = {f"{c.serial_number:X}" for c in self.ca_certs(name) if c.issuer == c.subject}
        rows, live = [], {}
        known = {c["serial"] for c in data["issued"]}
        extra = [{"serial": k, "issued": None, "expires": r["expires"], "subject": f"cn={r['name']}"}
                 for k, r in ours.items() if k not in known]
        for c in data["issued"] + extra:
            c = dict(c, expires=datetime.fromisoformat(c["expires"]) if c["expires"] else None, record=ours.get(c["serial"]))
            c["days"] = (c["expires"] - t).days if c["expires"] else None
            c["state"] = ("ca" if c["serial"] in own else "revoked" if c["serial"] in revoked else
                          "unreadable" if c["days"] is None else "expired" if c["expires"] <= t else
                          "expiring" if c["days"] <= ca.warn_days else "valid")
            rows.append(c)
            if c["state"] in ("valid", "expiring"):
                k = same_subject(c["subject"])
                live[k] = max(live.get(k, 0), int(c["serial"], 16))
        for c in rows:         # a newer live certificate for the same subject means it was renewed
            if c["state"] in ("expiring", "expired", "valid") and live.get(same_subject(c["subject"]), 0) > int(c["serial"], 16):
                c["state"] = "replaced" if c["state"] != "expired" else "expired, replaced"
        for c in rows:
            # What needs doing: expiring, or expired recently.
            c["attention"] = c["state"] == "expiring" or (
                c["state"] == "expired" and (t - c["expires"]).days < ca.ignore_expired_days)
        rows.sort(key=lambda c: int(c["serial"], 16), reverse=True)    # newest serial first
        st = data["status"] or {}
        crl_due = st["crl_next"] if st.get("crl_next") and datetime.fromisoformat(st["crl_next"]) < t else None
        return {"ca": ca, "scan": scan, "status": data["status"], "crl": data["crl"], "crl_due": crl_due, "certs": rows,
                "attention": [c for c in rows if c["attention"]],
                "pending": [r for r in data["requests"] if r["state"] in ("pending", "authorized", "initial")],
                "warnings": self._warnings(ca, data, t)}

    @staticmethod
    def _warnings(ca, data, t):
        st, out = data["status"], []
        if not st:
            return out
        if not st["status"].lower().startswith("enabled"):
            out.append(f"The certificate server is {st['status'] or 'not running'}.")
        if "auto" in st["grant"].lower():
            out.append("Automatic granting is on: anyone who can reach the router's SCEP service may get a certificate without approval.")
        if "minimal" in st["level"].lower() or "minimum" in st["level"].lower():
            out.append("The database level is minimal, so the router keeps no list of issued certificates. Set 'database level names' or 'complete'.")
        if not data["listed"]:
            out.append("This router cannot list issued certificates; only those issued through this app are shown.")
        if data.get("unread"):
            out.append(f"{data['unread']} certificate(s) in the router's list could not be read, so this list is incomplete. "
                       "The latest SSH transcript in the log folder (log_dir) shows the router's output.")
        if data["listed"] and data.get("offset", 0) is None:
            out.append("Could not work out the router's time zone from its clock, so dates may be off by its UTC offset.")
        if st["crl_next"] and datetime.fromisoformat(st["crl_next"]) < t:
            out.append(f"The router's revocation list was due for renewal at {st['crl_next'][:16].replace('T', ' ')} UTC "
                       "and is out of date. Devices that check it may refuse certificates from this CA.")
        if not data["http"]:
            out.append("'ip http server' is off, so devices cannot enroll by SCEP. Issuing from this app still works.")
        if st["ca_expires"]:
            days = (datetime.fromisoformat(st["ca_expires"]) - t).days
            if days < 365:
                out.append(f"The CA certificate itself expires in {days} days. Plan its rollover.")
        return out

    def attention(self, name):
        """Certificates to renew: expiring, or expired within ignore_expired_days."""
        return self.view(name)["attention"]

    def _listed(self, name, serial):
        if not re.fullmatch(r"[0-9A-Fa-f]{1,40}", serial):
            raise WorkflowError("that is not a serial number")
        serial = f"{int(serial, 16):X}"
        c = next((c for c in self.view(name)["certs"] if c["serial"] == serial), None)
        if not c:
            raise WorkflowError(f"serial {serial} is not in the last scan")
        return c

    def fetch_certificate(self, name, serial):
        """A certificate the CA issued, read from the router's own copy, as PEM. Checked to be
        that serial and signed by this CA. Nothing is stored: the router remains the source."""
        c = self._listed(name, serial)
        status = ((self.store.scan(name) or {}).get("data") or {}).get("status") or {}
        if "minim" in (status.get("level") or "").lower():
            raise WorkflowError("the CA keeps no copies of issued certificates (database level minimal)")
        with self.device(name) as d:
            der = d.certificate(c["serial"], status.get("storage") or "")
        try:
            cert = x509.load_der_x509_certificate(der)
        except ValueError as e:
            raise WorkflowError(f"the router's copy of serial {c['serial']} could not be read: {e}")
        if f"{cert.serial_number:X}" != c["serial"]:
            raise WorkflowError(f"the router's file for serial {c['serial']} holds serial {cert.serial_number:X}")
        cas = [ca for ca in self.ca_certs(name) if ca.subject == cert.issuer]
        try:
            cert.verify_directly_issued_by(cas[0])
        except (IndexError, ValueError, TypeError, InvalidSignature):
            raise WorkflowError(f"serial {c['serial']} from the router is not signed by this CA")
        return C.pem(cert)

    # ---- issuing
    def issue(self, name, csr_text, by):
        """Sign a CSR that came from a device."""
        return self._issue(name, C.check(csr_text), by)

    def new_key(self, name, cn, profile, dns=(), ips=()):
        """A new key and CSR for a device. The subject is --subject, or else the CA certificate's own
        name without its CN (C, ST, O, OU...). Nothing is stored or sent."""
        subject = self.ca(name).subject
        if not subject:
            own = [c for c in self.ca_certs(name) if c.issuer == c.subject]
            subject = C.subject_of(own[0].subject) if own else ""
        return C.make(cn, profile, dns, ips, subject)

    def issue_new_key(self, name, cn, profile, dns, ips, by):
        """Make the key here and get it a certificate. Returns (record id, key).

        The key is only returned, never stored: the caller writes it out for the device.
        """
        key, req = self.new_key(name, cn, profile, dns, ips)
        return self._issue(name, req, by), key

    def record(self, name, rid):
        return self.store.record(name, rid)

    def _stored_csr(self, name, rid):
        r = self.store.record(name, rid)
        if not r or not r["csr"]:
            raise WorkflowError("there is no stored request to renew from")
        return C.check(r["csr"])

    def renew(self, name, rid, by):
        """New certificate for the stored CSR, so for the key the device already has."""
        return self._issue(name, self._stored_csr(name, rid), by)

    def renew_new_key(self, name, rid, by):
        """New key and certificate with the same subject and extensions as the stored CSR. Returns (id, key)."""
        key, req = C.remake(self._stored_csr(name, rid))
        return self._issue(name, req, by), key

    def forget(self, name, serial, by):
        """Delete the stored certificate; keep the CSR so it can still be renewed."""
        self.ca(name)
        if not re.fullmatch(r"[0-9A-Fa-f]{1,40}", serial):
            raise WorkflowError("that is not a serial number")
        serial = f"{int(serial, 16):X}"
        r = self.store.by_serial(name, serial)
        if not r:
            raise WorkflowError(f"the app has no record of serial {serial}")
        if not r["cert"]:
            raise WorkflowError(f"no certificate is stored for serial {serial}")
        self.store.forget(name, r["id"])
        self.store.log(by, name, f"removed the stored certificate for serial {serial} ({r['name']}); the CSR is kept")

    def _issue(self, name, req, by):
        who = C.common_name(req.subject)
        with self.device(name) as d:
            d.check_clock()
            rid, cert = d.submit(C.pem(req))
            # Recorded before granting: if the link drops, the grant can be found again.
            cid = self.store.add(name, who, C.pem(req), by, reqid=rid)
            self.store.log(by, name, f"submitted request for {who}" + (f" (request {rid})" if rid else ""))
            if cert is None:
                cert, _ = d.decide("grant", rid)
                if cert is None:
                    raise DeviceError(f"request {rid} was granted, but the router did not print the certificate")
            self._record(name, cid, req, cert, by)
            self._note_issued(name, cert, rid)
        return cid

    def _note_issued(self, name, cert, reqid):
        """Show a new certificate in the list without reading the whole CA again."""
        subject = " ".join(f"{a.rfc4514_attribute_name.lower()}={a.value}" for a in cert.subject)
        self.store.note_issued(name, {"serial": f"{cert.serial_number:X}", "subject": subject,
                                      "issued": cert.not_valid_before_utc.isoformat(),
                                      "expires": cert.not_valid_after_utc.isoformat()}, reqid)

    def _record(self, name, cid, req, cert, by):
        cas = self.ca_certs(name)
        serial, who = f"{cert.serial_number:X}", C.common_name(req.subject)
        try:
            notes = C.review(cert, req, cas)
        except C.CsrError as e:
            self.store.log(by, name, f"PROBLEM with serial {serial}: {e}")
            raise
        self.store.issued(name, cid, serial, C.pem(cert), "; ".join(notes), cert.not_valid_after_utc.isoformat())
        self.store.log(by, name, f"issued serial {serial} to {who}, valid to {cert.not_valid_after_utc:%Y-%m-%d}"
                       + (f" ({'; '.join(notes)})" if notes else ""))

    # ---- the request queue
    def grant(self, name, reqid, fingerprint, by):
        with self.device(name) as d:
            d.check_clock()
            cert, req = d.decide("grant", reqid, fingerprint)
            self.store.log(by, name, f"approved request {reqid}: {req['subject']} [{fingerprint}]")
            if cert:      # one of ours that was interrupted after submission
                mine = [r for r in self.store.records(name) if not r["serial"] and r["csr"]]
                for r in mine:
                    c = x509.load_pem_x509_csr(r["csr"].encode())
                    if C.spki(c.public_key()) == C.spki(cert.public_key()):
                        self._record(name, r["id"], c, cert, by)
                        break
                self._note_issued(name, cert, reqid)
            else:         # the router did not print it: read the list to find it
                self._rescan(d, name)

    def reject(self, name, reqid, fingerprint, by):
        with self.device(name) as d:
            _, req = d.decide("reject", reqid, fingerprint)
            self.store.log(by, name, f"rejected request {reqid}: {req['subject']} [{fingerprint}]")
            self._rescan(d, name)

    # ---- revocation and enrollment
    def revoke(self, name, serial, reason, by):
        c = self._listed(name, serial)
        serial = c["serial"]
        if c["state"] in ("ca", "revoked"):
            raise WorkflowError("that is the CA's own certificate" if c["state"] == "ca" else "already revoked")
        with self.device(name) as d:
            d.revoke(serial)
            self.store.mark_revoked(name, serial)
            self.store.log(by, name, f"revoked serial {serial}, {c['subject']}" + (f": {reason[:200]}" if reason else ""))
            self._rescan(d, name)

    def one_time_password(self, name, minutes, by):
        if not 1 <= minutes <= 1440:
            raise WorkflowError("choose 1 to 1440 minutes")
        with self.device(name) as d:
            text = d.one_time_password(minutes)
        self.store.log(by, name, f"generated a one-time enrollment password ({minutes} min)")
        return text

    def client_config(self, name, host):
        """Commands to paste on an IOS-XE device that enrolls and renews itself."""
        if not C.DNS.fullmatch(host):
            raise WorkflowError("enter the device's DNS name")
        cas = self.ca_certs(name)
        if not cas:
            raise WorkflowError("scan the CA first; the device needs its fingerprint")
        from cryptography.hazmat.primitives import hashes
        fp = next((c for c in cas if c.issuer == c.subject), cas[0]).fingerprint(hashes.SHA1()).hex().upper()
        tp = re.sub(r"[^A-Za-z0-9_-]", "-", name)
        return "\n".join(["configure terminal", f"crypto pki trustpoint {tp}", f" enrollment url {self.ca(name).enroll_url}",
                          f" fingerprint {fp}", f" subject-name CN={host}", f" fqdn {host}", " serial-number none",
                          " ip-address none", " revocation-check crl", f" rsakeypair {tp} 2048", " hash sha256",
                          " auto-enroll 80 regenerate", " exit", f"crypto pki authenticate {tp}",
                          # Last on purpose: it asks questions, and would swallow any pasted line after it.
                          f"crypto pki enroll {tp}"])
