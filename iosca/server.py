"""Operations on an IOS-XE certificate server (crypto pki server)."""
import base64
import re
from datetime import datetime, timedelta, timezone

from cryptography import x509

from .session import REJECTED, DeviceError, tail

TIME = r"\d\d:\d\d:\d\d(?:\.\d+)?\s+\S+\s+(?:\w{3}\s+)?\w{3}\s+\d+\s+\d{4}"
# IOS-XE 26.x prints the issued list as ASN.1 time: 241012155124Z. Despite the
# Z it is the router's local time, like the CA expiry it prints. The CRL times
# are the other way round: UTC, labelled with the local zone name (seen on
# 26.02: 'CRL NextUpdate timer: 07:35:10 <local zone>' for a CRL whose nextUpdate is
# 07:35:10 UTC). snapshot() converts the local ones and leaves the CRL's alone.
ASN1 = r"(?:\d\d)?\d{12}Z"
STATES = "initial|authorized|malformed|denied|pending|granted"
PEM = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.S)


def parse_time(text):
    m = re.fullmatch(r"\s*(\d\d)?(\d{12})Z\s*", text or "")
    if m:
        fmt = "%Y%m%d%H%M%S" if m[1] else "%y%m%d%H%M%S"
        return datetime.strptime((m[1] or "") + m[2], fmt).replace(tzinfo=timezone.utc)
    m = re.search(r"(\d\d):(\d\d):(\d\d)(?:\.\d+)?\s+\S+\s+(?:\w{3}\s+)?(\w{3})\s+(\d+)\s+(\d{4})", text or "")
    # Zone names on IOS are free text, so this is read as if it were UTC;
    # snapshot() then corrects all times by the router's offset from UTC.
    return m and datetime.strptime(f"{m[6]} {m[4]} {m[5]} {m[1]}:{m[2]}:{m[3]}",
                                   "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)


def parse_status(text):
    def get(label):
        m = re.search(rf"^\s*{label}\s*:?\s*(.+?)\s*$", text, re.M | re.I)
        return m[1] if m else ""
    return {"status": get("Status:"), "state": get("State:"), "issuer": get("Issuer name:"),
            "fingerprint": get("CA cert fingerprint:"), "grant": get("Granting mode is:"),
            "last_serial": get(r"Last certificate issued serial number(?: \(hex\))?:"),
            "ca_expires": parse_time(get("CA certificate expiration timer:")),
            "crl_next": parse_time(get("CRL NextUpdate timer:")),
            "storage": get(r"Current (?:primary )?storage dir:"), "level": get("Database Level:")}


def parse_requests(text):
    out = []
    for line in text.splitlines():
        m = re.match(rf"\s*(\d+)\s+({STATES})\s+(?:([0-9A-F]{{32,64}})\s+)?(?:[0-9A-F]{{32,64}}\s+)?(.*)$", line)
        if m:
            out.append({"id": int(m[1]), "state": m[2], "fingerprint": m[3] or "", "subject": m[4].strip()})
    return out


def parse_issued(text):
    out = []
    for line in text.splitlines():
        if m := re.match(rf"\s*(?:0x)?([0-9A-Fa-f]+)\s+({TIME}|{ASN1})\s+({TIME}|{ASN1})\s*(.*)$", line):
            out.append({"serial": m[1].upper().lstrip("0") or "0", "issued": parse_time(m[2]),
                        "expires": parse_time(m[3]), "subject": m[4].strip()})
        elif m := re.match(r"\s*(?:0x)?([0-9A-Fa-f]+)\s+(<.*>)\s*$", line):
            out.append({"serial": m[1].upper().lstrip("0") or "0", "issued": None, "expires": None, "subject": m[2]})
    return out


def unread_rows(text, parsed):
    """Rows of the issued list that look like certificates but did not parse."""
    rows = [ln for ln in text.splitlines()[1:] if re.match(r"\s*(?:0x)?[0-9A-Fa-f]+\s+\S", ln)
            and not re.match(r"\s*serial\b", ln, re.I)]
    return max(len(rows) - len(parsed), 0)


def parse_crl(text):
    """Serial numbers on the router's revocation list, as upper-case hex."""
    return [f"{int(m, 16):X}" for m in re.findall(r"Serial Number\s*(?:\(hex\))?\s*:\s*(?:0x)?([0-9A-Fa-f]+)", text, re.I)]


def clock_offset(text, now=None):
    """The router's offset from UTC, from 'show clock', rounded to 15 minutes.

    None if the clock cannot be read, or is more than 2 minutes away from a
    whole quarter hour (then the time zone cannot be told apart from drift).
    """
    t = parse_time(text)
    if not t:
        return None
    diff = (t - (now or datetime.now(timezone.utc))).total_seconds()
    q = round(diff / 900) * 900
    return timedelta(seconds=q) if abs(q) <= 14 * 3600 and abs(diff - q) <= 120 else None


def find_cert(text):
    """Certificate printed after '% Granted certificate:', with or without PEM armour."""
    m = PEM.search(text)
    if m:
        return x509.load_pem_x509_certificate("\n".join(x.strip() for x in m[0].splitlines()).encode())
    _, mark, rest = text.partition("Granted certificate:")
    if mark:
        rows = []
        for ln in rest.splitlines():
            if re.fullmatch(r"[A-Za-z0-9+/=]+", ln.strip()):
                rows.append(ln.strip())
            elif rows:
                break
        try:
            return x509.load_der_x509_certificate(base64.b64decode("".join(rows)))
        except ValueError:
            pass
    return None


def servers(session):
    """Labels of the certificate servers configured on the router. Each is checked
    against the pattern IOS allows, since it goes into later commands."""
    out = session.cmd("show running-config | include ^crypto pki server")
    found = []
    for ln in out.splitlines()[1:]:
        m = re.fullmatch(r"\s*crypto pki server (\S+)\s*", ln)
        if m and re.fullmatch(r"[A-Za-z0-9_-]{1,13}", m[1]):
            found.append(m[1])
    return found


def parse_hexdump(text):
    """The bytes of a file, from IOS 'more /binary': each line is an offset, four groups of
    eight hex digits and the same bytes as text; X marks the padding past the end."""
    out = bytearray()
    for line in text.splitlines():
        m = re.match(r"\s*([0-9A-Fa-f]{8}):\s+((?:[0-9A-Fa-fX]{2,8} ?){1,4})", line)
        if not m or int(m[1], 16) != len(out):
            continue
        out += bytes.fromhex(m[2].replace(" ", "").split("X")[0])
    return bytes(out)


class Server:
    def __init__(self, session, label):
        self.s, self.label = session, label
        self.base = f"crypto pki server {label}"

    def show(self, what="", timeout=60):
        return self.s.cmd(f"show {self.base} {what}".strip(), timeout=timeout)

    def configured(self):
        return self.label is not None and self.label in servers(self.s)

    def certificate(self, serial, storage):
        """An issued certificate (DER), from the CA's own copy: <storage><serial>.crt, which the
        router keeps when its database level is 'complete'."""
        if not re.fullmatch(r"[0-9A-F]{1,40}", serial) or not re.fullmatch(r"[A-Za-z0-9_-]+:[A-Za-z0-9/_.-]*", storage or ""):
            raise DeviceError("unexpected serial number or storage location")
        path = storage.rstrip("/") + "/" + f"{serial}.crt" if not storage.endswith(":") else f"{storage}{serial}.crt"
        text = self.s.cmd(f"more /binary {path}", timeout=60, check=False)
        data = parse_hexdump(text)
        if not data:
            raise DeviceError(f"the router has no copy of serial {serial} ({path})" + tail(text))
        return data

    def snapshot(self):
        if not self.configured():
            return {"status": None, "requests": [], "issued": [], "crl": "", "http": False, "listed": False,
                    "hostname": self.s.hostname, "server": self.label}
        http = self.s.cmd("show running-config | include ^ip http server")
        offset = clock_offset(self.s.cmd("show clock"))
        # Not every release has these two, and the rest is still useful without them.
        listing = self.s.cmd(f"show {self.base} certificates", timeout=300, check=False)
        crl = self.s.cmd(f"show {self.base} crl", check=False)
        crl = "" if REJECTED.search(crl) else "\n".join(crl.splitlines()[1:-1]).strip()
        status, issued = parse_status(self.show()), parse_issued(listing)
        listed = not REJECTED.search(listing)

        def utc(t):     # router local time -> UTC
            return t - offset if t and offset else t
        status["ca_expires"] = utc(status["ca_expires"])     # crl_next is already UTC, see ASN1 above
        for c in issued:
            c["issued"], c["expires"] = utc(c["issued"]), utc(c["expires"])
        return {"status": status, "requests": parse_requests(self.show("requests")),
                "issued": issued, "listed": listed, "unread": unread_rows(listing, issued) if listed else 0,
                "crl": crl, "revoked": parse_crl(crl), "offset": None if offset is None else offset.total_seconds() / 60,
                "http": "ip http server" in [x.strip() for x in http.splitlines()[1:]],
                "hostname": self.s.hostname, "server": self.label}

    def requests(self):
        return parse_requests(self.show("requests"))

    def ca_certs(self):
        """The CA's public certificate(s). Read-only, but IOS wants config mode for it."""
        self.s.cmd("configure terminal")
        try:
            out = self.s.cmd(f"crypto pki export {self.label} pem terminal")
        finally:
            self.s.cmd("end", check=False)
        text = "\n".join(x.strip() for x in out.splitlines())
        return [x509.load_pem_x509_certificate(m.encode()) for m in PEM.findall(text)]

    def submit(self, csr_pem):
        """Queue a CSR. Returns (request id, None), or (None, cert) if the CA auto-grants."""
        out = self.s.paste(f"{self.base} request pkcs10 terminal pem", csr_pem)
        cert = find_cert(out)
        if cert:
            return None, cert
        m = re.search(r"reqId\s*=\s*(\d+)", out, re.I)
        if not m:
            raise DeviceError(f"the CA did not accept the request: {tail(out)}")
        return int(m[1]), None

    def decide(self, verb, reqid, fingerprint=None):
        """Grant or reject one request.

        IDs can be reused after the queue is cleared, so the fingerprint the
        operator looked at must still belong to that ID.
        """
        req = next((r for r in self.requests() if r["id"] == reqid), None)
        if not req or req["state"] not in ("pending", "authorized", "initial"):
            raise DeviceError(f"request {reqid} is no longer waiting")
        if fingerprint is not None and req["fingerprint"] != fingerprint:
            raise DeviceError(f"request {reqid} has changed since you looked at it; check it again")
        out = self.s.cmd(f"{self.base} {verb} {reqid}", timeout=120)
        after = next((r for r in self.requests() if r["id"] == reqid), None)
        if after and after["state"] in ("pending", "initial"):
            raise DeviceError(f"the CA did not {verb} request {reqid}: {tail(out)}")
        return find_cert(out), req

    def revoke(self, serial):
        out = self.s.cmd(f"{self.base} revoke 0x{int(serial, 16):X}", timeout=120)
        body = " ".join(out.splitlines()[1:-1])
        if re.search(r"\b(not|fail\w*|invalid|unable|error)\b", body, re.I) or "revoked" not in body.lower():
            raise DeviceError(f"could not confirm the revocation, check the router: {tail(out)}")

    def one_time_password(self, minutes):
        with self.s.quiet():
            out = self.s.cmd(f"{self.base} password generate {int(minutes)}")
        return "\n".join(x.strip() for x in out.splitlines()[1:-1] if x.strip())

    def check_clock(self):
        out = self.s.cmd("show clock")
        now = parse_time(out)
        if not now:
            raise DeviceError("could not read the router clock")
        if abs((now - datetime.now(timezone.utc)).total_seconds()) > 26 * 3600:
            raise DeviceError(f"the router clock is wrong ({now:%Y-%m-%d %H:%M}); certificates would get wrong dates. Fix NTP first")
