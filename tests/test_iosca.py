import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).parents[1]))
from iosca.config import APP_DIR, ConfigError, make
from iosca.csr import CsrError, generate, pem
from iosca.demo import demo_service
from iosca.server import parse_issued, parse_requests
from iosca.service import WorkflowError
from iosca.session import DeviceError
from iosca.sim import SimCA

N = "corp-devices"


@pytest.fixture
def s():
    s = demo_service(history=False)
    s.scan(N)
    return s


def unix_mode(path):
    """Permission bits, or None on Windows, which has no such modes."""
    return None if sys.platform == "win32" else path.stat().st_mode & 0o777


def app_files(s):
    """Everything the app wrote: program data and local logs."""
    return [p for d in (s.cfg.data_dir, s.cfg.log_dir) for p in d.rglob("*") if p.is_file()]


def rec(s, cid):
    return s.store.record(N, cid)


def states(s):
    return {c["serial"]: c["state"] for c in s.view(N)["certs"]}


@pytest.mark.parametrize("grant,armour", [("manual", True), ("manual", False), ("auto", True)])
def test_issue_from_csr(s, grant, armour):
    s.sim.grant, s.sim.armour = grant, armour
    _, req = generate("rtr1.example.com", "Example", ["rtr1.example.com"])
    r = rec(s, s.issue(N, pem(req), "alice"))
    c = x509.load_pem_x509_certificate(r["cert"].encode())
    c.verify_directly_issued_by(s.sim.ca)
    assert c.public_key() == req.public_key() and r["serial"] == "2" and not r["notes"]
    assert states(s) == {"1": "ca", "2": "valid"}


def test_dropped_names_are_reported(s):
    s.sim.copy_san = False
    r = rec(s, s.issue(N, pem(generate("a.example.com", "", ["a.example.com"])[1]), "alice"))
    assert "a.example.com" in r["notes"]



def test_dangerous_requests_never_reach_the_router(s):
    n = len(s.sim.sent)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "evil")])
    ca = x509.CertificateSigningRequestBuilder().subject_name(name).add_extension(x509.BasicConstraints(True, None), True)
    weak = x509.CertificateSigningRequestBuilder().subject_name(name)
    for text in (pem(ca.sign(rsa.generate_private_key(65537, 2048), hashes.SHA256())),
                 pem(weak.sign(rsa.generate_private_key(65537, 1024), hashes.SHA256())), "junk", "é"):
        with pytest.raises(CsrError):
            s.issue(N, text, "alice")
    assert len(s.sim.sent) == n


def test_queue_grant_reject_and_changed_request(s):
    a, b = (s.sim.add(generate(x)[1]) for x in ("one", "two"))
    s.scan(N)
    fp = {r["id"]: r["fingerprint"] for r in s.view(N)["pending"]}
    with pytest.raises(DeviceError, match="changed"):
        s.grant(N, a, fp[b], "alice")
    assert s.sim.reqs[a]["state"] == "pending"
    s.grant(N, a, fp[a], "alice")
    s.reject(N, b, fp[b], "alice")
    assert not s.view(N)["pending"] and len(s.sim.issued) == 2
    with pytest.raises(DeviceError, match="no longer"):
        s.grant(N, b, fp[b], "alice")


def test_connection_lost_before_grant_is_recoverable(s, monkeypatch):
    from iosca.server import Server
    real = Server.decide
    monkeypatch.setattr(Server, "decide", lambda *a, **k: (_ for _ in ()).throw(DeviceError("lost")))
    with pytest.raises(DeviceError):
        s.issue(N, pem(generate("rtr2")[1]), "alice")
    monkeypatch.setattr(Server, "decide", real)
    s.scan(N)
    p = s.view(N)["pending"][0]
    s.grant(N, p["id"], p["fingerprint"], "bob")
    [r] = s.store.records(N)                         # the record made at submission got its certificate
    assert r["serial"] == "2" and r["cert"] and r["name"] == "rtr2"


def test_renewal_states():
    s = demo_service()
    s.scan(N)
    assert states(s) == {"1": "ca", "2": "replaced", "3": "valid", "4": "expired", "5": "valid", "6": "expiring"}
    assert {c["serial"] for c in s.attention(N)} == {"4", "6"}


def test_renew_from_stored_csr(s):
    cid = s.issue(N, pem(generate("rtr1")[1]), "alice")
    r = rec(s, s.renew(N, cid, "alice"))
    assert r["serial"] == "3" and states(s)["2"] == "replaced"


def test_revoke(s):
    s.issue(N, pem(generate("rtr1")[1]), "alice")
    s.revoke(N, "2", "lost", "alice")
    assert s.sim.revoked == [2] and states(s)["2"] == "revoked"
    for serial in ("1", "2", "99", "2; reload"):
        with pytest.raises(WorkflowError):
            s.revoke(N, serial, "", "alice")
    assert s.sim.revoked == [2]


def test_one_time_password_not_logged(s):
    assert s.sim.otp is None
    assert "9F3C1B77A0D24E58" in s.one_time_password(N, 60, "alice")
    assert all(b"9F3C1B77A0D24E58" not in p.read_bytes() for p in app_files(s))


def test_client_config(s):
    text = s.client_config(N, "rtr1.example.com")
    assert s.sim.ca.fingerprint(hashes.SHA1()).hex().upper() in text and "auto-enroll 80 regenerate" in text
    assert text.splitlines()[-1].startswith("crypto pki enroll")     # it prompts, so nothing may follow
    with pytest.raises(WorkflowError):
        s.client_config(N, "a\nreload")


def test_router_without_a_certificate_server(tmp_path):
    s = demo_service(SimCA(running=False))
    s.scan(N)
    assert s.view(N)["status"] is None and s.ca(N).server is None
    out = drive(s, ["q"], tmp_path)
    assert "There is no certificate server on this router" in out


def test_wrong_clock_blocks_issuing(s):
    s.sim.clock = lambda: datetime.now(timezone.utc) - timedelta(days=4000)
    with pytest.raises(DeviceError, match="clock"):
        s.issue(N, pem(generate("x")[1]), "alice")
    assert not s.sim.reqs


def test_issuing_does_not_read_the_whole_ca_again(s):
    s.sim.add(generate("waiting")[1])
    s.scan(N)
    sent = len(s.sim.sent)
    cid = s.issue(N, pem(generate("rtr1.example.com", "Example")[1]), "alice")
    cmds = [c for c in s.sim.sent[sent:] if "certificates" in c or c.strip().endswith(" crl")]
    assert cmds == []                                           # no listing, no CRL read
    v = s.view(N)
    new = next(c for c in v["certs"] if c["serial"] == rec(s, cid)["serial"])
    assert new["state"] == "valid" and "cn=rtr1.example.com" in new["subject"] and new["record"]
    s.grant(N, 1, v["pending"][0]["fingerprint"], "alice")     # approving a waiting request: same
    v = s.view(N)
    assert v["pending"] == [] and v["status"]["last_serial"] == "3" and states(s)["3"] == "valid"


def test_warnings(s):
    s.sim.grant, s.sim.http, s.sim.level = "auto", False, "Minimum - no cert data written to storage"
    s.scan(N)
    assert len(s.view(N)["warnings"]) == 3


def test_router_without_listing_still_shows_own_certs(s):
    s.sim.can_list = False
    s.scan(N)
    s.issue(N, pem(generate("rtr1")[1]), "alice")
    assert states(s) == {"2": "valid"} and "cannot list" in s.view(N)["warnings"][0]


def test_parsers_on_documented_samples():
    c = parse_issued("""Serial Issued date                 Expire date                Subject Name
1      02:09:09 PST Jan 22 2007    02:09:09 PST Jan 21 2010   cn=company
5      <cert not available>
A      02:09:09 PST Jan 22 2007    02:09:09 PST Jan 21 2008   cn=a b,o=c
""")
    assert [x["serial"] for x in c] == ["1", "5", "A"] and c[2]["subject"] == "cn=a b,o=c" and c[1]["expires"] is None
    r = parse_requests("""ReqID State   Fingerprint                        SubjectName
--------------------------------------------------------------
1     pending 0A71820219260E526D250ECC59857C2D   serialNumber=2326115A+hostname=831.
""")
    assert r == [{"id": 1, "state": "pending", "fingerprint": "0A71820219260E526D250ECC59857C2D",
                  "subject": "serialNumber=2326115A+hostname=831."}]


def test_settings_need_only_the_host(monkeypatch):
    import getpass
    monkeypatch.setattr(getpass, "getuser", lambda: "someone")
    cfg = make("ca-rtr.example.net")
    [ca] = cfg.cas.values()
    assert (ca.name, ca.host, ca.username, ca.server, ca.key_file, ca.known_hosts) == \
        ("ca-rtr.example.net", "ca-rtr.example.net", "someone", None, None, None)
    assert ca.enroll_url == "http://ca-rtr.example.net" and (ca.warn_days, ca.ignore_expired_days) == (30, 30)
    assert (cfg.data_dir, cfg.log_dir) == (APP_DIR / "data", APP_DIR / "logs")
    assert make("2001:db8::1").cas.popitem()[0] == "2001_db8__1"           # a safe folder name, also on Windows
    for bad in (dict(host="h; reload"), dict(host="h", server="A\nreload"), dict(host="h", server="far-too-long-label"),
                dict(host="h", port=0), dict(host="h", warn_days=-1), dict(host="h", ignore_expired_days=-1),
                dict(host="h", subject="O=a\nreload"), dict(host="h", enroll_url="ftp://x")):
        with pytest.raises(ConfigError):
            make(**bad)


def test_certificate_server_is_read_from_the_router():
    from iosca.server import servers

    class Out:
        def __init__(self, text):
            self.text = text

        def cmd(self, line):
            return line + "\n" + self.text
    assert servers(Out("crypto pki server CORP-CA")) == ["CORP-CA"]
    assert servers(Out("crypto pki server A\ncrypto pki server B")) == ["A", "B"]
    assert servers(Out("crypto pki server X;reload\ncrypto pki server far-too-long-label")) == []   # never used in commands
    s = demo_service(history=False)
    assert s.ca(N).server is None
    s.scan(N)
    assert s.ca(N).server == "CORP-CA"
    from iosca import server as srv
    s2 = demo_service(history=False)
    orig = srv.servers
    try:
        import iosca.service as svcmod
        svcmod.servers = lambda _s: ["A", "B"]
        with pytest.raises(ConfigError, match="--server"):
            s2.scan(N)
    finally:
        svcmod.servers = orig
    s3 = demo_service(history=False, server="CORP-CA")                     # given: not looked up
    s3.scan(N)
    assert s3.ca(N).server == "CORP-CA"


def test_keys_are_found_like_ssh_does(monkeypatch):
    import paramiko
    from iosca.session import SSHChannel
    seen = []

    class Client:
        def load_system_host_keys(self): seen.append("system known_hosts")
        def load_host_keys(self, f): seen.append(f)
        def set_missing_host_key_policy(self, p): seen.append(type(p).__name__)
        def connect(self, *a, **k): seen.append(k)
        def get_transport(self): return type("T", (), {"set_keepalive": lambda *_: None})()
        def invoke_shell(self, **k): return None
        def close(self): pass
    monkeypatch.setattr(paramiko, "SSHClient", Client)
    [ca] = make("ca-rtr.example.net", user="u").cas.values()
    SSHChannel(ca)
    assert seen[0] == "system known_hosts" and seen[1] == "RejectPolicy"
    assert seen[2]["allow_agent"] and seen[2]["look_for_keys"] and seen[2]["key_filename"] is None
    seen.clear()
    [ca] = make("ca-rtr.example.net", user="u", key_file="/k/id", known_hosts="/k/hosts").cas.values()
    SSHChannel(ca)
    assert seen[0] == "/k/hosts" and not seen[2]["allow_agent"] and seen[2]["key_filename"] == "/k/id"



class Scripted:
    """A channel that starts at a user-mode prompt and answers enable."""

    def __init__(self, enable_pw):
        self.pw, self.mode, self.out = enable_pw, ">", "\r\nrtr1>"

    def send(self, text):
        line = text.strip()
        if self.mode == "pw":
            self.mode = "#" if line == self.pw else ">"
            self.out += "\r\nrtr1" + self.mode if self.mode == "#" else "\r\n% Access denied\r\nrtr1>"
        elif line == "enable" and self.pw:
            self.mode, self.out = "pw", self.out + "enable\r\nPassword: "
        else:
            if line == "enable":
                self.mode = "#"
            self.out += line + "\r\nrtr1" + self.mode

    def recv(self, timeout):
        o, self.out = self.out, ""
        return o

    def close(self):
        pass


@pytest.mark.parametrize("pw,given", [(None, None), ("s3cret", "s3cret")])
def test_enable(pw, given):
    from iosca.session import Session
    ch = Scripted(pw)
    Session(ch, enable=given)
    assert ch.mode == "#"


@pytest.mark.parametrize("given", [None, "wrong"])
def test_enable_refused(given):
    from iosca.session import Session
    with pytest.raises(DeviceError):
        Session(Scripted("s3cret"), enable=given)


# ---- IOS-XE 26.02 output, captured from a real router and anonymised

CAPTURE = Path(__file__).parent / "captures" / "iosxe-26.02"


def capture(name):
    return (CAPTURE / f"{name}.txt").read_text()


def test_parsers_on_iosxe_26_capture():
    from iosca.server import parse_crl, parse_status, parse_time, unread_rows
    issued = parse_issued(capture("certificates"))
    assert len(issued) == 47 and unread_rows(capture("certificates"), issued) == 0
    last = issued[-1]
    assert last["serial"] == "2F" and last["subject"] == "cn=phone-1.example.net ou=IT o=Example st=ST c=ZZ"
    assert last["expires"] == parse_time("270214123911Z")     # still router local time here
    revoked = parse_crl(capture("crl"))
    assert len(revoked) == 24 and revoked[0] == "2" and "B" in revoked
    st = parse_status(capture("status"))
    assert st["fingerprint"] == "0123ABCD 4567EF01 89ABCDEF 01234567" and st["last_serial"] == "2F"
    assert parse_requests(capture("requests")) == []


def test_clock_offset():
    from iosca.server import clock_offset
    utc = datetime(2026, 12, 26, 23, 48, 20, tzinfo=timezone.utc)
    assert clock_offset("09:48:22.608 AEST Sun Dec 27 2026", utc) == timedelta(hours=10)
    assert clock_offset("*05:18:22.608 IST Sun Dec 27 2026", utc) == timedelta(hours=5, minutes=30)
    assert clock_offset("23:48:22 UTC Sat Dec 26 2026", utc) == timedelta(0)
    assert clock_offset("09:49:50 AEST Sun Dec 27 2026", utc) == timedelta(hours=10)   # 90 s adrift: fine
    assert clock_offset("10:01:00 AEST Sun Dec 27 2026", utc) is None     # 12 minutes adrift
    assert clock_offset("02:00:00 UTC Mon Dec 28 2026", utc) is None      # no time zone is +26 h
    assert clock_offset("no clock here", utc) is None


class Replay:
    """Answers the scan's commands with the captured router output."""

    def __init__(self, ca_pem):
        self.ca_pem, self.mode, self.out = ca_pem, "", "\r\nca-rtr#"
        self.answers = {
            "show running-config | include ^crypto pki server": "crypto pki server pki-server-ca",
            "show running-config | include ^ip http server": "ip http server",
            "show crypto pki server pki-server-ca": capture("status"),
            "show crypto pki server pki-server-ca requests": capture("requests"),
            "show crypto pki server pki-server-ca certificates": capture("certificates"),
            "show crypto pki server pki-server-ca crl": capture("crl")}

    def send(self, text):
        line = text.strip()
        now = datetime.now(timezone.utc) + timedelta(hours=10)
        if line == "show clock":
            body = f"{now:%H:%M:%S}.000 AEST {now:%a %b} {now.day} {now.year}"
        elif line == "configure terminal":
            body, self.mode = "", "(config)"
        elif line == "end":
            body, self.mode = "", ""
        elif line == "crypto pki export pki-server-ca pem terminal":
            body = "% The specified trustpoint is not enrolled (pki-server-ca).\n% CA certificate:\n" + self.ca_pem
        else:
            body = self.answers.get(line, "" if line.startswith("terminal ") else "% Invalid input detected at '^' marker.")
        self.out += line + "\r\n" + body.replace("\n", "\r\n") + f"\r\nca-rtr{self.mode}#"

    def recv(self, timeout):
        o, self.out = self.out, ""
        return o

    def close(self):
        pass


def test_scan_of_iosxe_26_capture(tmp_path):
    from iosca.service import Service
    ca = SimCA(running=True)              # stands in for the CA certificate: serial 1, self-signed
    cfg = make(N, tmp_path / "data", tmp_path / "logs", user="u")      # the server name is read from the router
    s = Service(cfg, lambda _: Replay(pem(ca.ca)), 0)
    s.scan(N)
    v = s.view(N)
    by = {c["serial"]: c for c in v["certs"]}
    assert len(by) == 47 and by["1"]["state"] == "ca"
    assert sum(c["state"] == "revoked" for c in by.values()) == 24 and by["B"]["state"] == "revoked"
    # 270214123911Z is AEST: 02:39:11 UTC
    assert by["2F"]["expires"] == datetime(2027, 2, 14, 2, 39, 11, tzinfo=timezone.utc)
    # "07:35:10 AEST" for the CRL is really UTC (the CRL's own nextUpdate); the CA expiry is real AEST
    assert v["status"]["crl_next"].startswith("2026-12-23T07:35:10")
    assert v["status"]["ca_expires"].startswith("2029-10-11T05:51:24")      # the CA certificate's notAfter
    assert not any("could not" in w for w in v["warnings"])
    assert any("revocation list was due" in w for w in v["warnings"])


def test_router_style_listing_in_simulator(s):
    s.sim.listing, s.sim.zone, s.sim.tz = "asn1", "AEST", timedelta(hours=10)
    a = rec(s, s.issue(N, pem(generate("rtr1.example.com", "Example")[1]), "alice"))
    s.issue(N, pem(generate("rtr1.example.com", "Example")[1]), "alice")       # serial 3 replaces 2
    s.issue(N, pem(generate("cam1.example.com", "Example")[1]), "alice")       # serial 4
    s.sim.revoked.append(4)                                   # revoked on the router, not in the app
    s.scan(N)
    v = s.view(N)
    by = {c["serial"]: c for c in v["certs"]}
    cert = x509.load_pem_x509_certificate(a["cert"].encode())
    assert by["2"]["expires"] == cert.not_valid_after_utc.replace(microsecond=0)
    assert not any("revocation list" in w for w in v["warnings"])      # CRL due in 6 h, not 4 h ago
    assert (by["2"]["state"], by["3"]["state"], by["4"]["state"]) == ("replaced", "valid", "revoked")
    assert not v["warnings"]


def test_unreadable_rows_are_reported(s):
    s.sim.row = lambda c: f"{c.serial_number:<8X}sometime     later     cn=x"
    s.scan(N)
    assert "1 certificate(s)" in s.view(N)["warnings"][0]


def test_old_expired_certificates_are_not_reported():
    s = demo_service(ignore_expired_days=10)       # serial 4 expired 15 days ago
    s.scan(N)
    assert {c["serial"] for c in s.attention(N)} == {"6"}
    assert states(s)["4"] == "expired"             # still listed, just not reported


def drive(s, script, outdir, passwords=()):
    """Run the app on a script of answers; a callable answer gets the app."""
    out, answers, pw, app = [], iter(script), iter(passwords), None

    def ask(prompt):
        out.append(prompt)
        try:
            item = next(answers)
        except StopIteration:
            raise EOFError                  # like Ctrl-D: quits
        return item(app) if callable(item) else item

    from iosca.interactive import App
    app = App(s, "tester", ask=ask, secret=lambda _: next(pw), out=out.append, outdir=outdir, colour=False)
    assert app.run() == 0
    return "\n".join(out)


def at(serial):
    return serial


def test_interactive_issue_from_pasted_csr_and_from_file(s, tmp_path):
    out = drive(s, ["n", "1", *pem(generate("rtr1.example.com")[1]).strip().splitlines(), "q"], tmp_path)
    assert "Issued serial 02 to rtr1.example.com" in out
    chain = (tmp_path / "rtr1.example.com.pem").read_text()
    assert chain.count("BEGIN CERTIFICATE") == 2
    f = tmp_path / "rtr2.csr"
    f.write_text(pem(generate("rtr2")[1]))
    assert "Issued serial 03 to rtr2" in drive(s, ["n", "1", str(f)], tmp_path)
    ios = pem(generate("rtr3")[1]).strip().splitlines()[1:-1]      # as IOS prints it: no BEGIN/END lines
    out = drive(s, ["n", "1", *ios, "---End - This line not part of the certificate request---", "q"], tmp_path)
    assert "Issued serial 04 to rtr3" in out



def test_list_is_ordered_and_opened_by_serial(tmp_path):
    s = demo_service()
    s.scan(N)
    out = drive(s, ["006", "", "#4", "", "q"], tmp_path)            # leading zeros and # are allowed
    rows = out.split("    serial ")[1].split("\nTo renew")[0].splitlines()[1:]
    listed = [l[4:].split()[0] for l in rows]
    assert listed[0] == "r1"                                         # waiting requests first
    serials = listed[1:]
    assert serials == sorted(serials, key=lambda x: int(x, 16), reverse=True) and len(serials) > 3
    assert "Serial 06 ·" in out and "Serial 04 ·" in out
    assert "To renew: 06, 04 · waiting for approval: r1" in out


def test_interactive_revoke_needs_the_serial_typed(s, tmp_path):
    s.issue(N, pem(generate("rtr1")[1]), "alice")
    out = drive(s, [at("2"), "v", "lost", "3", "v", "lost", "2", "q"], tmp_path)
    assert "Not revoked" in out and s.sim.revoked == [2]
    assert s.store.activity(N)[0]["by"] == "tester" and "revoked serial 2" in s.store.activity(N)[0]["message"]


def test_interactive_approve_and_reject(s, tmp_path):
    for cn in ("one", "two"):
        s.sim.add(generate(cn)[1])
    s.scan(N)
    out = drive(s, ["r1", "a", "r2", "x", "q"], tmp_path)       # r + the router's request number
    assert "Request 1 approved" in out and "Request 2 rejected" in out
    assert [r["state"] for r in s.sim.reqs.values()] == ["granted", "denied"]


def test_interactive_filter(tmp_path):
    s = demo_service()
    s.scan(N)
    out = drive(s, ["/kiosk", "1", "q"], tmp_path)                 # 1 is now the only match
    assert "matching 'kiosk'" in out and "old-kiosk" in out


def test_interactive_rejects_bad_choices(s, tmp_path):
    out = drive(s, ["99", "r1", "zz", "h"], tmp_path)
    assert "No certificate with that serial" in out and "No such waiting request" in out and "Unknown command" in out
    assert "r<number>" in out


def test_terminal_output_is_cleaned(s, tmp_path):
    """A CSR can carry escape sequences in its subject; they must not reach the terminal."""
    from iosca.cli import line
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "evil\x1b]0;owned\x07\x1b[2J")])
    req = x509.CertificateSigningRequestBuilder().subject_name(name).sign(key, hashes.SHA256())
    s.issue(N, pem(req), "alice")
    out = drive(s, ["t", at("2"), ""], tmp_path)
    assert "evil" in out and "\x1b" not in out and "\x07" not in out
    assert all("\x1b" not in line(c) for c in s.view(N)["certs"])


def test_interactive_ctrl_c(s, tmp_path):
    def ctrl_c(app):
        raise KeyboardInterrupt
    out = drive(s, ["n", ctrl_c, "q"], tmp_path)          # in a sub-prompt: back to the prompt
    assert "Cancelled" in out and out.rstrip().endswith("ca-rtr-01>")      # the prompt is the router's own name
    drive(s, [ctrl_c], tmp_path)                           # at the prompt: quits cleanly


# ---- keys made by the app: profiles, output, renewal, and no key ever stored

def no_private_key_stored(s):
    blob = b"".join(p.read_bytes() for p in app_files(s))
    return b"PRIVATE KEY" not in blob


def ext(obj, cls):
    return obj.extensions.get_extension_for_class(cls).value


def test_profiles():
    from ipaddress import ip_address
    from cryptography.x509.oid import ExtendedKeyUsageOID as E
    from iosca.csr import key_pem, make, remake
    key, req = make("grafana.example.net", "server", ["graf.example.net"], ["192.0.2.74"], "C=US,ST=CA,O=Example,OU=IT")
    assert req.subject.rfc4514_string() == "CN=grafana.example.net,OU=IT,O=Example,ST=CA,C=US"
    san = ext(req, x509.SubjectAlternativeName)
    assert san.get_values_for_type(x509.DNSName) == ["grafana.example.net", "graf.example.net"]
    assert san.get_values_for_type(x509.IPAddress) == [ip_address("192.0.2.74")]
    assert list(ext(req, x509.ExtendedKeyUsage)) == [E.SERVER_AUTH, E.CLIENT_AUTH]
    ku = ext(req, x509.KeyUsage)
    assert ku.digital_signature and ku.key_encipherment and not ku.key_cert_sign
    _, byip = make("192.0.2.1", "server", ["vpn.example.net"], ["192.0.2.1", "2001:db8::1"])   # named by its IP
    san = ext(byip, x509.SubjectAlternativeName)
    assert byip.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value == "192.0.2.1"
    assert san.get_values_for_type(x509.DNSName) == ["vpn.example.net"]
    assert san.get_values_for_type(x509.IPAddress) == [ip_address("192.0.2.1"), ip_address("2001:db8::1")]
    assert key_pem(key).startswith(b"-----BEGIN RSA PRIVATE KEY-----")
    new_key, again = remake(req)                      # renewal: same subject and extensions, new key
    assert again.subject == req.subject
    assert [(e.oid, e.critical, e.value) for e in again.extensions] == [(e.oid, e.critical, e.value) for e in req.extensions]
    assert new_key.public_key() != key.public_key() and again.is_signature_valid
    for bad in (lambda: make("bad name!", "server"), lambda: make("a.example.net", "server", ips=["999.1.1.1"]),
                lambda: make("192.0.2.300", "server"), lambda: make("a.example.net", "nope"),
                lambda: make("a.example.net", "server", subject="X=1")):
        with pytest.raises(CsrError):
            bad()


def test_subject_for_new_keys(s, monkeypatch):
    from iosca.csr import subject_of
    name = x509.Name([x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "ST"), x509.NameAttribute(NameOID.COUNTRY_NAME, "ZZ"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example"), x509.NameAttribute(NameOID.COMMON_NAME, "My CA")])
    assert subject_of(name) == "ST=ST,C=ZZ,O=Example"                       # the CA's own, without its CN
    _, req = s.new_key(N, "cam1.example.net", "server")                     # the demo CA has only a CN
    assert req.subject.rfc4514_string() == "CN=cam1.example.net"
    ca_cert = s.sim.ca
    fake = type("C", (), {"issuer": name, "subject": name})()
    monkeypatch.setattr(s, "ca_certs", lambda _n: [fake])
    _, req = s.new_key(N, "cam1.example.net", "server")
    assert req.subject.rfc4514_string() == "CN=cam1.example.net,O=Example,C=ZZ,ST=ST"
    s.ca(N).subject = "C=US,O=Other"                                       # --subject wins
    _, req = s.new_key(N, "cam1.example.net", "server")
    assert req.subject.rfc4514_string() == "CN=cam1.example.net,O=Other,C=US"
    assert ca_cert
    for bad in ("C=Spain", "CN=x", "O=a\nreload"):
        with pytest.raises(ConfigError):
            make("h", subject=bad)


def test_issue_new_key_keeps_no_key(s):
    cid, key = s.issue_new_key(N, "cam5.example.net", "server", [], ["192.0.2.5"], "alice")
    r = rec(s, cid)
    cert = x509.load_pem_x509_certificate(r["cert"].encode())
    assert cert.public_key() == key.public_key() and r["csr"]
    assert no_private_key_stored(s)


def test_renew_with_new_key_and_forget(s):
    cid, key = s.issue_new_key(N, "cam5.example.net", "server", [], ["192.0.2.5"], "alice")
    s.forget(N, "2", "alice")
    assert rec(s, cid)["cert"] is None and rec(s, cid)["csr"]
    with pytest.raises(WorkflowError, match="no certificate is stored"):
        s.forget(N, "2", "alice")
    new, new_key = s.renew_new_key(N, cid, "alice")      # still possible from the kept CSR
    old = x509.load_pem_x509_csr(rec(s, cid)["csr"].encode())
    cert = x509.load_pem_x509_certificate(rec(s, new)["cert"].encode())
    assert cert.public_key() == new_key.public_key() != key.public_key()
    assert ext(cert, x509.SubjectAlternativeName) == ext(old, x509.SubjectAlternativeName)
    assert states(s)["2"] == "replaced" and no_private_key_stored(s)


def test_cli_forget(s, tmp_path):
    from iosca.cli import main
    s.issue(N, pem(generate("a")[1]), "alice")
    s.issue(N, pem(generate("b")[1]), "alice")
    where = ["--data", str(s.cfg.data_dir), "--logs", str(s.cfg.log_dir)]
    assert main([N, *where, "forget", "2"]) == 0                         # local: no router needed
    assert main([N, "forget", "--all", *where]) == 0                     # options anywhere; only 3 is left
    assert all(r["cert"] is None and r["csr"] for r in s.store.records(N))
    assert main([N, *where, "forget"]) == 2                              # nothing given
    assert main([]) == 2 and main(["bad host!"]) == 2 and main([N, *where, "nonsense"]) == 2
    assert main([N, *where, "--out", str(tmp_path / "missing"), "expiring"]) == 2      # checked before connecting


def test_cli_expiring_reports_a_stale_crl(capsys):
    from iosca import cli
    s = demo_service()
    a = cli.parser().parse_intermixed_args([N, "expiring"])
    assert cli.run(s, N, a, "cron") == 1                    # serials 6 and 4 need renewal
    out = capsys.readouterr().out
    assert "06" in out and "revocation list" not in out
    s.sim.crl_hours = -2
    assert cli.run(s, N, a, "cron") == 1
    assert "! revocation list out of date since" in capsys.readouterr().out
    t = demo_service(history=False)                          # nothing to renew: only the CRL counts
    assert cli.run(t, N, a, "cron") == 0
    t.sim.crl_hours = -2
    assert cli.run(t, N, a, "cron") == 1


def test_interactive_new_key_one_pem_with_encrypted_key(s, tmp_path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    out = drive(s, ["n", "2", "wlc.example.net", "", "192.0.2.2", "3", "q"], tmp_path, ["long-enough-pw"] * 2)
    assert "Issued serial 02 to wlc.example.net" in out
    f = tmp_path / "wlc.example.net-with-key.pem"
    body = f.read_text()
    assert unix_mode(f) in (0o600, None)
    # certificate, CA, then the key in the traditional encrypted format old OpenSSL (AireOS) reads
    assert [l for l in body.splitlines() if l.startswith("-----BEGIN")] == [
        "-----BEGIN CERTIFICATE-----", "-----BEGIN CERTIFICATE-----", "-----BEGIN RSA PRIVATE KEY-----"]
    assert "Proc-Type: 4,ENCRYPTED" in body
    key = load_pem_private_key(body[body.index("-----BEGIN RSA"):].encode(), b"long-enough-pw")
    cert = x509.load_pem_x509_certificate(body.encode())
    assert cert.public_key() == key.public_key() and no_private_key_stored(s)
    # the password is optional: Enter for none gives the same file with a plain key
    out = drive(s, ["n", "2", "ap.example.net", "", "", "3", "q"], tmp_path, [""])
    assert "will not be encrypted" in out and "the private key, unencrypted." in out
    body = (tmp_path / "ap.example.net-with-key.pem").read_text()
    assert "ENCRYPTED" not in body and body.count("-----BEGIN CERTIFICATE-----") == 2
    assert load_pem_private_key(body[body.index("-----BEGIN RSA"):].encode(), None)


def test_out_folder_for_device_files(tmp_path, monkeypatch):
    from iosca import cli, interactive
    seen = {}
    monkeypatch.setattr(interactive.App, "run", lambda self: seen.setdefault("out", self.outdir) and 0)
    assert cli.main(["--demo", "-q", "--out", str(tmp_path)]) == 0 and seen["out"] == tmp_path
    seen.clear()
    assert cli.main(["--demo", "-q"]) == 0 and seen["out"] == Path(".")


def test_delete_files_written_for_devices(s, tmp_path):
    drive(s, ["n", "2", "cam.example.net", "", "", "", "q"], tmp_path)                 # .key + .pem
    drive(s, ["n", "2", "ap.example.net", "", "", "3", "q"], tmp_path, [""])           # -with-key.pem
    old = tmp_path / "cam.example.net-chain.pem"                                        # an older name
    old.write_text("x")
    others = [tmp_path / "holiday.pem", tmp_path / "id_server.key", tmp_path / "notes.txt"]  # not the app's
    for f in others:
        f.write_text("x")
    out = drive(s, ["w", "k", "y", "q"], tmp_path)
    assert "cannot be recovered" in out and "Deleted 2 files" in out
    assert not (tmp_path / "cam.example.net.key").exists() and not (tmp_path / "ap.example.net-with-key.pem").exists()
    assert (tmp_path / "cam.example.net.pem").exists() and old.exists()                 # no key in these
    out = drive(s, ["w", "d", "n", "q"], tmp_path)                                      # answered no: kept
    assert old.exists() and "cam.example.net-chain.pem" in out
    drive(s, ["w", "d", "y", "q"], tmp_path)
    assert not old.exists() and not (tmp_path / "cam.example.net.pem").exists()
    assert all(f.exists() for f in others)                                              # never listed, never deleted
    assert "No files for devices in" in drive(s, ["w", "q"], tmp_path)
    assert any("deleted 2 files" in r["message"] for r in s.store.activity(N, 20))


def test_interactive_new_key_https_files(s, tmp_path):
    out = drive(s, ["n", "2", "grafana.example.net", "", "192.0.2.74", "", "q"], tmp_path)
    assert "Issued serial 02 to grafana.example.net" in out and "The .key file is the private key! Delete it once the device has it (d)." in out
    keyf = tmp_path / "grafana.example.net.key"
    assert unix_mode(keyf) in (0o600, None) and keyf.read_bytes().startswith(b"-----BEGIN RSA PRIVATE KEY")
    cert = x509.load_pem_x509_certificate((tmp_path / "grafana.example.net.pem").read_bytes())
    assert "192.0.2.74" in str(ext(cert, x509.SubjectAlternativeName))
    assert no_private_key_stored(s)


def test_interactive_new_key_p12(s, tmp_path):
    out = drive(s, ["n", "2", "phone.example.net", "", "", "1", "q"], tmp_path, ["short", "short"])
    assert "10 characters" in out and not s.sim.reqs                  # refused before anything was sent
    drive(s, ["n", "2", "phone.example.net", "", "", "1", "q"], tmp_path, ["long-enough-pw"] * 2)
    p12 = tmp_path / "phone.example.net.p12"
    key, cert, cas = pkcs12.load_key_and_certificates(p12.read_bytes(), b"long-enough-pw")
    assert key.public_key() == cert.public_key() and cas == [s.sim.ca]
    assert unix_mode(p12) in (0o600, None) and no_private_key_stored(s)


def test_interactive_csr_only_sends_nothing(s, tmp_path):
    issued = len(s.sim.issued)
    out = drive(s, ["n", "2", "nas.example.net", "", "", "4", "q"], tmp_path)
    submitted = [c for c in s.sim.sent if "request pkcs10" in c]
    assert "Nothing was sent" in out and not submitted and not s.sim.reqs and len(s.sim.issued) == issued
    req = x509.load_pem_x509_csr((tmp_path / "nas.example.net.csr").read_bytes())
    key = (tmp_path / "nas.example.net.key").read_bytes()
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    assert load_pem_private_key(key, None).public_key() == req.public_key()
    assert "Not done" in drive(s, ["n", "2", "bad name!", "", "", "q"], tmp_path)
    assert not [c for c in s.sim.sent if "request pkcs10" in c]


def test_interactive_renew_and_remove(s, tmp_path):
    cid, key = s.issue_new_key(N, "cam5.example.net", "server", [], [], "alice")
    out = drive(s, [at("2"), "n", "", "", "q"], tmp_path)              # new key, default .key + .pem
    assert "Issued serial 03" in out and (tmp_path / "cam5.example.net.key").exists()
    drive(s, ["s", at("3"), "s", "y", "q"], tmp_path)                  # same key
    third = x509.load_pem_x509_certificate(s.store.by_serial(N, "4")["cert"].encode())
    second = x509.load_pem_x509_certificate(s.store.by_serial(N, "3")["cert"].encode())
    assert third.public_key() == second.public_key() != key.public_key()
    out = drive(s, [at("4"), "x", "y", "q"], tmp_path)
    assert "removed" in out and s.store.by_serial(N, "4")["csr"]
    assert s.store.by_serial(N, "4")["cert"] is None



def test_logs_stay_out_of_the_data_folder(s, tmp_path):
    """Program data may sync; transcripts must not land next to it."""
    s.scan(N)
    assert list(s.cfg.log_dir.glob("*.log"))
    names = {p.name for p in s.cfg.data_dir.rglob("*")}
    assert not any(n.endswith(".log") and n != "activity.log" for n in names)
    assert unix_mode(s.cfg.log_dir) in (0o700, None)
    cfg = make("h", tmp_path / "d", tmp_path / "l")
    assert (cfg.data_dir, cfg.log_dir) == (tmp_path / "d", tmp_path / "l")



def test_program_data_is_plain_files(s):
    cid = s.issue(N, pem(generate("rtr1.example.com")[1]), "alice")
    d = s.cfg.data_dir / N
    assert (d / "certs" / f"{cid}.csr").read_text().startswith("-----BEGIN CERTIFICATE REQUEST")
    assert x509.load_pem_x509_certificate((d / "certs" / f"{cid}.pem").read_bytes()).serial_number == 2
    assert json.loads((d / "certs.json").read_text())[cid]["serial"] == "2"
    assert x509.load_pem_x509_certificate((d / "ca.pem").read_bytes()) == s.sim.ca
    assert json.loads((d / "scan.json").read_text())["data"]["status"]["status"] == "enabled"
    assert not list(d.rglob(".*.tmp"))                               # no half-written files left
    s.store.log("mallory", N, "one\n2026-01-01T00:00:00+00:00\tadmin\tforged")
    assert s.store.activity(N)[0]["by"] == "mallory" and len((d / "activity.log").read_text().splitlines()) == len(s.store.activity(N, 999))


def test_commands_are_shown_at_the_start(s, tmp_path):
    out = drive(s, ["q"], tmp_path)
    assert "n new certificate request" in out and "w files for devices" in out
    assert "h for all commands" not in out                       # the hint only after later lists
    assert "h for all commands" in drive(s, ["t", "q"], tmp_path)


def test_session_starts_by_reading_the_router(s, tmp_path):
    s.sim.add(generate("new-device")[1])                  # appeared on the router since the last scan
    out = drive(s, ["q"], tmp_path)
    assert out.startswith("Connecting to corp-devices...") and "new-device" in out


def test_no_router_no_session(s, tmp_path, monkeypatch):
    def unreachable(_ca):
        raise DeviceError("SSH to 192.0.2.1 failed: timed out")
    monkeypatch.setattr(s, "channel", unreachable)
    out = []
    from iosca.interactive import App
    app = App(s, "tester", ask=lambda p: pytest.fail("asked for input without a router"), out=out.append, colour=False)
    assert app.run() == 2
    assert "Cannot read corp-devices: SSH to 192.0.2.1 failed" in "\n".join(out) and "Exiting" in out[-1]



def test_ssh_session_is_shown_unless_quiet(tmp_path, capsys):
    from iosca import cli
    seen = []
    s = demo_service(echo=seen.append)
    s.scan(N)
    shown, log = "".join(seen), sorted(s.cfg.log_dir.glob("*.log"))[-1].read_text()
    assert "show crypto pki server" in shown and ">>>" in log and ">>>" not in shown   # markers: file only
    assert not shown.startswith("\n") and shown.endswith("#\n\n")      # ends on a line of its own
    cli.echo("router said \x1b[2Jhi\n")                          # control characters never reach the terminal
    assert capsys.readouterr().err == "router said ?[2Jhi\n"
    assert cli.parser().parse_intermixed_args(["-q", "192.0.2.1", "expiring"]).quiet


# ---- optional: offering files over TFTP (skipped without tftpy)
def free_udp_port():
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def fetch_later(port, names, got, tries=50):
    """A device: fetch each name over TFTP once the server answers."""
    import io, threading, time
    tftpy = pytest.importorskip("tftpy")

    def run():
        for name in names:
            for _ in range(tries):
                out = io.BytesIO()
                try:
                    tftpy.TftpClient("127.0.0.1", port).download(name, out, timeout=1, retries=1)
                    got[name] = out.getvalue()
                    break
                except Exception:
                    time.sleep(0.1)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def test_tftp_share_serves_only_its_files_until_fetched(tmp_path):
    import io
    tftpy = pytest.importorskip("tftpy")
    from iosca.tftp import Share
    a, b = tmp_path / "dev.example.net.pem", tmp_path / "dev.example.net.key"
    a.write_text("certificate\n" * 300)
    b.write_text("key\n" * 10)
    port, seen = free_udp_port(), []
    share = Share([a, b], port, on_fetch=lambda n, who: seen.append(n))
    share.start()
    try:
        out = io.BytesIO()
        tftpy.TftpClient("127.0.0.1", port).download("/any/path/dev.example.net.pem", out, timeout=2, retries=2)
        assert out.getvalue() == a.read_bytes() and not share.wait(0.3)          # one of two: still on
        with pytest.raises(Exception):
            tftpy.TftpClient("127.0.0.1", port).download("other.pem", io.BytesIO(), timeout=1, retries=1)
        tftpy.TftpClient("127.0.0.1", port).download("dev.example.net.key", io.BytesIO(), timeout=2, retries=2)
        assert share.wait(2) and seen == ["dev.example.net.pem", "dev.example.net.key"]
    finally:
        share.stop()


def test_new_certificate_opens_its_screen_with_tftp(s, tmp_path):
    pytest.importorskip("tftpy")
    from iosca.interactive import App
    port, got = free_udp_port(), {}
    t = fetch_later(port, ["cam.example.net.key", "cam.example.net.pem"], got)
    out, answers = [], iter(["n", "2", "cam.example.net", "", "", "", "t", "", "q"])   # issued: its screen, then t
    app = App(s, "tester", ask=lambda p: (out.append(p), next(answers))[1], out=out.append, outdir=tmp_path,
              colour=False, tftp_port=port)
    assert app.run() == 0
    t.join(10)
    text = "\n".join(out)
    assert "Serial 02 · valid" in text and "f save files" in text and "Offer it over TFTP" not in text
    assert "tftp://" in text and "All fetched. TFTP stopped." in text
    assert got["cam.example.net.pem"] == (tmp_path / "cam.example.net.pem").read_bytes()
    assert any("offered over TFTP" in r["message"] and "fetched: cam.example.net.key by 127.0.0.1" in r["message"]
               for r in s.store.activity(N, 5))


def test_offer_over_tftp_from_the_certificate_screen(s, tmp_path):
    pytest.importorskip("tftpy")
    from iosca.interactive import App
    cid = s.issue(N, pem(generate("rtr9.example.com")[1]), "alice")
    serial = rec(s, cid)["serial"]
    port, got = free_udp_port(), {}
    t = fetch_later(port, ["rtr9.example.com.pem"], got)       # nothing on disk yet: the stored certificate is saved first
    out, answers = [], iter([serial, "t", "", "q"])
    app = App(s, "tester", ask=lambda p: (out.append(p), next(answers))[1], out=out.append, outdir=tmp_path,
              colour=False, tftp_port=port)
    app.run()
    t.join(10)
    assert "t offer its files over TFTP" in "\n".join(out) and "All fetched" in "\n".join(out)
    assert got["rtr9.example.com.pem"].count(b"BEGIN CERTIFICATE") == 2


def test_no_tftp_offer_without_tftpy(s, tmp_path, monkeypatch):
    from iosca import interactive
    monkeypatch.setattr(interactive, "TFTP", None)
    out = drive(s, ["n", "2", "cam.example.net", "", "", "", "q"], tmp_path)
    assert "TFTP" not in out and (tmp_path / "cam.example.net.key").exists()


def test_ca_certificate_offered_over_tftp(s, tmp_path):
    pytest.importorskip("tftpy")
    from iosca.interactive import App
    port, got = free_udp_port(), {}
    t = fetch_later(port, [f"{N}-ca.pem"], got)
    out, answers = [], iter(["01", "t", "", "q"])               # the CA's row: nothing on disk yet, so saved first
    app = App(s, "tester", ask=lambda p: (out.append(p), next(answers))[1], out=out.append, outdir=tmp_path,
              colour=False, tftp_port=port)
    app.run()
    t.join(10)
    text = "\n".join(out)
    assert "c save it" in text and "t offer it over TFTP" in text and "All fetched" in text
    assert got[f"{N}-ca.pem"] == (tmp_path / f"{N}-ca.pem").read_bytes()
    assert x509.load_pem_x509_certificate(got[f"{N}-ca.pem"]) == s.sim.ca


def test_ca_certificate_screen_without_tftp(s, tmp_path, monkeypatch):
    from iosca import interactive
    monkeypatch.setattr(interactive, "TFTP", None)
    out = drive(s, ["01", "c", "", "q"], tmp_path)
    assert "c save it" in out and "t offer" not in out and "Nothing to do" not in out
    assert (tmp_path / f"{N}-ca.pem").exists()


# ---- saving any issued certificate, from the router's own copy
def test_hexdump_round_trip():
    from iosca.server import parse_hexdump
    from iosca.sim import Channel as Device
    for data in (b"", b"x", bytes(range(256)) * 3 + b"tail"):
        dump = Device.hexdump(data)
        assert parse_hexdump("more /binary flash:/pki/1.crt\n\n" + dump + "\nrtr#") == data
    assert "XXXX" in Device.hexdump(b"abc")                                   # padding past the end


def test_fetch_a_certificate_the_app_did_not_issue(tmp_path):
    s = demo_service()                        # serials 2-6 were issued on the router, not through the app
    s.scan(N)
    assert not any(r["serial"] == "5" for r in s.store.records(N))
    pem_ = s.fetch_certificate(N, "05")
    assert x509.load_pem_x509_certificate(pem_.encode()) == s.sim.issued[4]
    with pytest.raises(WorkflowError):
        s.fetch_certificate(N, "99")                                            # not in the list
    s.sim.level = "Minimum - no cert data written to storage"
    s.scan(N)
    with pytest.raises(WorkflowError, match="keeps no copies"):
        s.fetch_certificate(N, "05")


def test_save_files_for_any_certificate(tmp_path, monkeypatch):
    from iosca import interactive
    monkeypatch.setattr(interactive, "TFTP", None)
    s = demo_service()
    s.scan(N)
    out = drive(s, ["05", "f", "", "q"], tmp_path)
    assert "Fetching it from the router" in out
    f = tmp_path / "branch-rtr-07.example.com.pem"
    certs = x509.load_pem_x509_certificates(f.read_bytes())
    assert certs[0] == s.sim.issued[4] and certs[1] == s.sim.ca               # certificate, then the CA
    assert "branch-rtr-07.example.com.pem" in drive(s, ["w", "", "q"], tmp_path)   # w finds it by the router's names


def test_delete_from_the_new_certificates_screen(s, tmp_path, monkeypatch):
    from iosca import interactive
    monkeypatch.setattr(interactive, "TFTP", None)
    out = drive(s, ["n", "2", "ap.example.net", "", "", "3", "d", "d", "y", "", "q"], tmp_path, [""])
    assert "This file includes the private key! Delete the file once the device has it (d)." in out
    assert "d delete its file" in out and "Deleted 1 file." in out
    assert not (tmp_path / "ap.example.net-with-key.pem").exists()
    assert "dismiss" not in out.lower()
