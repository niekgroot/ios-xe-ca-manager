"""CSR checks, key generation for devices that cannot make a CSR, PKCS#12."""
import ipaddress
import re

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DNS = re.compile(r"(\*\.)?[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9-]{1,63})*")


class CsrError(Exception):
    pass


def pem(obj):
    return obj.public_bytes(serialization.Encoding.PEM).decode()


def spki(key):
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _ext(obj, cls):
    try:
        return obj.extensions.get_extension_for_class(cls).value
    except x509.ExtensionNotFound:
        return None


def sans(obj):
    e = _ext(obj, x509.SubjectAlternativeName)
    return {str(n.value).lower() for n in e} if e else set()


def is_ca(obj):
    e = _ext(obj, x509.BasicConstraints)
    return bool(e and e.ca)


def common_name(name):
    a = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(a[0].value) if a else name.rfc4514_string()


def check(text):
    """Parse a CSR and refuse ones that should never be signed.

    The IOS CA signs a request as it stands, so this is the only filter.
    """
    try:
        c = x509.load_pem_x509_csr(text.strip().encode())
        good = c.is_signature_valid
        key = c.public_key()
        wants_ca, _ = is_ca(c), sans(c)
    except (ValueError, TypeError, UnicodeEncodeError) as e:
        raise CsrError(f"that is not a readable PEM certificate request: {e}")
    if not good:
        raise CsrError("the request's signature is invalid")
    if not list(c.subject):
        raise CsrError("the request has no subject name")
    if wants_ca:
        raise CsrError("the request asks to become a CA; refusing to submit it")
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < 2048:
            raise CsrError(f"RSA key is only {key.key_size} bits; 2048 is the minimum")
    elif not isinstance(key, ec.EllipticCurvePublicKey):
        raise CsrError("only RSA and EC keys are supported")
    return c


def generate(cn, org="", names=()):
    if not 1 <= len(cn) <= 64 or not re.fullmatch(r"[A-Za-z0-9 ._:@*-]+", cn):
        raise CsrError("enter a device name (letters, digits, space . _ : @ - *)")
    if org and not re.fullmatch(r"[A-Za-z0-9 .&'()-]{1,64}", org):
        raise CsrError("that organization name has characters that are not allowed")
    for n in names:
        if not DNS.fullmatch(n):
            raise CsrError(f"{n!r} is not a DNS name")
    key = rsa.generate_private_key(65537, 2048)
    name = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        name.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    b = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(name))
    if names:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
    return key, b.sign(key, hashes.SHA256())


# What the app asks for when it makes the key. Routers may override key usage:
# IOS-XE 26.x puts server + client authentication on every certificate.
PROFILES = {
    "server": {"label": "HTTPS / general use",
               "eku": [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH],
               "ku": {"digital_signature": True, "key_encipherment": True}},
    "vpn-client": {"label": "VPN client",
                   "eku": [ExtendedKeyUsageOID.CLIENT_AUTH],
                   "ku": {"digital_signature": True, "key_encipherment": True}},
}
SUBJECT_KEYS = {"C": NameOID.COUNTRY_NAME, "ST": NameOID.STATE_OR_PROVINCE_NAME, "L": NameOID.LOCALITY_NAME,
                "O": NameOID.ORGANIZATION_NAME, "OU": NameOID.ORGANIZATIONAL_UNIT_NAME}
SUBJECT_VALUE = re.compile(r"[A-Za-z0-9 .&'()_-]{1,64}")


def parse_subject(text):
    """'C=US,ST=CA,O=Example,OU=IT' -> name attributes, in the order written (CN is added per device)."""
    out = []
    for part in filter(None, (x.strip() for x in (text or "").split(","))):
        k, _, v = part.partition("=")
        k, v = k.strip().upper(), v.strip()
        if k not in SUBJECT_KEYS or not SUBJECT_VALUE.fullmatch(v) or (k == "C" and not re.fullmatch(r"[A-Za-z]{2}", v)):
            raise CsrError(f"subject part {part!r} is not allowed (use C, ST, L, O, OU; C is two letters)")
        out.append(x509.NameAttribute(SUBJECT_KEYS[k], v))
    return out


def subject_of(name):
    """The C/ST/L/O/OU parts of a name, as a subject setting ('ST=CA,C=US,O=Example')."""
    keys = {oid: k for k, oid in SUBJECT_KEYS.items()}
    return ",".join(f"{keys[a.oid]}={a.value}" for a in name if a.oid in keys and SUBJECT_VALUE.fullmatch(str(a.value)))


def make(cn, profile, dns=(), ips=(), subject="", bits=2048):
    """A new key and a CSR for one device. The CN is its name: a DNS name, which is also the first
    DNS name in the certificate, or an IP address, which is also the first IP address. IP addresses go
    in the alternative names, where clients look for them (IOS's own enrollment puts them only in the
    subject, as unstructuredAddress, which most clients ignore)."""
    if profile not in PROFILES:
        raise CsrError(f"unknown profile {profile!r}")
    p = PROFILES[profile]
    cn = cn.strip()
    try:
        first = [ipaddress.ip_address(cn)]
    except ValueError:
        first = []
    if not first and (not DNS.fullmatch(cn) or len(cn) > 64 or re.fullmatch(r"[\d.]+", cn)):
        raise CsrError("enter the device's DNS name or IP address as its name")
    names = ([] if first else [cn]) + [n for n in dns if n.lower() != cn.lower()]
    for n in names:
        if not DNS.fullmatch(n) or re.fullmatch(r"[\d.]+", n):        # 192.0.2.300 is neither
            raise CsrError(f"{n!r} is not a DNS name or IP address")
    try:
        addrs = first + [a for a in (ipaddress.ip_address(i) for i in ips) if a not in first]
    except ValueError as e:
        raise CsrError(str(e))
    key = rsa.generate_private_key(65537, bits)
    ku = dict.fromkeys(("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
                        "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only"), False)
    ku.update(p["ku"])
    b = (x509.CertificateSigningRequestBuilder()
         .subject_name(x509.Name(parse_subject(subject) + [x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names] + [x509.IPAddress(a) for a in dict.fromkeys(addrs)]), False)
         .add_extension(x509.ExtendedKeyUsage(p["eku"]), False)
         .add_extension(x509.KeyUsage(**ku), True))
    return key, b.sign(key, hashes.SHA256())


def remake(old, bits=2048):
    """A new key and CSR with the same subject and extensions as an earlier CSR: renewal with a new key."""
    key = rsa.generate_private_key(65537, max(bits, old.public_key().key_size if isinstance(old.public_key(), rsa.RSAPublicKey) else 0))
    b = x509.CertificateSigningRequestBuilder().subject_name(old.subject)
    for e in old.extensions:
        b = b.add_extension(e.value, e.critical)
    return key, b.sign(key, hashes.SHA256())


def key_pem(key):
    """Unencrypted PEM for installing on a device. RSA keys as 'RSA PRIVATE KEY' (PKCS#1),
    which switches such as the Cisco CBS need and everything else also reads."""
    fmt = serialization.PrivateFormat.TraditionalOpenSSL if isinstance(key, rsa.RSAPrivateKey) else serialization.PrivateFormat.PKCS8
    return key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption())


def key_pem_encrypted(key, password):
    """PEM encrypted with a password, in the traditional format ('Proc-Type: 4,ENCRYPTED'), which old
    OpenSSL releases (and so Cisco wireless controllers running AireOS) can decrypt."""
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.BestAvailableEncryption(password.encode()))


def bundle(name, key, cert, cas, password):
    return pkcs12.serialize_key_and_certificates(name.encode(), key, cert, cas or None,
                                                 serialization.BestAvailableEncryption(password.encode()))


def review(cert, csr, cas):
    """Compare what was issued with what was asked for. Returns warnings."""
    if spki(cert.public_key()) != spki(csr.public_key()):
        raise CsrError("the CA returned a certificate for a different key")
    notes = []
    if cas and not any(_signed(cert, c) for c in cas):
        notes.append("the CA certificate on file does not verify this certificate")
    if is_ca(cert):
        notes.append("THIS CERTIFICATE HAS CA RIGHTS; revoke it unless that is intended")
    lost = sans(csr) - sans(cert)
    if lost:
        notes.append(f"the CA left out these alternative names: {', '.join(sorted(lost))}")
    return notes


def _signed(cert, ca):
    try:
        cert.verify_directly_issued_by(ca)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False
