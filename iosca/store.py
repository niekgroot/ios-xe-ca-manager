"""Program data as plain files, one folder per CA, readable without the app:

    data/<ca>/certs/<id>.csr     the request, kept so the certificate can be renewed
    data/<ca>/certs/<id>.pem     the certificate (deleted by "forget"; the router keeps its own copy)
    data/<ca>/certs.json         per id: name, serial, request id, who, when, notes, expiry
    data/<ca>/dismissed.json     per serial: certificates that will not be renewed
    data/<ca>/scan.json          the last read of the router, so lists show without connecting
    data/<ca>/ca.pem             the CA certificate
    data/<ca>/activity.log       who did what: time, who, message, tab-separated

<id> is the time of the request and the device name, and stays the same when
the serial arrives. Every file is written to a temporary name and renamed into
place, so an interrupted write never leaves half a file. The folder may sync
(iCloud and the like); use it from one machine at a time.
"""
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def write_atomic(path, text, mode=0o644):
    tmp = path.with_name(f".{path.name}.tmp")
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    os.replace(tmp, path)


class Store:
    def __init__(self, data_dir):
        self.root = Path(data_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    # ---- files
    def _dir(self, ca):
        d = self.root / ca / "certs"
        d.mkdir(parents=True, exist_ok=True)
        return d.parent

    def _read(self, ca, name, default):
        p = self._dir(ca) / name
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return default

    def _write(self, ca, name, value):
        write_atomic(self._dir(ca) / name, json.dumps(value, indent=2, default=lambda d: d.isoformat()) + "\n")

    # ---- certificates
    def records(self, ca):
        """Every certificate the app knows of for this CA, oldest first."""
        certs = self._dir(ca) / "certs"
        out = []
        for rid, meta in sorted(self._read(ca, "certs.json", {}).items()):
            csr, pem = certs / f"{rid}.csr", certs / f"{rid}.pem"
            out.append({"id": rid, "ca": ca, "name": meta.get("name"), "serial": meta.get("serial"),
                        "reqid": meta.get("reqid"), "by": meta.get("by", ""), "created": meta.get("created", ""),
                        "notes": meta.get("notes", ""), "expires": meta.get("expires"),
                        "csr": csr.read_text(encoding="utf-8") if csr.exists() else None,
                        "cert": pem.read_text(encoding="utf-8") if pem.exists() else None})
        return out

    def record(self, ca, rid):
        return next((r for r in self.records(ca) if r["id"] == rid), None)

    def by_serial(self, ca, serial):
        return next((r for r in self.records(ca) if r["serial"] == serial), None)

    def add(self, ca, name, csr_pem, by, reqid=None, created=None, serial=None, cert_pem=None, expires=None):
        """A new record, from its CSR. Returns its id."""
        meta = self._read(ca, "certs.json", {})
        stamp = re.sub(r"[^0-9]", "", (created or now())[:19])
        base = f"{stamp[:8]}-{stamp[8:14]}-{re.sub(r'[^A-Za-z0-9._-]', '_', name)}"
        rid, i = base, 1
        while rid in meta:
            i += 1
            rid = f"{base}-{i}"
        write_atomic(self._dir(ca) / "certs" / f"{rid}.csr", csr_pem)
        if cert_pem:
            write_atomic(self._dir(ca) / "certs" / f"{rid}.pem", cert_pem)
        meta[rid] = {"name": name, "serial": serial, "reqid": reqid, "by": by, "created": created or now(),
                     "notes": "", "expires": expires}
        self._write(ca, "certs.json", meta)
        return rid

    def issued(self, ca, rid, serial, cert_pem, notes, expires):
        """The certificate for a record has arrived."""
        write_atomic(self._dir(ca) / "certs" / f"{rid}.pem", cert_pem)
        meta = self._read(ca, "certs.json", {})
        meta[rid].update(serial=serial, notes=notes, expires=expires)
        self._write(ca, "certs.json", meta)

    def forget(self, ca, rid):
        """Delete the stored certificate; the CSR and the record stay."""
        (self._dir(ca) / "certs" / f"{rid}.pem").unlink(missing_ok=True)

    # ---- dismissed certificates
    def dismissed(self, ca):
        return self._read(ca, "dismissed.json", {})

    def dismiss(self, ca, serial, by, note):
        d = self.dismissed(ca)
        d[serial] = {"at": now(), "by": by, "note": note}
        self._write(ca, "dismissed.json", d)

    def undismiss(self, ca, serial):
        d = self.dismissed(ca)
        d.pop(serial, None)
        self._write(ca, "dismissed.json", d)

    # ---- the last read of the router
    def scan(self, ca):
        s = self._read(ca, "scan.json", None)
        if s is None:
            return None
        ca_pem = self._dir(ca) / "ca.pem"
        s["ca_pem"] = ca_pem.read_text(encoding="utf-8") if ca_pem.exists() else ""
        return s

    def save_scan(self, ca, data, ca_pem):
        if ca_pem:
            write_atomic(self._dir(ca) / "ca.pem", ca_pem)
        self._write(ca, "scan.json", {"at": now(), "data": data, "error": None})

    def note_issued(self, ca, row, reqid=None):
        """Issued through the app: add it to the last read of the router's list, and take its
        request off the waiting list, without reading the router again."""
        s = self._read(ca, "scan.json", None)
        if s and s.get("data"):
            d = s["data"]
            d["issued"] = [c for c in d.get("issued") or [] if c["serial"] != row["serial"]] + [row]
            d["requests"] = [r for r in d.get("requests") or [] if str(r["id"]) != str(reqid)]
            if d.get("status"):
                d["status"]["last_serial"] = row["serial"]
            self._write(ca, "scan.json", s)

    def mark_revoked(self, ca, serial):
        """Revoked through the app: show it now, before the next read of the router's list."""
        s = self._read(ca, "scan.json", None)
        if s and s.get("data"):
            s["data"]["revoked"] = sorted(set(s["data"].get("revoked") or []) | {serial})
            self._write(ca, "scan.json", s)

    def scan_failed(self, ca, error):
        s = self._read(ca, "scan.json", None) or {"at": now(), "data": None}
        s["error"] = error
        self._write(ca, "scan.json", s)

    # ---- activity log
    # ---- files written for devices: their paths only, never their contents
    def written(self, ca):
        return self._read(ca, "written.json", [])

    def wrote(self, ca, path, kind):
        w = [x for x in self.written(ca) if x["path"] != str(path)]
        self._write(ca, "written.json", w + [{"path": str(path), "kind": kind, "at": now()}])

    def unwrote(self, ca, paths):
        gone = {str(p) for p in paths}
        self._write(ca, "written.json", [x for x in self.written(ca) if x["path"] not in gone])

    def log(self, by, ca, message):
        line = "\t".join(x.replace("\t", " ").replace("\n", " ") for x in (now(), by, message))
        with open(self._dir(ca) / "activity.log", "a", encoding="utf-8", newline="\n") as f:
            f.write(line + "\n")

    def activity(self, ca, last=25):
        """The most recent entries, newest first."""
        try:
            lines = (self._dir(ca) / "activity.log").read_text(encoding="utf-8").splitlines()
        except FileNotFoundError:
            return []
        rows = [dict(zip(("at", "by", "message"), ln.split("\t", 2))) for ln in lines if ln.count("\t") >= 2]
        return rows[::-1][:last]
