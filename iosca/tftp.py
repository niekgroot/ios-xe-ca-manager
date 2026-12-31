"""Optional: offer files over TFTP until a device has fetched them.

Many devices (wireless controllers, switches, phones) take a certificate only by
fetching it themselves, and TFTP is what nearly all of them can do. This serves
the chosen files, and nothing else, with tftpy (pip install tftpy, or
pip install -e .[tftp]), and stops once each has been fetched.

The feature is optional: without tftpy installed, or without this file, the app
works as before and does not offer it. TFTP has no login or encryption: anyone
who can reach this machine can fetch the offered files while it runs, so it
runs only as long as needed.
"""
import io
import logging
import os
import socket
import threading
from pathlib import Path

import tftpy

logging.getLogger("tftpy").setLevel(logging.CRITICAL)   # its own messages would clutter the app's output


def address_towards(host):
    """This machine's address on the network that reaches host (no packet is sent)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, 69))
            return s.getsockname()[0]
    except OSError:
        return None


class _Tracked(io.FileIO):
    """A file being sent: notes a complete fetch when it is closed after being read to the end.
    A real file object, because tftpy locks and unlocks it."""

    def __init__(self, path, share, client):
        super().__init__(path, "rb")
        self.share, self.client, self.size, self.sent = share, client, os.path.getsize(path), 0

    def read(self, n=-1):
        b = super().read(n)
        self.sent += len(b)
        return b

    def close(self):
        if not self.closed and self.sent >= self.size:
            self.share._fetched(Path(self.name), self.client)
        super().close()


class Share:
    """Serve some files over TFTP, by name, until each has been fetched or stop() is called.

    Devices may ask for 'name', '/name' or 'some/dir/name': only the last part counts,
    and any name not offered is 'file not found'."""

    def __init__(self, files, port=69, on_fetch=None):
        self.files = {Path(f).name: Path(f) for f in files}
        self.port, self.on_fetch = port, on_fetch
        self.fetched, self.done = {}, threading.Event()
        self._root = None
        self._server = self._thread = None

    def _open(self, name, raddress=None, rport=None):
        path = self.files.get(name.replace("\\", "/").rsplit("/", 1)[-1])
        return _Tracked(path, self, raddress) if path and path.is_file() else None

    def _fetched(self, path, client):
        self.fetched.setdefault(path.name, client)
        if self.on_fetch:
            self.on_fetch(path.name, client)
        if set(self.fetched) >= set(self.files):
            self.done.set()

    def start(self):
        """Start listening on all addresses. Raises OSError if the port cannot be used
        (port 69 needs root on Linux; macOS and Windows allow it)."""
        import tempfile
        self._root = tempfile.TemporaryDirectory(prefix="iosca-tftp-")   # empty: every name goes to _open
        self._server = tftpy.TftpServer(self._root.name, dyn_file_func=self._open)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:      # fail here, not in the thread
            probe.bind(("0.0.0.0", self.port))
        self._thread = threading.Thread(target=self._server.listen,
                                        kwargs={"listenip": "0.0.0.0", "listenport": self.port}, daemon=True)
        self._thread.start()

    def wait(self, seconds):
        """Until every file has been fetched (True) or the time is up (False)."""
        return self.done.wait(seconds)

    def stop(self):
        if self._server:
            self._server.stop(now=True)
            self._thread.join(10)
            self._server = None
        if self._root:
            self._root.cleanup()
            self._root = None
