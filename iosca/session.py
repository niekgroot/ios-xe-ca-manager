"""Interactive IOS-XE CLI session: prompt tracking, questions, error detection."""
import os
import re
import time
from contextlib import contextmanager


class DeviceError(Exception):
    pass


class SSHChannel:
    """paramiko shell. Unknown or changed host keys are refused. Without a key file,
    keys are found the way ssh finds them: the agent, then ~/.ssh/id_*."""

    def __init__(self, router, timeout=20):
        import paramiko
        self.client = paramiko.SSHClient()
        if router.known_hosts:
            self.client.load_host_keys(os.path.expanduser(router.known_hosts))
        else:
            self.client.load_system_host_keys()
        self.client.set_missing_host_key_policy(paramiko.RejectPolicy())
        key = os.path.expanduser(router.key_file) if router.key_file else None
        try:
            self.client.connect(router.host, router.port, router.username,
                                password=router.password, key_filename=key,
                                allow_agent=key is None, look_for_keys=key is None,
                                timeout=timeout, banner_timeout=timeout, auth_timeout=timeout)
            self.client.get_transport().set_keepalive(15)
            self.chan = self.client.invoke_shell(width=500, height=1000)
        except Exception as e:
            self.client.close()
            raise DeviceError(f"SSH to {router.host} failed: {e or type(e).__name__}") from e

    def send(self, text):
        try:
            self.chan.sendall(text.encode("ascii"))
        except OSError as e:
            raise DeviceError(f"SSH connection lost: {e}") from e

    def recv(self, timeout):
        import socket
        self.chan.settimeout(timeout)
        try:
            data = self.chan.recv(65535)
        except socket.timeout:
            return ""
        if not data:
            raise DeviceError("router closed the SSH session")
        return data.decode("utf-8", "replace")

    def close(self):
        self.client.close()


REJECTED = re.compile(r"^\s*%\s*(Invalid|Incomplete|Ambiguous|Unrecognized|Unknown|Error|Bad|Cannot|"
                      r"Authorization failed|Command authorization).*$|^Command (rejected|authorization failed).*$",
                      re.M | re.I)


class Session:
    def __init__(self, channel, enable=None, log=None, paste_delay=0.02):
        self.ch, self.log, self.delay = channel, log, paste_delay
        self.buf = ""
        self.prompt = re.compile(r"(?:^|[\r\n])[A-Za-z0-9_.\-/]+(?:\([^)\r\n]*\))?[>#]\s*$")
        text = self._until([self.prompt], 30)[1]
        last = text.strip().splitlines()[-1].strip()
        host = re.match(r"[^(>#]+", last).group(0)
        self.hostname = host                    # the router's own name, from its prompt
        # IOS shortens long hostnames in config prompts, so match on a prefix.
        self.prompt = re.compile(r"(?:^|[\r\n])" + re.escape(host[:18]) + r"[^\s()>#]*(?:\([^)\r\n]*\))?[>#]\s*$")
        if last.endswith(">"):
            self._line("enable")
            i, text = self._until([re.compile(r"[Pp]assword:\s*$"), self.prompt], 15)
            if i == 0:
                if not enable:
                    raise DeviceError("router asked for an enable password; set enable_env")
                self._line(enable, secret=True)
                text = self._until([self.prompt, re.compile(r"[Pp]assword:\s*$")], 15)[1]
            if not text.rstrip().endswith("#"):
                raise DeviceError("could not enter privileged mode")
        self.cmd("terminal length 0")
        self.cmd("terminal width 0")
        self.cmd("terminal no monitor", check=False)   # keep syslog out of the output

    def _line(self, text, secret=False):
        if "\n" in text or "\r" in text:
            raise DeviceError("refusing to send an embedded line break")
        if self.log:
            self.log(f"\n>>> {'********' if secret else text}\n")
        self.ch.send(text + "\n")

    def _until(self, patterns, timeout):
        end = time.monotonic() + timeout
        while True:
            for i, p in enumerate(patterns):
                m = p.search(self.buf)
                if m:
                    out, self.buf = self.buf[:m.end()], self.buf[m.end():]
                    return i, out.replace("\r", "")
            left = end - time.monotonic()
            if left <= 0:
                raise DeviceError(f"timed out waiting for the router. Last output: {self.buf[-300:].strip()!r}")
            data = self.ch.recv(min(left, 1.0))
            if data and self.log:
                self.log(data.replace("\r", ""))
            self.buf += data

    def cmd(self, line, answers=(), timeout=60, check=True):
        """Run one command. `answers` is [(regex, reply | callable(output))].

        A question that nothing here expects is never guessed at: the session
        times out and reports the prompt it got stuck on.
        """
        self.buf = ""
        self._line(line)
        pats = [re.compile(p, re.I) for p, _ in answers]
        out = ""
        while True:
            i, text = self._until(pats + [self.prompt], timeout)
            out += text
            if i == len(pats):
                break
            reply = answers[i][1]
            reply = reply(out) if callable(reply) else reply
            secret = isinstance(reply, Secret)
            self._line(str(reply), secret)
        if check:
            bad = REJECTED.search(out)
            if bad:
                raise DeviceError(f"router rejected {line!r}: {bad.group(0).strip()}")
        return out

    def paste(self, line, body, answers=(), timeout=60):
        """Run a command that then reads PEM text terminated by 'quit'."""
        self.buf = ""
        self._line(line)
        i, out = self._until([re.compile(r'line by itself\s*', re.I), self.prompt], timeout)
        if i == 1:
            raise DeviceError(f"router refused {line!r}: {_tail(out)}")
        for row in body.strip().splitlines():
            self.ch.send(row.strip() + "\n")
            time.sleep(self.delay)
        # Swallow the echo of the PEM before looking for questions or the prompt.
        self._line("quit")
        pats = [re.compile(p, re.I) for p, _ in answers]
        while True:
            i, text = self._until(pats + [self.prompt], timeout)
            out += text
            if i == len(pats):
                return out
            reply = answers[i][1]
            self._line(reply(out) if callable(reply) else reply)

    @contextmanager
    def quiet(self):
        """Keep output that contains a secret out of the transcript."""
        log, self.log = self.log, None
        if log:
            log("\n[output withheld: contains a secret]\n")
        try:
            yield
        finally:
            self.log = log

    def config(self, lines):
        self.cmd("configure terminal")
        try:
            for ln in lines:
                self.cmd(ln)
        finally:
            self.cmd("end", check=False)

    def close(self):
        try:
            self.ch.close()
        except Exception:
            pass


class Secret(str):
    """A reply that must not be written to the transcript."""


def _tail(text):
    rows = [r.strip() for r in text.splitlines() if r.strip()]
    return " / ".join(rows[1:-1][-3:]) or "no reason given"


tail = _tail
