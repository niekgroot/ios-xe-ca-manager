"""Settings for one run: the router's address plus options from the command line.

There is no config file. Everything but the host has a default or is worked out:
the certificate server from the router's running config, the login name from
the local user, keys the way ssh finds them, the subject for new keys from the
CA certificate. Values can reach a router command line, so they are matched
against strict patterns.
"""
import getpass
import os
import re
from dataclasses import dataclass
from pathlib import Path

from .csr import CsrError, parse_subject


class ConfigError(Exception):
    pass


HOST = re.compile(r"[A-Za-z0-9._:\[\]-]{1,253}")    # a DNS name, IPv4 or IPv6 address
SERVER = re.compile(r"[A-Za-z0-9_-]{1,13}")          # IOS limits the label to 13 characters
ENROLL_URL = re.compile(r"http://[A-Za-z0-9.:\[\]-]+")
APP_DIR = Path(__file__).resolve().parents[1]        # the repo folder, for an editable install


def check(pattern, value, what):
    if not pattern.fullmatch(str(value)):
        raise ConfigError(f"{what}: {str(value)!r} is not allowed")
    return str(value)


def env(name, what):
    if not name:
        return None
    if not os.environ.get(name):
        raise ConfigError(f"{what}: environment variable {name} is not set")
    return os.environ[name]


@dataclass
class CA:
    """One certificate server on one router."""
    name: str                      # the host, made safe for a folder name: data/<name>/
    host: str
    username: str
    server: str = None             # the certificate server's label; None: read from the router
    port: int = 22
    password_env: str = None
    enable_env: str = None
    key_file: str = None           # None: the keys ssh would use (agent, ~/.ssh/id_*)
    known_hosts: str = None        # None: ~/.ssh/known_hosts
    warn_days: int = 30
    enroll_url: str = None         # what devices use for SCEP
    ignore_expired_days: int = 30  # stop reporting certificates expired longer than this
    subject: str = ""              # for keys the app makes; "": the CA certificate's own, minus its CN

    @property
    def password(self):
        return env(self.password_env, self.name)

    @property
    def enable(self):
        return env(self.enable_env, self.name)


@dataclass
class Config:
    data_dir: Path                 # program data: CSRs, certificates, activity log
    cas: dict
    log_dir: Path = Path("logs")   # SSH transcripts


def folder_name(host):
    return re.sub(r"[^A-Za-z0-9._-]", "_", host)


def make(host, data_dir=None, log_dir=None, user=None, port=22, key_file=None, password_env=None,
         enable_env=None, known_hosts=None, server=None, warn_days=30, ignore_expired_days=30,
         subject="", enroll_url=None):
    host = check(HOST, host, "host")
    if server is not None:
        check(SERVER, server, "--server")
    if not 1 <= int(port) <= 65535:
        raise ConfigError("--port must be 1 to 65535")
    if not 0 <= int(warn_days) <= 3650:
        raise ConfigError("--warn-days must be 0 to 3650")
    if not 0 <= int(ignore_expired_days) <= 3650:
        raise ConfigError("--ignore-expired-days must be 0 to 3650")
    try:
        parse_subject(subject)
    except CsrError as e:
        raise ConfigError(f"--subject: {e}")
    name = folder_name(host)
    ca = CA(name, host, user or getpass.getuser(), server, int(port), password_env, enable_env, key_file,
            known_hosts, int(warn_days),
            check(ENROLL_URL, enroll_url or f"http://{host}", "--enroll-url"),
            int(ignore_expired_days), subject or "")
    return Config(Path(data_dir).expanduser() if data_dir else APP_DIR / "data", {name: ca},
                  Path(log_dir).expanduser() if log_dir else APP_DIR / "logs")
