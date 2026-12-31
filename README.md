# iosca: manage certificates issued by a Cisco IOS-XE CA

An interactive terminal app and command line for an ISR running the IOS-XE
certificate server (`crypto pki server`). The router stays the CA and holds the
CA key. The app drives it over SSH. It runs only while you use it, with your
own SSH key, and listens on the network only while you offer files to a device
over TFTP.

![The interactive app on the built-in demo CA](screenshot.png)

> **Partly tested on a real router** (IOS-XE 26.02.1 on an ISR): scanning,
> issuing from a CSR with manual approval and with a key made by the app,
> saving certificates from the router's own copies, and offering files to
> devices over TFTP. Revoking, one-time passwords and SCEP enrollment have
> only been run against the simulator in `iosca/sim.py`; see
> [TESTPLAN.md](TESTPLAN.md).

## Try it without a router

    python3 -m venv .venv && . .venv/bin/activate      # Python 3.10+; Windows: py -m venv .venv, .venv\Scripts\activate
    pip install -e ".[tftp]"                           # the iosca command, with TFTP offers (or just: pip install -e .)
    iosca --demo                                       # the interactive app on a simulated CA

## Connect it to your router

1. The router needs `ip ssh version 2`, NTP, a certificate server
   (`crypto pki server`), and a user that lands in privilege 15 (or give
   `--enable-env`).
2. Record its SSH host key and compare it with the router's own:
   `ssh-keyscan 192.0.2.1 >> ~/.ssh/known_hosts`
3. `iosca 192.0.2.1 scan`. This only reads. (It enters config mode to print
   the CA's public certificate, but sets nothing.)
4. `iosca 192.0.2.1` starts the interactive app.

There is no config file: give the router's address, and the rest is read from
the router or has a default. It logs in the way `ssh` would: as you, with
ssh-agent or your `~/.ssh/id_*` key, trusting only host keys in
`~/.ssh/known_hosts`. It finds the certificate server in the router's running
config, and names new keys after the CA's own certificate. `iosca -h` lists
the options for when yours differs (`--user`, `--key`, `--password-env`,
`--server`, `--warn-days`, `--subject`, `--data`, ...). A shell alias saves
typing the address: `alias iosca='iosca 192.0.2.1'`.

## Using the interactive app

It starts by reading the router, so what it shows is the CA's current state.
You see the SSH session as it happens (on stderr, dimmed); `-q` hides it. It is
written to `logs/` either way.
If the router can't be reached it says why and exits: nothing can be shown or
changed without it. `s` reads it again during a session.

It prints plain lines, so your terminal's scrollback is the history. One list
holds everything: requests waiting for approval at the top (state `pending`,
shown as `r1`, `r2`... after the router's request number), then the
certificates, newest serial first. Type a serial to see a certificate and act
on it (serials have at least two digits: `06`, `2E`), or `r1` for a
request (approve, reject). Other commands are single letters: `s` scan, `n`
new certificate request, `e` enroll an IOS device, `c` save the CA
certificate, `w` files for devices, `l` activity log, `/text`
filter, `h` help, `q` quit.

On a certificate: `f` save files (the certificate followed by the CA
certificate, for any certificate the CA issued: the app's copy if it has one,
otherwise the router's own, which it keeps with `database level complete`),
`n` renew with a new key, `s` renew with the same key, `x` remove the stored
certificate (the CSR is kept), `v` revoke (you type the serial number to
confirm), `d` delete its files in the output folder. After issuing, the app
opens the new certificate's screen, so the same choices follow straight away.

Files for devices are saved in the current folder, or in `--out DIR`, and never
overwrite an existing one. Keep them out of synced folders (iCloud, Dropbox):
a synced key file is uploaded, and a deleted one may linger in the service's
recently-deleted folder. Key and `.p12` files are created readable only by you. `w` lists the files for
devices in the output folder (those named after a certificate the app knows,
and the CA certificate; nothing else, so other files in a shared folder are
left alone) and deletes the ones holding a private key (`k`), or all of them (`d`). A deleted key cannot be recovered: if a device
needs its key or certificate again later, make a new one (`n` on its
certificate renews it with a new key). Certificate files can be saved again
with `f` while the certificate is stored.

### Offering files over TFTP

Many devices (wireless controllers, switches, phones) take a certificate only
by fetching it themselves, usually over TFTP. With the optional
[tftpy](https://github.com/msoulier/tftpy) installed (`pip install -e .[tftp]`),
the app offers to serve the files it has just written, and `t` on a
certificate offers its files on disk (saving the stored certificate first if
there are none). On the CA's own row (serial `01`), `t` offers the CA
certificate on its own, for devices that need to trust this CA. It prints `tftp://ADDRESS/FILE` for each, serves those files
and nothing else, and stops as soon as each has been fetched, after 15
minutes, or on Ctrl-C. Devices may ask for the file with any path in front of
its name.

TFTP has no login or encryption: while it runs, anyone who can reach your
machine can fetch the offered files, key files included. It uses UDP port 69,
which macOS and Windows allow and Linux reserves for root; `--tftp-port`
picks another port for devices that let you set one. Your firewall may ask
whether Python may accept incoming connections. Without tftpy, or without
`iosca/tftp.py`, the app simply does not offer it.

Single-step commands follow the address, for scripts and cron:
`iosca 192.0.2.1 scan`, `issue CSR_FILE`, `grant`/`reject REQUEST FINGERPRINT`,
`revoke SERIAL --reason ...`,
`forget SERIAL... | --all`, `expiring`. See `iosca -h`.

## New certificate requests

`n` asks where the request comes from:

1. **The device made a CSR** (best: the key never leaves the device). Paste it,
   with or without the BEGIN/END lines (IOS prints it without them), or give
   the path to its file.
2. **Generate a CSR alongside a private key here**: for devices that need a
   key installed with the certificate.

The certificate holds the device name, any more DNS names, and IP addresses.
The CSR asks for server and client authentication, but the CSR does not decide
the extended key usage: the certificate server's `eku` setting does (see
below). So one kind of request serves every use.

The device name is its DNS name, or its IP address if it has none. IP addresses
go in the certificate's alternative names, where clients look for them.
(Certificates a router enrolls for itself carry its address in the subject
instead, as `ipaddress=`/`unstructuredAddress`, which most clients ignore.)

The subject is the device name plus the C, ST, O and OU of the CA's own
certificate (or `--subject C=US,ST=CA,O=Example,OU=IT`). You then choose how the device takes it:
one password-protected `.p12` file (Mac, iPhone, Windows, UniFi); a `.key`
and a `.pem` file (servers, switches); one `.pem` file with the certificate,
the CA and the key, encrypted with a password unless you leave it empty
(Cisco wireless controllers running AireOS or Mobility Express want
everything in one file and the password as the certificate password); or only the key and CSR files, sending
nothing to the router.

**The app never stores a private key.** It writes the key to a file once, for
the device, and keeps only the CSR and certificate. Delete the key file once
the device has it. Renewing then means a new key: `n` makes one with the same
name and extensions as the stored CSR. For devices that keep their key and take
a new certificate on its own (IOS trustpoints, some switches), `s` renews with
the same key.

What the certificate server does with a CSR (seen on IOS-XE 26.02): it copies
the alternative names and key usage, and drops certificate policies. The
extended key usage is set by the server's configuration, not by the CSR: with
`eku server-auth client-auth` under `crypto pki server`, every certificate gets
server and client authentication, whatever the CSR asks for. What a server
without `eku` does with a CSR's extended key usage has not been tested.

## Getting certificates to devices

| Device | How | Renewal |
|---|---|---|
| Cisco IOS / IOS-XE | "Enroll an IOS device" gives commands to paste. The device enrolls over SCEP; you approve the request. | By itself at 80% of lifetime. With manual granting, each renewal waits for approval too. |
| Anything that makes a CSR | `n`, then 1: paste the CSR, get the certificate. | `s` re-signs the same CSR (same key), or paste a new one. |
| Anything that needs a key installed | `n`, then 2: the app makes the key and gives you a `.p12`, a `.key` + `.pem`, or one `.pem` with the key. | `n`: a new key with the same names. |

`iosca 192.0.2.1 expiring` reads the router and lists what needs renewal,
and says so if the router's revocation list is out of date (devices that check
it may then refuse every certificate from the CA). Run it daily from cron with
`-q`: exit code 1 means something is due, 2 means the router could not be read.

"Needs renewal" means expiring within `--warn-days`, or expired less than
`--ignore-expired-days` ago (both 30 by default), so long-gone devices stop
being reported. A certificate due for renewal stays reported until it is
renewed or revoked.

## Things to know

- **The router signs requests as they are.** The app refuses CSRs that are
  damaged, use weak keys or ask for CA rights. SCEP requests go straight to the
  router and skip those checks, so check the fingerprint before approving.
- **Alternative names (SANs)** depend on the router copying them from the CSR.
  IOS-XE 26.02 does; the app compares each certificate with its CSR and warns
  you if names were dropped.
- **RSA keys** are the safe choice for CSRs. EC requests are passed on, but the
  router may refuse them.
- **The issued list** needs `database level names` or `complete` on the server.
- **Revocations** are read from the router's revocation list, so ones made on
  the router's own command line are marked too. The app warns when that list
  is past its renewal time.
- **Revocation takes effect** when a peer fetches a new CRL, and only on peers
  that check one.
- **Dates:** the router prints local time (even where it writes `Z`). Each
  scan works out the router's UTC offset from its clock and converts. With
  daylight saving, dates from the other half of the year are an hour off. If
  the clock is more than 2 minutes off, no conversion is made and the app
  says so.
- **Back up the CA** (key, `.ser` file and database). This app does not.
- **Who did what:** the activity log records your login name (`cli:<user>`).
  Anyone who can log in to the router with your SSH key can approve and
  revoke, so protect the key and `data/` like the CA itself.
- **Terminal output** is cleaned of control characters, so a subject in a
  crafted CSR cannot send escape sequences to your terminal.
- **Where things are kept.** `--data` (default `data/` in the app folder)
  holds program data as plain files, one folder per router address
  (`data/192.0.2.1/`): `certs/<id>.csr` and
  `certs/<id>.pem` (openable with openssl), `certs.json` (who requested each
  one, when, its serial), `scan.json` (the last read of the
  router), `ca.pem` and `activity.log` (who did what). No private keys or
  passwords. It is fine to sync it (iCloud, Dropbox) as a backup and to use
  it from another machine. `iosca forget` (or `x` on a certificate) deletes
  stored certificates and keeps their CSRs.
- **SSH transcripts** of every session go in `--logs` (default `logs/` in the
  app folder).
- **One copy at a time.** Nothing stops two copies of the app (on one
  machine or two) from talking to the same router at once, or writing the
  same data folder. Avoid it: commands from two sessions can interleave.

## Tests

    pip install pytest && python -m pytest

See [TESTPLAN.md](TESTPLAN.md) for what the tests cover and how to verify
the app against a real router.

## Licence

MIT; see [LICENSE](LICENSE).

Not affiliated with or endorsed by Cisco Systems. Cisco and IOS-XE are
trademarks of Cisco Systems, Inc., used here only to say what this works with.
