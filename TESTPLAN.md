# Test plan

## Where things stand

`python -m pytest` runs 59 tests, all offline: against the simulator in
`iosca/sim.py`, and against anonymised output from a real router in
`tests/captures/`. Coverage is about 87%:

| Module | Covered | Not covered |
|---|---|---|
| `server.py`, `service.py`, `store.py` (plain files), `csr.py`, `config.py` | 90–97% | a few error branches |
| `interactive.py` | ~83% | enroll, saving the CA certificate |
| `session.py` | ~75% | the live paramiko session (connecting is tested with a fake client) |
| `cli.py` | ~59% | `scan`, `issue`, `grant`, `revoke`, `expiring` against the simulator |

The main risk is not in the untested lines. The simulator was written from
Cisco's documentation, and so were the parsers, so they agree with each other
by construction. Only a real router can show whether they are right. Stage 2
and 3 below exist for that reason. Stage 2 has been run once (see below) and
found that the issued list on IOS-XE 26.x looks nothing like the documentation.

## Open questions only a real router can answer

Ranked by how much breaks if the answer is "no".

1. ~~Does `crypto pki server X grant N` print the granted certificate?~~
   **Answered on 26.02.1 (2026-12-27, serial 30 renewed through the app):**
   yes, `% Granted certificate:` followed by the PEM.
2. **What does a successful `revoke` print?** `Server.revoke` only reports
   success when the output contains "revoked". If IOS prints nothing, the
   router revokes the certificate but the app reports an error and never marks
   it revoked.
3. ~~Does `request pkcs10 terminal pem` print `reqId=N`?~~ **Answered, same
   session:** `% Enrollment request pending, reqId=1`, no questions after
   `quit`. The request list there has two fingerprint columns (signed and
   unsigned); the app uses the first.
4. ~~Do `show crypto pki server X certificates` and `... crl` exist, and what
   format do they use?~~ **Answered for 26.02.1:** both exist. The list prints
   `241012155124Z` in local time and separates subject parts with spaces;
   the CRL lists `Serial Number (hex): 0B`. Both are now parsed.
5. ~~Does the router copy SANs from the CSR?~~ **Answered from 18 certificates
   it issued:** yes, DNS names and IP addresses. It also copies key usage and
   drops certificate policies. The extended key usage comes from the
   server's `eku` setting, not from IOS-XE itself: certificates issued after
   `eku server-auth client-auth` was configured all carry both, including
   ones whose CSR asked only for client authentication; those issued before
   carry none. Still open: what a server without `eku` does with a CSR that
   asks for an extended key usage.
6. **Are EC CSRs accepted?**
7. **Prompt handling:** a long hostname in config mode (truncated prompt),
   syslog lines arriving mid-command, and banners/MOTD at login.

## Stage 1: offline tests to add (CI)

These need no router and run in GitHub Actions on every push.

**CLI (`cli.py`).** Call `main([HOST, "--data", tmp, "--logs", tmp, ...])` with
the simulator as the channel. Check:
- `expiring` exits 0 when nothing is due, 1 when something is expiring, and 2 when a scan fails (use a CA whose channel raises).
- `issue` writes `<csr>.pem` with the chain. A CSR file that is itself called `*.pem` collides with the output name: the certificate is issued, then the write fails. Decide what should happen and test for it.
- `grant` and `reject` accept a lower-case fingerprint.

**Session layer.** Use a scripted fake channel, like `Scripted` in the tests:
- Output arriving 1 byte at a time, and a prompt split across two `recv` calls.
- A long hostname (20+ characters) whose config-mode prompt IOS truncates.
- A `%SYS-5-CONFIG_I` syslog line inside command output.
- An unexpected question: should time out and name the prompt, never answer it.
- `_line` refuses embedded newlines (command-injection guard).
- Secrets: the enable password, CA passphrase and OTP never reach the transcript.

**Interactive app.** Drive it with scripted input, as the existing tests do:
- Renew from the certificate view, then the new chain file is saved.
- Enroll: commands printed; the one-time password is shown and never logged.
- With two CAs: the picker, and `o` to switch.
- Ctrl-C during a router operation returns to the prompt; at the prompt it quits.
- Saving never overwrites: a second save gets `-1` in its name.

**Parsers.** Use golden files. Put sanitised real router output from stage 2
in `tests/captures/` and assert on the parsed result. This gives real outputs
a lasting place in the test suite.

## Stage 2: read-only against your router

Nothing in this stage changes the router.

**Run on 2026-12-27: ISR, IOS-XE 26.02.1, clock in AEST, key-based SSH.**
SSH, host key check, prompts and privilege 15 worked. Status and the (empty)
request queue parsed correctly, and so did the CA certificate export. The
issued list did not parse at all (0 of 47), because of the format in question
4. Fixed and rerun: 47 of 47 listed, 24 marked revoked from the CRL, dates
converted from AEST. The rerun also showed the router's CRL was past its
NextUpdate time, which the app now warns about.

1. Record the IOS-XE release (`show version`). Note it at the top of this file.
2. Check the host key: `ssh-keyscan` → compare with `show ip ssh` /
   `show crypto key mypubkey rsa` on the console. Then remove the entry, or
   change one byte, and confirm `scan` refuses to connect.
3. `iosca <host> scan`, then compare by hand with the router's own output:
   - `show crypto pki server` (status, grant mode, last serial)
   - `show crypto pki server X requests`
   - `show crypto pki server X certificates` (same serials, same dates ± time zone)
4. Open the transcripts in `logs/` in the app folder (or `--logs`) and check that it contains no secrets. Then
   sanitise it (hostnames, subjects) and copy the interesting parts to
   `tests/captures/` for stage 1.
5. Connect with a user that lands at privilege 1, using `--enable-env`.
6. Run `expiring` from cron once and check the exit code.

## Stage 3: lab CA (destructive steps)

Do this on a lab router or a CML/IOL image, never on the production CA.
Configure its certificate server by hand, with a short certificate lifetime
(`lifetime certificate 2`) so renewal can be watched.

| # | Step | Expect |
|---|---|---|
| 1 | `iosca <lab> scan` | The certificate server is found in the running config; status enabled. |
| 2 | A second `crypto pki server` label on the lab router, then `scan` | Refused: asks for `--server`. |
| 3 | `iosca <lab> --server <label> scan` | Uses that server. |
| 4 | Issue from a CSR, manual granting | Certificate returned and verifies against the CA. **Answers Q1, Q3.** |
| 5 | Same with `grant auto` | Certificate returned directly. Warning shown after the scan. |
| 6 | CSR with 2 SANs | Certificate has both SANs, or a warning appears. **Q5.** |
| 7 | EC P-256 CSR | Issued, or a clear router error. **Q6.** |
| 8 | Issue with a new key, then import the `.p12` on a real client | Key and chain usable. |
| 9 | Renew from a stored CSR | New serial. The old one shows as "replaced". |
| 10 | Revoke | Router CRL lists the serial, the app marks it revoked, activity log names the user. **Q2.** |
| 11 | Revoke something on the router CLI directly | After the next read, the app marks it revoked (from the router's CRL). |
| 12 | Enroll an IOS device with the generated commands (+ OTP) | Request waits. Fingerprint matches the device's. Approve → device shows the certificate. |
| 13 | Let the device reach 80% of its lifetime | A new request appears. After approval the device swaps certificates. |
| 14 | Drop SSH mid-grant (`clear line vty N` from the console during a grant) | Error shown. After a rescan the request is waiting or granted. Granting again records the certificate on the original record. |
| 15 | Clear the request queue, submit new requests so IDs repeat, and approve from a list shown before that | Refused: "changed since you looked at it". |
| 16 | Router clock in a non-UTC zone | Dates are off by the offset (documented). Check that nothing worse happens. |
| 17 | `database level minimal` | Warning shown. Only the app's own certificates are listed. |
| 18 | Reload the router | CA comes back enabled. App scan works. |

## Stage 4: rollout on the production CA

1. **Back up the CA first.** Export the key and certificate as PKCS#12, copy
   the database directory and the `.ser` file off the router. The app does
   not do this.
2. Run read-only scans only, for a few days (stage 2 checks).
3. Issue a first certificate for one non-critical device. Check it on the
   device itself.
4. Only then use approve and revoke from the app.

## Keeping it working

- CI runs stage 1 on every push.
- Whenever a router output surprises the parser, add it to `tests/captures/` with a test, then fix the code.
- After an IOS-XE upgrade, repeat stage 2 (steps 3–4).
