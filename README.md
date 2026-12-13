# Defendra - desktop endpoint security (EDR + HIDS + malware + network + response)

Defendra watches the computer it runs on, raises alerts when something looks like an attack, and can
optionally respond. It combines its own lightweight detectors with **real security engines** when they are installed.

## Install & run
```
pip install -r requirements.txt          # psutil (required); pystray, pillow, yara-python optional
# Linux GUI only:  sudo apt install python3-tk
python main.py                           # desktop dashboard
python main.py --headless                # no window
python main.py --tray                    # keep running in the system tray
python main.py --scan                    # one scan, then exit
python main.py --check-tools             # which real engines Defendra found, and where to get the rest
python main.py --install-service [--dry-run]   # run at login/boot (systemd, launchd, schtasks)
python main.py --test-remote             # send a test remote alert
python main.py --verify-log              # check the tamper-evident audit log (exit code 2 if altered)
pip install .                            # optional: installs a `defendra` command
```
Run as Administrator/root for full coverage (logs, firewall actions).

## Real engines (Windows is the target platform)
Each is `auto` (used if found), `on` or `off` under `integrations` in `~/.defendra/config.json`.
| Engine | What Defendra does with it |
|---|---|
| Microsoft Defender | Turns detection events (1116/1117) into alerts; warns when real-time protection is off or signatures are old |
| Sysmon | Reads process-create and network events; flags encoded PowerShell, Office spawning shells, temp-folder execution, suspicious ports |
| Suricata | Tails `eve.json`; Suricata alerts become Defendra alerts |
| osquery | Baselines startup items, scheduled tasks and services; alerts on new ones |
| YARA | Scans files with your `.yar` rules (a broken rule file is skipped, not fatal) |
| ClamAV | Scans files in one batched `clamscan` call |
Missing engines are reported as "limited coverage" in the dashboard, never silently ignored.

## Built-in detectors
Process monitor (EDR), file integrity + ransomware canaries (HIDS), signature/heuristic scanner, network monitor,
login monitor with brute-force detection, and a response engine.

## Detection depth
* **MITRE ATT&CK mapping:** alerts are tagged with technique IDs (for example T1059.001, T1486) where the title maps
  confidently; unknown alerts are left untagged rather than guessed. The mapping covers Defendra's own detections.
* **Correlation:** alerts are combined into one `CORRELATION` incident when an early-stage tactic (access, execution,
  credentials) is followed by a late-stage one (persistence, evasion, command and control, impact) within 10 minutes,
  or when 3 or more tactics appear. It only reports; it never acts.

* **Your own rules:** put JSON files in `~/.defendra/rules/` (see `examples/custom_rules.example.json`). Rules match
  process fields (`command_line`, `image`, `name`, `parent_name`, `user`) with `contains`, `startswith`, `endswith`,
  `equals` or `regex`, and combine with `all` / `any` / `not`. Optional `technique` and `tactic` feed the ATT&CK tags and
  correlation. Rules apply to the built-in process monitor and to Sysmon events. This is Sigma-*inspired* JSON, not
  Sigma-compatible. Invalid rules are skipped and shown as "Limited coverage". Regexes are restricted so they cannot hang the monitor: no repeated groups, no
  backreferences, at most two open-ended repeats (`+`, `*`, `{n,}`), and they see only the first 2000 characters. A HIGH or CRITICAL custom rule triggers auto-response like a built-in
  one, with the same guard-rails.

* **Ransomware behaviour** (`defendra/ransomware.py`): watches Documents, Desktop and Pictures (`ransomware_watch_dirs`)
  every 10 s. CRITICAL when many files lose their recognisable header (PDF, Office, PNG, JPEG ...) or plain-text files turn
  into random data within two minutes, or when one ransom-note name appears in several folders. HIGH when a known
  ransomware extension or a never-seen extension spreads, and HIGH (never CRITICAL, never auto-response) for plain mass
  modification, because backup, sync and build tools do that too. In auto mode it stops a process only if exactly one
  unprotected process holds the damaged files open; otherwise it alerts and tells you to isolate the machine.
  Limits: polling can miss a very fast burst; it sees damage on disk, not the encryption itself; thresholds are in
  `ransomware` in `config.json`; folders beyond 50,000 files are only partly watched (shown as limited).

* **Persistence watch** (`defendra/persistence.py`): fingerprints the places attackers use to survive a reboot and alerts on
  new or changed items (first run only records a baseline; removals are ignored). Linux: systemd units, cron, shell profiles,
  SSH `authorized_keys`, rc.local, autostart, `ld.so.preload`, sudoers, udev, modules-load. macOS: LaunchAgents/Daemons and
  shell profiles. Windows: Run/RunOnce, Winlogon, IFEO debuggers, AppInit DLLs, Startup folders, scheduled-task files,
  auto-start services, WMI command consumers. MEDIUM for an ordinary new item; HIGH for SSH keys, `ld.so.preload`, sudoers,
  Winlogon, debugger hijacks and AppInit DLLs, or when the content matches a known-bad pattern or points at a temp/download
  folder. Each alert carries an ATT&CK technique. Limits: it reports change, not whether new software is legitimate (installing
  a program adds services and Run keys); a change alerts once and is then accepted into the baseline; Windows' own
  `Microsoft` task folder is skipped; there is no automatic response. The Windows collectors were tested against a fake
  registry, not on a real Windows PC, and the Linux ones on a throwaway home folder.

## File reputation (cuts false alerts)
Software that is verifiably legitimate no longer trips two weak heuristics: "High-entropy (packed/encrypted) executable" and
"Process running from temp/download location". A file counts as known-good if it is **allowlisted** (`python main.py --allow FILE`
stores its SHA-256 in `~/.defendra/allowlist.txt`), is an **unmodified file of an installed Debian/Ubuntu package** (checked against
the package's MD5 list), or on Windows has a **valid Authenticode signature from a publisher in `reputation.trusted_publishers`**.
Safeguards: it only applies when the weak heuristic is the *only* finding; it never hides a signature, YARA, ClamAV, Defender,
hash-blocklist or command-line-rule hit; there is no path allowlist; a changed file loses its trust because the hash no longer matches.

**VirusTotal lookup (off by default).** Set `reputation.virustotal.enabled` and your own API key (config, or the `DEFENDRA_VT_KEY`
environment variable). For files Defendra has *already flagged* (MEDIUM or higher), it sends the file's SHA-256 only, never the
file, and raises a HIGH/CRITICAL "VirusTotal: N of M engines flag this file" alert when at least `min_engines` (default 5) agree.
One lookup per 15 seconds, results cached for 7 days, HTTPS only, redirects refused, bad keys switch it off and show on the dashboard.
Debian-package and Authenticode checks run only on the matching OS; the Windows signature check is tested on sample output, not on a real Windows PC.

## Alert triage
In the Alerts page you can **Acknowledge** an alert, **Snooze** it for 1 or 24 hours, add a **Note**, and tick **Group repeats** to
collapse repeats of the same alert into one row ("x12"). Triage works on an alert's *fingerprint* (module + title + path + remote IP, not the
process id), is saved in `~/.defendra/triage.json`, and the dashboard's "Action needed" count ignores alerts you have triaged.
Safeguards: a snoozed alert is **still stored, audited, correlated, sent to SIEM and the fleet server**; snoozing only silences the desktop
notification and the remote alert. **CRITICAL alerts cannot be snoozed**, snoozes last at most 30 days and match one exact fingerprint,
and acknowledging only covers occurrences raised before you clicked, so a new occurrence counts again. A damaged triage file is
reset and the problem is reported rather than hidden.

## Threat feeds (off by default)
Keeps bad-IP and bad-hash lists and an optional YARA rule pack up to date. Turn on with `feeds.enabled` in the config (checks every
`interval_hours`, default 24) or run once with `python main.py --update-feeds`.
- **Feodo Tracker** (abuse.ch): botnet C2 IPs, no key needed. A connection to one raises the existing CRITICAL "Connection to blocklisted IP" alert.
- **MalwareBazaar** (abuse.ch): recent malware SHA-256 hashes, used by the scanner's hash check. Needs a free abuse.ch Auth-Key
  (`feeds.abusech_auth_key` or `DEFENDRA_ABUSECH_KEY`); used only when a key is set. abuse.ch documents the key-in-URL scheme, but I could not confirm the exact file name without an account, so a wrong URL shows as a clear error on the dashboard.
- **YARA Forge "core"** (optional, `feeds.yara_forge: true`, needs yara-python): rules are compiled and tested before they replace the old pack. Each rule keeps its own licence; check YARA Forge's terms before commercial use. The download address is the project's usual release path and is not verified.
- Your own `bad_ips.txt` / `bad_hashes.txt` are never changed; feed files live in `~/.defendra/feeds/` and are merged when read. Add more lists under `feeds.extra`
  (`{"name": "...", "kind": "ips" or "hashes", "url": "https://..."}`).
Safeguards: HTTPS only, size caps, only public IPs accepted, well-known DNS resolvers and your `never_block_ips` are filtered out (so a poisoned feed cannot get your DNS blocked in auto mode), an empty or suspiciously smaller list never replaces a good one, redirects must stay on HTTPS and never carry secrets to another host. Detections reload without a restart.
The download itself has been tested only against a local fake server; this sandbox cannot reach abuse.ch, so test `--update-feeds` on your PC.

## Windows event log detections (Windows only)
Reads the Security, System, PowerShell and Defender logs with the built-in `wevtutil` (no extra software) and alerts on: audit log cleared
(CRITICAL, ATT&CK T1070.001), audit policy changed, user account created, user added to Administrators, new service or scheduled task
(HIGH when it runs from a temp folder or runs encoded PowerShell), Remote Desktop logon from a public IP, a Defender exclusion being added,
and PowerShell script blocks that tamper with AMSI/Defender, load a credential-dumping tool or download-and-run code.
Notes: the Security log needs administrator rights, and the module says so on the dashboard if it is denied. PowerShell script blocks appear
only if Script Block Logging is enabled in Windows (off by default). The first poll after start only remembers existing events, so nothing old is replayed.
Turn off with `"winevents": false`.
**Not verified on a real PC:** the event parsing and rules are tested on sample event XML built from the documented event layouts, not on captured logs from Windows,
so test it by clearing a test log or creating a test user and confirming the alert. I did not integrate Hayabusa or Chainsaw (Sigma-rule log scanners) because I could not verify their command-line options from here.

## Reports
`python main.py --report [FILE] [--report-days 7]` writes a summary of the last N days as **HTML**, **Markdown** or **JSON** (chosen by the file extension; default:
`~/.defendra/reports/`). The Overview page has an **Export report...** button, and `report.weekly: true` writes one automatically every 7 days
(keeping the last 12). A report has: a plain-language summary, counts by severity and module, alerts per day, top ATT&CK techniques, the most frequent
alerts, high and critical alerts, possible incidents, remote addresses most often involved, triage counts and (from the dashboard or the scheduler) module health,
plus a comparison with the previous period. Everything comes from Defendra's own database. Alert text can be attacker-controlled, so the HTML escapes every value, has no scripts,
loads nothing from outside, and follows light/dark mode and prints cleanly. Command-line reports leave out module health because no modules are running then.

## Tamper resistance
* **Audit log** (`~/.defendra/audit.log`): every alert is chained with SHA-256 hashes. Edits, deleted lines and
  reordering are detected by `--verify-log` and re-checked every few minutes while running.
* **Self-protection:** alerts if Defendra's own program files or `config.json` change, if the alert database is deleted,
  and at start-up if monitoring was off for a while (heartbeat gap).
* The log is *tamper-evident, not tamper-proof*: someone with full control of the machine can rewrite everything.
  Send alerts off the machine (remote alerts or SIEM export) so an unreachable copy exists.

## SIEM export (off by default)
`siem` in `config.json`: a JSON-lines file and/or CEF over syslog (UDP or TCP) to your collector (Splunk, Wazuh,
Elastic, Graylog, rsyslog). Syslog is not encrypted; keep it on a trusted network.

## Fleet server (optional: manage several machines)
Standard library only. Run it on one machine you trust; enroll the others.
```
python -m defendra.server --set-admin-password                 # console password (12+ characters)
python -m defendra.server --cert cert.pem --key key.pem --host 0.0.0.0 --port 8443
# open https://SERVER:8443, choose "Enroll a machine", create a one-time code, then on each PC:
python main.py --enroll https://SERVER:8443 CODE [--ca-file ca.pem]
# set "fleet": {"enabled": true} in ~/.defendra/config.json and restart
```
* The server refuses to start without TLS unless you pass `--insecure` (localhost testing only). It does not create
  certificates for you; use one from your own CA, or a self-signed one with `--ca-file` on the agents.
* Per-machine tokens (stored hashed on the server), one-time expiring enrollment codes, revoke from the console,
  rate-limited login and enrollment, CSRF protection, escaped output, no request logging.
* The console shows machines (online/offline, module health), alerts with ATT&CK IDs, and one fleet setting
  (`response_mode`), which an agent applies only if its own config sets `fleet.accept_policy` to true. A server can always
  switch a machine to alert-only, but switching it to automatic response also needs `fleet.allow_remote_auto` in that
  machine's own config (off by default), so a compromised server cannot turn on auto-response by itself.
* Agents buffer up to 5000 alerts in memory while the server is unreachable. A reboot while offline loses that buffer;
  the local database and audit log still hold everything.
* This is a small server for a handful of machines: one process, SQLite, no high availability. It has not been load-tested or independently security-reviewed.

**Users and roles.** The console has named users with a role: **admin** (everything) or **viewer** (read-only: machines and alerts).
Add users from the console's Users page or with `python -m defendra.server --add-user NAME --role viewer`. Roles are re-checked on every request, so
disabling a user or changing a role takes effect immediately, even for someone already signed in. The last administrator cannot be demoted or
disabled, and everyone can change their own password under Account. A server created before this update keeps its password as the user `admin`.

**Audit trail.** Every sign-in, failed sign-in, sign-out, password change, machine revocation, enrollment code, policy change and user change is recorded
with who and from which address, in a hash chain: editing or deleting a row breaks the chain. The Audit page shows whether it is intact, and
`python -m defendra.server --verify-audit` checks it from the command line. As with the agent's own audit log, someone with full control of the server can rewrite the database and the
chain together, so copy it off the machine if you need it to stand up as evidence.

**Per-user rate limit.** Sign-in attempts are limited per user name as well as per address, so rotating IPv6 addresses no longer helps a password guesser (the limit locks that user name for a minute, so a determined attacker can briefly lock a user out).

**Mutual TLS (optional).** Start the server with `--client-ca ca.pem` and agents must present a certificate signed by that CA; each agent's token is then bound to the
certificate it enrolled with, so a stolen token is useless without the matching private key. The console itself still works in a browser without a certificate.
You make the certificates yourself, for example (per machine):
```
openssl req -newkey rsa:2048 -nodes -keyout pc1.key -out pc1.csr -subj "/CN=pc1"
printf "extendedKeyUsage=clientAuth\nkeyUsage=critical,digitalSignature\n" > ext.cnf
openssl x509 -req -in pc1.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out pc1.crt -days 365 -extfile ext.cnf
python main.py --enroll https://SERVER:8443 CODE --ca-file server-ca.pem --client-cert pc1.crt --client-key pc1.key
# then set fleet.client_cert and fleet.client_key in config.json
```
Keep the CA key off the server. Certificates are not revoked individually (revoke the machine in the console, which also stops its token); there is no CRL support. Tested with certificates generated by OpenSSL, not with a corporate PKI.

## Remote response from the fleet console (off by default, per machine)

An administrator can ask an enrolled machine to do one of three things: **terminate a process**, **quarantine a file**
or **block an IP address**. Nothing else can be sent: there is no remote shell, no "run this", and **no remote network
isolation** (isolating a machine cuts it off from the server that would undo it, so that action stays a local button).

A machine accepts commands only if its own config says so: `"fleet": {"accept_commands": true}`. Until then the console
shows that the machine has not enabled it, and nothing is queued for delivery that the agent would act on.

- **Pull only.** The agent asks the server for commands every 15 seconds. The server never connects to the agent.
- **Expire.** A command is valid for 15 minutes (1 hour at most); an expired, malformed or repeated command is refused.
  A command id runs at most once, even across restarts, and a crash mid-command counts as handled.
- **The agent keeps its own guard-rails.** It re-checks that the process is still the program named (so a reused process
  id is skipped), never quarantines system, program or Defendra files, and never blocks private addresses or ones in
  `never_block_ips`. At most 10 commands per hour.
- **Visible.** Every command, run or refused, raises a local alert naming who asked, and the server logs it in its audit
  trail. Only admins can send commands; the console asks for confirmation and shows exactly what will happen.

A compromised fleet server or admin account can therefore still terminate processes, quarantine ordinary files and block
public addresses on machines that opted in. Turn `accept_commands` on only for machines where that risk is acceptable.

## Response modes (safe by default)
`alert_only` (default) changes nothing. `auto` can kill processes, quarantine files and block IPs, with guard-rails:
protected processes, never itself or its parents, never private IPs, and **never quarantines system or program
files** (a flagged `powershell.exe` is stopped, not moved).

## Remote alerts
Optional, off by default: HTTPS webhook, Telegram or email. Alert details are omitted unless `include_detail` is set.

## Tests
`python -m unittest discover -s tests` (515 tests; about 75% line coverage). CI (`.github/workflows/ci.yml`) runs
lint and tests on Linux and Windows and requires 72% coverage.

## If Defendra will not start after unpacking

`python check_install.py` compares every file with the checksums shipped in `SHA256SUMS.txt` and names any file that
is different or missing. It does not import Defendra, so it works when the package itself is broken. A typical
cause is two files named `__init__.py` getting mixed up while unpacking. Delete the folder and extract the zip into a
**new, empty** folder; never copy files over an older copy.

## Running the tests on Windows

`python -m unittest discover -s tests` works on Windows, Linux and macOS. A few tests are skipped where the OS cannot do
the thing being tested: creating symbolic links needs a special privilege on Windows, and one test copies a standalone
`sleep` program. The Windows event-log, persistence and Authenticode parts are tested against sample data, not against a
real machine's logs.

## Packaging
`packaging/build_windows.ps1` builds a Windows app with PyInstaller. It has not been run on Windows by the author, and
the result is unsigned until you sign it with your own certificate.

## Security review
An independent read-only review of the fleet server, agent, response engine and custom rules found 10 confirmed issues;
all are fixed and have regression tests (`tests/test_review_fixes.py`). They included a forgeable auto-block via crafted
login-log lines, blocking of CGNAT/Tailscale and multicast addresses, slow-client denial of service on the server, a
token leak on HTTP redirect, regexes that could freeze the monitor, and a false "port scan" from busy outbound
connections. Add `never_block_ips` to `config.json` for addresses auto-response must never firewall (DNS, gateway).
Follow-up fixes: firewall blocks now expire (`block_ttl_seconds`, default 24 h, 0 = never; on Linux with nftables the
kernel removes them, otherwise Defendra does, and the list survives restarts in `~/.defendra/blocks.json`); process
protection by name only counts when the program really runs from a system location, so a fake `systemd` in a temp
folder is not protected (and `python` is no longer blanket-protected); kills re-check the process start time so a
reused process id is never hit.
Known and not fixed:
* IP blocking is not supported on macOS.
This was one review pass, not a guarantee; it is not a professional penetration test.

## Defendra's own files

The malware scanner skips a file inside the Defendra folder only when it is byte-for-byte what shipped (checked against
`SHA256SUMS.txt`); a new or changed file there is still scanned. Self-protection watches `SHA256SUMS.txt` itself, because
the scanner trusts it. Desktop notifications hand alert text to the system as data and never put it in a command, because
alert text can contain file and process names that someone else chose.

## Audit hardening (December 2026)

A full code and security audit changed these behaviours. Details of every finding are in `AUDIT_REPORT.md`.

- **Configuration is validated.** A damaged `config.json` (or a wrong type, or a poll interval of 0) no longer breaks or spins a monitor: the
  default is used, response mode stays `alert_only`, and a MEDIUM "Configuration problem" alert says what was wrong. Partial sections such as
  `"fleet": {"enabled": true}` now keep the other defaults.
- **Crashed modules restart** (up to 3 times, with back-off) after raising a "module crashed" alert, instead of staying dead until reboot.
- **State files are written atomically** (baselines, block list, caches, allowlist) and privately (mode 0600 on Linux/macOS). A baseline that
  exists but cannot be read is reported rather than silently rebuilt.
- **Alert storage is bounded:** `alert_retention_days` (default 90, 0 = keep) and `alert_max_rows` (default 500000). The hash-chained audit log is
  not pruned.
- **Fewer false positives:** a README that merely mentions "decrypt" or "bitcoin" is no longer a CRITICAL ransom note (two ransom words and a
  note-like name are needed); our own outbound LAN connections are no longer counted as port scans or floods; Tailscale/CGNAT addresses are
  treated as private.
- **Firewall blocks expire correctly** even when the kernel already removed an nft element; `restore_file` only restores from the quarantine
  folder and never overwrites.
- **Privileged service install is guarded:** `--install-service` as root/Administrator refuses when non-administrators can edit Defendra's files
  (a privilege-escalation path). Install into a protected folder, install as your own user, or pass `--allow-user-writable` to accept the risk.
- **Fleet server:** redirects quote form data (no header injection), API token guessing is rate limited before authentication, other sessions
  of a user end when that user changes their password, and the database file is private.

## Honest limits
* This is user-mode, polling-based software. It is not a kernel driver, does not see everything a commercial EDR sees,
  and cannot stop an attacker who has administrator rights.
* The fleet server is deliberately basic (see above). For large fleets use a SIEM via the export feature.
* The real-engine adapters are tested on realistic sample output, not against live Windows tools; run `--check-tools`
  and trigger a harmless test (such as the EICAR file) to confirm each one on your machine.
* Detection is polling-based and user-mode; it is not a kernel driver and will not stop a determined attacker.
* The dashboard was developed on a virtual Linux display (Tk 8.6) and has been opened once on Windows 11, where the Overview
  page and the Defender integration worked. The other pages (Processes, Network, Malware scan) have not been reviewed there.
* Defendra is not a replacement for a maintained antivirus product.

See `PRIVACY.md` for exactly what is read, stored and (optionally) sent. No legal terms of service are provided.
