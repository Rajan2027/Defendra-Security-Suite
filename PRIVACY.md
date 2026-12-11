# Defendra privacy notice

This describes what the software in this repository does with data. It is a description of behaviour,
not a legal document, and it makes no compliance claims (GDPR, HIPAA or otherwise). If you deploy Defendra
on computers you do not personally own, for example employee devices, the laws that apply to you may
require notices or consent that this file does not provide. Get advice from a qualified lawyer.

## The short version

Defendra runs on the computer where it is installed and, **by default, sends nothing anywhere**: no
telemetry, no update checks, no cloud lookups. Everything it records stays in one folder on your disk.

The one exception is the optional **remote alerts** feature (see below). It is off until you turn it on and
configure a destination yourself, and it only contacts the destinations you configure.

## What Defendra reads

To detect threats it reads, locally and only while running:

| Source | What is read | Why |
|---|---|---|
| Running processes | Name, path, command line, owner, start time, CPU use, parent process | Process monitor (EDR) |
| Network connections | Local and remote addresses and ports, connection state, owning process | Network monitor |
| Files you list in `fim_watch_paths` | Full file contents, to compute a SHA-256 hash | File integrity monitor |
| Files in `scan_dirs` and anything you scan manually | Up to the first 4 MB of each file, to match signatures | Malware scanner |
| Authentication logs | Linux: `/var/log/auth.log`, `/var/log/secure` or `journalctl`. Windows: Security events 4625. Includes usernames tried and source IP addresses | Login monitor |
| Windows event logs (Windows only) | Selected events from the Security, System, PowerShell and Defender logs: user and computer names, service and task names with their command lines, logon source IPs, up to 250 characters of a flagged PowerShell script block | Windows event log module |
| `reports/` | Only if you export or schedule reports: summaries of your alerts (including file paths, IP addresses and command-line excerpts they contain). Reports are local files, only readable by you, and are never sent anywhere by Defendra. Treat them as sensitive before sharing. |
| Logged-in sessions | User name, terminal and host | Login monitor |
| Optional real engines (only if installed and not turned off) | Windows Defender detection events; Sysmon process and network events (command lines, paths, remote IPs); Suricata's `eve.json` alert log; osquery lists of startup items, scheduled tasks and services; files scanned by ClamAV and YARA | Real-engine integrations |

## What Defendra stores

Everything is written under `~/.defendra/` (on Windows, `C:\Users\<you>\.defendra\`):

| File | Contents |
|---|---|
| `defendra.db` | Every alert: time, severity, module, title, description, process ID, file path, remote IP. Descriptions can include **process command lines (up to 300 characters)**, which may contain passwords or tokens if a program was started with them as arguments. |
| `fim_baseline.json` | For each watched file: path, SHA-256, size, modification time, permissions. It does not store file contents. |
| `quarantine/` | **Full copies** of files you or automatic response moved there, with permissions removed. |
| `rules/` | Only if you create it: your own detection rules. Defendra reads them and never writes there. |
| (reads) your Documents, Desktop and Pictures folders | The ransomware monitor lists file names, sizes and modification times and reads the first 4 KB of changed files to check their format. Nothing from your files is stored or sent; alerts may include one file path. |
| `persistence_baseline.json` | Fingerprints (hashes) of startup and persistence items: systemd units, cron jobs, shell profiles, SSH key files, Run keys, services and similar. File contents are read to check for known-bad patterns but are not stored or sent; an alert includes the item's path. |
| `audit.log` | Tamper-evident copy of every alert (same fields as the database, including descriptions). |
| `defendra.log` | Rotating log (1 MB x 5) of alert summaries: time, severity, module, title, ATT&CK technique, IP, process ID, path. No descriptions. |
| `heartbeat` | A timestamp refreshed while running, used to notice time when Defendra was off. |
| `config.json` | Your settings. |
| `osquery_baseline.json` | Only if osquery is used: names and paths of startup items, scheduled tasks and services seen on first run, to spot new ones. |
| `yara/` | Only if you put YARA rules there. |
| `allowlist.txt`, `vt_cache.json` | Only if you use file reputation: SHA-256 hashes you allowlisted (with a note), and cached VirusTotal verdicts by hash. |
| `triage.json` | Only if you use alert triage: the alert fingerprints you acknowledged or snoozed (module, title, path, IP), times, and any notes you typed. |
| `bad_hashes.txt`, `bad_ips.txt` | Optional threat lists you create yourself. |

Defendra also places two small decoy files (canaries) named `~aaa_defendra_canary.docx` and
`~zzz_defendra_canary.xlsx` in each folder listed under `canary_dirs` (by default `Documents`).
Do not edit or delete them; changing them is how ransomware is detected.

## VirusTotal lookups (optional, off by default)
If you enable them and add your own API key, Defendra sends the **SHA-256 hash** (never the file, its name or path) of files it has
already flagged to `www.virustotal.com`. VirusTotal's own privacy terms apply, and your key identifies your account to them.
Without a key, or with this turned off, nothing is sent.

## Threat feeds (optional, off by default)
If you enable them, Defendra downloads public lists from abuse.ch (`feodotracker.abuse.ch`, and `mb-api.abuse.ch` if you add a key) and,
if you turn it on, a YARA rule pack from GitHub. Those servers see your IP address and the time of the request; abuse.ch also sees your
Auth-Key. Nothing about your files, alerts or computer is sent. Downloaded lists are stored in `feeds/`.

## Remote alerts (optional, off by default)

If you set `remote_alerts.enabled` to `true` in `config.json` and fill in at least one channel, Defendra sends a
short message for each alert at or above `min_severity` (default HIGH), up to `max_per_hour` (default 20).

| Channel | Where the message goes | Notes |
|---|---|---|
| `webhook_url` | The HTTPS address you provide, for example a Slack, Discord or ntfy webhook | Plain `http` is rejected unless you set `allow_insecure_http` (meant for testing on localhost) |
| Telegram | `api.telegram.org`, using your bot token and chat ID | Run by Telegram; their privacy terms apply |
| Email | The SMTP server you provide | Uses STARTTLS (port 587) or TLS (port 465). A server that does not support STARTTLS is not used. |

**What a message contains:** severity, module, alert title, this computer's host name, the remote IP address if
the alert involves one, and a timestamp. It does **not** include the alert description, which can contain process
command lines, file paths or usernames, unless you set `include_detail` to `true`. Your alert text then travels
through, and may be stored by, the service you chose (your chat provider, mail provider, and so on).

**Secrets:** tokens and the SMTP password are stored in plain text in `config.json`. On Linux and macOS Defendra
restricts that file to your user (permissions 600); on Windows it does not change permissions, so protect your
user profile. Defendra does not write these secrets to its logs or alert history. If a send fails, the alert
history records only the channel and an error type or HTTP status.

Use `python main.py --test-remote` to send a test message. Remove all remote destinations by setting `enabled`
to `false` or emptying the channel fields.

## SIEM export (optional, off by default)

If you set `siem.enabled` and a `jsonl_path` and/or `syslog_host`, **every alert, with its full description** (which can
include command lines, file paths and usernames) is written to that file or sent to that syslog server. Syslog over
UDP or TCP is not encrypted. Only point it at a collector you control on a trusted network.

## Fleet server (if you run one)
The server keeps its own database: enrolled machines, their alerts, console user names with salted password hashes and roles, and an audit trail of console actions
(who, what, and the address they came from, including failed sign-in attempts with the user name that was typed). With mutual TLS it also stores each machine's certificate fingerprint.

## Fleet reporting (optional, off until you enroll)

If you enroll a machine and set `fleet.enabled`, every alert **with its full description**, plus module health and the
program version, is sent over HTTPS to the fleet server you named, together with this computer's name. The server
stores them in its own database, readable by whoever has that server's console password. Credentials for the server
are kept in `~/.defendra/fleet.json` (owner-only on Linux and macOS). Remove it, or set `fleet.enabled` to false, to stop.

## Other programs Defendra runs

Defendra starts these operating-system tools when needed: `notify-send`, `osascript` or `powershell` (desktop
notifications), `journalctl` or `wevtutil` (reading logs, including Sysmon), `powershell` (Windows Defender events and status), `clamscan` and `osqueryi` (if installed; ClamAV receives the list of files to scan), and `nft`, `iptables`, `netsh` or `ip` (firewall
changes and network isolation, only when you or automatic mode trigger them). Those tools are governed by
your operating system, not by this notice.

## Third-party components

The real engines (Microsoft Defender, Sysmon, Suricata, osquery, ClamAV, YARA rules) are separate programs
that you install yourself; their own privacy terms apply, and Defendra only reads their local output.
Defendra never downloads them. ClamAV's `freshclam` and rule feeds you choose contact their own servers when
you run them, not Defendra.

Defendra's only required dependency is the open-source Python library `psutil`, which runs locally and is used
to list processes and connections. `pystray` and `Pillow` are optional (system-tray icon) and also run locally.
Remote alerts use only Python's standard library.

## Remote commands (optional, off by default)

If you set `fleet.accept_commands`, the fleet server's administrators can ask this machine to terminate a process,
quarantine a file or block an IP address. The machine tells the server only whether it accepts commands, and sends back
the outcome of each one (up to 300 characters). Each command also raises an alert on this machine naming who asked.
Commands are stored in the server's database and audit trail.

## Changes Defendra can make to your system

In `alert_only` mode (the default) it changes nothing except its own `~/.defendra/` folder and the canary
files. In `auto` mode, or when you press an action button, it can terminate processes, move files to
quarantine, add firewall block rules, and disable network adapters. Block rules persist after Defendra exits:
remove them with your firewall tool (Windows rule names start with `Defendra-Block-`; Linux uses an nftables
table named `defendra` or iptables DROP rules).

## Your control and removal

* Delete the data: close Defendra and delete the `~/.defendra/` folder.
* Restore a quarantined file: copy it out of `~/.defendra/quarantine/` and restore its permissions.
* Remove the canary files from the folders listed above.
* Remove firewall rules created by Defendra, as described above.
* Limit what is read: edit `fim_watch_paths`, `scan_dirs` and `canary_dirs` in `config.json`.

The data is not encrypted at rest by Defendra. Anyone who can read your user folder can read the alert
history and quarantine copies, so rely on your operating system's disk encryption and account permissions.
