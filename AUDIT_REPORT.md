# Defendra Security Suite v9: Audit Report

Audit date: 12 December 2026. Environment: Linux sandbox, Python 3.13, psutil only. The project is not a git repository, so the pristine original was kept in a separate folder for comparison.

## 1. Architecture (as understood)

`DefendraEngine` runs one thread per module, and each module has `run()`, `stop()` and an optional `limited` note.

| Layer | Modules |
|---|---|
| Detection | process_monitor, network_monitor, fim, malware_scanner, ransomware, persistence, auth_monitor, winevents, selfprotect, feeds, reputation (VirusTotal) |
| Integrations | ClamAV, YARA, Suricata, osquery, Defender, Sysmon |
| Decision and response | alerts (SQLite, dedupe, triage, ATT&CK map), custom_rules, response (quarantine, firewall block, isolate), audit (hash chain) |
| Outbound | siem, remote_alerts (webhook, Telegram, email), fleet client and remote_commands |
| Fleet server | server/app.py (sessions, CSRF, rate limiting), server/store.py (SQLite, scrypt) |
| Front ends | gui (Tk), tray, cli, service (systemd, launchd, schtasks), report, ui_model |

`SHA256SUMS.txt` lists the shipped files. The scanner trusts files that match it, selfprotect watches it, and `check_install.py` verifies it.

## 2. Files inspected

Every source module under `defendra/`, `main.py` and `check_install.py` was read.

**Honest gaps:**
- The pre-existing test files were skimmed by name and targeted greps only. They were not read line by line.
- `packaging/*`, `examples/*` and `PRIVACY.md` were read only partly.
- Parts of `ransomware.py` and `selfprotect.py` internals were reviewed less closely than the rest.

This report therefore does not claim a complete line-by-line audit of every file.

## 3. Findings and fixes

The first three HIGH findings were reproduced against the original code before fixing. The rest were found by reading the code and are covered by new tests.

### HIGH
1. **Ransom-note false positive led to auto-quarantine.** A README containing the word "decrypt" was flagged. The scanner now needs a note-like file name and at least two ransom keywords. Reproduced on the original.
2. **An nft block that the kernel had already expired stayed in the block table forever.** The address could never be blocked again, and `expire_blocks` returned nothing. "Already gone" results are now treated as success. Reproduced on the original.
3. **The auth monitor went blind after log rotation.** Rotation and truncation are now detected through the inode and size. Reproduced on the original.
4. **A privileged service install from user-writable code was possible.** That is a local privilege escalation. `service.install` now refuses a system-wide install when non-admins can edit Defendra's files. On Windows it also refuses when the Python interpreter that would run as SYSTEM lives in a user profile (found while preparing a real install: the first version of the check looked only at `main.py`). The override is `--allow-user-writable`.
5. **Windows overlapping polls double-counted failed logins.** This produced false auto-blocks. Events are now deduplicated by hash.

### MEDIUM
- Fleet server redirects did not quote form data, which allowed header injection.
- `GET /api/v1/*` was reachable without rate limiting before authentication, which allowed token guessing.
- Sessions survived a password change. They are now dropped, except the current one.
- Corrupt FIM or persistence baselines were silently rebuilt. They now raise a MEDIUM alert.
- Invalid configuration was silently accepted. It is now sanitized, deep-merged with the defaults, and reported.
- Several tables grew without bound: the alert dedupe table, the failed-login sources, the scanner `_seen` set, the GUI `_seen` set, and the VirusTotal cache.
- One exception killed a module for good. Modules now restart up to 3 times with back-off and raise a HIGH alert.
- A crafted file name could break the email alert channel. Subjects are now sanitized.
- A newline in an allowlist note or name could smuggle in a second allowlist entry. Both are now sanitized.
- The network monitor counted our own outbound connections as scans and floods. It now counts only connections to our listening ports.
- A failed `net_connections` read wiped the known listeners.
- One automatic response is now sent per process. Before, a process could trigger repeated responses.
- `isolate_network` reported success even when the firewall commands failed.
- `restore_file` is now validated: it must be inside the quarantine directory, must be a regular non-symlink `.quarantined` file, and never overwrites an existing file.

- **The scanner reported Defendra's own compiled files as malware.** After any test run or normal use, scanning the Defendra folder raised about 25 CRITICAL/HIGH findings on `__pycache__/*.pyc`, because compiled modules contain the same strings as their source. Found when the user scanned the folder on Windows. A `.pyc` is now trusted only when its program is identical to compiling the checksum-verified, unmodified source; a planted or edited `.pyc` (which Python would run) is still reported. Tested with a tampered file.

- **The report's "alerts per day" bars did not add up to its own total** (found by GitHub CI, which runs in UTC). The period is the last 7×24 h but the bars are calendar days, so alerts from the oldest partial day were dropped from the chart. They now go into the first bar. Present in the original v9; reproduced on it under UTC and US Pacific time; regression test added that runs in five timezones.

### LOW and INFORMATIONAL
- **File permissions.** These are now 0600:
  - the alert database
  - the fleet database
  - the config file
  - the baselines
  - the SIEM JSONL file
  - `audit.log`
- **Atomic writes.** `util.atomic_write_text` is used for config, baselines, block table and VT cache.
- **Performance.** FIM reuses hashes when size, mtime and ctime are unchanged, with a full rehash every 600 s. The scanner reads a file once, and its entropy uses `Counter`.
- **Other fixes.**
  - Four slightly different "is this a public IP" checks are now one (`util.is_internet_host`). Side effect: the GUI and the Sysmon, Suricata and Windows-event integrations no longer treat Tailscale/CGNAT (100.64/10), reserved or unspecified addresses as internet hosts.
  - The SIEM JSONL file now rotates (`siem.jsonl_max_mb`, default 50; `siem.jsonl_backups`, default 3; 0 MB disables rotation).
  - `selfprotect` no longer re-reads every program file each 15 s poll (stat check plus a full rehash every 300 s).
  - A canary response storm is avoided.
  - Audit log entries are now fsynced.
  - `assert` is no longer used for validation.
  - IPv6 syslog now works.
  - Suricata reads are capped at 8 MB per chunk.
  - A YARA compile failure now disables YARA with a note instead of crashing the scanner.
  - A GUI callback failure no longer stops UI updates.
  - The GUI quarantine dialog warns for system files.
  - Lint fixes in `feeds.py`, `custom_rules.py`, `remote_commands.py` and `tray.py`.
- **Retention.** The alert database is now pruned by age (90 days) and by row count (500,000). Both are configurable.

## 4. Files changed

**New:** `defendra/util.py`, `tests/test_audit_hardening.py`, `AUDIT_REPORT.md`.

**Modified:** `config.py`, `alerts.py`, `engine.py`, `response.py`, `process_monitor.py`, `network_monitor.py`, `fim.py`, `malware_scanner.py`, `auth_monitor.py`, `persistence.py`, `winevents.py`, `feeds.py`, `reputation.py`, `remote_alerts.py`, `siem.py`, `audit.py`, `service.py`, `cli.py`, `gui.py`, `custom_rules.py`, `remote_commands.py`, `tray.py`, `integrations/suricata.py`, `integrations/yara_engine.py`, `server/app.py`, `server/store.py`, `README.md`, `SHA256SUMS.txt` (regenerated).

No existing test was deleted or weakened. No new dependency was added.

## 5. Verification actually performed

| Check | Result |
|---|---|
| Baseline before changes | 508 passed, 7 skipped |
| `python -m unittest discover -s tests` (the CI method) after changes | 613 tests, OK, 8 skipped |
| New regression tests (`test_audit_hardening.py`) | 98 tests: 97 passed, 1 skipped (POSIX-only); they cover every fix above |
| Coverage | 91% overall. CI requires 72%. |
| pyflakes on `defendra`, `main.py`, `tests`, `check_install.py` | clean |
| ruff (E, F, W, B) on `defendra`, `main.py`, `check_install.py` | clean |
| ruff on the pre-existing test files | 34 style findings (E70x, E401, B007) left untouched |
| `check_install.py` | 79 files correct, intact |
| CLI | `--help`, `--scan` (EICAR detected), `--install-service --dry-run`, `--verify-log`, and an 8-second `--headless` run all worked |
| Fleet server | `--set-admin-password` worked. The server started on localhost and gave `/login` → 200 and `/api/v1/commands` without credentials → 401. The database file was created 0600. |

**GitHub CI findings (after the first push).** CI also exposed two test-only problems, fixed without weakening any assertion: a Linux test that copied `sleep` under another name (newer multicall coreutils refuse to run under a different file name, the copy died, and Defendra correctly treats a process whose executable it cannot read as protected; the test now copies a shell, checks the copy really keeps running, and skips with a message if no program here can) and a Windows test that compared a path with its 8.3 short form (`RUNNER~1`). I then ran the CI steps locally on Python 3.10 and 3.12 as a non-root user with `TZ=UTC`: all 609 tests pass.

## 6. Not tested and known limitations

- **The GUI was launched once, headlessly, on Linux only.** Under a virtual display (Xvfb, Python 3.10 with Tk 9.0) it started, built all five pages, took live alerts, handled a selected row and closed cleanly with no Tk callback errors; screenshots were reviewed. It has not been used on Windows or with a real window manager, the system tray was not exercised, and the GUI edits remain covered by unit tests only.
- **Service and GUI use different data folders.** Data lives in `~/.defendra`; a SYSTEM service's home is not the user's, so the service's alerts, config and quarantine are separate from what a GUI run as the user shows. Alerts from a service are best read through the remote channels (webhook, Telegram, email) or the SIEM file. A shared machine-wide data directory is a design change not made here.
- **Windows:** the user ran the suite on Windows 11 / Python 3.12 after the audit: 601 tests, 35 skipped, and one failure, which was a POSIX-only test of mine (fixed: skipped on Windows, with a portable test added for the check Windows actually uses). `main.py --help` works. The netsh, schtasks and Windows event-log code paths were not exercised against a real system by me. macOS was not run at all.
- **Fleet server over TLS and with client certificates** was not exercised. Only `--insecure` on localhost was.
- VirusTotal: files up to 4 MiB are still hashed inline in the alert-emit path (about a millisecond), because existing tests depend on that; larger files are hashed on the worker thread (see the addendum below).
- The GUI kill and quarantine actions have no PID-reuse guard.
- Truncation of the audit log's tail cannot be detected by the chain alone (appends from several processes are now serialised by a lock; see below).
- Event-log XML is parsed with stdlib ElementTree. The input is local, but a hardened parser would be safer.
- Phase 7 (UI/UX) is minimal: a callback-robustness fix, a stronger quarantine warning, and the critical-alert popup now appears bottom-right like a notification (it had no position, so a window manager could place it over the page being read). No visual redesign was attempted.

## 7. Recommendations

1. Add macOS to the CI matrix, and add a headless Tk smoke test (Xvfb) on Linux for the GUI.
3. Anchor the audit-log chain head externally, for example by forwarding it to the SIEM, so tail truncation is detectable.
4. (Done) The public-IP checks now share `util.is_internet_host`.
5. (Done) `selfprotect` now reuses hashes for unchanged files and does a full rehash every 300 s.
6. Switch event-log parsing to `defusedxml` if a dependency is acceptable, or to a restricted parser.
7. Run the fleet server behind TLS with client certificates. Treat `--insecure` as development only.

## Addendum: audit-log cross-process lock

Two processes appending to the same audit log (the service plus the GUI or CLI, or two engines) each kept `seq` and the last hash in memory from start-up, so the second writer continued from a stale position and `verify()` then reported "entry removed or reordered". Reproduced with four processes writing 25 entries each: the chain broke in the current code. The original v9 passed the same run only because its unsynced writes finished before another process could interleave; the `fsync` added earlier widened that window, so the defect was always there.

`AuditLog.append` now takes an exclusive lock on a private sidecar file (`audit.log.lock`, `flock` on POSIX, `msvcrt.locking` on Windows). Inside the lock it re-reads the real end of the log, reading only the last block(s) of the file, so a large log is not re-scanned. It then writes the entry and `fsync`s it. If a crash left a half-written last line, the next entry starts on a new line instead of being glued to it. The entry format and hash chain are unchanged, so existing logs still verify.

Verification: 6 new tests in `tests/test_audit_hardening.py`. Four fail on the previous `audit.py` (two instances, a tail larger than the read block, a torn last line, the private lock file). The multi-process and multi-thread tests also pass on the old code on a lucky run, because the race is timing dependent; the two-instance test covers the same defect deterministically. Full suite: 619 tests pass on Python 3.10 and 3.12 (8 skipped). Not run on Windows here: the `msvcrt` branch is untested, and on Windows an append waits up to about 10 seconds for the lock before raising.

## Addendum: VirusTotal hashing off the alert path

The network lookups were already on a worker thread; the part still running in `VirusTotal.handle` (called for every alert) was `sha256_of(alert.path)`, which reads the whole file, up to the 200 MiB default cap, before the alert is stored. Measured here on a 150 MiB file: 123 ms blocked on a fast, cached disk, and 0 ms after the change. A cold or slow disk would stall longer, since every alert waits behind that hash.

Files up to 4 MiB (`SYNC_HASH_BYTES`) are hashed inline exactly as before, so the existing behaviour and tests are unchanged. A larger file is queued by path and the worker finishes the hash (`_prepare`), checks the cache, de-duplicates against pending lookups and only then rate-limits and queries. A queued file that has since vanished or is unreadable is dropped. Repeated alerts for the same big file queue once.

Verification: 6 new tests in `tests/test_audit_hardening.py`; five fail on the previous `reputation.py`. All 40 existing reputation tests pass unmodified. Full suite: 625 tests pass on Python 3.10 and 3.12 (8 skipped). The lookup itself was only exercised against a local fake VirusTotal server, never the real service.
