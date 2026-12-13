"""Unauthorized-access detection: failed logins / brute force, new sessions, privilege escalation.

Linux:   reads /var/log/auth.log (Debian/Ubuntu), /var/log/secure (RHEL), or journalctl.
Windows: queries Security event 4625 (failed logon) with wevtutil.
Needs admin/root (or membership of the 'adm' group on Linux) to read these logs.
"""
import hashlib
import os
import re
import shutil
import subprocess
import threading
import time
from collections import OrderedDict, defaultdict, deque
from pathlib import Path

import ipaddress

import psutil

from . import config
from .alerts import Alert

# The user name is attacker-controlled and may itself contain " from 1.2.3.4 port 1". sshd always appends the real
# " from <ip> port <n>" after it, so the greedy user part makes the LAST occurrence win.
FAILED_RX = re.compile(r"Failed password for (?:invalid user )?(.+) from (\S+) port \d+")
INVALID_RX = re.compile(r"Invalid user (.*) from (\S+) port \d+")
ACCEPTED_RX = re.compile(r"Accepted (\S+) for (.+) from (\S+) port \d+")
SUDO_FAIL_RX = re.compile(r"sudo:.*authentication failure|sudo:.*incorrect password attempts", re.I)
SU_FAIL_RX = re.compile(r"su: (FAILED SU|authentication failure)", re.I)


MAX_TRACKED_SOURCES = 10000      # failed-login sources remembered at once; the key is attacker-chosen, so the table must be bounded
MAX_SEEN_EVENTS = 2000


def _valid_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


class AuthMonitor:
    def __init__(self, cfg, alerts, responder=None):
        self.cfg, self.alerts, self.responder = cfg, alerts, responder
        self._stop = threading.Event()
        self._fails = defaultdict(deque)       # ip/user -> timestamps
        self._known_users = set()
        self.log_path = next((p for p in ("/var/log/auth.log", "/var/log/secure") if Path(p).exists()), None)
        self._pos = None
        self._ino = None
        self._seen_events = OrderedDict()      # Windows: events already counted (polls overlap, so each event is seen twice)
        self.limited = None
        if config.IS_WINDOWS and not config.is_admin():
            self.limited = "Reading the Security log needs Administrator rights"
        elif config.IS_LINUX and not self.log_path and not shutil.which("journalctl"):
            self.limited = "No readable authentication log found"

    # ---- failure bookkeeping ------------------------------------------
    def _prune_fails(self, now):
        window = self.cfg["bruteforce_window_seconds"]
        for k in [k for k, q in self._fails.items() if not q or now - q[-1] > window]:
            del self._fails[k]
        if len(self._fails) > MAX_TRACKED_SOURCES:            # a distributed spray: keep the busiest sources, which matter most
            keep = sorted(self._fails.items(), key=lambda kv: -len(kv[1]))[:MAX_TRACKED_SOURCES // 2]
            self._fails = defaultdict(deque, keep)

    def _register_failure(self, who, ip, user):
        now = time.time()
        if len(self._fails) >= MAX_TRACKED_SOURCES:
            self._prune_fails(now)
        q = self._fails[ip or who]
        q.append(now)
        while q and now - q[0] > self.cfg["bruteforce_window_seconds"]:
            q.popleft()
        if len(q) >= self.cfg["bruteforce_attempts"]:
            self.alerts.emit(Alert("CRITICAL", "AUTH", "Brute-force login attack detected",
                                   f"{len(q)} failed logins in {self.cfg['bruteforce_window_seconds']}s "
                                   f"from {ip or 'local'} (last user tried: {user})", remote_ip=ip))
            if self.responder and ip:
                self.responder.on_malicious_ip(ip, "brute-force login")
        else:
            self.alerts.emit(Alert("LOW", "AUTH", "Failed login attempt", f"user={user} from={ip or 'local'}", remote_ip=ip))

    def _handle_line(self, line):
        m = FAILED_RX.search(line) or INVALID_RX.search(line)
        if m and not _valid_ip(m.group(2)):
            return
        if m:
            self._register_failure(m.group(2), m.group(2), m.group(1))
            return
        m = ACCEPTED_RX.search(line)
        if m:
            method, user, ip = m.groups()
            if not _valid_ip(ip):
                return
            recent = len(self._fails.get(ip, ()))
            sev = "CRITICAL" if recent >= 3 else "MEDIUM"
            self.alerts.emit(Alert(sev, "AUTH", "Remote login succeeded",
                                   f"{user} via {method} from {ip}" + (f" after {recent} recent failures - POSSIBLE COMPROMISE" if recent >= 3 else ""),
                                   remote_ip=ip))
            return
        if SUDO_FAIL_RX.search(line) or SU_FAIL_RX.search(line):
            self.alerts.emit(Alert("MEDIUM", "AUTH", "Failed privilege escalation (sudo/su)", line.strip()[-200:]))

    # ---- Linux log tailing --------------------------------------------
    def _tail_linux(self):
        if self.log_path:
            try:
                with open(self.log_path, "r", errors="ignore") as f:
                    st = os.fstat(f.fileno())
                    if self._pos is None:
                        f.seek(0, 2)
                        self._pos = f.tell()
                    elif st.st_ino != self._ino or st.st_size < self._pos:
                        self._pos = 0                      # logrotate replaced or truncated the file: read the new one from the top
                    self._ino = st.st_ino
                    f.seek(self._pos)
                    for line in f:
                        self._handle_line(line)
                    self._pos = f.tell()
                return
            except PermissionError:
                self.alerts.emit(Alert("INFO", "AUTH", "Cannot read auth log - run as root or add user to 'adm' group", self.log_path))
                self.log_path = None
                self.limited = "Cannot read the auth log; run as root or join the adm group"
                return
        try:
            out = subprocess.run(["journalctl", "-q", "--since", f"-{self.cfg['auth_poll_seconds'] + 2}s",
                                  "-t", "sshd", "-t", "sudo", "-t", "su", "--no-pager"],
                                 capture_output=True, text=True, timeout=10).stdout
            for line in out.splitlines():
                self._handle_line(line)
        except (OSError, subprocess.SubprocessError):
            pass

    # ---- Windows Security log -----------------------------------------
    def _poll_windows(self):
        ms = self.cfg["auth_poll_seconds"] * 1000 + 2000
        q = f"*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
        try:
            out = subprocess.run(["wevtutil", "qe", "Security", f"/q:{q}", "/f:text", "/c:50"],
                                 capture_output=True, text=True, timeout=15, creationflags=0x08000000).stdout
        except (OSError, subprocess.SubprocessError):
            return
        for block in out.split("Event[")[1:]:
            digest = hashlib.sha256(block.encode("utf-8", "replace")).digest()
            if digest in self._seen_events:                # the query window overlaps the previous poll: count each event once
                continue
            self._seen_events[digest] = True
            while len(self._seen_events) > MAX_SEEN_EVENTS:
                self._seen_events.popitem(last=False)
            ip = re.search(r"Source Network Address:\s+(\S+)", block)
            user = re.search(r"Account Name:\s+(\S+)", block.split("Account For Which Logon Failed")[-1]) if "Account For Which Logon Failed" in block else None
            self._register_failure("local", ip.group(1) if ip and ip.group(1) not in ("-", "::1", "127.0.0.1") else None,
                                   user.group(1) if user else "?")

    # ---- new interactive sessions -------------------------------------
    def _check_sessions(self):
        for u in psutil.users():
            key = (u.name, u.terminal, u.host, int(u.started))
            if key not in self._known_users:
                remote = bool(u.host) and u.host not in ("", ":0", "localhost")
                if self._known_users:       # skip alerts for sessions that existed at start-up
                    self.alerts.emit(Alert("HIGH" if remote else "LOW", "AUTH", "New login session",
                                           f"user={u.name} terminal={u.terminal} host={u.host or 'local'}",
                                           remote_ip=u.host if remote else None))
                self._known_users.add(key)
        if not self._known_users:
            self._known_users.add(("__init__", None, None, 0))

    def run(self):
        self._check_sessions()
        while not self._stop.is_set():
            try:
                if config.IS_WINDOWS:
                    self._poll_windows()
                elif config.IS_LINUX:
                    self._tail_linux()
                self._check_sessions()
            except Exception as e:
                self.alerts.emit(Alert("INFO", "AUTH", "Auth monitor error", str(e)))
            self._stop.wait(self.cfg["auth_poll_seconds"])

    def stop(self):
        self._stop.set()
