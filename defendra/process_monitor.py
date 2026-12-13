"""EDR-style process monitoring: new-process telemetry + behavioural detection rules."""
import re
import threading
import time

import psutil

from . import config
from .alerts import Alert
from .custom_rules import RuleSet

BAD_TOOL_NAMES = {
    "mimikatz", "mimikatz.exe", "xmrig", "xmrig.exe", "minerd", "cpuminer", "nc.exe", "ncat.exe",
    "psexec.exe", "psexesvc.exe", "procdump.exe", "lazagne", "lazagne.exe", "meterpreter",
    "keylogger", "beacon.exe", "hydra", "john", "hashcat", "kinsing", "kdevtmpfsi",
}

CMDLINE_RULES = [
    ("Encoded PowerShell command", "HIGH", re.compile(r"(?i)powershell.*\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}")),
    ("PowerShell download cradle", "HIGH", re.compile(r"(?i)(downloadstring|invoke-webrequest|iwr\s|net\.webclient|bitsadmin\s+/transfer)")),
    ("Reverse shell command line", "CRITICAL", re.compile(r"(?i)(bash\s+-i\s*>&\s*/dev/tcp|nc(at)?\s+.*-e\s+/bin/(ba)?sh|/dev/tcp/\d|socat\s+.*exec:)")),
    ("Shadow copy / backup destruction (ransomware)", "CRITICAL", re.compile(r"(?i)(vssadmin.*delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit.*recoveryenabled\s+no|wbadmin\s+delete)")),
    ("Disabling security tooling", "HIGH", re.compile(r"(?i)(set-mppreference\s+-disablerealtimemonitoring|sc\s+stop\s+(windefend|wscsvc)|systemctl\s+(stop|disable)\s+(auditd|ufw|firewalld|apparmor))")),
    ("Credential dumping", "CRITICAL", re.compile(r"(?i)(sekurlsa|lsass.*(dump|minidump)|procdump.*lsass|/etc/shadow.*(cat|cp|scp|curl))")),
    ("Download and pipe to shell", "HIGH", re.compile(r"(?i)(curl|wget)\s+[^|;]{3,200}\|\s*(sudo\s+)?(ba|z)?sh")),
    ("Crypto-miner command line", "HIGH", re.compile(r"(?i)(stratum\+tcp|--donate-level|xmrig|-o\s+pool\.)")),
    ("Log tampering", "HIGH", re.compile(r"(?i)(wevtutil\s+cl\s|rm\s+(-rf?\s+)?/var/log|history\s+-c|shred\s+.*(/var/log|\.bash_history))")),
    ("Persistence via scheduled task/cron", "MEDIUM", re.compile(r"(?i)(schtasks\s+/create|crontab\s+-[a-z]*\s*$|at\s+now\s*\+)")),
]

# parent -> child combos that rarely occur legitimately
OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "soffice.bin", "libreoffice"}
SHELL_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash", "sh", "python", "python3"}
WEB_PARENTS = {"nginx", "apache2", "httpd", "php-fpm", "w3wp.exe", "tomcat"}


class ProcessMonitor:
    def __init__(self, cfg, alerts, responder=None):
        self.cfg, self.alerts, self.responder = cfg, alerts, responder
        self._known = {}
        self._cpu_hot = {}
        self._stop = threading.Event()
        self._own = psutil.Process().pid
        self.rules = RuleSet.load(config.RULES_DIR)
        self.reputation = None     # optional Reputation; may silence the weak "runs from temp" heuristic
        self._responded = False    # one automatic response per new process, however many rules it trips
        self.last_error = None

    @property
    def limited(self):
        return self.rules.note or self.last_error

    def _flag(self, sev, title, proc_info, detail=""):
        pid = proc_info.get("pid")
        self.alerts.emit(Alert(sev, "EDR", title,
                               f"{proc_info.get('name')} (pid {pid}) cmd: {' '.join(proc_info.get('cmdline') or [])[:300]} {detail}",
                               pid=pid, path=proc_info.get("exe")))
        if self.responder and sev in ("HIGH", "CRITICAL") and not self._responded:
            self._responded = True       # a process that trips three rules is killed once, not three times (and logged once)
            self.responder.on_malicious_process(pid, title, exe=proc_info.get("exe"), create_time=proc_info.get("create_time"))

    def inspect(self, info):
        self._responded = False
        name = (info.get("name") or "").lower()
        exe = (info.get("exe") or "")
        exe_l = exe.lower()
        cmd = " ".join(info.get("cmdline") or [])

        if name in BAD_TOOL_NAMES:
            self._flag("CRITICAL", "Known offensive/malicious tool executed", info)
        for title, sev, rx in CMDLINE_RULES:
            if cmd and rx.search(cmd):
                self._flag(sev, title, info)
        if exe_l and any(d in exe_l for d in self.cfg["suspicious_exec_dirs"]):
            if not (self.reputation and self.reputation.known_good(exe)):
                self._flag("MEDIUM", "Process running from temp/download location", info)
            else:
                self.reputation.suppressed += 1
        if config.IS_LINUX and exe.endswith("(deleted)"):
            self._flag("HIGH", "Process running from a deleted binary (fileless/evasion)", info)

        try:
            parent = psutil.Process(info["pid"]).parent()
            pname = (parent.name() if parent else "").lower()
        except (psutil.Error, KeyError):
            pname = ""
        if pname in OFFICE_PARENTS and name in SHELL_CHILDREN:
            self._flag("HIGH", f"Document app spawned a shell ({pname} -> {name})", info)
        if self.rules.rules:
            fields = {"command_line": cmd, "image": exe, "name": name, "parent_name": pname, "user": info.get("username") or "",
                      "parent_image": ""}
            for rule in self.rules.match(fields):
                self._flag(rule.severity, rule.title, info)
        if pname in WEB_PARENTS and name in SHELL_CHILDREN:
            self._flag("CRITICAL", f"Web server spawned a shell ({pname} -> {name}) - possible webshell", info)

        if (config.IS_LINUX or config.IS_MAC) and info.get("username") == "root" and \
                info.get("pid") != self._own and any(x in exe_l for x in ("/tmp/", "/dev/shm/", "/var/tmp/")):
            self._flag("CRITICAL", "Root process executing from world-writable directory", info)

    def check_cpu_miner(self, info, cpu):
        pid = info["pid"]
        if cpu >= self.cfg["cpu_miner_threshold"]:
            start = self._cpu_hot.setdefault(pid, time.time())
            if time.time() - start >= self.cfg["cpu_miner_seconds"]:
                self._flag("MEDIUM", "Sustained very high CPU (possible cryptominer)", info, f"cpu={cpu:.0f}%")
        else:
            self._cpu_hot.pop(pid, None)

    def snapshot(self):
        rows = []
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username", "create_time", "cpu_percent"]):
            rows.append(p.info)
        return rows

    def _poll_once(self):
        current = set()
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline", "username", "create_time", "cpu_percent"]):
            info = p.info
            pid = info["pid"]
            current.add(pid)
            if pid == self._own:
                continue
            if self._known.get(pid) != info["create_time"]:      # new process (or recycled pid)
                self._known[pid] = info["create_time"]
                self.inspect(info)
            self.check_cpu_miner(info, info.get("cpu_percent") or 0.0)
        for gone in set(self._known) - current:
            self._known.pop(gone, None)
            self._cpu_hot.pop(gone, None)

    def run(self):
        for p in psutil.process_iter(["pid", "create_time"]):      # prime cpu_percent & baseline
            self._known[p.info["pid"]] = p.info["create_time"]
        while not self._stop.is_set():
            try:
                self._poll_once()
                self.last_error = None
            except Exception as e:                                 # one bad poll must not end process monitoring for good
                self.last_error = f"Process scan failed: {type(e).__name__}"
            self._stop.wait(self.cfg["process_poll_seconds"])

    def stop(self):
        self._stop.set()
