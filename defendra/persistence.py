"""Persistence watch: the places where an attacker makes sure to survive a reboot or a log-out.

Linux:   systemd units, cron, shell profiles, SSH authorized_keys, rc.local, XDG autostart, ld.so.preload, sudoers,
         udev rules, modules-load.d
macOS:   LaunchAgents / LaunchDaemons, shell profiles
Windows: Run/RunOnce keys, Winlogon, Image File Execution Options debuggers, AppInit DLLs, Startup folders,
         scheduled task files, auto-start services, WMI event consumers

Every poll Defendra fingerprints these locations and compares them with the stored baseline (first run only records
it). A new or changed item becomes an alert; removals are ignored. Severity is MEDIUM for an ordinary new item and HIGH
when the location is inherently dangerous (SSH keys, ld.so.preload, sudoers, Winlogon, debugger hijacks, AppInit DLLs)
or when the item's content or command matches a known-bad pattern or runs from a temp/download folder.

Honest limits: this reports changes, it does not judge whether new software is legitimate (installing a program adds
services and Run keys); the baseline accepts a change after alerting once; items inside Windows' Microsoft task folder
are not watched; there is no automatic response. The Windows collectors have been tested against a fake registry, not on a
real Windows machine.
"""
import glob
import hashlib
import json
import os
import re
import threading
from pathlib import Path

from . import attack, config
from .alerts import Alert
from .process_monitor import CMDLINE_RULES
from .util import atomic_write_text

MAX_READ = 8192
ALWAYS_HIGH = {"SSH authorized key", "dynamic linker preload", "sudoers rule", "Winlogon setting", "debugger hijack", "AppInit DLL"}
_CMD_RULES = [(title, rx if hasattr(rx, "search") else re.compile(rx, re.I)) for title, _, rx in CMDLINE_RULES]

LINUX_PATTERNS = [
    ("systemd service", ["/etc/systemd/system/*.service", "/etc/systemd/system/*.timer", "{home}/.config/systemd/user/*.service",
                         "{home}/.config/systemd/user/*.timer"]),
    ("cron job", ["/etc/crontab", "/etc/cron.d/*", "/etc/cron.hourly/*", "/etc/cron.daily/*", "/etc/cron.weekly/*",
                  "/etc/cron.monthly/*", "/var/spool/cron/crontabs/*", "/var/spool/cron/*"]),
    ("shell profile", ["{home}/.bashrc", "{home}/.bash_profile", "{home}/.bash_login", "{home}/.profile", "{home}/.zshrc",
                       "{home}/.zprofile", "/etc/profile", "/etc/bash.bashrc", "/etc/profile.d/*"]),
    ("SSH authorized key", ["{home}/.ssh/authorized_keys", "{home}/.ssh/authorized_keys2"]),
    ("rc script", ["/etc/rc.local"]),
    ("autostart entry", ["{home}/.config/autostart/*.desktop", "/etc/xdg/autostart/*.desktop"]),
    ("dynamic linker preload", ["/etc/ld.so.preload"]),
    ("sudoers rule", ["/etc/sudoers", "/etc/sudoers.d/*"]),
    ("udev rule", ["/etc/udev/rules.d/*"]),
    ("kernel module load", ["/etc/modules-load.d/*"]),
]
MAC_PATTERNS = [
    ("launch agent", ["{home}/Library/LaunchAgents/*.plist", "/Library/LaunchAgents/*.plist"]),
    ("launch daemon", ["/Library/LaunchDaemons/*.plist"]),
    ("shell profile", ["{home}/.zshrc", "{home}/.zprofile", "{home}/.bash_profile", "{home}/.bashrc", "/etc/zshrc", "/etc/profile"]),
]
RUN_KEYS = [("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"), ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
            ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
            ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"), ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce")]
WINLOGON = ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon")
APPINIT = ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows")
IFEO = ("HKLM", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options")
SERVICES = ("HKLM", r"SYSTEM\CurrentControlSet\Services")


# ---------------------------------------------------------------------------------------------------- helpers
def _read(path, limit=MAX_READ):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "ignore")
    except OSError:
        return None


def _sha(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def home_dirs():
    homes = {str(Path.home())}
    for base in ("/home", "/Users"):
        try:
            homes.update(str(p) for p in Path(base).iterdir() if p.is_dir())
        except OSError:
            pass
    if os.path.isdir("/root"):
        homes.add("/root")
    return sorted(homes)


def _item(kind, ident, fp, location, text):
    return {"id": f"{kind}|{ident}", "kind": kind, "fp": fp, "location": location, "text": text}


def collect_files(patterns, homes):
    """Items for every file matching the kind->glob table. Unreadable matches are returned in `unreadable`."""
    items, unreadable, seen = [], 0, set()
    for kind, globs in patterns:
        for g in globs:
            for h in (homes if "{home}" in g else [""]):
                for path in sorted(glob.glob(g.replace("{home}", h))):
                    if path in seen or not os.path.isfile(path):
                        continue
                    seen.add(path)
                    fp = _sha(path)
                    if fp is None:
                        unreadable += 1
                        continue
                    items.append(_item(kind, path, fp, path, _read(path)))
    return items, unreadable


class WinReg:
    """Thin wrapper over winreg so the collectors can be tested with a fake that has the same two methods."""

    def __init__(self):
        import winreg
        self.w = winreg
        self.roots = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}

    def values(self, root, path):
        out = {}
        try:
            with self.w.OpenKey(self.roots[root], path) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = self.w.EnumValue(k, i)
                    except OSError:
                        break
                    out[name] = val if isinstance(val, (str, int)) else repr(val)
                    i += 1
        except OSError:
            pass
        return out

    def subkeys(self, root, path):
        out = []
        try:
            with self.w.OpenKey(self.roots[root], path) as k:
                i = 0
                while True:
                    try:
                        out.append(self.w.EnumKey(k, i))
                        i += 1
                    except OSError:
                        break
        except OSError:
            pass
        return out


def collect_windows(reg, env=None, wmi_json=None):
    env = env or os.environ
    items = []
    for root, path in RUN_KEYS:
        for name, val in reg.values(root, path).items():
            items.append(_item("Run key", f"{root}\\{path}\\{name}", str(val), f"{root}\\{path}\\{name}", str(val)))
    for name in ("Shell", "Userinit", "Taskman", "AppSetup"):
        val = reg.values(*WINLOGON).get(name)
        if val:
            items.append(_item("Winlogon setting", name, str(val), f"Winlogon\\{name}", str(val)))
    appinit = reg.values(*APPINIT).get("AppInit_DLLs")
    if appinit:
        items.append(_item("AppInit DLL", "AppInit_DLLs", str(appinit), "AppInit_DLLs", str(appinit)))
    for sub in reg.subkeys(*IFEO):
        dbg = reg.values(IFEO[0], IFEO[1] + "\\" + sub).get("Debugger")
        if dbg:
            items.append(_item("debugger hijack", sub, str(dbg), f"IFEO\\{sub}", str(dbg)))
    for sub in reg.subkeys(*SERVICES):
        vals = reg.values(SERVICES[0], SERVICES[1] + "\\" + sub)
        if vals.get("Start") in (0, 1, 2) and vals.get("ImagePath"):
            items.append(_item("Windows service", sub, str(vals["ImagePath"]), f"service {sub}", str(vals["ImagePath"])))
    folders = [Path(env.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup",
               Path(env.get("ProgramData", "")) / "Microsoft/Windows/Start Menu/Programs/StartUp"]
    for folder in folders:
        if folder.is_dir():
            for p in sorted(folder.iterdir()):
                if p.is_file() and p.name.lower() != "desktop.ini":
                    items.append(_item("startup folder", str(p), _sha(p) or "", str(p), p.name))
    tasks = Path(env.get("SystemRoot", r"C:\Windows")) / "System32" / "Tasks"
    if tasks.is_dir():
        for p in sorted(tasks.rglob("*")):
            if p.is_file() and "microsoft" not in [x.lower() for x in p.relative_to(tasks).parts[:1]]:
                items.append(_item("scheduled task file", str(p), _sha(p) or "", str(p), _read(p)))
    for c in parse_wmi_consumers(wmi_json):
        items.append(_item("WMI subscription", c["name"], c["command"], f"WMI consumer {c['name']}", c["command"]))
    return items


def parse_wmi_consumers(text):
    """PowerShell Get-CimInstance ... | ConvertTo-Json output -> [{name, command}]. Tolerates one object or a list."""
    if not text:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        return []
    data = data if isinstance(data, list) else [data]
    return [{"name": str(d.get("Name", "?")), "command": str(d.get("Cmd") or d.get("CommandLineTemplate") or d.get("ScriptText") or "")}
            for d in data if isinstance(d, dict)]


def assess(item, suspicious_dirs):
    """Return (severity, reasons) for a new or changed item."""
    reasons = []
    text = item.get("text") or ""
    for title, rx in _CMD_RULES:
        if rx.search(text):
            reasons.append(title)
    low = text.lower().replace("\\", "/")
    if any(d.lower().replace("\\", "/").strip() and d.lower().replace("\\", "/") in low for d in suspicious_dirs):
        reasons.append("refers to a temp/download location")
    high = item["kind"] in ALWAYS_HIGH or bool(reasons)
    return ("HIGH" if high else "MEDIUM"), reasons


class PersistenceMonitor:
    def __init__(self, cfg, alerts, responder=None, baseline_path=None):
        self.cfg, self.alerts = cfg, alerts
        self.poll = int(cfg.get("persistence_poll_seconds", 30))
        self.baseline_path = Path(baseline_path) if baseline_path else config.DATA_DIR / "persistence_baseline.json"
        self.baseline_damaged = False
        self.baseline = self._load()
        self.limited = None
        self._stop = threading.Event()
        self._reg = None
        if config.IS_WINDOWS:
            try:
                self._reg = WinReg()
            except Exception as e:                            # reported on the dashboard, never silent
                self.limited = f"Windows registry not readable ({type(e).__name__})"

    def _load(self):
        """Stored baseline, or None on a first run. A baseline that exists but is unreadable sets `baseline_damaged`: silently starting
        over would accept anything an attacker added while it was broken, so check_once() reports it."""
        try:
            data = json.loads(self.baseline_path.read_text())
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            self.baseline_damaged = True
            return None
        if not isinstance(data, dict):
            self.baseline_damaged = True
            return None
        return data

    def _save(self):
        try:
            atomic_write_text(self.baseline_path, json.dumps(self.baseline))
        except OSError:
            self.limited = "Could not save the persistence baseline"

    def collect(self):
        unreadable = 0
        if config.IS_WINDOWS:
            if not self._reg:
                return [], 0
            return collect_windows(self._reg, wmi_json=self._wmi()), 0
        homes = home_dirs()
        items, unreadable = collect_files(MAC_PATTERNS if config.IS_MAC else LINUX_PATTERNS, homes)
        return items, unreadable

    @staticmethod
    def _wmi():
        from .integrations import run
        code, out, _ = run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            "Get-CimInstance -Namespace root/subscription -ClassName CommandLineEventConsumer | "
                            "Select-Object Name,CommandLineTemplate | ConvertTo-Json"], timeout=30)
        return out if code == 0 else None

    def check_once(self):
        items, unreadable = self.collect()
        self.limited = (f"{unreadable} persistence location(s) could not be read (run as administrator/root for full coverage)"
                        if unreadable else (self.limited if self.limited and "registry" in self.limited else None))
        current = {i["id"]: i for i in items}
        if self.baseline is None:                                  # first run: record, don't alert on what already exists
            self.baseline = {k: v["fp"] for k, v in current.items()}
            self._save()
            if self.baseline_damaged:
                self.baseline_damaged = False
                self.alerts.emit(Alert("MEDIUM", "HIDS", "Persistence baseline was unreadable and has been rebuilt",
                                       "Startup items added while it was damaged cannot be detected. Check who can write to ~/.defendra.",
                                       path=str(self.baseline_path)))
            else:
                self.alerts.emit(Alert("INFO", "HIDS", "Persistence baseline recorded",
                                       f"{len(current)} startup/persistence items noted; changes from now on raise alerts"))
            return
        sd = self.cfg.get("suspicious_exec_dirs", ())
        for key, it in current.items():
            old = self.baseline.get(key)
            if old == it["fp"]:
                continue
            verb = "added" if old is None else "changed"
            sev, reasons = assess(it, sd)
            detail = it["location"] + (" - " + "; ".join(reasons) if reasons else "")
            self.alerts.emit(Alert(sev, "HIDS", f"Persistence {verb}: {it['kind']}", detail, path=it["location"]))
        fresh = {k: v["fp"] for k, v in current.items()}
        if fresh != self.baseline:                                 # write only when something changed
            self.baseline = fresh
            self._save()

    def run(self):
        while not self._stop.is_set():
            try:
                self.check_once()
            except Exception as e:
                self.limited = f"{type(e).__name__}: {e}"
            self._stop.wait(self.poll)

    def stop(self):
        self._stop.set()


def kinds():
    return sorted(attack.PERSISTENCE)
