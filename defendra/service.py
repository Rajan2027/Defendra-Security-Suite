"""Install Defendra as a background service that starts at boot/login and restarts on failure.

Linux:   systemd unit (system-wide when root, otherwise a user unit)
Windows: scheduled task running at startup as SYSTEM (needs Administrator)
macOS:   launchd plist (LaunchDaemon when root, otherwise LaunchAgent)

Every function returns the list of actions so `--dry-run` can show them without changing anything.
"""
import os
import plistlib
import shlex
import subprocess
import sys
from pathlib import Path

from . import config

MAIN = Path(__file__).resolve().parent.parent / "main.py"
NAME = "defendra"
LABEL = "com.defendra.agent"


def untrusted_paths(paths, trusted_uids=(0,), limit=5):
    """Paths that a non-administrator could change. A service that runs as root/SYSTEM from code such a user can edit hands that
    user administrator rights the next time it starts, so a system-wide install refuses to proceed (see install())."""
    found = []
    mask = 0o002 if config.IS_MAC else 0o022              # macOS app folders are group-writable by the admin group
    for p in paths:
        try:
            st = os.stat(p)
        except OSError:
            continue
        if st.st_uid not in trusted_uids or st.st_mode & mask:
            found.append(str(p))
            if len(found) >= limit:
                break
    return found


def install_paths():
    """Everything the service would execute or that decides where it is read from: main.py, the package and every parent folder."""
    pkg = MAIN.parent / "defendra"
    out = [MAIN, *MAIN.parents, pkg]
    out += [p for p in pkg.rglob("*") if p.suffix == ".py" or p.is_dir()] if pkg.is_dir() else []
    return out


def _user_writable_windows(main=None, python=None, home=None):
    """Windows: a SYSTEM task that runs code from a user profile is the same hazard; ACLs are not inspected, the location is.

    Both halves count: main.py and the Python interpreter that will run it (its libraries, psutil included, live beside it).
    A user-profile Python can be replaced by any program that user runs, which would then run as SYSTEM.
    """
    base = str(home or Path.home()).lower()
    return [str(p) for p in (main or MAIN, python or sys.executable) if str(p).lower().startswith(base)]


def _exec_args(auto):
    args = [sys.executable, str(MAIN), "--headless"]
    if auto:
        args.append("--auto")
    return args


def systemd_unit(auto=False):
    return f"""[Unit]
Description=Defendra endpoint security
After=network.target

[Service]
Type=simple
ExecStart={' '.join(shlex.quote(a) for a in _exec_args(auto))}
Restart=always
RestartSec=5

[Install]
WantedBy={'multi-user.target' if config.is_admin() else 'default.target'}
"""


def launchd_plist(auto=False):
    return plistlib.dumps({
        "Label": LABEL, "ProgramArguments": _exec_args(auto), "RunAtLoad": True, "KeepAlive": True,
        "StandardOutPath": str(config.DATA_DIR / "service.log"), "StandardErrorPath": str(config.DATA_DIR / "service.log"),
    }).decode()


def _plan(auto):
    """Return (files_to_write, commands_to_run) for this platform."""
    if config.IS_LINUX:
        if config.is_admin():
            path = Path(f"/etc/systemd/system/{NAME}.service")
            cmds = [["systemctl", "daemon-reload"], ["systemctl", "enable", "--now", NAME]]
        else:
            path = Path.home() / ".config/systemd/user" / f"{NAME}.service"
            cmds = [["systemctl", "--user", "daemon-reload"], ["systemctl", "--user", "enable", "--now", NAME]]
        return {path: systemd_unit(auto)}, cmds
    if config.IS_MAC:
        if config.is_admin():
            path = Path(f"/Library/LaunchDaemons/{LABEL}.plist")
        else:
            path = Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist"
        return {path: launchd_plist(auto)}, [["launchctl", "load", "-w", str(path)]]
    if config.IS_WINDOWS:
        cmd = subprocess.list2cmdline(_exec_args(auto))
        return {}, [["schtasks", "/Create", "/F", "/TN", "Defendra", "/SC", "ONSTART", "/RU", "SYSTEM",
                     "/RL", "HIGHEST", "/TR", cmd], ["schtasks", "/Run", "/TN", "Defendra"]]
    raise RuntimeError(f"Unsupported platform: {sys.platform}")


def install(auto=False, dry_run=False, allow_user_writable=False):
    files, cmds = _plan(auto)
    actions = [f"write {p}" for p in files] + [" ".join(c) for c in cmds]
    system_wide = config.IS_WINDOWS or config.is_admin()
    risky = []
    if system_wide:
        risky = _user_writable_windows() if config.IS_WINDOWS else untrusted_paths(install_paths())
    if risky:
        advice = ("Defendra's files or its Python can be changed by a non-administrator (" + ", ".join(risky[:3]) + "). A service running as "
                  "root/SYSTEM from them is a privilege-escalation risk. Install Defendra (and Python, for all users) into a protected "
                  "folder owned by root/Administrator, or install it as your own user (without sudo). To accept the risk anyway, "
                  "add --allow-user-writable.")
        if dry_run:
            actions.insert(0, "WARNING: " + advice)
        elif not allow_user_writable:
            raise RuntimeError(advice)
    if dry_run:
        return actions, files
    if config.IS_WINDOWS and not config.is_admin():
        raise PermissionError("Run from an elevated (Administrator) prompt to install the startup task.")
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    for p, text in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    for c in cmds:
        r = subprocess.run(c, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"`{' '.join(c)}` failed: {(r.stderr or r.stdout).strip()}")
    return actions, files


def uninstall(dry_run=False):
    if config.IS_LINUX:
        user = [] if config.is_admin() else ["--user"]
        path = (Path(f"/etc/systemd/system/{NAME}.service") if config.is_admin()
                else Path.home() / ".config/systemd/user" / f"{NAME}.service")
        cmds = [["systemctl", *user, "disable", "--now", NAME]]
        after = [["systemctl", *user, "daemon-reload"]]
        remove = [path]
    elif config.IS_MAC:
        path = (Path(f"/Library/LaunchDaemons/{LABEL}.plist") if config.is_admin()
                else Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist")
        cmds, after, remove = [["launchctl", "unload", "-w", str(path)]], [], [path]
    elif config.IS_WINDOWS:
        cmds, after, remove = [["schtasks", "/End", "/TN", "Defendra"], ["schtasks", "/Delete", "/F", "/TN", "Defendra"]], [], []
    else:
        raise RuntimeError(f"Unsupported platform: {sys.platform}")
    actions = [" ".join(c) for c in cmds] + [f"delete {p}" for p in remove] + [" ".join(c) for c in after]
    if dry_run:
        return actions
    for c in cmds:
        subprocess.run(c, capture_output=True, text=True)       # best effort: it may already be stopped
    for p in remove:
        try:
            os.remove(p)
        except FileNotFoundError:
            pass
    for c in after:
        subprocess.run(c, capture_output=True, text=True)
    return actions
