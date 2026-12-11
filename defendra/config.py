"""Defendra configuration: paths, defaults, and user overrides."""
import json
import os
import platform
from pathlib import Path

IS_WINDOWS = platform.system() == "Windows"
IS_LINUX = platform.system() == "Linux"
IS_MAC = platform.system() == "Darwin"

HOME = Path.home()
DATA_DIR = HOME / ".defendra"
QUARANTINE_DIR = DATA_DIR / "quarantine"
DB_PATH = DATA_DIR / "defendra.db"
AUDIT_PATH = DATA_DIR / "audit.log"
LOG_PATH = DATA_DIR / "defendra.log"
RULES_DIR = DATA_DIR / "rules"
BASELINE_PATH = DATA_DIR / "fim_baseline.json"
CONFIG_PATH = DATA_DIR / "config.json"
HASH_LIST_PATH = DATA_DIR / "bad_hashes.txt"   # one SHA-256 per line
IP_BLOCKLIST_PATH = DATA_DIR / "bad_ips.txt"   # one IP per line


def _default_watch_paths():
    paths = [HOME / ".bashrc", HOME / ".zshrc", HOME / ".ssh"]
    if IS_WINDOWS:
        appdata = Path(os.environ.get("APPDATA", HOME))
        paths = [
            appdata / "Microsoft/Windows/Start Menu/Programs/Startup",
            Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/drivers/etc/hosts",
        ]
    elif IS_LINUX:
        paths += [
            HOME / ".config/autostart",
            HOME / ".config/systemd/user",
            Path("/etc/passwd"), Path("/etc/shadow"), Path("/etc/hosts"),
            Path("/etc/crontab"), Path("/etc/cron.d"), Path("/etc/ssh/sshd_config"),
            Path("/etc/sudoers"), Path("/etc/ld.so.preload"),
        ]
    elif IS_MAC:
        paths += [HOME / "Library/LaunchAgents", Path("/Library/LaunchAgents"),
                  Path("/Library/LaunchDaemons"), Path("/etc/hosts")]
    return [str(p) for p in paths]


def _default_scan_dirs():
    dirs = [HOME / "Downloads", HOME / "Desktop"]
    if IS_WINDOWS:
        dirs.append(Path(os.environ.get("TEMP", HOME / "AppData/Local/Temp")))
    else:
        dirs.append(Path("/tmp"))
    return [str(d) for d in dirs if d.exists()]


DEFAULTS = {
    # --- response -----------------------------------------------------
    # "alert_only": never touch anything, only alert.
    # "auto":       kill / quarantine / block on HIGH+ detections.
    "response_mode": "alert_only",
    "block_ttl_seconds": 86400,        # firewall blocks added by Defendra are removed after this long (0 = never)
    "never_block_ips": [],             # extra addresses auto-response must never firewall (DNS, gateway, ...)
    "protected_process_names": [
        "systemd", "init", "sshd", "explorer.exe", "winlogon.exe", "csrss.exe",
        "lsass.exe", "services.exe", "svchost.exe", "wininit.exe", "launchd",
    ],
    # --- process monitor (EDR) ---------------------------------------
    "process_poll_seconds": 2,
    "suspicious_exec_dirs": ["/tmp", "/var/tmp", "/dev/shm", "\\temp\\", "\\appdata\\local\\temp",
                             "\\downloads\\", "/downloads/", "\\appdata\\roaming\\"],
    "cpu_miner_threshold": 85.0,       # % sustained
    "cpu_miner_seconds": 60,
    # --- file integrity (HIDS) ---------------------------------------
    "fim_poll_seconds": 15,
    "fim_watch_paths": _default_watch_paths(),
    "canary_dirs": [str(HOME / "Documents")],
    "ransomware_watch_dirs": [str(HOME / d) for d in ("Documents", "Desktop", "Pictures")],
    "ransomware_poll_seconds": 10,
    "persistence_poll_seconds": 30,
    "report": {"weekly": False, "days": 7, "every_days": 7, "keep": 12, "format": "html"},
    "winevent_poll_seconds": 15,
    "winevents": True,
    "feeds": {"enabled": False, "interval_hours": 24, "abusech_auth_key": "", "yara_forge": False},
    "reputation": {"trusted_publishers": ["Microsoft Corporation", "Microsoft Windows", "Google LLC", "Mozilla Corporation"],
                   "virustotal": {"enabled": False, "api_key": "", "min_engines": 5}},
    "ransomware": {},                  # thresholds; see defendra/ransomware.py DEFAULTS
    # --- malware scanner ---------------------------------------------
    "scan_dirs": _default_scan_dirs(),
    "scan_new_files_seconds": 20,
    "max_scan_size_mb": 64,
    "entropy_threshold": 7.4,
    # --- network ------------------------------------------------------
    "network_poll_seconds": 3,
    "suspicious_ports": [4444, 5555, 6666, 1337, 31337, 12345, 9001, 9050, 8333, 3333, 14444],
    "portscan_unique_ports": 15,       # distinct local ports touched by one remote IP
    "conn_flood_per_ip": 60,
    # --- authentication / intrusion ---------------------------------
    "auth_poll_seconds": 5,
    "bruteforce_attempts": 5,
    "bruteforce_window_seconds": 120,
    # --- alerts -------------------------------------------------------
    "desktop_notifications": True,
    "alert_dedupe_seconds": 300,
    # --- real security tools (each "auto", "on" or "off"; see README) ----
    "integrations": {"defender": "auto", "sysmon": "auto", "suricata": "auto",
                     "osquery": "auto", "yara": "auto", "clamav": "auto"},
    "yara_rules_dir": str(DATA_DIR / "yara"),
    "suricata_eve_path": "",           # empty = look in the usual install folders
    # --- detection depth, audit and self-protection ---------------------
    "correlation": {"enabled": True, "window_seconds": 600, "min_tactics": 3},
    "audit_log": True,
    "selfprotect_poll_seconds": 15,
    "heartbeat_gap_seconds": 90,
    # --- SIEM export (off by default; see README) ---------------------
    "siem": {"enabled": False, "jsonl_path": "", "syslog_host": "", "syslog_port": 514, "syslog_proto": "udp"},
    # --- fleet reporting (off until enrolled; see README) -----------------
    "fleet": {"enabled": False, "ca_file": "", "accept_policy": False, "accept_commands": False, "heartbeat_seconds": 60, "allow_insecure_http": False},
    # --- remote alerts (off by default; see README) -------------------
    "remote_alerts": {"enabled": False, "min_severity": "HIGH", "include_detail": False, "max_per_hour": 20,
                      "webhook_url": "", "telegram_token": "", "telegram_chat_id": "",
                      "smtp_host": "", "smtp_port": 587, "smtp_user": "", "smtp_password": "",
                      "smtp_from": "", "smtp_to": ""},
}


def load():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    cfg = dict(DEFAULTS)
    if CONFIG_PATH.exists():
        try:
            cfg.update(json.loads(CONFIG_PATH.read_text()))
        except (OSError, json.JSONDecodeError):
            pass
    else:
        CONFIG_PATH.write_text(json.dumps(DEFAULTS, indent=2))
    if not IS_WINDOWS:
        try:
            os.chmod(CONFIG_PATH, 0o600)      # may contain tokens or an SMTP password
        except OSError:
            pass
    return cfg


def is_admin():
    """True when running as root / Administrator."""
    try:
        if IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False
