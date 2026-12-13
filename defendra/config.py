"""Defendra configuration: paths, defaults, and user overrides."""
import copy
import json
import os
import platform
from pathlib import Path

from .util import atomic_write_text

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
    "alert_retention_days": 90,        # alerts older than this are dropped from the local database (0 = keep forever)
    "alert_max_rows": 500000,          # hard cap on stored alerts; the hash-chained audit log is not affected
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
    "siem": {"enabled": False, "jsonl_path": "", "syslog_host": "", "syslog_port": 514, "syslog_proto": "udp",
             "jsonl_max_mb": 50, "jsonl_backups": 3},
    # --- fleet reporting (off until enrolled; see README) -----------------
    "fleet": {"enabled": False, "ca_file": "", "accept_policy": False, "accept_commands": False, "heartbeat_seconds": 60, "allow_insecure_http": False},
    # --- remote alerts (off by default; see README) -------------------
    "remote_alerts": {"enabled": False, "min_severity": "HIGH", "include_detail": False, "max_per_hour": 20,
                      "webhook_url": "", "telegram_token": "", "telegram_chat_id": "",
                      "smtp_host": "", "smtp_port": 587, "smtp_user": "", "smtp_password": "",
                      "smtp_from": "", "smtp_to": ""},
}


LAST_PROBLEM = None          # why the last load() fell back to defaults (or fixed a value), for the dashboard and an alert

# Settings that drive polling loops or limits: (key, smallest sane value). A zero or negative poll interval would spin a CPU core,
# and a string where a number belongs would crash a monitor thread, so bad values are replaced by the default and reported.
_NUMERIC_MINIMUMS = {
    "block_ttl_seconds": 0, "process_poll_seconds": 1, "cpu_miner_threshold": 1, "cpu_miner_seconds": 1,
    "fim_poll_seconds": 1, "ransomware_poll_seconds": 1, "persistence_poll_seconds": 1, "winevent_poll_seconds": 1,
    "scan_new_files_seconds": 1, "max_scan_size_mb": 1, "entropy_threshold": 1, "network_poll_seconds": 1,
    "portscan_unique_ports": 2, "conn_flood_per_ip": 2, "auth_poll_seconds": 1, "bruteforce_attempts": 2,
    "bruteforce_window_seconds": 1, "alert_dedupe_seconds": 0, "selfprotect_poll_seconds": 1, "heartbeat_gap_seconds": 1,
}
_LIST_KEYS = ("never_block_ips", "protected_process_names", "suspicious_exec_dirs", "fim_watch_paths", "canary_dirs",
              "ransomware_watch_dirs", "scan_dirs", "suspicious_ports")
_DICT_KEYS = ("report", "feeds", "reputation", "ransomware", "integrations", "correlation", "siem", "fleet", "remote_alerts")


def _merge(base, override):
    """Recursively copy `override` into `base`, so a partial section (for example only fleet.enabled) keeps the other defaults."""
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _merge(base[key], value)
        else:
            base[key] = value


def _sanitize(cfg, problems):
    """Replace values that would break or spin a monitor with the default. Never loosens a security setting."""
    for key, minimum in _NUMERIC_MINIMUMS.items():
        value = cfg.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or value < minimum:
            problems.append(f"{key} must be a number of at least {minimum}; the default was used")
            cfg[key] = DEFAULTS[key]
    for key in _LIST_KEYS:
        if not isinstance(cfg.get(key), list):
            problems.append(f"{key} must be a list; the default was used")
            cfg[key] = list(DEFAULTS[key])
    for key in _DICT_KEYS:
        if not isinstance(cfg.get(key), dict):
            problems.append(f"{key} must be an object; the default was used")
            cfg[key] = copy.deepcopy(DEFAULTS[key])
    if cfg.get("response_mode") not in ("alert_only", "auto"):
        problems.append("response_mode must be alert_only or auto; alert_only was used")
        cfg["response_mode"] = "alert_only"          # the safe choice when the value cannot be understood


def load():
    """Read ~/.defendra/config.json over the defaults. A damaged file never stops Defendra: the defaults (alert-only) are used
    and the reason is kept in `LAST_PROBLEM`, which the engine turns into an alert so it is not silent."""
    global LAST_PROBLEM
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
    cfg = copy.deepcopy(DEFAULTS)
    problems = []
    if CONFIG_PATH.exists():
        try:
            user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if not isinstance(user, dict):
                raise ValueError("top level must be an object")
            _merge(cfg, user)
        except (OSError, ValueError) as e:                 # JSONDecodeError and UnicodeDecodeError are ValueErrors
            problems.append(f"config.json could not be used ({type(e).__name__}); defaults were used")
    else:
        try:
            atomic_write_text(CONFIG_PATH, json.dumps(DEFAULTS, indent=2))      # private from the first byte: it may hold tokens
        except OSError as e:
            problems.append(f"config.json could not be created ({type(e).__name__})")
    if not IS_WINDOWS:
        try:
            os.chmod(CONFIG_PATH, 0o600)      # may contain tokens or an SMTP password
        except OSError:
            pass
    _sanitize(cfg, problems)
    LAST_PROBLEM = "; ".join(problems)[:500] if problems else None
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
