"""Maps Defendra alerts to MITRE ATT&CK techniques.

The mapping is by alert title, so it covers only detections Defendra itself produces. An alert with no
confident match gets no technique rather than a guess. Technique IDs and tactic names follow ATT&CK Enterprise.
"""
import re

# (title regex, technique id, technique name, tactic)
RULES = [
    (r"event log cleared", "T1070.001", "Clear Windows Event Logs", "Defense Evasion"),
    (r"Audit policy changed", "T1562.002", "Disable Windows Event Logging", "Defense Evasion"),
    (r"User account created", "T1136.001", "Create Account: Local Account", "Persistence"),
    (r"added to Administrators", "T1098", "Account Manipulation", "Persistence"),
    (r"^Service installed", "T1543.003", "Windows Service", "Persistence"),
    (r"Scheduled task created \(Windows event\)", "T1053.005", "Scheduled Task", "Persistence"),
    (r"Remote Desktop logon", "T1021.001", "Remote Desktop Protocol", "Lateral Movement"),
    (r"Defender exclusion|weakens Defender", "T1562.001", "Disable or Modify Tools", "Defense Evasion"),
    (r"tampers with AMSI", "T1562.001", "Disable or Modify Tools", "Defense Evasion"),
    (r"loads a credential-dumping tool", "T1003", "OS Credential Dumping", "Credential Access"),
    (r"script block downloads and runs", "T1059.001", "PowerShell", "Execution"),
    (r"Encoded PowerShell", "T1059.001", "PowerShell", "Execution"),
    (r"download cradle", "T1105", "Ingress Tool Transfer", "Command and Control"),
    (r"Download and pipe to shell", "T1105", "Ingress Tool Transfer", "Command and Control"),
    (r"Reverse shell", "T1059", "Command and Scripting Interpreter", "Execution"),
    (r"Shadow copy|backup destruction", "T1490", "Inhibit System Recovery", "Impact"),
    (r"Disabling security tooling", "T1562.001", "Disable or Modify Tools", "Defense Evasion"),
    (r"Credential dumping", "T1003", "OS Credential Dumping", "Credential Access"),
    (r"Crypto-?miner|cryptominer", "T1496", "Resource Hijacking", "Impact"),
    (r"Log tampering", "T1070", "Indicator Removal", "Defense Evasion"),
    (r"scheduled task|cron", "T1053", "Scheduled Task/Job", "Persistence"),
    (r"New startup item|New scheduled task|New service", "T1547", "Boot or Logon Autostart Execution", "Persistence"),
    (r"Possible ransomware|Mass file modification|Ransomware file extension|Ransom note dropped", "T1486", "Data Encrypted for Impact", "Impact"),
    (r"canary", "T1486", "Data Encrypted for Impact", "Impact"),
    (r"Document app spawned a shell", "T1204.002", "User Execution: Malicious File", "Execution"),
    (r"Web server spawned a shell", "T1505.003", "Web Shell", "Persistence"),
    (r"deleted binary", "T1620", "Reflective Code Loading", "Defense Evasion"),
    (r"Known offensive", "T1588.002", "Obtain Capabilities: Tool", "Resource Development"),
    (r"temp/download location", "T1204.002", "User Execution: Malicious File", "Execution"),
    (r"Brute-force login", "T1110", "Brute Force", "Credential Access"),
    (r"Remote login succeeded|New login session", "T1078", "Valid Accounts", "Initial Access"),
    (r"privilege escalation", "T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation"),
    (r"port scan", "T1046", "Network Service Discovery", "Discovery"),
    (r"suspicious port", "T1571", "Non-Standard Port", "Command and Control"),
    (r"blocklisted IP", "T1071", "Application Layer Protocol", "Command and Control"),
    (r"authorized_keys|ld\.so\.preload|sudoers", "T1098", "Account Manipulation", "Persistence"),
    (r"Protected file (modified|deleted)|New file in protected location", "T1565", "Data Manipulation", "Impact"),
]
_COMPILED = [(re.compile(rx, re.I), tid, name, tactic) for rx, tid, name, tactic in RULES]


# Persistence locations watched by persistence.py: kind -> (technique id, technique name, tactic)
PERSISTENCE = {
    "systemd service": ("T1543.002", "Systemd Service", "Persistence"),
    "cron job": ("T1053.003", "Cron", "Persistence"),
    "shell profile": ("T1546.004", "Unix Shell Configuration Modification", "Persistence"),
    "SSH authorized key": ("T1098.004", "SSH Authorized Keys", "Persistence"),
    "rc script": ("T1037.004", "RC Scripts", "Persistence"),
    "autostart entry": ("T1547.013", "XDG Autostart Entries", "Persistence"),
    "dynamic linker preload": ("T1574.006", "Dynamic Linker Hijacking", "Persistence"),
    "sudoers rule": ("T1548.003", "Sudo and Sudo Caching", "Privilege Escalation"),
    "udev rule": ("T1546", "Event Triggered Execution", "Persistence"),
    "kernel module load": ("T1547.006", "Kernel Modules and Extensions", "Persistence"),
    "launch agent": ("T1543.001", "Launch Agent", "Persistence"),
    "launch daemon": ("T1543.004", "Launch Daemon", "Persistence"),
    "Run key": ("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    "startup folder": ("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
    "Winlogon setting": ("T1547.004", "Winlogon Helper DLL", "Persistence"),
    "debugger hijack": ("T1546.012", "Image File Execution Options Injection", "Persistence"),
    "AppInit DLL": ("T1546.010", "AppInit DLLs", "Persistence"),
    "scheduled task file": ("T1053.005", "Scheduled Task", "Persistence"),
    "Windows service": ("T1543.003", "Windows Service", "Persistence"),
    "WMI subscription": ("T1546.003", "WMI Event Subscription", "Persistence"),
}
for _kind, (_tid, _name, _tactic) in PERSISTENCE.items():
    _COMPILED.insert(0, (re.compile("^Persistence (added|changed): " + re.escape(_kind) + "$", re.I), _tid, _name, _tactic))


def register(title, technique_id, name, tactic):
    """Add an exact-title mapping (used by user-defined rules). Takes priority over the built-in table."""
    _COMPILED.insert(0, (re.compile("^" + re.escape(title) + "$", re.I), technique_id, name, tactic))


def lookup(title):
    """Return (technique_id, name, tactic) for an alert title, or None."""
    for rx, tid, name, tactic in _COMPILED:
        if rx.search(title or ""):
            return tid, name, tactic
    return None


def technique_for(title):
    hit = lookup(title)
    return hit[0] if hit else None


def tactic_of(technique_id):
    for _, tid, _, tactic in _COMPILED:
        if tid == technique_id:
            return tactic
    return None


def describe(technique_id):
    for _, tid, name, tactic in _COMPILED:
        if tid == technique_id:
            return f"{tid} {name} ({tactic})"
    return technique_id or ""
