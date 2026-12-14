"""Toolkit-free UI logic and design tokens for the Defendra dashboard.

Everything that decides *what* the screen shows (filtering, status, empty/error messages,
which actions apply to an alert) lives here so it can be unit tested without a display.
"""
import os
import time

from .util import is_internet_host

# --------------------------------------------------------------------------------------
# Design tokens. Warm graphite surfaces, one teal accent, muted semantic severity colours.
# Contrast on panel (#222625): text 12.4:1, muted 5.9:1, every severity colour above 4.5:1.
# --------------------------------------------------------------------------------------
THEME = {
    "side": "#161918",
    "bg": "#1C1F1E",
    "panel": "#222625",
    "raised": "#2B302E",
    "border": "#3B4240",
    "selected": "#34403D",
    "text": "#E7E4DB",
    "muted": "#A0A69F",
    "faint": "#6C726C",
    "accent": "#3F8F86",
    "accent_dim": "#357A72",
    "on_accent": "#0F1413",
    "critical": "#E0786A",
    "high": "#D99A4E",
    "medium": "#CDB866",
    "low": "#86A9BB",
    "info": "#A0A69F",
    "ok": "#8DB58D",
}

UI_FONTS = ["Segoe UI Variable Text", "Segoe UI", "SF Pro Text", "Helvetica Neue", "Cantarell",
            "Noto Sans", "Ubuntu", "Source Sans 3", "DejaVu Sans"]
MONO_FONTS = ["Cascadia Mono", "Consolas", "Menlo", "JetBrains Mono", "Source Code Pro", "DejaVu Sans Mono"]

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
SEVERITY_FILTERS = ["All", "Low and above", "Medium and above", "High and above", "Critical only"]
_FILTER_MIN = {"All": 0, "Low and above": 1, "Medium and above": 2, "High and above": 3, "Critical only": 4}
SOURCES = ["All", "EDR", "HIDS", "MALWARE", "NETWORK", "AUTH", "RESPONSE", "REMOTE", "CORRELATION", "REPUTATION", "WINEVENT"]

MODULE_LABELS = {
    "EDR": "Process monitor",
    "HIDS": "File integrity",
    "RANSOM": "Ransomware behaviour",
    "PERSIST": "Persistence watch",
    "REPUTATION": "File reputation (VirusTotal)",
    "FEEDS": "Threat feeds",
    "WINEVENT": "Windows event log",
    "REPORT": "Scheduled reports",
    "CORRELATION": "Intrusion correlation",
    "RESPONSE": "Automated response",
    "MALWARE": "Malware scanner",
    "NETWORK": "Network monitor",
    "AUTH": "Login monitor",
    "SELF": "Self-protection",
    "FLEET": "Fleet reporting",
    "DEFENDER": "Microsoft Defender",
    "SYSMON": "Sysmon telemetry",
    "SURICATA": "Suricata network IDS",
    "OSQUERY": "osquery persistence watch",
}


def format_ts(ts):
    return time.strftime("%d %b  %H:%M:%S", time.localtime(ts))


def popup_position(screen_w, screen_h, win_w, win_h, margin=24, bottom_reserve=72):
    """Top-left corner for a toast-style window: bottom-right of the screen, clear of the taskbar, never off-screen."""
    x = max(0, int(screen_w) - int(win_w) - margin)
    y = max(0, int(screen_h) - int(win_h) - bottom_reserve)
    return x, y


def is_public_ip(value):
    return is_internet_host(value)


def filter_alerts(alerts, severity_filter="All", source="All", text=""):
    minimum = _FILTER_MIN.get(severity_filter, 0)
    needle = (text or "").strip().lower()
    out = []
    for a in alerts:
        if a.level < minimum:
            continue
        if source != "All" and a.source != source:
            continue
        if needle:
            hay = f"{a.source} {a.title} {a.detail} {a.path or ''} {a.remote_ip or ''}".lower()
            if needle not in hay:
                continue
        out.append(a)
    return out


def severity_counts(alerts, since=None):
    counts = {k: 0 for k in SEV_ORDER}
    for a in alerts:
        if since is not None and a.ts < since:
            continue
        counts[a.severity] = counts.get(a.severity, 0) + 1
    return counts


def open_alerts(alerts, ack_ts, triage=None):
    """HIGH and CRITICAL alerts raised after the last acknowledgement, minus ones triaged (acknowledged or snoozed) one by one."""
    out = [a for a in alerts if a.level >= 3 and a.ts > ack_ts]
    if triage is not None:
        out = [a for a in out if not (triage.is_snoozed(a) or triage.is_acknowledged(a))]
    return out


def group_alerts(alerts, window=3600):
    """Collapse repeats of the same alert (same source, title, path and IP) that follow each other within `window` seconds.
    `alerts` is newest first. Returns [{alert (newest), count, first_ts, last_ts, severity (highest), items}] newest first."""
    groups, open_by_key = [], {}
    for a in alerts:
        k = (a.source, a.title, a.path, a.remote_ip)
        g = open_by_key.get(k)
        if g is not None and g["first_ts"] - a.ts <= window:
            g["count"] += 1
            g["first_ts"] = a.ts
            g["items"].append(a)
            if a.level > g["alert"].level:
                g["severity"] = a.severity
        else:
            g = {"alert": a, "count": 1, "first_ts": a.ts, "last_ts": a.ts, "severity": a.severity, "items": [a]}
            groups.append(g)
            open_by_key[k] = g
    return groups


def overall_status(health, alerts, ack_ts, triage=None):
    """Return (headline, reason, tone). Tone is a THEME key. Never claims more than it knows."""
    pending = open_alerts(alerts, ack_ts, triage)
    down = [n for n, h in health.items() if h["state"] in ("error", "stopped")]
    limited = [n for n, h in health.items() if h["state"] == "limited"]
    if pending:
        crit = sum(1 for a in pending if a.level >= 4)
        word = "alert" if len(pending) == 1 else "alerts"
        extra = f" ({crit} critical)" if crit else ""
        return "Action needed", f"{len(pending)} unacknowledged {word}{extra}", "critical"
    if down:
        names = ", ".join(MODULE_LABELS.get(n, n) for n in down)
        return "Degraded", f"Not running: {names}", "high"
    if limited:
        names = ", ".join(MODULE_LABELS.get(n, n) for n in limited)
        return "Limited coverage", f"Reduced visibility: {names}", "medium"
    return "Monitoring", "All modules running", "ok"


def available_actions(alert):
    """Which response actions make sense for this alert."""
    if alert is None:
        return []
    actions = []
    if alert.pid:
        actions.append("kill")
    if alert.path and alert.source in ("MALWARE", "EDR") and os.path.isfile(alert.path):
        actions.append("quarantine")
    if alert.remote_ip and is_public_ip(alert.remote_ip):
        actions.append("block")
    return actions


def alerts_empty_message(total, shown, filters_active, health_ok=True):
    if shown > 0:
        return ""
    if total > 0 and filters_active:
        return "No alerts match these filters."
    msg = "No alerts recorded yet."
    if not health_ok:
        msg += " Some modules are not fully running, see Overview."
    return msg


def filter_processes(rows, query="", limit=300):
    q = (query or "").strip().lower()
    out = []
    for r in rows:
        hay = f"{r.get('pid')} {r.get('name') or ''} {r.get('username') or ''} {r.get('exe') or ''}".lower()
        if q and q not in hay:
            continue
        out.append(r)
    out.sort(key=lambda r: -(r.get("cpu_percent") or 0.0))
    return out[:limit]


def filter_connections(rows, query=""):
    q = (query or "").strip().lower()
    return [r for r in rows if not q or q in " ".join(str(x) for x in r).lower()]
