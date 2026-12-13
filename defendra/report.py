"""Security reports: a plain summary of what Defendra saw over a period, as HTML, Markdown or JSON.

A report is built only from data Defendra already holds (its alert database, triage choices and, when generated from a running
Defendra, module health). It adds nothing from outside. Alert text can be influenced by an attacker (file names, command lines,
usernames), so the HTML escapes every value and contains no scripts.
"""
import html
import json
import os
import socket
import threading
import time
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from . import attack, config
from .alerts import Alert, SEVERITIES
from .triage import fingerprint
from .ui_model import MODULE_LABELS, SEV_ORDER

LIMITS = ("Defendra is user-mode software that polls and reads logs; it can miss fast or hidden activity, and an attacker with "
          "administrator rights can stop it. A quiet report means no detection fired, not that nothing happened.")


def day_key(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d")


def _worst(a, b):
    return a if SEVERITIES.get(a, 0) >= SEVERITIES.get(b, 0) else b


def build_report(alerts, health=None, days=7, now=None, triage=None, host=None):
    """`alerts` may be in any order and may include older ones: the previous period is used for a comparison."""
    now = time.time() if now is None else now
    days = max(1, min(int(days), 365))
    start = now - days * 86400
    prev_start = start - days * 86400
    cur = [a for a in alerts if start <= a.ts <= now]
    prev = [a for a in alerts if prev_start <= a.ts < start]
    real = [a for a in cur if a.source != "RESPONSE" or a.level >= 2]          # "Defendra started" style notices are not findings

    by_sev = {s: 0 for s in SEV_ORDER}
    for a in real:
        by_sev[a.severity] = by_sev.get(a.severity, 0) + 1
    by_source = Counter(a.source for a in real)

    daily = defaultdict(lambda: {"total": 0, "high": 0})
    for i in range(days):
        daily[day_key(now - (days - 1 - i) * 86400)]
    first_day = day_key(now - (days - 1) * 86400)
    for a in real:
        # The period is the last days*24 h, but the bars are calendar days, so the oldest bar is a partial day. Alerts from the
        # early part of the window belong in that first bar; otherwise the bars add up to less than the report's own total.
        d = daily[max(day_key(a.ts), first_day)]
        d["total"] += 1
        d["high"] += 1 if a.level >= 3 else 0
    daily_list = [{"day": k, **v} for k, v in sorted(daily.items())][-days:]

    techniques = {}
    for a in real:
        if a.technique:
            t = techniques.setdefault(a.technique, {"id": a.technique, "count": 0, "severity": "INFO"})
            t["count"] += 1
            t["severity"] = _worst(t["severity"], a.severity)
    top_techniques = []
    for t in sorted(techniques.values(), key=lambda t: (-t["count"], t["id"]))[:10]:
        parts = attack.describe(t["id"]).split(" (")
        t["name"] = parts[0][len(t["id"]):].strip() or t["id"]
        t["tactic"] = (attack.tactic_of(t["id"]) or "")
        top_techniques.append(t)

    groups = {}
    for a in real:
        if a.level < 1:
            continue
        g = groups.setdefault((a.source, a.title), {"source": a.source, "title": a.title, "count": 0, "severity": "INFO", "last": 0, "where": set()})
        g["count"] += 1
        g["severity"] = _worst(g["severity"], a.severity)
        g["last"] = max(g["last"], a.ts)
        if a.remote_ip or a.path:
            g["where"].add(a.remote_ip or a.path)
    top_alerts = [{**g, "where": sorted(g["where"])[:3], "more": max(0, len(g["where"]) - 3)}
                  for g in sorted(groups.values(), key=lambda g: (-SEVERITIES.get(g["severity"], 0), -g["count"], g["title"]))[:10]]

    ips = Counter(a.remote_ip for a in real if a.remote_ip and a.level >= 2)
    notable = sorted([a for a in real if a.level >= 3], key=lambda a: (-a.level, -a.ts))[:15]
    incidents = [a for a in real if a.source == "CORRELATION"]

    tri = {"acknowledged": 0, "snoozed": 0}
    if triage is not None:
        seen = set()
        for a in real:
            fp = fingerprint(a)
            if fp in seen:
                continue
            seen.add(fp)
            label = triage.label(a, now)
            if label == "Acknowledged":
                tri["acknowledged"] += 1
            elif label == "Snoozed":
                tri["snoozed"] += 1

    prev_real = [a for a in prev if a.source != "RESPONSE" or a.level >= 2]
    prev_high = sum(1 for a in prev_real if a.level >= 3)
    cur_high = sum(1 for a in real if a.level >= 3)

    health_rows = None
    if health is not None:
        health_rows = [{"name": n, "label": MODULE_LABELS.get(n, n), "state": h.get("state", "?"), "detail": h.get("detail", "")}
                       for n, h in sorted(health.items())]

    obs = []
    if by_sev["CRITICAL"]:
        obs.append(f"{by_sev['CRITICAL']} critical alert{'s' if by_sev['CRITICAL'] != 1 else ''} in the period: review them first.")
    if incidents:
        obs.append(f"{len(incidents)} possible multi-stage incident{'s' if len(incidents) != 1 else ''} flagged by correlation.")
    if prev_real or cur:
        if prev_high and cur_high > prev_high * 1.5 and cur_high - prev_high >= 3:
            obs.append(f"High-severity alerts rose from {prev_high} to {cur_high} compared with the previous {days} days.")
        elif cur_high and prev_high and cur_high < prev_high * 0.5 and prev_high - cur_high >= 3:
            obs.append(f"High-severity alerts fell from {prev_high} to {cur_high} compared with the previous {days} days.")
    if top_alerts and top_alerts[0]["count"] >= 20:
        obs.append(f"'{top_alerts[0]['title']}' fired {top_alerts[0]['count']} times; consider acknowledging or tuning it if it is expected.")
    if health_rows:
        bad = [h for h in health_rows if h["state"] != "running"]
        if bad:
            obs.append("Reduced coverage: " + ", ".join(f"{h['label']} ({h['state']})" for h in bad) + ".")
    if not obs:
        obs.append("Nothing needing attention was detected in this period.")

    return {"title": "Defendra security report", "host": host or socket.gethostname(), "generated": now, "days": days,
            "start": start, "end": now, "total": len(real), "by_severity": by_sev, "by_source": dict(by_source.most_common()),
            "daily": daily_list, "top_techniques": top_techniques, "top_alerts": top_alerts,
            "top_ips": [{"ip": ip, "count": n} for ip, n in ips.most_common(10)],
            "notable": [{"ts": a.ts, "severity": a.severity, "source": a.source, "title": a.title, "detail": (a.detail or "")[:200],
                         "where": a.remote_ip or a.path or "", "technique": a.technique or ""} for a in notable],
            "incidents": [{"ts": a.ts, "title": a.title, "detail": (a.detail or "")[:300]} for a in incidents[:10]],
            "triage": tri, "previous": {"total": len(prev_real), "high": prev_high}, "health": health_rows,
            "observations": obs, "limits": LIMITS}


# ----- rendering ------------------------------------------------------------------------------------------------------------
def _fmt(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def render_json(rep):
    return json.dumps(rep, indent=2, default=list)


def render_markdown(rep):
    def esc(t):
        return str(t).replace("|", "\\|").replace("\n", " ")
    L = [f"# {rep['title']}", "", f"Computer: {esc(rep['host'])}  ", f"Period: {_fmt(rep['start'])} to {_fmt(rep['end'])} ({rep['days']} days)  ",
         f"Generated: {_fmt(rep['generated'])}", "", "## Summary", ""]
    L += [f"- {esc(o)}" for o in rep["observations"]]
    L += ["", f"Total alerts: **{rep['total']}**  (previous period: {rep['previous']['total']})", "", "| Severity | Alerts |", "|---|---|"]
    L += [f"| {s.title()} | {n} |" for s, n in rep["by_severity"].items()]
    L += ["", "## Alerts by module", ""] + [f"- {esc(MODULE_LABELS.get(k, k))}: {v}" for k, v in rep["by_source"].items()] if rep["by_source"] else []
    if rep["top_techniques"]:
        L += ["", "## Top ATT&CK techniques", "", "| Technique | Tactic | Alerts |", "|---|---|---|"]
        L += [f"| {esc(t['id'])} {esc(t['name'])} | {esc(t['tactic'])} | {t['count']} |" for t in rep["top_techniques"]]
    if rep["top_alerts"]:
        L += ["", "## Most frequent alerts", "", "| Severity | Alert | Count | Where |", "|---|---|---|---|"]
        for g in rep["top_alerts"]:
            where = ", ".join(g["where"]) + (f" (+{g['more']} more)" if g["more"] else "")
            L.append(f"| {g['severity'].title()} | {esc(g['title'])} | {g['count']} | {esc(where)} |")
    if rep["notable"]:
        L += ["", "## High and critical alerts", ""]
        L += [f"- {_fmt(n['ts'])} **{n['severity'].title()}** {esc(n['source'])}: {esc(n['title'])}" + (f" ({esc(n['where'])})" if n["where"] else "")
              for n in rep["notable"]]
    if rep["incidents"]:
        L += ["", "## Possible incidents", ""] + [f"- {_fmt(i['ts'])} {esc(i['title'])}: {esc(i['detail'])}" for i in rep["incidents"]]
    if rep["top_ips"]:
        L += ["", "## Remote addresses most often involved", ""] + [f"- {esc(i['ip'])}: {i['count']}" for i in rep["top_ips"]]
    L += ["", "## Triage", "", f"Alert types acknowledged: {rep['triage']['acknowledged']}; snoozed: {rep['triage']['snoozed']}"]
    if rep["health"] is not None:
        L += ["", "## Module health at generation time", "", "| Module | State | Detail |", "|---|---|---|"]
        L += [f"| {esc(h['label'])} | {esc(h['state'])} | {esc(h['detail'])} |" for h in rep["health"]]
    L += ["", "## Limits", "", rep["limits"], ""]
    return "\n".join(L)


CSS = """
:root{--bg:#f6f5f1;--panel:#fff;--text:#1d2321;--muted:#5d655f;--line:#dcdad2;--accent:#2f7f76;
--CRITICAL:#b42318;--HIGH:#c2530a;--MEDIUM:#9a6b00;--LOW:#2f6f8f;--INFO:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#1c1f1e;--panel:#222625;--text:#e7e4db;--muted:#a0a69f;--line:#3b4240;--accent:#58b0a5;
--CRITICAL:#ff8a80;--HIGH:#ffab70;--MEDIUM:#e6c15a;--LOW:#7cc0e0;--INFO:#9aa3ad}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
main{max-width:920px;margin:0 auto;padding:32px 16px 64px}h1{font-size:26px;margin:0 0 4px}h2{font-size:17px;margin:32px 0 10px}
.sub{color:var(--muted)}section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin-top:14px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600}.num{text-align:right;white-space:nowrap}ul{margin:0;padding-left:20px}li{margin:4px 0}
.sev{font-weight:600}.bar{height:10px;border-radius:5px;background:var(--accent);min-width:2px}.track{background:var(--line);border-radius:5px;width:100%}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px}.card{border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.card b{display:block;font-size:24px}.limits{color:var(--muted);font-size:13px}
@media print{body{background:#fff}section{break-inside:avoid}}
"""


def render_html(rep):
    e = html.escape

    def sev(s):
        return f'<span class="sev" style="color:var(--{e(s)})">{e(s.title())}</span>'

    def table(head, rows, num_cols=()):
        th = "".join(f'<th{" class=num" if i in num_cols else ""}>{e(h)}</th>' for i, h in enumerate(head))
        trs = "".join("<tr>" + "".join(f'<td{" class=num" if i in num_cols else ""}>{c}</td>' for i, c in enumerate(r)) + "</tr>" for r in rows)
        return f"<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>"

    peak = max([d["total"] for d in rep["daily"]] + [1])
    out = [f"<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
           f"<meta http-equiv=Content-Security-Policy content=\"default-src 'none'; style-src 'unsafe-inline'\">"
           f"<title>{e(rep['title'])}</title><style>{CSS}</style></head><body><main>",
           f"<h1>{e(rep['title'])}</h1><div class=sub>{e(rep['host'])} · {e(_fmt(rep['start']))} to {e(_fmt(rep['end']))} ({rep['days']} days) · "
           f"generated {e(_fmt(rep['generated']))}</div>",
           "<section><h2 style='margin-top:0'>Summary</h2><ul>" + "".join(f"<li>{e(o)}</li>" for o in rep["observations"]) + "</ul></section>",
           "<section><div class=cards>" +
           f"<div class=card><b>{rep['total']}</b>Alerts<br><span class=sub>previous: {rep['previous']['total']}</span></div>" +
           "".join(f"<div class=card><b style='color:var(--{s})'>{n}</b>{e(s.title())}</div>" for s, n in rep["by_severity"].items() if s != "INFO") +
           "</div></section>",
           "<section><h2 style='margin-top:0'>Alerts per day</h2>" +
           table(["Day", "Alerts", "High+", ""], [[e(d["day"]), d["total"], d["high"],
                                                  f'<div class=track><div class=bar style="width:{max(0, int(100 * d["total"] / peak))}%"></div></div>']
                                                 for d in rep["daily"]], (1, 2)) + "</section>"]
    if rep["top_techniques"]:
        out.append("<section><h2 style='margin-top:0'>Top ATT&amp;CK techniques</h2>" + table(
            ["Technique", "Tactic", "Highest", "Alerts"],
            [[f"{e(t['id'])} {e(t['name'])}", e(t["tactic"]), sev(t["severity"]), t["count"]] for t in rep["top_techniques"]], (3,)) + "</section>")
    if rep["top_alerts"]:
        out.append("<section><h2 style='margin-top:0'>Most frequent alerts</h2>" + table(
            ["Severity", "Alert", "Where", "Count"],
            [[sev(g["severity"]), e(g["title"]), e(", ".join(g["where"]) + (f" (+{g['more']} more)" if g["more"] else "")), g["count"]]
             for g in rep["top_alerts"]], (3,)) + "</section>")
    if rep["notable"]:
        out.append("<section><h2 style='margin-top:0'>High and critical alerts</h2>" + table(
            ["Time", "Severity", "Module", "What happened"],
            [[e(_fmt(n["ts"])), sev(n["severity"]), e(MODULE_LABELS.get(n["source"], n["source"])),
              e(n["title"]) + (f"<br><span class=sub>{e(n['where'])}</span>" if n["where"] else "")] for n in rep["notable"]]) + "</section>")
    if rep["incidents"]:
        out.append("<section><h2 style='margin-top:0'>Possible incidents</h2><ul>" +
                   "".join(f"<li>{e(_fmt(i['ts']))} <b>{e(i['title'])}</b><br><span class=sub>{e(i['detail'])}</span></li>" for i in rep["incidents"]) + "</ul></section>")
    if rep["top_ips"]:
        out.append("<section><h2 style='margin-top:0'>Remote addresses most often involved</h2>" +
                   table(["Address", "Alerts"], [[e(i["ip"]), i["count"]] for i in rep["top_ips"]], (1,)) + "</section>")
    if rep["by_source"]:
        out.append("<section><h2 style='margin-top:0'>Alerts by module</h2>" +
                   table(["Module", "Alerts"], [[e(MODULE_LABELS.get(k, k)), v] for k, v in rep["by_source"].items()], (1,)) + "</section>")
    out.append(f"<section><h2 style='margin-top:0'>Triage</h2>Alert types acknowledged: {rep['triage']['acknowledged']} · snoozed: {rep['triage']['snoozed']}</section>")
    if rep["health"] is not None:
        out.append("<section><h2 style='margin-top:0'>Module health at generation time</h2>" + table(
            ["Module", "State", "Detail"], [[e(h["label"]), e(h["state"]), e(h["detail"])] for h in rep["health"]]) + "</section>")
    out.append(f"<section class=limits><b>Limits.</b> {e(rep['limits'])}</section></main></body></html>")
    return "".join(out)


def render(rep, fmt):
    return {"html": render_html, "md": render_markdown, "json": render_json}[fmt](rep)


def format_for(path):
    ext = Path(path).suffix.lower()
    return {".html": "html", ".htm": "html", ".md": "md", ".json": "json"}.get(ext)


def write_report(rep, path, fmt=None):
    fmt = fmt or format_for(path)
    if fmt is None:
        raise ValueError("use a .html, .md or .json file name")
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(render(rep, fmt), encoding="utf-8")
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return p


def reports_dir():
    return config.DATA_DIR / "reports"


class ReportScheduler:
    """Writes a report into ~/.defendra/reports every `every_days` while Defendra runs. Off by default."""

    def __init__(self, cfg, alerts, health_fn=None):
        self.s = {"weekly": False, "days": 7, "every_days": 7, "keep": 12, "format": "html", **cfg.get("report", {})}
        self.alerts, self.health_fn = alerts, health_fn
        self.enabled = bool(self.s["weekly"])
        self.problem = None
        self._stop = threading.Event()

    @property
    def limited(self):
        return self.problem

    def _scheduled(self):
        try:
            return sorted(reports_dir().glob("scheduled-*." + self.s["format"]))
        except OSError:
            return []

    def due(self, now=None):
        now = time.time() if now is None else now
        files = self._scheduled()
        if not files:
            return True
        try:
            return now - files[-1].stat().st_mtime >= float(self.s["every_days"]) * 86400
        except OSError:
            return True

    def run_once(self, now=None):
        now = time.time() if now is None else now
        if not self.due(now):
            return None
        days = max(1, int(self.s["days"]))
        data = self.alerts.history_since(now - 2 * days * 86400)
        rep = build_report(data, self.health_fn() if self.health_fn else None, days, now, getattr(self.alerts, "triage", None))
        path = reports_dir() / f"scheduled-{datetime.fromtimestamp(now).strftime('%Y%m%d-%H%M%S')}.{self.s['format']}"
        try:
            write_report(rep, path, self.s["format"])
            for old in self._scheduled()[:-max(1, int(self.s["keep"]))]:
                old.unlink(missing_ok=True)
            self.problem = None
        except (OSError, ValueError) as e:
            self.problem = f"Could not write the scheduled report ({type(e).__name__})"
            return None
        self.alerts.emit(Alert("INFO", "RESPONSE", "Scheduled security report written", str(path)))
        return path

    def run(self):
        if not self.enabled:
            self._stop.wait()
            return
        if self._stop.wait(120):
            return
        while not self._stop.is_set():
            self.run_once()
            if self._stop.wait(3600):
                return

    def stop(self):
        self._stop.set()
