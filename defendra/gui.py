"""Defendra desktop dashboard (tkinter).

Layout: a fixed sidebar (identity, live status, navigation, response controls) and one page per job.
All data shown comes from the running engine; nothing is sample data. Decisions about what to show
live in ui_model.py so they can be tested without a display.
"""
import queue
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
from tkinter import filedialog, messagebox, ttk

import psutil

from .ui_model import (THEME as T, UI_FONTS, MONO_FONTS, SEV_ORDER, SEVERITY_FILTERS, SOURCES, MODULE_LABELS,
                       filter_alerts, severity_counts, open_alerts, overall_status, available_actions,
                       alerts_empty_message, group_alerts, filter_processes, filter_connections, format_ts, is_public_ip, popup_position)

NAV = [("overview", "Overview"), ("alerts", "Alerts"), ("processes", "Processes"),
       ("network", "Network"), ("scanner", "Malware scan")]
SEV_COLOR = {"CRITICAL": T["critical"], "HIGH": T["high"], "MEDIUM": T["medium"], "LOW": T["low"], "INFO": T["info"]}
STATE_LABEL = {"running": "Running", "limited": "Limited", "error": "Failed", "stopped": "Stopped"}


class DefendraGUI:
    def __init__(self, engine, use_tray=False):
        self.engine = engine
        self.tray, self.tray_note = None, ""
        self._tray_requested = use_tray
        self._quitting = False
        self.q = queue.Queue()          # alerts from engine threads
        self.calls = queue.Queue()      # callables posted by worker threads, run on the UI thread
        engine.alerts.subscribe(self.q.put)

        self.root = tk.Tk()
        self.root.title("Defendra")
        self.root.geometry("1200x740")
        self.root.minsize(1000, 620)
        self.root.configure(bg=T["bg"])
        self._make_fonts()
        self._make_styles()

        self.all_alerts = list(engine.alerts.history(1000))     # newest first
        self._seen = {(a.ts, a.source, a.title) for a in self.all_alerts}
        self.ack_ts = engine.started_at
        self.page = "overview"
        self.row_alert = {}
        self.proc_rows, self.proc_loading = [], False
        self.net_rows, self.net_loading = [], False
        self.scanning = False
        self._popup_win, self._last_popup = None, 0.0
        self._notice_job = None

        self._build_sidebar()
        self._build_main()
        self.show("overview")
        if use_tray:
            self._start_tray()
        self.root.after(300, self._pump)
        self.root.after(1500, self._tick)
        self.root.protocol("WM_DELETE_WINDOW", self._on_window_close)

    # ------------------------------------------------------------------ fonts and styles
    def _make_fonts(self):
        avail = set(tkfont.families(self.root))
        ui = next((f for f in UI_FONTS if f in avail), None) or tkfont.nametofont("TkDefaultFont").actual("family")
        mono = next((f for f in MONO_FONTS if f in avail), None) or tkfont.nametofont("TkFixedFont").actual("family")
        self.F = {"ui": (ui, 10), "small": (ui, 9), "bold": (ui, 10, "bold"), "label": (ui, 9, "bold"),
                  "head": (ui, 22, "bold"), "brand": (ui, 14, "bold"), "mono": (mono, 10), "page": (ui, 16, "bold")}

    def _make_styles(self):
        s = ttk.Style(self.root)
        s.theme_use("clam")
        s.configure(".", background=T["bg"], foreground=T["text"], fieldbackground=T["panel"], font=self.F["ui"],
                    bordercolor=T["border"], lightcolor=T["border"], darkcolor=T["border"], troughcolor=T["panel"],
                    focuscolor=T["accent"], insertcolor=T["text"])
        s.configure("Side.TFrame", background=T["side"])
        s.configure("Panel.TFrame", background=T["panel"])
        s.configure("Side.TLabel", background=T["side"], foreground=T["text"])
        s.configure("Muted.TLabel", foreground=T["muted"], font=self.F["small"])
        s.configure("SideMuted.TLabel", background=T["side"], foreground=T["muted"], font=self.F["small"])
        s.configure("Panel.TLabel", background=T["panel"], foreground=T["text"])
        s.configure("PanelMuted.TLabel", background=T["panel"], foreground=T["muted"])
        s.configure("Treeview", background=T["panel"], fieldbackground=T["panel"], foreground=T["text"],
                    rowheight=27, borderwidth=0)
        s.map("Treeview", background=[("selected", T["selected"])], foreground=[("selected", T["text"])])
        s.configure("Treeview.Heading", background=T["raised"], foreground=T["muted"], font=self.F["label"],
                    relief="flat", padding=(8, 6))
        s.map("Treeview.Heading", background=[("active", T["raised"])])
        s.configure("TButton", background=T["raised"], foreground=T["text"], padding=(12, 6), borderwidth=1, relief="flat")
        s.map("TButton", background=[("active", T["border"]), ("disabled", T["bg"])],
              foreground=[("disabled", T["faint"])])
        s.configure("Primary.TButton", background=T["accent"], foreground=T["on_accent"], font=self.F["bold"])
        s.map("Primary.TButton", background=[("active", T["accent_dim"]), ("disabled", T["raised"])],
              foreground=[("disabled", T["faint"])])
        s.configure("Danger.TButton", background=T["side"], foreground=T["critical"], bordercolor=T["critical"])
        s.map("Danger.TButton", background=[("active", T["raised"])])
        s.configure("Nav.TButton", background=T["side"], foreground=T["muted"], anchor="w", padding=(18, 9), borderwidth=0)
        s.map("Nav.TButton", background=[("active", T["panel"])], foreground=[("active", T["text"])])
        s.configure("NavSel.TButton", background=T["panel"], foreground=T["text"], anchor="w", padding=(18, 9),
                    borderwidth=0, font=self.F["bold"])
        s.map("NavSel.TButton", background=[("active", T["panel"])])
        s.configure("TCombobox", fieldbackground=T["panel"], background=T["raised"], foreground=T["text"],
                    arrowcolor=T["muted"], padding=4)
        s.map("TCombobox", fieldbackground=[("readonly", T["panel"])], foreground=[("readonly", T["text"])])
        s.configure("TEntry", fieldbackground=T["panel"], foreground=T["text"], padding=5)
        s.configure("TRadiobutton", background=T["side"], foreground=T["text"])
        # An unselected option must look empty and the selected one filled in the accent colour; the default theme
        # draws the unselected one as a solid white disc, which reads as "selected".
        s.configure("TRadiobutton", indicatorbackground=T["panel"], indicatorforeground=T["accent"], indicatorsize=14)
        s.map("TRadiobutton", background=[("active", T["side"])],
              indicatorbackground=[("selected", T["accent"]), ("!selected", T["panel"])],
              indicatorforeground=[("selected", T["bg"]), ("!selected", T["panel"])])
        s.configure("Horizontal.TProgressbar", background=T["accent"], troughcolor=T["raised"], borderwidth=0)
        s.configure("Vertical.TScrollbar", background=T["raised"], troughcolor=T["panel"], arrowcolor=T["muted"])
        self.root.option_add("*TCombobox*Listbox.background", T["panel"])
        self.root.option_add("*TCombobox*Listbox.foreground", T["text"])
        self.root.option_add("*TCombobox*Listbox.selectBackground", T["selected"])

    # ------------------------------------------------------------------ small helpers
    def _label(self, parent, text="", style="TLabel", font=None, **kw):
        return ttk.Label(parent, text=text, style=style, font=font or self.F["ui"], **kw)

    def _tree(self, parent, columns, widths, height=10):
        wrap = ttk.Frame(parent, style="Panel.TFrame")
        tree = ttk.Treeview(wrap, columns=[c[0] for c in columns], show="headings", height=height, selectmode="browse")
        for (cid, title), w in zip(columns, widths):
            tree.heading(cid, text=title, anchor="w")
            tree.column(cid, width=w, anchor="w", stretch=True)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for sev, col in SEV_COLOR.items():
            tree.tag_configure(sev, foreground=col)
        return wrap, tree

    def _post(self, fn):
        self.calls.put(fn)

    def _bg(self, work, done):
        def run():
            try:
                res = work()
            except Exception as e:
                res = e
            self._post(lambda: done(res))
        threading.Thread(target=run, daemon=True).start()

    def _notice(self, text, tone="ok"):
        self.notice.config(text=text, foreground=T.get(tone, T["text"]))
        if self._notice_job:
            self.root.after_cancel(self._notice_job)
        self._notice_job = self.root.after(9000, lambda: self.notice.config(text=""))

    def _empty(self, tree_wrap, text):
        """Centered message shown over an empty table (empty, loading and error states)."""
        lbl = tk.Label(tree_wrap, text=text, bg=T["panel"], fg=T["muted"], font=self.F["ui"], wraplength=520, justify="center")
        return lbl

    @staticmethod
    def _set_empty(lbl, text):
        if text:
            lbl.config(text=text)
            lbl.place(relx=0.5, rely=0.45, anchor="center")
            lbl.lift()
        else:
            lbl.place_forget()

    # ------------------------------------------------------------------ sidebar
    def _build_sidebar(self):
        side = ttk.Frame(self.root, style="Side.TFrame", width=236)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        self._label(side, "DEFENDRA", "Side.TLabel", self.F["brand"]).pack(anchor="w", padx=18, pady=(20, 0))
        self._label(side, "Endpoint security", "SideMuted.TLabel").pack(anchor="w", padx=18, pady=(0, 14))

        box = ttk.Frame(side, style="Side.TFrame")
        box.pack(fill="x", padx=18, pady=(0, 12))
        self.status_head = self._label(box, "Starting", "Side.TLabel", self.F["bold"])
        self.status_head.pack(anchor="w")
        self.status_reason = self._label(box, "", "SideMuted.TLabel", wraplength=198, justify="left")
        self.status_reason.pack(anchor="w")

        self.nav_btn = {}
        for key, text in NAV:
            b = ttk.Button(side, text=text, style="Nav.TButton", command=lambda k=key: self.show(k))
            b.pack(fill="x")
            self.nav_btn[key] = b

        bottom = ttk.Frame(side, style="Side.TFrame")
        bottom.pack(side="bottom", fill="x", padx=18, pady=16)
        self.mode_var = tk.StringVar(value=self.engine.cfg["response_mode"])
        self._label(bottom, "Response mode", "Side.TLabel", self.F["label"]).pack(anchor="w")
        for value, text in (("alert_only", "Alert only"), ("auto", "Automatic response")):
            ttk.Radiobutton(bottom, text=text, value=value, variable=self.mode_var, style="TRadiobutton",
                            command=self._mode_changed).pack(anchor="w", pady=1)
        self.mode_hint = self._label(bottom, "", "SideMuted.TLabel", wraplength=198, justify="left")
        self.mode_hint.pack(anchor="w", pady=(4, 0))
        ttk.Button(bottom, text="Isolate host from network", style="Danger.TButton", command=self._isolate).pack(fill="x", pady=(14, 0))
        self._mode_changed(initial=True)

    def _mode_changed(self, initial=False):
        mode = self.mode_var.get()
        if mode == "auto" and not initial:
            ok = messagebox.askyesno("Automatic response",
                                     "In automatic mode Defendra will terminate processes, quarantine files and "
                                     "block external IPs when it detects HIGH or CRITICAL threats. "
                                     "False positives are possible. Enable it?")
            if not ok:
                self.mode_var.set(self.engine.cfg["response_mode"])
                return
        if not initial:
            self.engine.set_mode(mode)
        self.mode_hint.config(text="Detections raise alerts only. Nothing is changed on this machine." if mode == "alert_only"
                              else "HIGH and CRITICAL detections are contained automatically.")

    # ------------------------------------------------------------------ main area
    def _build_main(self):
        self.main = ttk.Frame(self.root)
        self.main.pack(side="left", fill="both", expand=True)
        self.notice = ttk.Label(self.main, text="", font=self.F["ui"])
        self.notice.pack(side="bottom", fill="x", padx=24, pady=(0, 10))
        self.pages = {}
        for key, builder in (("overview", self._build_overview), ("alerts", self._build_alerts),
                             ("processes", self._build_processes), ("network", self._build_network),
                             ("scanner", self._build_scanner)):
            f = ttk.Frame(self.main)
            builder(f)
            self.pages[key] = f

    def show(self, key):
        self.page = key
        for f in self.pages.values():
            f.pack_forget()
        self.pages[key].pack(fill="both", expand=True, padx=24, pady=(20, 6))
        for k, b in self.nav_btn.items():
            b.configure(style="NavSel.TButton" if k == key else "Nav.TButton")
        if key == "overview":
            self._refresh_overview()
        elif key == "alerts":
            self._render_alerts()
        elif key == "processes":
            self._load_processes()
        elif key == "network":
            self._load_network()

    def _page_title(self, parent, text, sub=""):
        self._label(parent, text, "TLabel", self.F["page"]).pack(anchor="w")
        if sub:
            self._label(parent, sub, "Muted.TLabel").pack(anchor="w", pady=(2, 0))
        ttk.Frame(parent, height=12).pack()

    # ---- overview ---------------------------------------------------------------------
    def _build_overview(self, f):
        self._page_title(f, "Overview", "Live state of every protection module on this machine.")
        top = ttk.Frame(f)
        top.pack(fill="x")
        left = ttk.Frame(top)
        left.pack(side="left", fill="both", expand=True)
        self._label(left, "Modules", "Muted.TLabel", self.F["label"]).pack(anchor="w", pady=(0, 4))
        w, self.health_tree = self._tree(left, [("module", "Module"), ("state", "State"), ("detail", "Detail")],
                                         [180, 90, 330], height=10)
        w.pack(fill="x")
        right = ttk.Frame(top)
        right.pack(side="left", fill="y", padx=(24, 0))
        self._label(right, "Alerts in the last 24 hours", "Muted.TLabel", self.F["label"]).pack(anchor="w", pady=(0, 4))
        self.bars = tk.Canvas(right, width=300, height=150, bg=T["panel"], highlightthickness=0)
        self.bars.pack()

        head = ttk.Frame(f)
        head.pack(fill="x", pady=(20, 4))
        self._label(head, "Needs attention", "Muted.TLabel", self.F["label"]).pack(side="left")
        ttk.Button(head, text="Acknowledge all", command=self._ack_all).pack(side="right")
        ttk.Button(head, text="Export report...", command=self._export_report).pack(side="right", padx=(0, 8))
        w, self.open_tree = self._tree(f, [("time", "Time"), ("sev", "Severity"), ("source", "Source"), ("title", "What happened")],
                                       [140, 90, 90, 520], height=6)
        w.pack(fill="both", expand=True)
        self.open_empty = self._empty(w, "")
        self.open_tree.bind("<Double-1>", lambda e: self.show("alerts"))

    def _refresh_overview(self):
        health = self.engine.health()
        self.health_tree.delete(*self.health_tree.get_children())
        for name, h in health.items():
            tag = {"running": "INFO", "limited": "MEDIUM", "error": "CRITICAL", "stopped": "HIGH"}[h["state"]]
            self.health_tree.insert("", "end", values=(MODULE_LABELS.get(name, name), STATE_LABEL[h["state"]], h["detail"]),
                                    tags=(tag if h["state"] != "running" else "",))
        counts = severity_counts(self.all_alerts, since=time.time() - 86400)
        self._draw_bars(counts)
        pending = open_alerts(self.all_alerts, self.ack_ts, self.engine.alerts.triage)
        self.open_tree.delete(*self.open_tree.get_children())
        for a in pending[:100]:
            self.open_tree.insert("", "end", values=(format_ts(a.ts), a.severity.title(), a.source, a.title), tags=(a.severity,))
        self._set_empty(self.open_empty, "" if pending else "Nothing needs attention. Alerts at HIGH or CRITICAL severity appear here until acknowledged.")

    def _draw_bars(self, counts):
        c = self.bars
        c.delete("all")
        peak = max(max(counts.values()), 1)
        rows = [s for s in SEV_ORDER if s != "INFO"]
        for i, sev in enumerate(rows):
            y = 14 + i * 34
            c.create_text(8, y + 8, text=sev.title(), anchor="w", fill=T["muted"], font=self.F["small"])
            x0, span = 86, 170
            c.create_rectangle(x0, y, x0 + span, y + 16, fill=T["raised"], outline="")
            n = counts[sev]
            if n:
                c.create_rectangle(x0, y, x0 + max(3, int(span * n / peak)), y + 16, fill=SEV_COLOR[sev], outline="")
            c.create_text(x0 + span + 10, y + 8, text=str(n), anchor="w", fill=T["text"], font=self.F["small"])

    def _export_report(self):
        from datetime import datetime
        from . import report
        path = filedialog.asksaveasfilename(
            parent=self.root, title="Export security report", defaultextension=".html",
            initialfile=f"defendra-report-{datetime.now():%Y-%m-%d}.html",
            filetypes=[("Web page", "*.html"), ("Markdown", "*.md"), ("JSON", "*.json")])
        if not path:
            return
        if report.format_for(path) is None:
            self._notice("Use a .html, .md or .json file name.", "high")
            return
        health = self.engine.health()

        def work():
            data = self.engine.alerts.history_since(time.time() - 14 * 86400)
            rep = report.build_report(data, health, 7, triage=self.engine.alerts.triage)
            return report.write_report(rep, path)

        def done(res):
            if isinstance(res, Exception):
                self._notice(f"Could not write the report ({type(res).__name__}).", "high")
            else:
                self._notice(f"Report saved to {res}")
        self._bg(work, done)

    def _ack_all(self):
        self.ack_ts = time.time()
        self._refresh_overview()
        self._update_status()

    # ---- alerts -------------------------------------------------------------------
    def _build_alerts(self, f):
        self._page_title(f, "Alerts", "Everything the modules have raised. Select a row to see detail and available actions.")
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(0, 8))
        self.sev_var, self.src_var, self.q_var = tk.StringVar(value="All"), tk.StringVar(value="All"), tk.StringVar()
        ttk.Combobox(bar, textvariable=self.sev_var, values=SEVERITY_FILTERS, state="readonly", width=17).pack(side="left", padx=(0, 8))
        ttk.Combobox(bar, textvariable=self.src_var, values=SOURCES, state="readonly", width=11).pack(side="left", padx=(0, 8))
        ent = ttk.Entry(bar, textvariable=self.q_var, width=18)
        ent.pack(side="left")
        self._label(bar, "Search", "Muted.TLabel").pack(side="left", padx=8)
        self.group_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar, text="Group repeats", variable=self.group_var).pack(side="left", padx=(8, 0))
        for v in (self.sev_var, self.src_var, self.q_var, self.group_var):
            v.trace_add("write", lambda *a: self._render_alerts())

        w, self.alert_tree = self._tree(f, [("time", "Time"), ("sev", "Severity"), ("source", "Source"), ("title", "What happened"),
                                            ("status", "Status")],
                                        [140, 100, 110, 400, 110], height=8)
        w.pack(fill="both", expand=True)
        self.alert_empty = self._empty(w, "")
        self.alert_tree.bind("<<TreeviewSelect>>", lambda e: self._alert_selected())

        det = ttk.Frame(f, style="Panel.TFrame")
        det.pack(fill="x", pady=(10, 0))
        self.detail = tk.Text(det, height=5, bg=T["panel"], fg=T["text"], font=self.F["mono"], relief="flat", wrap="word",
                              padx=12, pady=8, highlightthickness=0, state="disabled")
        self.detail.pack(fill="x")
        acts = ttk.Frame(f)
        acts.pack(fill="x", pady=(8, 0))
        self.btn_kill = ttk.Button(acts, text="Terminate process", command=self._act_kill)
        self.btn_quar = ttk.Button(acts, text="Quarantine file", command=self._act_quarantine)
        self.btn_block = ttk.Button(acts, text="Block IP address", command=self._act_block)
        for b in (self.btn_kill, self.btn_quar, self.btn_block):
            b.pack(side="left", padx=(0, 8))
            b.state(["disabled"])
        tri = ttk.Frame(f)
        tri.pack(fill="x", pady=(8, 0))
        self.btn_ack = ttk.Button(tri, text="Acknowledge", command=self._tri_ack)
        self.btn_snooze1 = ttk.Button(tri, text="Snooze 1 hour", command=lambda: self._tri_snooze(3600))
        self.btn_snooze24 = ttk.Button(tri, text="Snooze 24 hours", command=lambda: self._tri_snooze(86400))
        self.btn_unsnooze = ttk.Button(tri, text="Stop snoozing", command=self._tri_unsnooze)
        self.btn_note = ttk.Button(tri, text="Add note...", command=self._tri_note)
        for b in (self.btn_ack, self.btn_snooze1, self.btn_snooze24, self.btn_unsnooze, self.btn_note):
            b.pack(side="left", padx=(0, 8))
            b.state(["disabled"])

    def _render_alerts(self):
        shown = filter_alerts(self.all_alerts, self.sev_var.get(), self.src_var.get(), self.q_var.get())
        self.alert_tree.delete(*self.alert_tree.get_children())
        self.row_alert = {}
        tri = self.engine.alerts.triage
        if self.group_var.get():
            for gp in group_alerts(shown)[:500]:
                a = gp["alert"]
                title = a.title if gp["count"] == 1 else f"{a.title}  (x{gp['count']})"
                iid = self.alert_tree.insert("", "end", values=(format_ts(a.ts), gp["severity"].title(), a.source, title, tri.label(a)),
                                             tags=(gp["severity"],))
                self.row_alert[iid] = a
        else:
            for a in shown[:500]:
                iid = self.alert_tree.insert("", "end", values=(format_ts(a.ts), a.severity.title(), a.source, a.title, tri.label(a)),
                                             tags=(a.severity,))
                self.row_alert[iid] = a
        active = self.sev_var.get() != "All" or self.src_var.get() != "All" or bool(self.q_var.get().strip())
        health_ok = all(h["state"] == "running" for h in self.engine.health().values())
        self._set_empty(self.alert_empty, alerts_empty_message(len(self.all_alerts), len(shown), active, health_ok))
        self._alert_selected()

    def _selected_alert(self):
        sel = self.alert_tree.selection()
        return self.row_alert.get(sel[0]) if sel else None

    def _alert_selected(self):
        a = self._selected_alert()
        self.detail.config(state="normal")
        self.detail.delete("1.0", "end")
        if a is None:
            self.detail.insert("end", "Select an alert to see its detail.")
        else:
            lines = [f"{a.title}", f"{format_ts(a.ts)}   {a.severity.title()}   {a.source}"]
            if a.detail:
                lines.append(a.detail)
            for label, val in (("Process", a.pid), ("Path", a.path), ("Remote IP", a.remote_ip)):
                if val:
                    lines.append(f"{label}: {val}")
            if a.technique:
                lines.append(f"ATT&CK: {a.technique}")
            note = self.engine.alerts.triage.note_for(a)
            if note:
                lines.append(f"Note: {note}")
            self.detail.insert("end", "\n".join(lines))
        self.detail.config(state="disabled")
        for btn in (self.btn_ack, self.btn_note):
            btn.state(["!disabled"] if a else ["disabled"])
        can_snooze = bool(a) and a.level < 4                      # CRITICAL alerts are never snoozed
        for btn in (self.btn_snooze1, self.btn_snooze24):
            btn.state(["!disabled"] if can_snooze else ["disabled"])
        self.btn_unsnooze.state(["!disabled"] if a and self.engine.alerts.triage.label(a) == "Snoozed" else ["disabled"])
        acts = available_actions(a)
        for name, btn in (("kill", self.btn_kill), ("quarantine", self.btn_quar), ("block", self.btn_block)):
            btn.state(["!disabled"] if name in acts else ["disabled"])

    def _tri_done(self, ok, text):
        if not ok:
            self._notice("Could not save the change: " + (self.engine.alerts.triage.problem or "unknown error"), "high")
        else:
            self._notice(text)
        self._render_alerts()
        self._update_status()

    def _tri_ack(self):
        a = self._selected_alert()
        if a:
            self._tri_done(self.engine.alerts.triage.acknowledge(a), "Acknowledged. Later repeats of this alert will count again.")

    def _tri_snooze(self, seconds):
        a = self._selected_alert()
        if a:
            ok = self.engine.alerts.triage.snooze(a, seconds)
            self._tri_done(ok, "Snoozed. It is still recorded and audited, but will not notify you.")

    def _tri_unsnooze(self):
        a = self._selected_alert()
        if a:
            self._tri_done(self.engine.alerts.triage.unsnooze(a), "Snooze removed.")

    def _tri_note(self):
        a = self._selected_alert()
        if not a:
            return
        from tkinter import simpledialog
        text = simpledialog.askstring("Note", "Note for this alert (kept for any repeat of it):",
                                      initialvalue=self.engine.alerts.triage.note_for(a), parent=self.root)
        if text is not None:
            self._tri_done(self.engine.alerts.triage.set_note(a, text), "Note saved.")

    def _act_kill(self):
        a = self._selected_alert()
        if a and a.pid and messagebox.askyesno("Terminate process", f"Terminate process {a.pid} and its child processes?"):
            self._bg(lambda: self.engine.response.kill_process(a.pid, "manual action", force=True),
                     lambda ok: self._result(ok, "Process terminated.", "Could not terminate it. It may have exited, be protected, or need elevated rights."))

    def _act_quarantine(self):
        a = self._selected_alert()
        if a and a.path and messagebox.askyesno("Quarantine file", self._quarantine_prompt(a.path)):
            self._bg(lambda: self.engine.response.quarantine_file(a.path, a.title, force=True),
                     lambda r: self._result(bool(r) and not isinstance(r, Exception), "File moved to quarantine.", "Could not quarantine the file."))

    def _quarantine_prompt(self, path):
        """Confirmation text. A system or program file gets a stronger warning: removing it can break the computer."""
        text = f"Move this file to quarantine?\n\n{path}"
        if not self.engine.response.quarantine_allowed(path):
            text += ("\n\nWARNING: this is an operating-system or program file (or Defendra's own). Moving it can stop programs "
                     "or Windows/Linux itself from working. Continue only if you are sure it is malicious.")
        return text

    def _act_block(self):
        a = self._selected_alert()
        if a and a.remote_ip and messagebox.askyesno("Block IP address", f"Block {a.remote_ip} at the firewall?\nThis needs administrator or root rights."):
            self._bg(lambda: self.engine.response.block_ip(a.remote_ip, "manual action", force=True),
                     lambda ok: self._result(ok, "IP address blocked.", "Could not block it. Run Defendra as administrator or root."))

    def _result(self, ok, good, bad):
        ok = ok is True or (ok and not isinstance(ok, Exception))
        self._notice(good if ok else bad, "ok" if ok else "critical")
        self._alert_selected()

    # ---- processes ------------------------------------------------------------------
    def _build_processes(self, f):
        self._page_title(f, "Processes", "Running processes, busiest first.")
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(0, 8))
        self.proc_q = tk.StringVar()
        ttk.Entry(bar, textvariable=self.proc_q, width=34).pack(side="left")
        self.proc_q.trace_add("write", lambda *a: self._render_processes())
        self._label(bar, "Search name, user, path or PID", "Muted.TLabel").pack(side="left", padx=8)
        self.proc_status = self._label(bar, "", "Muted.TLabel")
        self.proc_status.pack(side="right")
        w, self.ptree = self._tree(f, [("pid", "PID"), ("name", "Name"), ("user", "User"), ("cpu", "CPU %"), ("exe", "Path")],
                                   [70, 190, 130, 70, 520], height=14)
        w.pack(fill="both", expand=True)
        self.proc_empty = self._empty(w, "")
        acts = ttk.Frame(f)
        acts.pack(fill="x", pady=(8, 0))
        ttk.Button(acts, text="Terminate selected", command=self._kill_selected).pack(side="left")

    def _load_processes(self):
        if self.proc_loading:
            return
        self.proc_loading = True
        if not self.proc_rows:
            self._set_empty(self.proc_empty, "Reading the process list...")

        def work():
            return [p.info for p in psutil.process_iter(["pid", "name", "username", "cpu_percent", "exe"])]

        def done(res):
            self.proc_loading = False
            if isinstance(res, Exception):
                self.proc_status.config(text="")
                self._set_empty(self.proc_empty, f"Could not read the process list: {res}")
                return
            self.proc_rows = res
            self._render_processes()
        self._bg(work, done)

    def _render_processes(self):
        rows = filter_processes(self.proc_rows, self.proc_q.get())
        self.ptree.delete(*self.ptree.get_children())
        for r in rows:
            self.ptree.insert("", "end", values=(r["pid"], r["name"] or "", r["username"] or "",
                                                 f"{r['cpu_percent'] or 0:.1f}", r["exe"] or ""))
        self.proc_status.config(text=f"{len(rows)} of {len(self.proc_rows)} processes")
        self._set_empty(self.proc_empty, "" if rows else ("No process matches the search." if self.proc_rows else "No processes could be listed."))

    def _kill_selected(self):
        sel = self.ptree.selection()
        if not sel:
            self._notice("Select a process first.", "muted")
            return
        pid = int(self.ptree.item(sel[0])["values"][0])
        if messagebox.askyesno("Terminate process", f"Terminate process {pid} and its child processes?"):
            self._bg(lambda: self.engine.response.kill_process(pid, "manual action", force=True),
                     lambda ok: (self._result(ok, "Process terminated.", "Could not terminate it. It may be protected or need elevated rights."),
                                 self._load_processes()))

    # ---- network --------------------------------------------------------------------
    def _build_network(self, f):
        self._page_title(f, "Network", "Established and pending connections with a remote host.")
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(0, 8))
        self.net_q = tk.StringVar()
        ttk.Entry(bar, textvariable=self.net_q, width=34).pack(side="left")
        self.net_q.trace_add("write", lambda *a: self._render_network())
        self._label(bar, "Search process or address", "Muted.TLabel").pack(side="left", padx=8)
        self.net_status = self._label(bar, "", "Muted.TLabel")
        self.net_status.pack(side="right")
        w, self.ntree = self._tree(f, [("proc", "Process"), ("local", "Local address"), ("remote", "Remote address"), ("state", "State")],
                                   [200, 240, 280, 140], height=14)
        w.pack(fill="both", expand=True)
        self.net_empty = self._empty(w, "")
        acts = ttk.Frame(f)
        acts.pack(fill="x", pady=(8, 0))
        ttk.Button(acts, text="Block selected remote IP", command=self._block_selected).pack(side="left")

    def _load_network(self):
        if self.net_loading:
            return
        self.net_loading = True
        if not self.net_rows:
            self._set_empty(self.net_empty, "Reading connections...")

        def work():
            rows = []
            for c in self.engine.network.connections():
                if not c.raddr:
                    continue
                try:
                    name = psutil.Process(c.pid).name() if c.pid else "unknown"
                except psutil.Error:
                    name = "unknown"
                rows.append((name, f"{c.laddr.ip}:{c.laddr.port}", f"{c.raddr.ip}:{c.raddr.port}", c.status))
            return rows

        def done(res):
            self.net_loading = False
            if isinstance(res, Exception):
                self._set_empty(self.net_empty, f"Could not read connections: {res}")
                return
            self.net_rows = res
            self._render_network()
        self._bg(work, done)

    def _render_network(self):
        rows = filter_connections(self.net_rows, self.net_q.get())
        self.ntree.delete(*self.ntree.get_children())
        for r in rows:
            self.ntree.insert("", "end", values=r)
        note = self.engine.network.limited
        self.net_status.config(text=f"{len(rows)} connections" + (f". {note}." if note else ""))
        self._set_empty(self.net_empty, "" if rows else ("No connection matches the search." if self.net_rows else "No remote connections right now."))

    def _block_selected(self):
        sel = self.ntree.selection()
        if not sel:
            self._notice("Select a connection first.", "muted")
            return
        ip = str(self.ntree.item(sel[0])["values"][2]).rsplit(":", 1)[0]
        if not is_public_ip(ip):
            self._notice("That address is on a private network; Defendra only blocks public addresses.", "medium")
            return
        if messagebox.askyesno("Block IP address", f"Block {ip} at the firewall?\nThis needs administrator or root rights."):
            self._bg(lambda: self.engine.response.block_ip(ip, "manual action", force=True),
                     lambda ok: self._result(ok, "IP address blocked.", "Could not block it. Run Defendra as administrator or root."))

    # ---- scanner --------------------------------------------------------------------
    def _build_scanner(self, f):
        self._page_title(f, "Malware scan", "Scan a file or folder with the built-in engine plus any real engines found (ClamAV, YARA).")
        bar = ttk.Frame(f)
        bar.pack(fill="x", pady=(0, 8))
        self.scan_btns = [
            ttk.Button(bar, text="Scan folder", style="Primary.TButton", command=self._scan_folder),
            ttk.Button(bar, text="Scan file", command=self._scan_file),
            ttk.Button(bar, text="Scan Downloads, Desktop and temp", command=self._quick_scan),
        ]
        for b in self.scan_btns:
            b.pack(side="left", padx=(0, 8))
        self.scan_status = self._label(f, "No scan has been run in this session.", "Muted.TLabel")
        self.scan_status.pack(anchor="w", pady=(0, 4))
        self.progress = ttk.Progressbar(f, mode="indeterminate", length=260)
        w, self.scan_tree = self._tree(f, [("sev", "Severity"), ("finding", "Finding"), ("path", "Path")], [90, 330, 560], height=12)
        w.pack(fill="both", expand=True, pady=(6, 0))
        self.scan_empty = self._empty(w, "Results appear here after a scan.")
        self._set_empty(self.scan_empty, "Results appear here after a scan.")
        self.scan_rows = {}
        self.btn_scan_quar = ttk.Button(f, text="Quarantine selected file", command=self._quarantine_scan_row)
        self.btn_scan_quar.pack(anchor="w", pady=(8, 0))

    def _scan_folder(self):
        d = filedialog.askdirectory()
        if d:
            self._run_scan([d])

    def _scan_file(self):
        p = filedialog.askopenfilename()
        if p:
            self._run_scan([p])

    def _quick_scan(self):
        dirs = self.engine.cfg.get("scan_dirs") or []
        if not dirs:
            self._notice("No scan folders are configured in ~/.defendra/config.json.", "medium")
            return
        self._run_scan(dirs)

    def _run_scan(self, paths):
        if self.scanning:
            return
        self.scanning = True
        self.scan_tree.delete(*self.scan_tree.get_children())
        self.scan_rows = {}
        self._set_empty(self.scan_empty, "")
        for b in self.scan_btns:
            b.state(["disabled"])
        self.progress.pack(anchor="w", after=self.scan_status, pady=(0, 4))
        self.progress.start(14)
        self.scan_status.config(text="Scanning...")
        scanner = self.engine.scanner
        skipped0 = scanner.skipped

        def work():
            count = 0
            hits = []

            def prog(path):
                nonlocal count
                count += 1
                if count % 25 == 0:
                    self._post(lambda c=count, p=path: self.scan_status.config(text=f"Scanning. {c} files checked. {p[-80:]}"))
            for p in paths:
                hits += scanner.scan_path(p, prog)
            return count, hits, scanner.skipped - skipped0

        def done(res):
            self.scanning = False
            self.progress.stop()
            self.progress.pack_forget()
            for b in self.scan_btns:
                b.state(["!disabled"])
            if isinstance(res, Exception):
                self.scan_status.config(text=f"The scan stopped with an error: {res}")
                self._set_empty(self.scan_empty, "The scan did not finish. Check the path and your permissions, then try again.")
                return
            count, hits, skipped = res
            for h in hits:
                iid = self.scan_tree.insert("", "end", values=(h.severity.title(), h.name, h.path), tags=(h.severity,))
                self.scan_rows[iid] = h
            tail = f" {skipped} could not be read." if skipped else ""
            self.scan_status.config(text=f"Finished. {count} files checked, {len(hits)} detections.{tail}")
            self._set_empty(self.scan_empty, "" if hits else "No threats found in the files that could be read.")
        self._bg(work, done)

    def _quarantine_scan_row(self):
        sel = self.scan_tree.selection()
        if not sel:
            self._notice("Select a detection first.", "muted")
            return
        h = self.scan_rows[sel[0]]
        if messagebox.askyesno("Quarantine file", self._quarantine_prompt(h.path)):
            def done(r):
                ok = bool(r) and not isinstance(r, Exception)
                if ok:
                    self.scan_tree.delete(sel[0])
                self._notice("File moved to quarantine." if ok else "Could not quarantine the file.", "ok" if ok else "critical")
            self._bg(lambda: self.engine.response.quarantine_file(h.path, h.name, force=True), done)

    # ------------------------------------------------------------------ live updates
    def _pump(self):
        try:
            while True:
                call = self.calls.get_nowait()
                try:
                    call()
                except Exception as e:             # one failing callback must not stop the live updates for good
                    self._notice(f"Something went wrong updating the window ({type(e).__name__}).", "high")
        except queue.Empty:
            pass
        fresh = []
        try:
            while True:
                a = self.q.get_nowait()
                key = (a.ts, a.source, a.title)
                if key not in self._seen:
                    self._seen.add(key)
                    self.all_alerts.insert(0, a)
                    fresh.append(a)
        except queue.Empty:
            pass
        if fresh:
            del self.all_alerts[2000:]
            if len(self._seen) > 5000:             # keep only keys of alerts still listed, so this set cannot grow for ever
                self._seen = {(x.ts, x.source, x.title) for x in self.all_alerts}
            self._update_status()
            if self.page == "alerts":
                self._render_alerts()
            elif self.page == "overview":
                self._refresh_overview()
            crit = next((a for a in fresh if a.level >= 4), None)
            if crit:
                self._show_popup(crit)
        self.root.after(300, self._pump)

    def _tick(self):
        self._update_status()
        if self.page == "overview":
            self._refresh_overview()
        elif self.page == "processes":
            self._load_processes()
        elif self.page == "network":
            self._load_network()
        self.root.after(5000 if self.page in ("processes", "network") else 2500, self._tick)

    def _update_status(self):
        if self.tray:
            self.tray.refresh()
        head, reason, tone = overall_status(self.engine.health(), self.all_alerts, self.ack_ts, self.engine.alerts.triage)
        self.status_head.config(text=head, foreground=T[tone])
        self.status_reason.config(text=reason)
        self.root.title(f"Defendra: {head}")

    def _show_popup(self, a):
        now = time.time()
        if now - self._last_popup < 10 or (self._popup_win is not None and self._popup_win.winfo_exists()):
            return
        self._last_popup = now
        if self.tray and self.root.state() == "withdrawn":
            self.tray.notify("Defendra: critical alert", a.title)
            return
        self.root.bell()
        w = tk.Toplevel(self.root)
        self._popup_win = w
        w.title("Defendra: critical alert")
        w.configure(bg=T["panel"])
        w.attributes("-topmost", True)
        w.resizable(False, False)
        tk.Label(w, text="Critical alert", bg=T["panel"], fg=T["critical"], font=self.F["bold"]).pack(anchor="w", padx=20, pady=(18, 2))
        tk.Label(w, text=a.title, bg=T["panel"], fg=T["text"], font=self.F["page"], wraplength=460, justify="left").pack(anchor="w", padx=20)
        if a.detail:
            tk.Label(w, text=a.detail[:400], bg=T["panel"], fg=T["muted"], font=self.F["ui"], wraplength=460, justify="left").pack(anchor="w", padx=20, pady=(6, 0))
        row = ttk.Frame(w, style="Panel.TFrame")
        row.pack(anchor="e", padx=20, pady=18)
        ttk.Button(row, text="Dismiss", command=w.destroy).pack(side="right")
        ttk.Button(row, text="Open alerts", style="Primary.TButton",
                   command=lambda: (w.destroy(), self.root.deiconify(), self.root.lift(), self.show("alerts"))).pack(side="right", padx=(0, 8))
        w.update_idletasks()                                    # bottom-right corner like a notification, not over the page being read
        x, y = popup_position(w.winfo_screenwidth(), w.winfo_screenheight(), w.winfo_reqwidth(), w.winfo_reqheight())
        w.geometry(f"+{x}+{y}")

    # ------------------------------------------------------------------ emergency + shutdown
    def _isolate(self):
        if not messagebox.askyesno("Isolate host", "Disable every network interface on this computer?\n"
                                   "You will lose all connectivity until you re-enable them yourself."):
            return
        self._bg(lambda: self.engine.response.isolate_network(force=True),
                 lambda ok: self._notice("Host isolated. Re-enable your network adapters to reconnect." if ok is True
                                         else "Could not isolate the host. Run Defendra as administrator or root.",
                                         "ok" if ok is True else "critical"))

    # ------------------------------------------------------------------ tray
    def _start_tray(self):
        from .tray import Tray
        try:
            self.tray = Tray(self.engine, lambda: self.all_alerts, lambda: self.ack_ts,
                             on_open=lambda: self._post(self._restore), on_quit=lambda: self._post(self._close))
            self.tray.start()
        except Exception as e:                                  # missing libs, no display, no tray host
            self.tray = None
            self.tray_note = str(e)
            self._notice(f"Running without a tray icon. {e}", "medium")

    def _restore(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def _on_window_close(self):
        if self.tray:
            self.root.withdraw()        # keep monitoring; the tray icon reopens the window
            self.tray.notify("Defendra is still running", "Protection continues in the background.")
        else:
            self._close()

    def _close(self):
        if self._quitting:
            return
        self._quitting = True
        if self.tray:
            self.tray.stop()
        self.engine.stop()
        self.root.destroy()

    def run(self):
        self.root.mainloop()
        if self._tray_requested:
            # pystray leaves a non-daemon setup thread behind when no tray host exists, which would keep
            # the process alive after quit. Everything is already stopped and the alert DB commits per alert.
            import os
            os._exit(0)
