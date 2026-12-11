"""Adapters that plug established security tools into Defendra's alerts, dashboard and response.

Defendra does not re-implement these engines. It runs them, reads what they report, and turns it into
Defendra alerts:

  Microsoft Defender  built-in antivirus: detections and protection status        (Windows)
  Sysmon              process-creation and network telemetry, in real time          (Windows)
  Suricata            network intrusion detection, reads its eve.json log
  osquery             new startup items, scheduled tasks and auto-start services     (Windows)
  YARA                rule-based file scanning of everything the malware scanner checks
  ClamAV              signature scanning of new files and of manual scans

Every adapter is optional. With the default setting "auto" an adapter is only used when its tool is found,
so a missing tool never produces noise. Set an adapter to "off" to disable it, or "on" to show it in the
dashboard as limited even when the tool is missing. See `python main.py --check-tools`.
"""
import os
import shutil
import subprocess
import threading

from .. import config

CREATE_NO_WINDOW = 0x08000000


def run(cmd, timeout=60):
    """Run a command without a console window. Returns (exit_code, stdout, stderr). Never uses a shell."""
    kw = {"creationflags": CREATE_NO_WINDOW} if config.IS_WINDOWS else {}
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                       timeout=timeout, **kw)
    return p.returncode, p.stdout or "", p.stderr or ""


def program_dirs(*names):
    """Candidate install folders under Program Files for the given product folder names."""
    bases = [os.environ.get(k) for k in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)")]
    return [os.path.join(b, n) for b in bases if b for n in names]


def find_exe(names, extra_dirs=()):
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    for d in extra_dirs:
        for n in names:
            candidate = os.path.join(d, n)
            if os.path.isfile(candidate):
                return candidate
    return None


class Integration:
    """A background adapter. Subclasses set name/label/poll_seconds and implement detect() and poll()."""
    name = ""
    label = ""
    poll_seconds = 5

    def __init__(self, cfg, alerts, responder=None):
        self.cfg, self.alerts, self.responder = cfg, alerts, responder
        self.note = None          # a standing limitation, for example "Real-time protection is off"
        self.error = None         # the last poll failure, cleared by the next successful poll
        self._stop = threading.Event()

    @property
    def limited(self):
        return self.error or self.note

    @classmethod
    def detect(cls, cfg):
        """Return (found, detail). Must not raise and must not change anything."""
        return False, "not implemented"

    def poll(self):
        raise NotImplementedError

    def run(self):
        while not self._stop.is_set():
            try:
                self.poll()
                self.error = None
            except Exception as e:                                   # one bad poll must not end the module
                self.error = f"{type(e).__name__}: {e}"[:160]
            self._stop.wait(self.poll_seconds)

    def stop(self):
        self._stop.set()


def build(cfg, alerts, responder, scanner):
    """Create the adapters that are enabled and available.

    Returns (modules, active) where `modules` maps a health name to a background adapter and `active` is a
    list of human-readable names of everything that was switched on, including the scanner plug-ins.
    """
    from .clamav import ClamAV
    from .defender import Defender
    from .osquery import Osquery
    from .suricata import Suricata
    from .sysmon import Sysmon
    from .yara_engine import YaraEngine

    modes = cfg.get("integrations") or {}

    def mode(key):
        return str(modes.get(key, "auto")).lower()

    modules, active = {}, []
    for cls in (Defender, Sysmon, Suricata, Osquery):
        m = mode(cls.name.lower())
        if m == "off":
            continue
        found, detail = cls.detect(cfg)
        if found or m == "on":
            mod = cls(cfg, alerts, responder)
            if not found:
                mod.note = detail
            modules[cls.name] = mod
            active.append(cls.label)

    if mode("yara") != "off":
        yara_engine = YaraEngine(cfg)
        if yara_engine.rules:
            scanner.extra_engines.append(yara_engine.scan_file)
            active.append(f"YARA ({yara_engine.count} rule files)")
    if mode("clamav") != "off":
        clam = ClamAV(cfg)
        if clam.exe:
            scanner.batch_engines.append(clam.scan_files)
            active.append("ClamAV")
    return modules, active


def check_tools(cfg):
    """Rows of (name, found, detail, where_to_get_it) for `python main.py --check-tools`."""
    from .clamav import ClamAV
    from .defender import Defender
    from .osquery import Osquery
    from .suricata import Suricata
    from .sysmon import Sysmon
    from .yara_engine import YaraEngine

    rows = []
    hints = {
        "DEFENDER": "Built into Windows 10 and 11",
        "SYSMON": "https://learn.microsoft.com/sysinternals/downloads/sysmon (install with a maintained config such as github.com/SwiftOnSecurity/sysmon-config)",
        "SURICATA": "https://suricata.io/download/ (needs Npcap; enable EVE JSON output, see https://docs.suricata.io/en/latest/output/eve/eve-json-output.html)",
        "OSQUERY": "https://osquery.readthedocs.io/en/latest/installation/install-windows/",
    }
    for cls in (Defender, Sysmon, Suricata, Osquery):
        found, detail = cls.detect(cfg)
        rows.append((cls.label, found, detail, "" if found else hints[cls.name]))
    y = YaraEngine(cfg)
    rows.append(("YARA", bool(y.rules), f"{y.count} rule files loaded" if y.rules else (y.note or "no rules"),
                 "" if y.rules else "pip install yara-python, then put .yar files in " + str(cfg.get("yara_rules_dir"))
                 + " (for example from github.com/Yara-Rules/rules or github.com/Neo23x0/signature-base)"))
    c = ClamAV(cfg)
    rows.append(("ClamAV", bool(c.exe), c.exe or "clamscan not found",
                 "" if c.exe else "https://www.clamav.net/download (then run freshclam once to download signatures)"))
    return rows
