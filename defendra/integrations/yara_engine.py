"""YARA: the standard rule language for describing malware families, via the yara-python package.

Rules are ordinary `.yar` / `.yara` files in the rules folder (default ~/.defendra/yara), for example the
community collections at github.com/Yara-Rules/rules or github.com/Neo23x0/signature-base. Each file is
compiled on its own so that one broken community rule cannot disable the rest.
"""
from pathlib import Path

from ..malware_scanner import Finding

try:
    import yara
except Exception:                      # not installed, or the native library failed to load
    yara = None

_NAMED = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def rule_severity(meta):
    """Read severity from rule metadata: a name (severity = "high") or a 0-100 score (score = 80)."""
    meta = meta or {}
    raw = meta.get("severity")
    if isinstance(raw, str) and raw.strip().upper() in _NAMED:
        return raw.strip().upper()
    score = meta.get("score")
    try:
        score = int(score)
    except (TypeError, ValueError):
        return "HIGH"
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


class YaraEngine:
    label = "YARA"

    def __init__(self, cfg):
        self.cfg = cfg
        self.rules = None
        self.count = 0
        self.failed = []
        self.note = None
        self.load()

    def load(self):
        if yara is None:
            self.note = "yara-python is not installed (pip install yara-python)"
            return
        folder = Path(self.cfg.get("yara_rules_dir") or "")
        if not folder.is_dir():
            self.note = f"rules folder not found: {folder}"
            return
        files = sorted(list(folder.rglob("*.yar")) + list(folder.rglob("*.yara")))
        sources = {}
        for i, p in enumerate(files):
            try:
                yara.compile(filepath=str(p))
                sources[f"f{i}"] = str(p)
            except Exception:
                self.failed.append(p.name)
        if not sources:
            self.note = f"no usable .yar files in {folder}"
            return
        try:
            self.rules = yara.compile(filepaths=sources)
        except Exception as e:                       # each file compiled alone, but not together (shared includes, externals)
            self.note = f"YARA rules could not be combined ({type(e).__name__}); YARA scanning is off"
            return
        self.count = len(sources)

    def scan_file(self, path):
        if not self.rules:
            return []
        try:
            matches = self.rules.match(str(path), timeout=20)
        except Exception:
            return []
        out = []
        for m in matches:
            meta = getattr(m, "meta", None) or {}
            out.append(Finding(rule_severity(meta), "yara", f"YARA: {m.rule}", path,
                               str(meta.get("description", ""))[:200]))
        return out
