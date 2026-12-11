"""ClamAV: open-source antivirus signature engine, run through its `clamscan` command.

clamscan loads its whole signature database on every start, which takes seconds. Defendra therefore never
calls it once per file: it hands over a batch (a file list) per scan.
"""
import os
import tempfile

from . import find_exe, program_dirs, run
from ..malware_scanner import Finding


def parse_clamscan(output):
    """Lines look like `C:\\Users\\a\\Downloads\\x.exe: Win.Trojan.Agent-123 FOUND`. Returns [(path, signature)]."""
    hits = []
    for line in output.splitlines():
        line = line.strip()
        if not line.endswith(" FOUND"):
            continue
        path, sep, signature = line[:-len(" FOUND")].rpartition(": ")
        if sep and path and signature:
            hits.append((path, signature))
    return hits


def severity_for(signature):
    """PUA (potentially unwanted) and heuristic hits are weaker evidence than a named malware signature."""
    s = signature.lower()
    return "MEDIUM" if s.startswith(("pua.", "heuristics.")) or "heuristic" in s else "HIGH"


class ClamAV:
    label = "ClamAV"

    def __init__(self, cfg):
        self.cfg = cfg
        self.note = None
        self.exe = find_exe(["clamscan.exe", "clamscan"], program_dirs("ClamAV"))

    def scan_files(self, paths):
        """Scan a batch of files. Returns Findings. Sets self.note when ClamAV itself reports a problem."""
        if not self.exe or not paths:
            return []
        fd, list_path = tempfile.mkstemp(suffix=".txt")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write("\n".join(str(p) for p in paths))
            code, out, err = run([self.exe, "--no-summary", "--infected", f"--file-list={list_path}"], timeout=900)
        finally:
            try:
                os.unlink(list_path)
            except OSError:
                pass
        hits = parse_clamscan(out)
        if code == 2 and not hits:
            lines = (err or out).strip().splitlines()
            # The usual cause is a missing signature database: run freshclam once.
            self.note = "ClamAV could not scan: " + (lines[-1][:140] if lines else "unknown error")
            return []
        self.note = None
        return [Finding(severity_for(sig), "clamav", f"ClamAV: {sig}", path, "ClamAV signature match")
                for path, sig in hits]
