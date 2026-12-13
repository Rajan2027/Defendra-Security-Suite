"""Automated incident response: kill, quarantine, block IP, ransomware containment.

Safety first: default mode is "alert_only". In "auto" mode, protected/system processes are never
killed, Defendra never kills itself or its parent chain, automatic quarantine never moves operating-system
or program files, and every action is logged as an alert.
"""
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

import psutil

from . import config
from .alerts import Alert
from .util import atomic_write_text, is_internet_host

# Firewall tools say this when asked to remove a rule or element that is already gone (for example an nft element whose timeout
# the kernel already enforced). Removing something that is absent is success, otherwise the block would be retried forever.
_ALREADY_GONE = ("no such file", "does not exist", "no rules match", "bad rule", "not found", "no such element")


class ResponseEngine:
    def __init__(self, cfg, alerts):
        self.cfg, self.alerts = cfg, alerts
        self._blocked = self._load_blocks()            # ip -> time blocked; persisted so expiry survives a restart
        self._block_lock = threading.RLock()           # detectors, the self-protection timer and the GUI all touch the block table
        self._nft_ready = False

    @property
    def auto(self):
        return self.cfg.get("response_mode") == "auto"

    def _log(self, title, detail="", **kw):
        self.alerts.emit(Alert("INFO", "RESPONSE", title, detail, **kw))

    # ---- process --------------------------------------------------------
    def _protected(self, proc):
        me = psutil.Process()
        if proc.pid in {me.pid, os.getppid(), 0, 1, 4}:
            return True
        if proc.pid in {p.pid for p in me.parents()}:
            return True
        if proc.name().lower() not in {n.lower() for n in self.cfg["protected_process_names"]}:
            return False
        try:
            exe = proc.exe()
        except (psutil.Error, OSError):
            exe = ""
        # A process merely *named* "systemd" or "svchost.exe" but running from a user-writable place (a temp folder,
        # a download) is not the real thing and gets no protection from its name.
        return not (exe and self.quarantine_allowed(exe))

    def kill_process(self, pid, reason="", force=False, create_time=None):
        """Terminate a process tree. `force` bypasses auto-mode check (used by the GUI button).
        `create_time` (when known) guards against pid reuse: if a different process now owns the pid, do nothing."""
        if not (self.auto or force):
            return False
        try:
            proc = psutil.Process(pid)
            if create_time is not None and abs(proc.create_time() - create_time) > 2:
                self._log("Skipped kill: process id was reused", f"pid={pid} now belongs to a different process", pid=pid)
                return False
            if self._protected(proc):
                self._log("Refused to kill protected process", f"{proc.name()} pid={pid}", pid=pid)
                return False
            name = proc.name()
            children = proc.children(recursive=True)
            proc.suspend()                       # freeze first so it cannot keep spreading
            try:
                for c in children:
                    try:
                        if not self._protected(c):
                            c.kill()
                    except psutil.Error:
                        pass
                proc.kill()
            except psutil.Error:
                try:
                    proc.resume()                # never leave a process frozen if the kill did not happen
                except psutil.Error:
                    pass
                raise
            self._log("Process terminated", f"{name} pid={pid}. Reason: {reason}", pid=pid)
            return True
        except psutil.Error as e:
            self._log("Failed to terminate process", f"pid={pid}: {e}", pid=pid)
            return False

    # ---- file -----------------------------------------------------------
    @staticmethod
    def quarantine_allowed(path):
        """Automatic response must never move operating-system or installed-program files.

        A process can be malicious because of its *command line* (for example PowerShell running an encoded
        payload) while its executable is a legitimate system binary. Moving that binary damages the machine:
        an earlier version of Defendra did exactly that to the system shell during a test. Automatic
        quarantine therefore refuses anything under system and program directories, the running Python
        interpreter, and Defendra's own folder. A person can still quarantine such a file by hand
        (force=True) after confirming it.
        """
        try:
            target = os.path.normcase(os.path.realpath(path))
        except (OSError, ValueError):
            return False
        roots = [os.environ.get(k) for k in ("SystemRoot", "windir", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432")]
        roots += ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/boot", "/opt", "/snap",
                  "/System", "/Library", "/Applications"]
        roots += ["/var", "/root", "/private", str(config.DATA_DIR)]
        roots += [os.path.dirname(os.path.realpath(sys.executable)), str(Path(__file__).resolve().parent.parent)]
        if target.startswith(os.path.normcase(os.path.realpath("/var/tmp")) + os.sep):
            roots = [x for x in roots if x != "/var"]             # /var/tmp is a normal place for dropped malware
        parts = target.replace("\\", "/").split("/")
        if ".ssh" in parts or parts[-1].startswith((".bash", ".profile", ".zsh")) or parts[-1] in ("authorized_keys", "sudoers"):
            return False
        for root in roots:
            if not root:
                continue
            root = os.path.normcase(os.path.realpath(root)).rstrip("\\/")
            if target == root or target.startswith(root + os.sep):
                return False
        return True

    def quarantine_file(self, path, reason="", force=False):
        if not (self.auto or force):
            return None
        src = Path(path)
        try:
            if not src.is_file():
                return None
            dest = config.QUARANTINE_DIR / f"{int(time.time())}_{uuid.uuid4().hex[:6]}_{src.name}.quarantined"
            shutil.move(str(src), dest)
            try:
                os.chmod(dest, 0o000 if not config.IS_WINDOWS else 0o400)
            except OSError:
                pass
            self._log("File quarantined", f"{src} -> {dest}. Reason: {reason}", path=str(src))
            return dest
        except OSError as e:
            self._log("Quarantine failed", f"{src}: {e}", path=str(src))
            return None

    def restore_file(self, quarantined, original_dir):
        """Move a quarantined file back into `original_dir`. Refuses anything outside the quarantine folder, a malformed
        name, and an existing file with the same name (it never overwrites)."""
        q = Path(quarantined)
        try:
            inside = q.resolve().parent == config.QUARANTINE_DIR.resolve()
        except OSError:
            inside = False
        if not inside or q.suffix != ".quarantined" or q.is_symlink():
            raise ValueError("not a file inside the Defendra quarantine folder")
        parts = q.name.split("_", 2)
        if len(parts) != 3 or not parts[2].removesuffix(".quarantined"):
            raise ValueError("quarantined file has an unexpected name")
        target = Path(original_dir) / parts[2].removesuffix(".quarantined")
        if target.exists():
            raise FileExistsError(f"{target} already exists; nothing was overwritten")
        os.chmod(q, 0o600)
        shutil.move(str(q), target)
        return target

    # ---- network --------------------------------------------------------
    # ---- firewall blocks (expire automatically) ------------------------------------------------------------------
    def _blocks_file(self):
        return config.DATA_DIR / "blocks.json"

    def _load_blocks(self):
        try:
            data = json.loads(self._blocks_file().read_text())
            return {str(k): float(v) for k, v in data.items()}
        except (OSError, ValueError, AttributeError):
            return {}

    def _save_blocks(self):
        try:
            atomic_write_text(self._blocks_file(), json.dumps(self._blocked))
        except OSError:
            pass

    @property
    def block_ttl(self):
        return int(self.cfg.get("block_ttl_seconds", 86400))          # 0 = never expire

    def _run_all(self, cmds, absent_ok=False):
        """Run firewall commands (never through a shell). True when every one worked, or already had its effect:
        an "exists" reply when adding, and (with `absent_ok`) a "no such rule" reply when removing."""
        ok = True
        for c in cmds:
            try:
                r = subprocess.run(c, capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.SubprocessError):
                ok = False
                continue
            said = " ".join(x for x in (r.stderr, r.stdout) if isinstance(x, str)).lower()
            fine = r.returncode == 0 or "exists" in said or (absent_ok and any(m in said for m in _ALREADY_GONE))
            ok = ok and fine
        return ok

    def block_ip(self, ip, reason="", force=False):
        if not (self.auto or force):
            return False
        with self._block_lock:
            if ip in self._blocked:
                return False
        try:
            a = ipaddress.ip_address(ip)
            if not is_internet_host(ip):
                return False                       # never block private, loopback, link-local, CGNAT (Tailscale) etc.
            if ip in set(self.cfg.get("never_block_ips", ())):
                return False
        except ValueError:
            return False
        ttl = self.block_ttl
        cmds = []
        if config.IS_LINUX:
            if shutil.which("nft"):
                setname = "blocked4" if a.version == 4 else "blocked6"
                if not self._nft_ready:
                    cmds += [["nft", "add", "table", "inet", "defendra"],
                             ["nft", "add", "set", "inet", "defendra", "blocked4", "{ type ipv4_addr ; flags timeout ; }"],
                             ["nft", "add", "set", "inet", "defendra", "blocked6", "{ type ipv6_addr ; flags timeout ; }"],
                             ["nft", "add", "chain", "inet", "defendra", "in", "{ type filter hook input priority 0 ; }"],
                             ["nft", "add", "rule", "inet", "defendra", "in", "ip", "saddr", "@blocked4", "drop"],
                             ["nft", "add", "rule", "inet", "defendra", "in", "ip6", "saddr", "@blocked6", "drop"]]
                elem = f"{{ {ip} timeout {ttl}s }}" if ttl else f"{{ {ip} }}"
                cmds.append(["nft", "add", "element", "inet", "defendra", setname, elem])   # the kernel expires it
            else:
                cmds = [["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                        ["iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP"]]
        elif config.IS_WINDOWS:
            for d in ("in", "out"):
                cmds.append(["netsh", "advfirewall", "firewall", "add", "rule", f"name=Defendra-Block-{ip}-{d}",
                             f"dir={d}", "action=block", f"remoteip={ip}"])
        elif config.IS_MAC:
            self._log("IP block not supported on macOS yet", ip, remote_ip=ip)
            return False
        ok = self._run_all(cmds)
        if ok:
            if config.IS_LINUX and shutil.which("nft"):
                self._nft_ready = True
            with self._block_lock:
                self._blocked[ip] = time.time()
                self._save_blocks()
            self._log("IP blocked at firewall",
                      f"{ip}. Reason: {reason}. " + (f"Expires after {ttl // 3600} h." if ttl else "Does not expire."), remote_ip=ip)
        else:
            self._log("IP block failed (need root/admin?)", ip, remote_ip=ip)
        return ok

    def unblock_ip(self, ip):
        """Remove a block (manual, or when it expires). Returns True if the firewall rule is gone."""
        cmds = []
        if config.IS_LINUX:
            if shutil.which("nft"):
                try:
                    setname = "blocked4" if ipaddress.ip_address(ip).version == 4 else "blocked6"
                except ValueError:
                    return False
                cmds = [["nft", "delete", "element", "inet", "defendra", setname, f"{{ {ip} }}"]]
            else:
                cmds = [["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], ["iptables", "-D", "OUTPUT", "-d", ip, "-j", "DROP"]]
        elif config.IS_WINDOWS:
            cmds = [["netsh", "advfirewall", "firewall", "delete", "rule", f"name=Defendra-Block-{ip}-{d}"] for d in ("in", "out")]
        ok = self._run_all(cmds, absent_ok=True) if cmds else False
        with self._block_lock:
            if ok or ip not in self._blocked:
                self._blocked.pop(ip, None)
                self._save_blocks()
        if ok:
            self._log("IP unblocked", ip, remote_ip=ip)
        return ok

    def expire_blocks(self, now=None):
        """Remove blocks older than block_ttl_seconds. Called periodically; returns the addresses released."""
        ttl = self.block_ttl
        if not ttl:
            return []
        now = now or time.time()
        released = []
        with self._block_lock:
            due = [(ip, since) for ip, since in self._blocked.items()]
        for ip, since in due:
            if now - since > ttl and self.unblock_ip(ip):
                released.append(ip)
        return released

    def isolate_network(self, force=False):
        """Emergency containment: disable all non-loopback interfaces (needs admin/root)."""
        if not force:                                # only ever on an explicit human request: it cuts every connection
            return False
        try:
            codes = []
            if config.IS_LINUX:
                for name in psutil.net_if_addrs():
                    if name != "lo":
                        codes.append(subprocess.run(["ip", "link", "set", name, "down"], capture_output=True, timeout=10).returncode)
            elif config.IS_WINDOWS:
                codes.append(subprocess.run(["powershell", "-NoProfile", "-Command",
                                             "Get-NetAdapter | Disable-NetAdapter -Confirm:$false"], capture_output=True, timeout=30).returncode)
            else:
                return False                         # not implemented on this platform: do not claim the host was isolated
            if not codes or any(c != 0 for c in codes):
                self._log("Host isolation failed", "Could not disable every network interface (administrator or root rights are needed).")
                return False
            self.alerts.emit(Alert("CRITICAL", "RESPONSE", "HOST ISOLATED from network", "All interfaces disabled"))
            return True
        except (OSError, subprocess.SubprocessError):
            return False

    # ---- event hooks used by detectors ------------------------------------
    def on_malicious_process(self, pid, reason, exe=None, create_time=None):
        if not self.auto:
            return
        self.kill_process(pid, reason, create_time=create_time)
        if exe and not exe.endswith("(deleted)"):
            if self.quarantine_allowed(exe):
                self.quarantine_file(exe, reason)
            else:
                self._log("Executable left in place",
                          f"{exe} is a system or program file; the process was stopped but the file was not moved", pid=pid)

    def on_malicious_file(self, path, reason):
        if not self.auto:
            return
        if self.quarantine_allowed(path):
            self.quarantine_file(path, reason)
        else:
            self._log("File left in place", f"{path} is in a system or program folder; review it manually", path=str(path))

    def on_malicious_ip(self, ip, reason, pid=None):
        if not self.auto:
            return
        self.block_ip(ip, reason)
        if pid:
            self.kill_process(pid, f"connected to {ip}: {reason}")

    def on_ransomware_behavior(self, paths, reason="it holds files that were just encrypted"):
        """Behaviour-based ransomware response. Stops a process only when exactly ONE unprotected process has one of the
        damaged files open: killing the wrong program (a backup tool, an editor) would be worse than alerting."""
        if not self.auto or not paths:
            return
        wanted = set(paths)
        holders = {}
        for p in psutil.process_iter(["pid", "name"]):
            try:
                if any(f.path in wanted for f in p.open_files()):
                    holders[p.pid] = p
            except (psutil.Error, OSError):
                continue
        candidates = [pid for pid, p in holders.items() if not self._protected(p)]
        if len(candidates) == 1:
            self.kill_process(candidates[0], f"ransomware behaviour: {reason}")
        else:
            why = "no program was seen holding the damaged files" if not candidates else \
                f"{len(candidates)} programs hold damaged files, so none was stopped automatically"
            self.alerts.emit(Alert("CRITICAL", "RESPONSE", "Ransomware suspected but writer not identified", why +
                                   ". Consider isolating the host and disconnecting shares now.", path=paths[0]))

    def on_ransomware_suspected(self, canary_path):
        """A canary file was touched. Stop the program only if exactly ONE unprotected program holds it open: a backup,
        indexing or antivirus tool also opens files, and killing the wrong one (or several at once) does more harm
        than an alert that tells the person to look."""
        self.on_ransomware_behavior([canary_path], reason="it holds the ransomware canary file that was just touched")
