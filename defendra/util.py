"""Small shared helpers: crash-safe file writes and one-line text cleaning.

Defendra keeps several state files (baselines, block list, allowlist, caches). Writing them in place means a crash or power
loss can leave a half-written file, and a corrupt baseline is exactly what an attacker would like to cause. These helpers
write to a temporary file in the same folder, flush it to disk, then atomically replace the target.
"""
import ipaddress
import os
import tempfile
from pathlib import Path


def atomic_write_text(path, text, mode=0o600, encoding="utf-8"):
    """Write `text` to `path` so that readers see either the old file or the complete new one, never a partial file.

    The temporary file is created private (mode 0600 on POSIX) from its first byte, so secrets are never briefly
    world-readable. Raises OSError on failure; the temporary file is always cleaned up.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix="." + path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding) as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass                                   # e.g. Windows: permissions are inherited from the folder
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def one_line(text, limit=200):
    """Printable, single-line version of untrusted text (control characters and line breaks become spaces)."""
    return "".join(c if c.isprintable() else " " for c in str(text))[:limit]


def is_internet_host(value):
    """True only for an address that is a routable, unicast internet host.

    Private, loopback, link-local, carrier-grade NAT (100.64/10, also Tailscale), multicast, reserved and unspecified
    addresses are all False, as is anything that does not parse. This is the single definition used for "should we look
    up, display, count or block this remote address" so the modules cannot disagree about it.
    """
    try:
        a = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return False
    return a.is_global and not (a.is_multicast or a.is_reserved or a.is_unspecified or a.is_loopback or a.is_link_local)
