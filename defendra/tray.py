"""Optional system-tray icon (needs `pip install pystray pillow` and a desktop session).

The tray never changes how detection works. It shows status and offers Open / Quit. If the libraries or
a display are missing, `load_backend()` raises RuntimeError and the dashboard carries on without a tray.
"""
import threading

from .ui_model import THEME, overall_status

TONE_COLOR = {"ok": THEME["ok"], "medium": THEME["medium"], "high": THEME["high"], "critical": THEME["critical"]}


def load_backend():
    """Import pystray and Pillow. Returns (pystray, Image, ImageDraw) or raises RuntimeError with a reason.

    pystray raises non-ImportError exceptions at import time when there is no display, so catch broadly.
    """
    try:
        import pystray
        from PIL import Image, ImageDraw
    except ImportError:
        raise RuntimeError("Tray icon needs: pip install pystray pillow") from None
    except Exception as e:
        raise RuntimeError(f"No usable desktop tray here ({type(e).__name__})") from None
    return pystray, Image, ImageDraw


def draw_icon(Image, ImageDraw, tone="ok", size=64):
    """A plain shield outline with a status-coloured centre. Original shape, no stock artwork."""
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 64
    shield = [(32 * s, 4 * s), (56 * s, 12 * s), (56 * s, 34 * s), (32 * s, 60 * s), (8 * s, 34 * s), (8 * s, 12 * s)]
    d.polygon(shield, fill=THEME["side"], outline=THEME["text"])
    inner = [(32 * s, 14 * s), (46 * s, 19 * s), (46 * s, 33 * s), (32 * s, 49 * s), (18 * s, 33 * s), (18 * s, 19 * s)]
    d.polygon(inner, fill=TONE_COLOR.get(tone, THEME["ok"]))
    return img


class Tray:
    def __init__(self, engine, get_alerts, get_ack_ts, on_open, on_quit):
        self.engine, self.get_alerts, self.get_ack_ts = engine, get_alerts, get_ack_ts
        self.on_open, self.on_quit = on_open, on_quit
        self.pystray, self.Image, self.ImageDraw = load_backend()
        self.tone = None
        self.icon = None

    def _status(self):
        return overall_status(self.engine.health(), self.get_alerts(), self.get_ack_ts(), self.engine.alerts.triage)

    def start(self):
        head, reason, tone = self._status()
        ps = self.pystray
        menu = ps.Menu(
            ps.MenuItem(lambda item: f"Defendra: {self._status()[0]}", None, enabled=False),
            ps.MenuItem("Open dashboard", lambda icon, item: self.on_open(), default=True),
            ps.MenuItem("Quit Defendra", lambda icon, item: self.on_quit()),
        )
        self.tone = tone
        self.icon = ps.Icon("defendra", draw_icon(self.Image, self.ImageDraw, tone), f"Defendra: {head}", menu)
        self.icon.run_detached()

    def refresh(self):
        """Call periodically from the UI thread: updates colour and tooltip when status changes."""
        if not self.icon:
            return
        head, reason, tone = self._status()
        self.icon.title = f"Defendra: {head}. {reason}"[:127]
        if tone != self.tone:
            self.tone = tone
            self.icon.icon = draw_icon(self.Image, self.ImageDraw, tone)

    def notify(self, title, message):
        try:
            if self.icon:
                self.icon.notify(message[:200], title[:60])
        except Exception:
            pass

    def stop(self):
        """Stop the icon without ever blocking quit: pystray can wait 5 s if no tray host is running."""
        if not self.icon:
            return

        def _stop():
            try:
                self.icon.stop()
            except Exception:
                pass
        th = threading.Thread(target=_stop, daemon=True)
        th.start()
        th.join(1.0)
