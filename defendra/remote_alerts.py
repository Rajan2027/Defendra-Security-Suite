"""Optional remote alerts: webhook, Telegram, email. Off by default, standard library only.

Design rules
* Nothing is sent unless `remote_alerts.enabled` is true AND at least one channel is configured.
* Sending happens on a worker thread; a slow or dead server can never stall detection.
* Messages carry severity, source, title and host name. Alert detail (which can contain process command
  lines) is only included when `include_detail` is true.
* Rate limited per hour, with a summary line when alerts were dropped, so an attack cannot flood the channel.
* Secrets are never logged. Failures are reported by exception type and HTTP status only.
"""
import json
import queue
import smtplib
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

from .alerts import Alert, SEVERITIES
from .util import one_line

DEFAULT = {
    "enabled": False,
    "min_severity": "HIGH",
    "include_detail": False,
    "max_per_hour": 20,
    "allow_insecure_http": False,          # only for testing against localhost
    "webhook_url": "",                     # receives JSON; Slack/Discord style {"text"/"content"} fields included
    "telegram_token": "",
    "telegram_chat_id": "",
    "smtp_host": "", "smtp_port": 587, "smtp_user": "", "smtp_password": "",
    "smtp_from": "", "smtp_to": "",        # smtp_to may hold several comma-separated addresses
    "timeout_seconds": 10,
}


def settings(cfg):
    out = dict(DEFAULT)
    out.update(cfg.get("remote_alerts") or {})
    return out


def channels(s):
    ch = []
    if s["webhook_url"]:
        ch.append("webhook")
    if s["telegram_token"] and s["telegram_chat_id"]:
        ch.append("telegram")
    if s["smtp_host"] and s["smtp_from"] and s["smtp_to"]:
        ch.append("email")
    return ch


def validate(s):
    """Return a list of human-readable problems (empty list means usable)."""
    problems = []
    if s["min_severity"] not in SEVERITIES:
        problems.append(f"min_severity must be one of {', '.join(SEVERITIES)}")
    url = s["webhook_url"]
    if url:
        scheme = urllib.parse.urlparse(url).scheme.lower()
        if scheme != "https" and not (scheme == "http" and s["allow_insecure_http"]):
            problems.append("webhook_url must use https")
    if s["enabled"] and not channels(s):
        problems.append("enabled is true but no channel is fully configured")
    return problems


def format_message(alert, host, include_detail):
    lines = [f"[{alert.severity}] {alert.source}: {alert.title}", f"Host: {host}"]
    if alert.remote_ip:
        lines.append(f"Remote IP: {alert.remote_ip}")
    if include_detail and alert.detail:
        lines.append(f"Detail: {alert.detail[:400]}")
    lines.append(time.strftime("Time: %Y-%m-%d %H:%M:%S %z", time.localtime(alert.ts)))
    return "\n".join(lines)


class RateLimiter:
    def __init__(self, per_hour):
        self.per_hour, self.sent, self.dropped = per_hour, [], 0

    def allow(self, now=None):
        now = time.time() if now is None else now
        self.sent = [t for t in self.sent if now - t < 3600]
        if len(self.sent) >= self.per_hour:
            self.dropped += 1
            return False
        self.sent.append(now)
        return True

    def take_dropped(self):
        n, self.dropped = self.dropped, 0
        return n


def _safe_error(e):
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    return type(e).__name__          # never include str(e): it can contain URLs holding tokens


class RemoteNotifier:
    def __init__(self, cfg, alerts):
        self.s = settings(cfg)
        self.alerts = alerts
        self.host = socket.gethostname()
        self.q = queue.Queue(maxsize=200)
        self.limiter = RateLimiter(self.s["max_per_hour"])
        self._stop = threading.Event()
        self.last_error = None
        self.problems = validate(self.s)
        self.active = bool(self.s["enabled"]) and not self.problems and bool(channels(self.s))
        self.thread = None

    # ---- intake (called on the alert thread, must be instant) -------------------------------
    def handle(self, alert):
        if not self.active or alert.source == "REMOTE" or getattr(alert, "snoozed", False):
            return
        if alert.level < SEVERITIES[self.s["min_severity"]]:
            return
        try:
            self.q.put_nowait(alert)
        except queue.Full:
            pass

    def start(self):
        if not self.active:
            return
        self.thread = threading.Thread(target=self._run, name="defendra-remote", daemon=True)
        self.thread.start()

    def stop(self):
        self._stop.set()

    def _run(self):
        while not self._stop.is_set():
            try:
                alert = self.q.get(timeout=1)
            except queue.Empty:
                continue
            if not self.limiter.allow():
                continue
            text = format_message(alert, self.host, self.s["include_detail"])
            dropped = self.limiter.take_dropped()
            if dropped:
                text = f"({dropped} earlier alerts were not sent because of the hourly limit)\n" + text
            self.deliver(f"Defendra {alert.severity}: {alert.title}", text)

    # ---- delivery -------------------------------------------------------------------------------
    def deliver(self, subject, text):
        """Send to every configured channel. Returns {channel: None | error string}."""
        results = {}
        for ch in channels(self.s):
            try:
                getattr(self, f"_send_{ch}")(subject, text)
                results[ch] = None
            except Exception as e:
                results[ch] = _safe_error(e)
                self.last_error = f"{ch}: {results[ch]}"
                self.alerts.emit(Alert("LOW", "REMOTE", f"Could not send alert by {ch}", results[ch]))
        return results

    def _post_json(self, url, payload):
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "Defendra"})
        # urllib turns a redirected POST into a body-less GET, so the alert text is never re-sent to another address.
        with urllib.request.urlopen(req, timeout=self.s["timeout_seconds"], context=ssl.create_default_context()) as r:
            if r.status >= 300:
                raise urllib.error.HTTPError(url, r.status, "error", r.headers, None)

    def _send_webhook(self, subject, text):
        # `text` works for Slack and Mattermost, `content` for Discord, `message`/`title` for ntfy-style hooks.
        self._post_json(self.s["webhook_url"], {"text": text, "content": text, "message": text, "title": subject})

    def _send_telegram(self, subject, text):
        url = f"https://api.telegram.org/bot{self.s['telegram_token']}/sendMessage"
        self._post_json(url, {"chat_id": self.s["telegram_chat_id"], "text": text, "disable_web_page_preview": True})

    def _send_email(self, subject, text):
        msg = EmailMessage()
        # The subject is built from an alert title, which an attacker can influence (a file name with a line break). A line break in
        # an e-mail header is rejected by the mail library, which would let a crafted name silence the e-mail channel.
        msg["Subject"], msg["From"], msg["To"] = one_line(subject, 200), self.s["smtp_from"], self.s["smtp_to"]
        msg.set_content(text)
        port = int(self.s["smtp_port"])
        ctx = ssl.create_default_context()
        if port == 465:
            server = smtplib.SMTP_SSL(self.s["smtp_host"], port, timeout=self.s["timeout_seconds"], context=ctx)
        else:
            server = smtplib.SMTP(self.s["smtp_host"], port, timeout=self.s["timeout_seconds"])
        with server:
            if port != 465:
                server.starttls(context=ctx)          # refuse to send credentials or alerts in clear text
            if self.s["smtp_user"]:
                server.login(self.s["smtp_user"], self.s["smtp_password"])
            server.send_message(msg)

    def send_test(self):
        """Used by `--test-remote`: bypasses severity and rate limit, reports per channel."""
        if self.problems:
            return {"config": "; ".join(self.problems)}
        if not channels(self.s):
            return {"config": "no channel configured"}
        return self.deliver("Defendra test alert", f"This is a test message from Defendra on {self.host}. "
                                                  "If you can read this, remote alerts work.")
