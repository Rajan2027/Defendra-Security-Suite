import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from defendra import alerts, config
from defendra.alerts import Alert, AlertManager

HOSTILE = "x'; Start-Process calc; '\"; do shell script \"touch /tmp/pwned\"; \"`$(id)\x00\x1b[31m"


def run_notify(alert, linux=False, mac=False, win=False):
    with mock.patch.object(config, "IS_LINUX", linux), mock.patch.object(config, "IS_MAC", mac), \
            mock.patch.object(config, "IS_WINDOWS", win), mock.patch.object(alerts.shutil, "which", return_value="/usr/bin/notify-send"), \
            mock.patch.object(alerts.subprocess, "Popen") as popen:
        AlertManager._notify(alert)
    return popen


class NotificationInjectionTests(unittest.TestCase):
    def alert(self):
        return Alert("CRITICAL", "MALWARE", f"Microsoft Defender detected {HOSTILE}", "", path=f"C:\\Users\\a\\{HOSTILE}.exe")

    def test_windows_script_is_fixed_and_text_travels_as_data(self):
        popen = run_notify(self.alert(), win=True)
        cmd = popen.call_args.args[0]
        script = cmd[-1]
        for bad in ("calc", "pwned", "Start-Process", "$(id)"):
            self.assertNotIn(bad, " ".join(cmd))                           # nothing from the alert is in the command
        self.assertIn("$env:DEFENDRA_TITLE", script)
        env = popen.call_args.kwargs["env"]
        self.assertIn("calc", env["DEFENDRA_BODY"])                        # the text is there, as plain data
        self.assertEqual(env["PATH"], os.environ["PATH"])                  # the rest of the environment is kept

    def test_mac_script_is_fixed_and_text_is_an_argument(self):
        popen = run_notify(self.alert(), mac=True)
        cmd = popen.call_args.args[0]
        self.assertEqual(cmd[:2], ["osascript", "-e"])
        self.assertNotIn("calc", cmd[2])
        self.assertNotIn("pwned", cmd[2])
        self.assertIn("calc", cmd[4])

    def test_linux_options_cannot_be_injected(self):
        popen = run_notify(Alert("HIGH", "MALWARE", "--icon=/etc/passwd boom"), linux=True)
        cmd = popen.call_args.args[0]
        self.assertEqual(cmd[:4], ["notify-send", "-u", "critical", "--"])  # everything after `--` is text, not options

    def test_text_is_clean_and_short(self):
        title, body = AlertManager._notification_text(self.alert())
        for text in (title, body):
            self.assertTrue(text.isprintable(), repr(text))
            self.assertLessEqual(len(text), 240)
        long = AlertManager._notification_text(Alert("LOW", "X", "a" * 5000, "", path="/tmp/" + "b" * 5000))[1]
        self.assertLessEqual(len(long), 240)

    def test_file_name_is_added_once(self):
        _, body = AlertManager._notification_text(Alert("HIGH", "MALWARE", "Ransomware note", "", path="C:\\Users\\a\\Downloads\\notes.txt"))
        self.assertEqual(body, "Ransomware note: notes.txt")
        _, body = AlertManager._notification_text(Alert("HIGH", "MALWARE", "Detected (eicar.txt)", "", path="/tmp/eicar.txt"))
        self.assertEqual(body, "Detected (eicar.txt)")                     # not repeated when the title already names it
        _, body = AlertManager._notification_text(Alert("HIGH", "X", "No path here"))
        self.assertEqual(body, "No path here")


if __name__ == "__main__":
    unittest.main()
