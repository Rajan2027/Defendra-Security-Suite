import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from defendra import tray


class TrayFallbackTests(unittest.TestCase):
    def test_backend_failure_is_a_clean_runtime_error(self):
        # In CI / headless shells there is no display. Whatever the reason, it must be RuntimeError, never a crash.
        try:
            tray.load_backend()
        except RuntimeError as e:
            self.assertTrue(str(e))
        except Exception as e:
            self.fail(f"load_backend leaked {type(e).__name__}: {e}")

    def test_every_tone_has_a_colour(self):
        for tone in ("ok", "medium", "high", "critical"):
            self.assertIn(tone, tray.TONE_COLOR)


if __name__ == "__main__":
    unittest.main()
