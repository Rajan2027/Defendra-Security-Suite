"""Rewrites defendra/__init__.py with its exact shipped contents. Run from the Defendra folder:  python fix_init.py"""
import os

TARGET = os.path.join(os.path.dirname(os.path.abspath(__file__)), "defendra", "__init__.py")
CONTENT = ('"""Defendra - endpoint security suite (EDR + HIDS + malware detection + network security + response)."""\n'
           '__version__ = "0.3.0"\n')
if not os.path.isdir(os.path.dirname(TARGET)):
    raise SystemExit("Run this from the Defendra folder (the one that contains the 'defendra' folder and check_install.py).")
with open(TARGET, "w", encoding="utf-8", newline="\n") as f:        # LF line ends, so the checksum matches on Windows too
    f.write(CONTENT)
print("Rewrote", TARGET)