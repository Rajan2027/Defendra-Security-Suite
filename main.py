#!/usr/bin/env python3
"""Defendra entry point (run `python main.py --help`). The code lives in defendra/cli.py."""
import sys

try:
    from defendra.cli import main
except ImportError as e:
    # The usual cause is a damaged copy (files mixed up or missing while unpacking), not a bug in the program.
    sys.exit(f"Defendra could not start: {e}\n"
             "This usually means the files were not unpacked correctly (two files named __init__.py got mixed up).\n"
             "Run `python check_install.py` to see which files differ, then extract the zip again into a NEW empty folder.")

if __name__ == "__main__":
    main()
