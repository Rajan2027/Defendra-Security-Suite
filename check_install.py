"""Checks that every file of this Defendra copy is byte-for-byte what was shipped. Run:  python check_install.py

It does not import Defendra, so it works even when the package is broken. It reads SHA256SUMS.txt (next to it)."""
import hashlib
import os
import sys

root = os.path.dirname(os.path.abspath(__file__))
sums = os.path.join(root, "SHA256SUMS.txt")
if not os.path.exists(sums):
    sys.exit("SHA256SUMS.txt is missing: this copy is incomplete. Extract the zip again into a new, empty folder.")
entries = []
for line in open(sums, encoding="utf-8"):
    digest, _, rel = line.strip().partition("  ")
    if digest and rel:
        entries.append((digest, rel))
owner = {d: r for d, r in entries}              # digest -> the shipped file that has exactly that content
bad = missing = ok = 0
for digest, rel in entries:
    path = os.path.join(root, *rel.split("/"))
    if not os.path.exists(path):
        print("MISSING  ", rel)
        missing += 1
        continue
    with open(path, "rb") as f:
        actual = hashlib.sha256(f.read()).hexdigest()
    if actual == digest:
        ok += 1
    else:
        print("DIFFERENT", rel)
        if actual in owner:                       # a classic unzip mix-up: several files are named __init__.py
            print(f"          ^ this file has the contents of {owner[actual]} (files were mixed up when unpacking)")
        bad += 1
print(f"{ok} files correct, {bad} different, {missing} missing")
if bad or missing:
    print("This copy is damaged. Delete this folder, then extract the zip into a NEW empty folder (do not copy files over an old one).")
    sys.exit(1)
print("This copy is intact.")
