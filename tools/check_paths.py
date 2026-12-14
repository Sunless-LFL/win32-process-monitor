"""Fail if a tracked file contains a local user-profile path.

Synthetic placeholders used by tests are allowed; anything else under
C:\\Users\\<name>, /home/<name> or /Users/<name> is reported by file and line
only, never by value.
"""
import re
import subprocess
import sys

ALLOWED = {"demo", "u", "alice", "public", "default", "<user>"}
PATTERN = re.compile(r"(?:[A-Za-z]:[\\/]+Users|/home|/Users)[\\/]+([A-Za-z0-9._<>-]+)", re.I)

files = subprocess.run(["git", "ls-files", "-z"], capture_output=True, check=True).stdout.decode().split("\0")
bad = []
for path in filter(None, files):
    try:
        text = open(path, encoding="utf-8", errors="ignore").read()
    except OSError:
        continue
    for n, line in enumerate(text.splitlines(), 1):
        for m in PATTERN.finditer(line):
            if m.group(1).lower() not in ALLOWED:
                bad.append(f"{path}:{n}")
for b in bad:
    print(f"local profile path in {b}")
sys.exit(1 if bad else 0)
