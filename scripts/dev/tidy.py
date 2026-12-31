# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Prune generated leftovers that pile up in the working folder.

Runs at every Claude Code session start (.claude/settings.json). It only knows
the fixed patterns below, all gitignored and generated: anything else, data/
included, is never looked at.

    uv run python scripts/dev/tidy.py            # prune
    uv run python scripts/dev/tidy.py --dry-run  # only list
"""
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KEEP = 3        # newest installers and graph snapshots kept
MAX_DAYS = 14   # age limit for review diffs and browser captures

_INSTALLER = re.compile(r"SentinelNet-Setup-(\d+)\.(\d+)\.(\d+)\.exe")
_SNAPSHOT = re.compile(r"\d{4}-\d{2}-\d{2}")


def stale(root: Path, now: float) -> list[Path]:
    """Files to delete, plus the snapshot folders they leave empty."""
    installers = [(tuple(map(int, m.groups())), p)
                  for p in root.glob("dist/*.exe")
                  if (m := _INSTALLER.fullmatch(p.name))]
    out = [p for _, p in sorted(installers)[:-KEEP]]

    snapshots = sorted(p for p in root.glob("graphify-out/*")
                       if p.is_dir() and _SNAPSHOT.fullmatch(p.name))
    for folder in snapshots[:-KEEP]:
        content = list(folder.iterdir())
        # graphify writes flat snapshots: a subfolder is somebody else's work.
        if all(p.is_file() for p in content):
            out += [*content, folder]

    for pattern in (".superpowers/**/*.diff", ".playwright-mcp/console-*.log",
                    ".playwright-mcp/page-*.yml"):
        out += [p for p in root.glob(pattern)
                if now - p.stat().st_mtime > MAX_DAYS * 86400]
    return out


def main() -> int:
    dry_run = "--dry-run" in sys.argv[1:]
    freed = count = 0
    for path in stale(ROOT, time.time()):
        if dry_run:
            print(path.relative_to(ROOT))
        try:
            if path.is_dir():
                if not dry_run:
                    path.rmdir()
                continue
            size = path.stat().st_size
            if not dry_run:
                path.unlink()
        except OSError as exc:  # e.g. an installer still running on Windows
            print(f"tidy: skipped {path.name}: {exc}", file=sys.stderr)
            continue
        freed += size
        count += 1
    if count:
        verb = "would remove" if dry_run else "removed"
        print(f"tidy: {verb} {count} files, {freed / 1e6:.0f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
