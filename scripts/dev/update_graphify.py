# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Keep every graphify copy on the latest release, at most once a day.

Runs at Claude Code session start (.claude/settings.json). Three copies serve
the same graph: the project's (uv.lock, also used by the git hooks), the uv
tool (the MCP server) and the Claude skill. When they drift, each rebuild
regroups the graph differently, so they move together.

    uv run --no-sync python scripts/dev/update_graphify.py --force   # now

uv.lock changes when there is a new release: commit it with the next change.
"""
import datetime as dt
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STAMP = ROOT / "graphify-out" / ".graphify_update_check"
GRAPHIFY = str(ROOT / ".venv" / "Scripts" / "graphify.exe")

STEPS = (
    ["uv", "lock", "--upgrade-package", "graphifyy"],
    # --inexact: leave alone whatever else was installed by hand in .venv.
    ["uv", "sync", "--inexact"],
    ["uv", "tool", "upgrade", "graphifyy"],
    [GRAPHIFY, "install", "--platform", "windows"],
)


def version() -> str:
    proc = subprocess.run([GRAPHIFY, "--version"], capture_output=True,
                          text=True, encoding="utf-8", errors="replace")
    return proc.stdout.strip()


def main() -> int:
    today = dt.date.today().isoformat()
    if ("--force" not in sys.argv[1:] and STAMP.exists()
            and STAMP.read_text(encoding="utf-8") == today):
        return 0
    before = version()
    for step in STEPS:
        proc = subprocess.run(step, capture_output=True, text=True, cwd=ROOT,
                              encoding="utf-8", errors="replace")
        if proc.returncode != 0:
            # Offline, or the MCP server holds the exe: retried next session.
            print(f"graphify: '{' '.join(step[:3])}' failed: "
                  f"{proc.stderr.strip()[-300:]}", file=sys.stderr)
            return 0
    STAMP.parent.mkdir(exist_ok=True)
    STAMP.write_text(today, encoding="utf-8")
    after = version()
    if after != before:
        print(f"{before} -> {after}. Commit uv.lock. Notes: "
              "https://github.com/Graphify-Labs/graphify/releases")
    return 0


if __name__ == "__main__":
    sys.exit(main())
