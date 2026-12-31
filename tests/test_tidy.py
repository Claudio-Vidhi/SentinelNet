# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""scripts/dev/tidy.py deletes unattended: pin what it may and may not pick."""
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dev"))

import tidy  # noqa: E402

NOW = 2_000_000_000.0


def _touch(root, name, days=100):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x")
    os.utime(path, (NOW - days * 86400,) * 2)


def test_picks_only_old_generated_files(tmp_path):
    for v in ("0.9.0", "0.10.0", "0.10.1", "0.11.0"):
        _touch(tmp_path, f"dist/SentinelNet-Setup-{v}.exe")
    for d in ("01", "02", "03", "04", "05"):
        _touch(tmp_path, f"graphify-out/2026-01-{d}/graph.json")
    _touch(tmp_path, "graphify-out/2026-01-01/mine/notes.md")
    _touch(tmp_path, ".superpowers/sdd/x/old.diff")
    _touch(tmp_path, ".superpowers/sdd/x/new.diff", days=1)
    _touch(tmp_path, ".playwright-mcp/console-1.log")
    for keep in ("graphify-out/graph.json", "graphify-out/wiki/index.md",
                 "dist/SentinelNet/SentinelNet.exe", "dist/data/secret.key",
                 "data/observability.db", ".superpowers/sdd/x/report.md",
                 ".playwright-mcp/after.png"):
        _touch(tmp_path, keep)

    picked = {p.relative_to(tmp_path).as_posix()
              for p in tidy.stale(tmp_path, NOW)}
    # 0.9.0 is older than 0.10.0 although it sorts after it as text;
    # 2026-01-01 survives because it holds a subfolder.
    assert picked == {
        "dist/SentinelNet-Setup-0.9.0.exe",
        "graphify-out/2026-01-02/graph.json", "graphify-out/2026-01-02",
        ".superpowers/sdd/x/old.diff", ".playwright-mcp/console-1.log",
    }


def test_nothing_to_do_in_an_empty_tree(tmp_path):
    assert tidy.stale(tmp_path, NOW) == []
