# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""scripts/dev/graph_names.py: where nodes and names go after a rebuild."""
import pathlib
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "dev"))

import graph_names  # noqa: E402


def test_known_nodes_stay_put_whatever_graphify_regroups():
    saved = {3: set("abc"), 8: set("xyz")}
    fresh = {0: set("abxy"), 1: set("cz")}
    assert graph_names.pin(saved, fresh, [("a", "x")]) == saved


def test_new_nodes_follow_their_neighbours_and_deleted_ones_leave():
    saved = {3: set("abc"), 8: set("xyz")}
    # c is gone; n touches group 3 twice and 8 once; m is reached through n;
    # p and q are tied only to each other.
    fresh = {0: set("abxyz") | {"n", "m"}, 1: {"p", "q"}}
    edges = [("n", "a"), ("b", "n"), ("n", "x"), ("m", "n"), ("p", "q")]
    assert graph_names.pin(saved, fresh, edges) == {
        3: {"a", "b", "n", "m"}, 8: set("xyz"), 9: {"p", "q"}}


def test_a_group_with_no_nodes_left_disappears():
    assert graph_names.pin({1: {"a"}, 2: {"b"}}, {0: {"b"}}, []) == {2: {"b"}}


def test_regroup_gives_each_name_to_the_closest_group():
    saved = {"Backup": set("abcwxyz"), "Map": set("wxyz")}
    groups = {1: set("abc"), 2: set("wxyz")}
    assert graph_names.closest(saved, groups) == {1: "Backup", 2: "Map"}


def test_regroup_does_not_force_a_name_on_an_unrelated_group():
    assert graph_names.closest({"Backup": set("ab")}, {1: set("abcd")}) == {}


def test_a_clone_grows_the_groups_back_from_the_anchors():
    groups = {0: set("abc"), 1: set("xyz")}
    edges = [("a", "b"), ("a", "c"), ("x", "y"), ("x", "z"), ("c", "z")]
    names = {0: "Backup", 1: "Map"}
    tracked = graph_names.anchors(groups, names, edges)
    seeds = dict(enumerate({nodes[0]} for nodes in tracked.values()))
    assert graph_names.pin(seeds, {9: set("abcxyz")}, edges[:4]) == groups


def test_names_follow_the_tracked_file():
    groups = {0: set("abc"), 1: set("xyz")}
    tracked = {"Map": ["x", "y"], "Backups": ["a", "b"]}   # "Backup" renamed
    assert graph_names.sync_names({0: "Backup", 1: "Map"}, tracked, groups) == {
        0: "Backups", 1: "Map"}


def test_modularity_prefers_groups_that_match_the_links():
    edges = [("a", "b"), ("x", "y")]
    assert (graph_names.modularity({0: set("ab"), 1: set("xy")}, edges)
            > graph_names.modularity({0: set("ax"), 1: set("by")}, edges))


@pytest.fixture
def small_project(tmp_path, monkeypatch):
    """A real graphify graph in a scratch folder."""
    for mod in ("alpha", "beta"):
        (tmp_path / f"{mod}.py").write_text("".join(
            f"def {mod}_{i}():\n    return {mod}_{(i + 1) % 6}()\n\n"
            for i in range(6)))
    monkeypatch.setenv("GRAPHIFY_NO_BACKUP", "1")
    subprocess.run([sys.executable, "-m", "graphify", "update", "."],
                   cwd=tmp_path, check=True, capture_output=True)
    out = tmp_path / "graphify-out"
    for attr in ("GRAPH", "STORE", "CACHE", "LABELS", "SIGS", "PENDING"):
        monkeypatch.setattr(graph_names, attr,
                            out / getattr(graph_names, attr).name)
    monkeypatch.setattr(graph_names, "ROOT", tmp_path)
    monkeypatch.setattr(graph_names, "NAMES", tmp_path / "names.json")
    return tmp_path


def _update(project):
    subprocess.run([sys.executable, "-m", "graphify", "update", "."],
                   cwd=project, check=True, capture_output=True)


def test_the_installed_graphify_still_keeps_groups_and_names(small_project):
    # The script writes graphify's internal files: this is what fails first
    # when an upgrade changes their format.
    graph_names.run(None, False, True)
    cid = next(n["community"] for n in graph_names.read(graph_names.GRAPH)["nodes"]
               if n["label"].startswith("alpha_0"))
    graph_names.run([str(cid), "Alpha things"], False, True)
    with (small_project / "alpha.py").open("a") as f:
        f.write("def alpha_new():\n    return alpha_0()\n")
    _update(small_project)
    graph_names.run(None, False, True)
    shown = {n["label"]: n["community_name"]
             for n in graph_names.read(graph_names.GRAPH)["nodes"]}
    assert shown["alpha_0()"] == shown["alpha_new()"] == "Alpha things"
    assert shown["beta_0()"] != "Alpha things"


def test_a_graphify_that_ignores_us_leaves_graph_and_names_alone(
        small_project, monkeypatch):
    graph_names.run(None, False, True)
    before = {p: p.read_bytes() for p in (graph_names.GRAPH, graph_names.STORE)}
    monkeypatch.setattr(graph_names, "cluster_only", lambda: graph_names.write(
        graph_names.GRAPH, {"nodes": [], "links": []}))
    with pytest.raises(SystemExit, match="graphify changed"):
        graph_names.run(["0", "Anything"], False, True)
    assert before == {p: p.read_bytes() for p in before}
