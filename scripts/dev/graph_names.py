# -*- coding: utf-8 -*-
# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""Keep graph communities, and their hand-written names, across rebuilds.

graphify regroups the whole graph on every rebuild: two new functions once
cost 46 names out of 172. Names cannot survive groups that move, so this pins
the groups. Known nodes stay where they are, new nodes join the group most of
their neighbours are in, deleted nodes leave.

    uv run python scripts/dev/graph_names.py                  # after a rebuild
    uv run python scripts/dev/graph_names.py --set 12 "Name"  # name a group
    uv run python scripts/dev/graph_names.py --regroup        # fresh groups

It runs by itself: --session at Claude Code session start
(.claude/settings.json), --wait after each commit (that line in .git/hooks is
put back by --session).

Names travel with the repo in graph_names.json, each with the few nodes that
best identify its group: a fresh clone grows the groups back from those. Full
membership stays local, in graphify-out/.

shortcut: pinned groups slowly stop matching the code. The script says when;
--regroup then starts over (names follow the closest group, some are lost).
"""
import argparse
import json
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "graphify-out"
GRAPH = OUT / "graph.json"
NAMES = Path(__file__).with_suffix(".json")     # tracked: {name: [anchors]}
STORE = OUT / "community-names.json"    # {"aging", "groups": {id: ...}}
HOOK = ROOT / ".git" / "hooks" / "post-commit"
HOOK_LINE = (
    "# sentinelnet-graph-names: once the rebuild above is done, pin the groups\n"
    ".venv/Scripts/python.exe scripts/dev/graph_names.py --wait </dev/null "
    '>>"$HOME/.cache/graphify-rebuild.log" 2>&1 &\n')
CACHE = OUT / ".graphify_partition_cache.json"
LABELS = OUT / ".graphify_labels.json"
SIGS = OUT / ".graphify_labels.json.sig"
PENDING = OUT / ".graphify_labels.pending.json"
BIG = 30        # groups worth a hand-written name
WAIT_S = 180    # a rebuild that changes nothing never touches graph.json
ANCHORS = 10    # nodes per name: 10 put 87% of the nodes back, 20 put 92%
AGED = 0.05     # modularity lost against fresh groups; 0.011 when pinned

Groups = dict[int, set[str]]
Edges = list[tuple[str, str]]


def pin(saved: Groups, fresh: Groups, edges: Edges) -> Groups:
    """The saved groups, updated to hold exactly the nodes of ``fresh``."""
    alive = set().union(*fresh.values())
    home = {n: cid for cid, nodes in saved.items() for n in nodes & alive}
    links = defaultdict(list)
    for a, b in edges:
        if a not in home:
            links[a].append(b)
        if b not in home:
            links[b].append(a)
    # Rounds, so a new node reached only through another new one follows it.
    while True:
        joined = {}
        for node, others in links.items():
            if node in alive and node not in home:
                votes = Counter(home[o] for o in others if o in home)
                if votes:
                    joined[node] = min(votes, key=lambda c: (-votes[c], c))
        if not joined:
            break
        home |= joined
    out: Groups = defaultdict(set)
    for node, cid in home.items():
        out[cid].add(node)
    # New nodes with no tie to the known graph keep graphify's grouping.
    next_id = max(saved, default=-1) + 1
    for _, nodes in sorted(fresh.items()):
        if rest := nodes - home.keys():
            out[next_id] = rest
            next_id += 1
    return dict(out)


def closest(saved: dict[str, set[str]], groups: Groups) -> dict[int, str]:
    """{group id: name}, best resemblance first, one name per group."""
    owner = {node: cid for cid, nodes in groups.items() for node in nodes}
    ranked = []
    for name, nodes in saved.items():
        for cid, n in Counter(owner[n] for n in nodes if n in owner).items():
            # The name must describe most of the group it lands on.
            if n * 2 > len(groups[cid]):
                ranked.append((-n / len(nodes | groups[cid]), name, cid))
    placed: dict[int, str] = {}
    used = set()
    for _, name, cid in sorted(ranked):
        if cid not in placed and name not in used:
            placed[cid] = name
            used.add(name)
    return placed


def modularity(groups: Groups, edges: Edges) -> float:
    """How well groups match the links: higher is better."""
    home = {n: cid for cid, nodes in groups.items() for n in nodes}
    degree = Counter(home[n] for edge in edges for n in edge)
    inside = sum(home[a] == home[b] for a, b in edges) / len(edges)
    return inside - sum((d / (2 * len(edges))) ** 2 for d in degree.values())


def anchors(groups: Groups, names: dict[int, str],
            edges: Edges) -> dict[str, list[str]]:
    """{name: its group's nodes with the most links inside the group}."""
    home = {n: cid for cid, nodes in groups.items() for n in nodes}
    degree = Counter(n for a, b in edges if home[a] == home[b] for n in (a, b))
    return {name: sorted(sorted(groups[cid], key=lambda n: (-degree[n], n))
                         [:ANCHORS])
            for cid, name in sorted(names.items(), key=lambda kv: kv[1])}


def sync_names(names: dict[int, str], tracked: dict[str, list[str]],
               groups: Groups) -> dict[int, str]:
    """Local names, plus what a pull brought in, minus what it removed."""
    out = {cid: name for cid, name in names.items() if name in tracked}
    home = {n: cid for cid, nodes in groups.items() for n in nodes}
    for name in sorted(tracked.keys() - set(out.values())):
        votes = Counter(home[n] for n in tracked[name] if n in home)
        if votes:
            cid = min(votes, key=lambda c: (-votes[c], c))
            if votes[cid] * 2 > votes.total():
                out.setdefault(cid, name)
    return out


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def write(path: Path, data: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def groups_of(graph: dict) -> Groups:
    groups: Groups = defaultdict(set)
    for node in graph["nodes"]:
        groups[node["community"]].add(node["id"])
    return dict(groups)


def cluster_only() -> None:
    subprocess.run([sys.executable, "-m", "graphify", "cluster-only", "."],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)


def publish(graph: dict, groups: Groups, names: dict[int, str]) -> None:
    """Hand groups and names to graphify, which redraws report and HTML."""
    from graphify.cluster import community_member_sigs
    members = {cid: sorted(nodes) for cid, nodes in groups.items()}
    home = {n: cid for cid, nodes in groups.items() for n in nodes}
    for node in graph["nodes"]:
        node["community"] = home[node["id"]]
    touched = (GRAPH, CACHE, LABELS, SIGS, PENDING)
    before = {p: p.read_bytes() for p in touched if p.exists()}
    write(GRAPH, graph)
    # Same topology hash, our groups: graphify reuses them instead of
    # regrouping for as long as the graph does not change.
    write(CACHE, read(CACHE) | {"communities": members})
    write(LABELS, {str(cid): name for cid, name in names.items()})
    write(SIGS, {str(c): s for c, s in community_member_sigs(members).items()})
    write(PENDING, {})
    # These files are graphify internals: check the result, so an upgrade that
    # changes them is reported instead of quietly ruining names and graph.
    problem = "it did not keep the groups and names it was given"
    try:
        cluster_only()
        after = read(GRAPH)
        if groups_of(after) == groups and all(
                names.get(n["community"], n.get("community_name"))
                == n.get("community_name") for n in after["nodes"]):
            return
    except subprocess.CalledProcessError as exc:
        problem = f"cluster-only exited with {exc.returncode}"
    for path, content in before.items():
        path.write_bytes(content)
    sys.exit(f"graph names: graphify changed, {problem}. Graph restored, saved "
             "names untouched: scripts/dev/graph_names.py needs an update.")


def install_hook() -> None:
    """Add our line after graphify's own hook, if that one is installed."""
    text = HOOK.read_text(encoding="utf-8") if HOOK.exists() else ""
    if "graphify-hook-end" in text and "sentinelnet-graph-names" not in text:
        with HOOK.open("a", encoding="utf-8", newline="\n") as f:
            f.write(HOOK_LINE)


def run(new_name: list[str] | None, regroup: bool, quiet: bool) -> int:
    tracked = read(NAMES)
    store = read(STORE) or {"aging": 0, "groups": {
        cid: {"name": name, "nodes": nodes}
        for cid, (name, nodes) in enumerate(tracked.items())}}
    saved = {int(cid): set(g["nodes"]) for cid, g in store["groups"].items()}
    names = {int(cid): g["name"] for cid, g in store["groups"].items()
             if g["name"]}
    if regroup:
        CACHE.unlink(missing_ok=True)
        cluster_only()
    graph = read(GRAPH)
    fresh = groups_of(graph)
    edges = [(e["source"], e["target"])
             for e in graph.get("links") or graph["edges"]]
    if regroup:
        groups = fresh
        names = closest({name: saved[c] for c, name in names.items()}, groups)
        if lost := tracked.keys() - set(names.values()):
            print(f"names lost: {', '.join(sorted(lost))}")
    else:
        groups = pin(saved, fresh, edges)
        names = sync_names({c: n for c, n in names.items() if c in groups},
                           tracked, groups)
    if new_name:
        cid = int(new_name[0])
        if cid not in groups:
            sys.exit(f"No group {cid} in the graph.")
        names[cid] = new_name[1]

    aging = 0 if regroup else store["aging"]
    if groups != fresh:     # graphify just regrouped: a fair comparison
        aging = modularity(fresh, edges) - modularity(groups, edges)
    shown = {n["community"]: n.get("community_name") for n in graph["nodes"]}
    if groups != fresh or any(shown[c] != name for c, name in names.items()):
        publish(graph, groups, names)
    write(STORE, {"aging": aging, "groups": {
        str(cid): {"name": names.get(cid), "nodes": sorted(nodes)}
        for cid, nodes in sorted(groups.items())}})
    if new_name or regroup:
        NAMES.write_text(json.dumps(anchors(groups, names, edges), indent=1,
                                    ensure_ascii=False) + "\n",
                         encoding="utf-8", newline="\n")
        print(f"Commit {NAMES.name}.")

    if not quiet:
        print(f"graph names: {len(groups)} groups, {len(names)} named, "
              f"aging {aging:.3f} (limit {AGED})")
    if aging > AGED:
        print("graph names: the groups no longer match the code, run "
              "scripts/dev/graph_names.py --regroup")
    for cid in sorted(groups, key=lambda c: -len(groups[c])):
        if len(groups[cid]) >= BIG and cid not in names:
            print(f"  unnamed graph group (graph_names.py --set {cid} NAME): "
                  f"{len(groups[cid])} nodes, "
                  f"e.g. {', '.join(sorted(groups[cid])[:3])}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--set", nargs=2, metavar=("ID", "NAME"))
    ap.add_argument("--regroup", action="store_true")
    ap.add_argument("--wait", action="store_true",
                    help="wait for the rebuild the git hook just started")
    ap.add_argument("--session", action="store_true",
                    help="session start: check the git hook, print problems only")
    args = ap.parse_args()
    if args.session:
        if not GRAPH.exists():
            return 0
        install_hook()
    if args.wait:
        before, deadline = GRAPH.stat().st_mtime_ns, time.time() + WAIT_S
        while GRAPH.stat().st_mtime_ns == before and time.time() < deadline:
            time.sleep(1)

    # graphify's own lock: never read a half-finished rebuild, never overwrite
    # a newer one. A commit made meanwhile is queued by graphify.
    from graphify.watch import _rebuild_lock
    with _rebuild_lock(OUT, blocking=True):
        return run(args.set, args.regroup, args.session)


if __name__ == "__main__":
    sys.exit(main())
