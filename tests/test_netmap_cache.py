# Copyright 2026 Claudio Vidhi
# SPDX-License-Identifier: AGPL-3.0-only
"""The network-map cache computes once, however many requests miss it together."""
import threading
import time

from core.core_engine import _cached_by_signature


def _cache():
    return {"sig": None, "by_filter": {}}


def test_simultaneous_misses_compute_once():
    cache, calls, results = _cache(), [], []

    def compute():
        calls.append(1)
        time.sleep(0.1)
        return {"nodes": []}

    threads = [threading.Thread(target=lambda: results.append(
        _cached_by_signature(cache, lambda: 1, "all", compute))) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(calls) == 1
    assert len(results) == 8 and all(r is results[0] for r in results)


def test_new_signature_and_other_group_compute_again():
    cache = _cache()
    assert _cached_by_signature(cache, lambda: 1, "all", lambda: "a") == "a"
    assert _cached_by_signature(cache, lambda: 1, "big", lambda: "b") == "b"
    assert _cached_by_signature(cache, lambda: 1, "all", lambda: "x") == "a"
    assert _cached_by_signature(cache, lambda: 2, "all", lambda: "c") == "c"


def test_invalidation_while_computing_drops_that_result():
    cache = _cache()

    def compute():
        cache["by_filter"] = {}  # invalidate_netmap_cache() from another request
        return "stale"

    _cached_by_signature(cache, lambda: 1, "all", compute)
    assert _cached_by_signature(cache, lambda: 1, "all", lambda: "fresh") == "fresh"
