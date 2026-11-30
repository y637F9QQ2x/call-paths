"""Graph contraction, avoided nodes, shortest-path counts, waypoints and cycles.

Every constrained search is also checked against brute-force enumeration of
simple paths on seeded random graphs.
"""

from __future__ import annotations

import itertools
import math
import random

import pytest

from call_paths.core import algorithms
from call_paths.core.algorithms import (
    MAX_WAYPOINTS,
    bfs_shortest,
    find_connections,
    search_constrained,
    search_k_shortest,
    search_simple_paths,
    shortest_path_with_count,
    shortest_paths_from_sources,
    shortest_paths_to_targets,
)
from call_paths.core.errors import GraphError, SearchCancelled
from call_paths.core.graph import CallGraph


def lettered(edges: str) -> CallGraph:
    pairs = [(ord(a) - ord("a"), ord(b) - ord("a")) for a, b in edges.split()]
    return CallGraph.from_edges(pairs)


def letters(nodes) -> str:
    return "".join(chr(ord("a") + node) for node in nodes)


A, B, C, D, E, F, G, H = range(8)


# ------------------------------------------------------------ remove / merge


def test_remove_node_drops_every_touching_edge():
    graph = lettered("ab bc ca bb bd db")
    assert graph.edge_count == 6
    assert graph.remove_node(B) is True
    assert graph.edge_count == 1 and set(graph.edges()) == {(C, A)}
    assert not graph.has_node(B) and graph.successors(A) == () and graph.predecessors(C) == ()
    assert graph.nodes() == (A, C, D)
    assert graph.remove_node(B) is False
    with pytest.raises(GraphError):
        graph.remove_node(-1)


def test_remove_node_with_only_a_self_loop():
    graph = CallGraph.from_edges([(1, 1)])
    graph.successors(1)
    graph.predecessors(1)
    assert graph.remove_node(1) and graph.edge_count == 0 and graph.node_count == 0


def test_merge_into_moves_callers_and_callees():
    # a -> t -> x, b -> t, t -> c (a non-thunk would have more callees), x -> t (recursion through t), t -> t
    graph = CallGraph.from_edges([(A, H), (B, H), (H, D), (H, C), (D, H), (H, H)])
    moves = graph.merge_into(H, D)
    assert dict(moves) == {(A, H): (A, D), (B, H): (B, D), (D, H): (D, D), (H, C): (D, C)}
    assert set(graph.edges()) == {(A, D), (B, D), (D, D), (D, C)}
    assert not graph.has_node(H) and graph.edge_count == 4


def test_merge_into_collapses_parallel_edges_and_never_grows():
    graph = CallGraph.from_edges([(A, B), (A, C), (C, B)], max_edges=3)
    graph.merge_into(C, B)  # a -> c becomes a -> b, which exists already
    assert set(graph.edges()) == {(A, B)} and graph.edge_count == 1


def test_merge_into_validates_its_arguments():
    graph = lettered("ab")
    with pytest.raises(GraphError, match="itself"):
        graph.merge_into(A, A)
    with pytest.raises(GraphError, match="both nodes"):
        graph.merge_into(A, 99)
    with pytest.raises(GraphError):
        graph.merge_into("a", B)  # type: ignore[arg-type]


# ------------------------------------------------------------------- avoid

DIAMOND = "ab ac bd cd de"


def test_bfs_avoids_nodes_but_never_the_endpoints():
    graph = lettered(DIAMOND)
    assert letters(bfs_shortest(graph, A, E)) == "abde"
    assert letters(bfs_shortest(graph, A, E, avoid=[B])) == "acde"
    assert bfs_shortest(graph, A, E, avoid=[B, C]) is None
    assert letters(bfs_shortest(graph, A, E, avoid=[A, E])) == "abde"  # endpoints are kept
    with pytest.raises(GraphError):
        bfs_shortest(graph, A, E, avoid="b")  # type: ignore[arg-type]
    with pytest.raises(GraphError):
        bfs_shortest(graph, A, E, avoid=[-3])


def test_k_shortest_and_all_paths_avoid_nodes():
    graph = lettered(DIAMOND + " ae")
    assert [letters(p) for p in search_k_shortest(graph, A, E, 5).paths] == ["ae", "abde", "acde"]
    assert [letters(p) for p in search_k_shortest(graph, A, E, 5, avoid=[D]).paths] == ["ae"]
    assert [letters(p) for p in search_simple_paths(graph, A, E, 5, 10, avoid=[C]).paths] == ["ae", "abde"]
    assert search_k_shortest(graph, A, D, 5, avoid=[B, C]).paths == ()


def test_multi_target_searches_avoid_nodes():
    graph = lettered("ab bc ad dc")
    assert {k: letters(v) for k, v in shortest_paths_to_targets(graph, A, [C]).items()} == {C: "abc"}
    assert {k: letters(v) for k, v in shortest_paths_to_targets(graph, A, [C], avoid=[B]).items()} == {C: "adc"}
    assert shortest_paths_to_targets(graph, A, [C, B], avoid=[B, D]) == {}  # an avoided target is never reached
    assert {k: letters(v) for k, v in shortest_paths_from_sources(graph, [A], C, avoid=[B]).items()} == {A: "adc"}
    assert shortest_paths_from_sources(graph, [A, B], C, avoid=[A, B, D]) == {}


def test_paths_to_targets_can_stop_at_the_first_target():
    graph = lettered("ab bc cd")
    found = shortest_paths_to_targets(graph, A, [B, D])
    assert {k: letters(v) for k, v in found.items()} == {B: "ab", D: "abcd"}
    found = shortest_paths_to_targets(graph, A, [B, D], expand_targets=False)
    assert {k: letters(v) for k, v in found.items()} == {B: "ab"}
    graph.add_edge(A, C)
    found = shortest_paths_to_targets(graph, A, [B, D], expand_targets=False)
    assert {k: letters(v) for k, v in found.items()} == {B: "ab", D: "acd"}


def test_connections_avoid_nodes():
    # e reaches the source a through b and the sink d through c; f is a second route to the source
    graph = lettered("eb ba ec cd ef fa")
    (connection,) = find_connections(graph, [A], [D])
    assert letters(connection.source_path) == "eba"
    (connection,) = find_connections(graph, [A], [D], avoid=[B])
    assert letters(connection.source_path) == "efa"
    assert find_connections(graph, [A], [D], avoid=[C]) == []
    assert find_connections(graph, [A], [D], avoid=[A]) == []  # an avoided source is no source
    (connection,) = find_connections(graph, [A], [D], group_by="source", avoid=[F])
    assert letters(connection.sink_path) == "ecd"


# ------------------------------------------------------------ path counts


def test_shortest_path_counts_on_a_grid_are_central_binomials():
    size = 4
    edges = []
    for row in range(size + 1):
        for column in range(size + 1):
            node = row * (size + 1) + column
            if column < size:
                edges.append((node, node + 1))
            if row < size:
                edges.append((node, node + size + 1))
    graph = CallGraph.from_edges(edges)
    path, count = shortest_path_with_count(graph, 0, (size + 1) ** 2 - 1)
    assert len(path) == 2 * size + 1 and count == math.comb(2 * size, size)
    assert path == bfs_shortest(graph, 0, (size + 1) ** 2 - 1)


@pytest.mark.parametrize("d", [1, 2, 3, 4, 5])
def test_shortest_path_counts_on_hypercubes_are_factorials(d):
    graph = CallGraph.from_edges(
        (node, node | (1 << bit)) for node in range(1 << d) for bit in range(d) if not node & (1 << bit)
    )
    assert shortest_path_with_count(graph, 0, (1 << d) - 1)[1] == math.factorial(d)


def test_shortest_path_count_edge_cases(monkeypatch):
    graph = lettered(DIAMOND)
    assert shortest_path_with_count(graph, A, A) == ([A], 1)
    assert shortest_path_with_count(graph, E, A) == (None, 0)
    assert shortest_path_with_count(graph, A, 99) == (None, 0)
    assert shortest_path_with_count(graph, A, E)[1] == 2
    assert shortest_path_with_count(graph, A, E, avoid=[B]) == ([A, C, D, E], 1)
    assert shortest_path_with_count(graph, A, E, 2) == (None, 0)
    monkeypatch.setattr(algorithms, "PATH_COUNT_CAP", 1)
    assert shortest_path_with_count(graph, A, E)[1] == 1  # saturated


def test_shortest_path_counts_match_brute_force():
    rng = random.Random(2024)
    for _ in range(300):
        graph = random_graph(rng)
        src, dst = rng.randrange(9), rng.randrange(9)
        if src == dst or not graph.has_node(src) or not graph.has_node(dst):
            continue
        paths = brute_paths(graph, src, dst, None, (), ())
        path, count = shortest_path_with_count(graph, src, dst)
        if not paths:
            assert (path, count) == (None, 0)
            continue
        shortest = min(len(p) for p in paths)
        assert len(path) == shortest
        assert count == sum(1 for p in paths if len(p) == shortest)


# --------------------------------------------------------- constrained search


def test_waypoints_are_visited_in_order():
    graph = lettered("ab bc cd ae ed bd ac")
    result = search_constrained(graph, A, D, 10, 6, via=[C])
    assert [letters(p) for p in result.paths] == ["acd", "abcd"]
    assert not result.truncated
    result = search_constrained(graph, A, D, 10, 6, via=[B, C])
    assert [letters(p) for p in result.paths] == ["abcd"]
    assert search_constrained(graph, A, D, 10, 6, via=[C, B]).paths == ()  # c never comes before b


def test_constrained_search_orders_by_length_and_reports_more():
    graph = lettered("ab bc cd ae ed bd ac")
    result = search_constrained(graph, A, D, 1, 6, via=[C])
    assert [letters(p) for p in result.paths] == ["acd"] and result.reason == "k" and result.truncated
    result = search_constrained(graph, A, D, 1, 6, via=[C], shortest_first=False)
    assert len(result.paths) == 1 and result.reason == "max_count"
    result = search_constrained(graph, A, D, 10, 2, via=[C])
    assert [letters(p) for p in result.paths] == ["acd"] and not result.truncated  # the depth bound


def test_cycles_through_a_node():
    graph = lettered("aa ab ba bc ca cd")
    result = search_constrained(graph, A, A, 10, 5)
    assert [letters(p) for p in result.paths] == ["aa", "aba", "abca"]
    assert [letters(p) for p in search_constrained(graph, A, A, 10, 5, avoid=[C]).paths] == ["aa", "aba"]
    assert [letters(p) for p in search_constrained(graph, A, A, 10, 5, via=[C]).paths] == ["abca"]
    assert search_constrained(graph, D, D, 10, 5).paths == ()
    assert [letters(p) for p in search_constrained(graph, A, A, 2, 5, shortest_first=False).paths] == ["aa", "aba"]


def test_constrained_search_step_budget_and_cancellation(monkeypatch):
    graph = CallGraph.from_edges((a, b) for a in range(9) for b in range(9) if a != b)
    result = search_constrained(graph, 0, 8, 1000, 8, via=[4], max_steps=50)
    assert result.reason == "max_steps" and result.truncated and result.steps == 50
    monkeypatch.setattr(algorithms, "CHECK_INTERVAL", 1)
    with pytest.raises(SearchCancelled):
        search_constrained(graph, 0, 8, 1000, 8, via=[4], should_stop=lambda: True)


@pytest.mark.parametrize(
    "via, message",
    [
        ([B, B], "only once"),
        ([A], "differ from the start"),
        ([D], "differ from the start"),
        ("bc", "sequence of node ids"),
        ([1.5], "integer"),
        (list(range(10, 10 + MAX_WAYPOINTS + 1)), f"at most {MAX_WAYPOINTS}"),
    ],
)
def test_constrained_search_validates_waypoints(via, message):
    with pytest.raises(GraphError, match=message):
        search_constrained(lettered("ab bd"), A, D, 5, 5, via=via)


def test_constrained_search_with_missing_or_unreachable_nodes():
    graph = lettered("ab bc cd ef")
    assert search_constrained(graph, A, D, 5, 5, via=[99]).paths == ()
    assert search_constrained(graph, A, 99, 5, 5).paths == ()
    assert search_constrained(graph, A, D, 5, 5, via=[E]).paths == ()  # e is not reachable
    assert search_constrained(graph, A, F, 5, 5, via=[B]).paths == ()  # b does not reach f
    assert search_constrained(graph, A, D, 5, 1, via=[B]).paths == ()  # too long for the bound
    with pytest.raises(GraphError):
        search_constrained(graph, A, D, 0, 5)
    with pytest.raises(GraphError):
        search_constrained(graph, A, D, 5, None)  # type: ignore[arg-type]


def test_constrained_search_matches_brute_force():
    rng = random.Random(77)
    checked = 0
    for _ in range(600):
        graph = random_graph(rng)
        nodes = graph.nodes()
        if len(nodes) < 3:
            continue
        src = rng.choice(nodes)
        dst = src if rng.random() < 0.3 else rng.choice(nodes)
        others = [node for node in nodes if node not in (src, dst)]
        via = tuple(rng.sample(others, min(len(others), rng.randrange(0, 3))))
        rest = [node for node in others if node not in via]
        avoid = tuple(rng.sample(rest, min(len(rest), rng.randrange(0, 2))))
        depth = rng.randrange(1, 7)
        k = rng.randrange(1, 6)
        expected = brute_paths(graph, src, dst, depth, via, avoid)
        result = search_constrained(graph, src, dst, k, depth, via=via, avoid=avoid)
        assert list(result.paths) == expected[:k]
        assert result.truncated == (len(expected) > k)
        everything = search_constrained(graph, src, dst, 1000, depth, via=via, avoid=avoid, shortest_first=False)
        assert list(everything.paths) == expected
        checked += 1
    assert checked > 400


def test_avoiding_matches_searching_the_graph_without_the_nodes():
    rng = random.Random(5)
    for _ in range(300):
        graph = random_graph(rng)
        nodes = graph.nodes()
        if len(nodes) < 3:
            continue
        src, dst = rng.sample(nodes, 2)
        avoid = set(rng.sample([n for n in nodes if n not in (src, dst)], 1))
        reduced = graph.subgraph(set(nodes) - avoid)
        assert bfs_shortest(graph, src, dst, avoid=avoid) == bfs_shortest(reduced, src, dst)
        assert search_k_shortest(graph, src, dst, 4, 6, avoid=avoid).paths == search_k_shortest(
            reduced, src, dst, 4, 6
        ).paths
        assert search_simple_paths(graph, src, dst, 6, 50, avoid=avoid).paths == search_simple_paths(
            reduced, src, dst, 6, 50
        ).paths


# ------------------------------------------------------------------ helpers


def random_graph(rng: random.Random) -> CallGraph:
    graph = CallGraph(nodes=range(rng.randrange(2, 9)))
    count = graph.node_count
    for _ in range(rng.randrange(0, count * 3)):
        graph.add_edge(rng.randrange(count), rng.randrange(count))
    return graph


def brute_paths(graph, src, dst, limit, via, avoid) -> list[tuple[int, ...]]:
    """Every simple path (a cycle when src == dst) through ``via`` in order, avoiding ``avoid``, sorted."""
    found = []
    blocked = set(avoid) - {src, dst, *via}

    def walk(path):
        node = path[-1]
        for callee in graph.successors(node):
            if callee == dst:
                if limit is None or len(path) <= limit:
                    candidate = tuple(path) + (dst,)
                    inner = [n for n in candidate[1:-1] if n in via]
                    if tuple(inner) == tuple(via):
                        found.append(candidate)
                continue
            if callee in path or callee in blocked:
                continue
            if limit is not None and len(path) >= limit:
                continue
            walk(path + [callee])

    walk([src])
    return sorted(set(found), key=lambda item: (len(item), item))


def test_brute_force_helper_itself():
    graph = lettered("ab bc ac")
    assert [letters(p) for p in brute_paths(graph, A, C, None, (), ())] == ["ac", "abc"]
    assert [letters(p) for p in brute_paths(graph, A, C, None, (B,), ())] == ["abc"]
    assert brute_paths(graph, A, C, None, (), (B,)) == [(A, C)]
    assert list(itertools.islice(brute_paths(lettered("aa"), A, A, 1, (), ()), 1)) == [(A, A)]
