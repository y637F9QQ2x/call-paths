"""Path searches and components: known-answer vectors, limits, edge cases, performance.

Every known answer here is for a small graph made up for these tests, worked
out by hand from the definitions and checked again by a brute-force oracle in
the test itself:

* breadth-first distances, the shortest path with the lowest addresses and the
  number of equally short paths on a ten-edge undirected graph;
* strongly connected components, their completion order (a reverse
  topological order) and the recursive groups of a ten-node digraph;
* simple paths of the complete digraph K5 (with and without a length limit) and
  of an undirected cycle;
* closed-form counts: simple paths between two vertices of K_n are the ordered
  selections of inner vertices, sum of P(n-2, k); monotone lattice paths across
  a k x k grid are C(2k, k); shortest paths between antipodal vertices of the
  d-cube are d!.
"""

from __future__ import annotations

import itertools
import math
import os
import random
import time

import pytest

from call_paths.core import algorithms
from call_paths.core.algorithms import (
    MAX_DEPTH,
    MAX_K,
    MAX_PATHS,
    all_simple_paths,
    bfs_shortest,
    find_connections,
    recursive_components,
    search_k_shortest,
    search_simple_paths,
    shortest_path_lengths,
    shortest_path_with_count,
    shortest_paths_from_sources,
    shortest_paths_to_targets,
    tarjan_scc,
    yen_k_shortest,
)
from call_paths.core.errors import GraphError, SearchCancelled
from call_paths.core.graph import CallGraph
from call_paths.core.models import Connection, SearchResult


def undirected(edges):
    pairs = list(edges)
    return CallGraph.from_edges(pairs + [(b, a) for a, b in pairs])


def lettered(edges: str) -> CallGraph:
    """Graph over letters: "ab bc" means a->b, b->c (letters become 0, 1, ...)."""
    pairs = [(ord(a) - ord("a"), ord(b) - ord("a")) for a, b in edges.split()]
    return CallGraph.from_edges(pairs)


def letters(nodes):
    return "".join(chr(ord("a") + node) for node in nodes)


# ------------------------------------------------------ known-answer vectors
#
# The graphs below were made up for these tests; each expected answer is worked
# out by hand in the comments and checked once more by a brute-force oracle.


def oracle_distances(graph: CallGraph, source: int) -> dict[int, int]:
    """Distances by repeated relaxation (Bellman-Ford with unit weights)."""
    distances = {source: 0}
    for _ in graph.nodes():
        for caller, callee in graph.edges():
            if caller in distances and distances[caller] + 1 < distances.get(callee, len(graph.nodes()) + 1):
                distances[callee] = distances[caller] + 1
    return dict(sorted(distances.items()))


def oracle_simple_paths(graph: CallGraph, source: int, target: int) -> list[list[int]]:
    """Every simple path, by trying every ordering of every subset of the other nodes."""
    inner = [node for node in graph.nodes() if node not in (source, target)]
    paths = []
    for size in range(len(inner) + 1):
        for middle in itertools.permutations(inner, size):
            path = [source, *middle, target]
            if all(graph.has_edge(a, b) for a, b in zip(path, path[1:])):
                paths.append(path)
    return sorted(paths, key=lambda path: (len(path), path))


def oracle_reachable(graph: CallGraph, source: int) -> set[int]:
    return set(oracle_distances(graph, source))


# Undirected; letters are node ids a=0 ... i=8.  From a: b and c are one call away,
# d (via b or c) and e (via c) two, f (via d or e) and g (via e) three, h four and
# i five.  There are four shortest paths a -> i, all of five calls: abdfhi, acdfhi,
# acefhi and aceghi; the one with the lowest addresses position by position is abdfhi.
BFS_EDGES = "ab ac bd cd ce df ef eg fh gh hi"


def test_bfs_distances_and_shortest_paths_on_a_hand_checked_graph():
    names = "abcdefghi"
    graph = undirected((names.index(a), names.index(b)) for a, b in BFS_EDGES.split())
    expected = {"a": 0, "b": 1, "c": 1, "d": 2, "e": 2, "f": 3, "g": 3, "h": 4, "i": 5}
    distances = shortest_path_lengths(graph, names.index("a"))
    assert {names[node]: d for node, d in distances.items()} == expected
    assert distances == oracle_distances(graph, names.index("a"))
    path = bfs_shortest(graph, names.index("a"), names.index("i"))
    assert "".join(names[node] for node in path) == "abdfhi"
    path, count = shortest_path_with_count(graph, names.index("a"), names.index("i"))
    assert "".join(names[node] for node in path) == "abdfhi" and count == 4
    shortest = [p for p in oracle_simple_paths(graph, names.index("a"), names.index("i")) if len(p) == 6]
    assert sorted("".join(names[node] for node in p) for p in shortest) == ["abdfhi", "acdfhi", "acefhi", "aceghi"]
    assert path == shortest[0]


# Directed, a=0 ... k=10.  Cycles: a->b->c->a, d<->e, g->h->i->g, and f calls itself;
# j and k are on no cycle.  Tarjan's search from a (callees in ascending order)
# finishes f first, then de, then ghi (i's call to f is to a finished component),
# then j, then abc; k, which nothing calls, is a root of its own and comes last.
SCC_EDGES = "ab bc ca cd de ed ef ff bg gh hi ig if aj ka"


def test_strongly_connected_components_on_a_hand_checked_graph():
    graph = lettered(SCC_EDGES)
    components = tarjan_scc(graph)
    assert [letters(c) for c in components] == ["f", "de", "ghi", "j", "abc", "k"]
    reach = {node: oracle_reachable(graph, node) for node in graph.nodes()}
    for index, component in enumerate(components):
        for a in component:  # mutually reachable inside a component ...
            assert all(b in reach[a] for b in component)
            for later in components[index + 1:]:  # ... and never calling a later one (reverse topological order)
                assert not any(b in reach[a] for b in later)
    groups = recursive_components(graph)
    assert [letters(c) for c in groups] == ["abc", "ghi", "de", "f"]  # largest first; f calls itself, j and k do not


def complete(n: int) -> CallGraph:
    return CallGraph.from_edges((a, b) for a in range(n) for b in range(n) if a != b)


def cycle(n: int) -> CallGraph:
    return undirected((i, (i + 1) % n) for i in range(n))


def test_all_simple_paths_of_a_complete_graph():
    # In the complete digraph K5 a simple path from 0 to 4 is 0, an ordered selection
    # of the inner nodes 1, 2, 3, then 4: 1 + 3 + 6 + 6 = 16 paths, listed by length
    # and then by addresses.  At most two calls leaves 04, 014, 024 and 034.
    expected = sorted(
        ([0, *inner, 4] for size in range(4) for inner in itertools.permutations([1, 2, 3], size)),
        key=lambda path: (len(path), path),
    )
    assert len(expected) == 16 and expected == oracle_simple_paths(complete(5), 0, 4)
    assert all_simple_paths(complete(5), 0, 4, 10, 100) == expected
    assert all_simple_paths(complete(5), 0, 4, 2, 100) == [[0, 4], [0, 1, 4], [0, 2, 4], [0, 3, 4]]


def test_k_shortest_paths_around_a_cycle():
    # An undirected cycle of eight nodes has exactly two simple paths from 0 to 3:
    # three calls one way round, five the other.
    assert yen_k_shortest(cycle(8), 0, 3, 10) == [[0, 1, 2, 3], [0, 7, 6, 5, 4, 3]]
    assert yen_k_shortest(cycle(8), 0, 3, 10) == oracle_simple_paths(cycle(8), 0, 3)


def complete_graph_path_count(n: int) -> int:
    """Simple paths between two nodes of K_n: ordered selections of k of the n - 2 inner nodes."""
    return sum(math.perm(n - 2, k) for k in range(n - 1))


@pytest.mark.parametrize("n", [2, 3, 4, 5, 6, 7])
def test_simple_path_counts_in_complete_graphs_match_the_closed_form(n):
    expected = complete_graph_path_count(n)
    assert expected == [1, 2, 5, 16, 65, 326][n - 2]  # the formula, evaluated by hand
    result = search_simple_paths(complete(n), 0, n - 1, MAX_DEPTH, MAX_PATHS)
    assert len(result.paths) == expected
    assert not result.truncated
    assert len(yen_k_shortest(complete(n), 0, n - 1, MAX_K)) == expected


def grid(k: int) -> CallGraph:
    node = lambda r, c: r * (k + 1) + c  # noqa: E731
    edges = []
    for r in range(k + 1):
        for c in range(k + 1):
            if c < k:
                edges.append((node(r, c), node(r, c + 1)))
            if r < k:
                edges.append((node(r, c), node(r + 1, c)))
    return CallGraph.from_edges(edges)


@pytest.mark.parametrize("k", [1, 2, 3, 4, 5])
def test_lattice_path_counts_are_central_binomial_coefficients(k):
    graph = grid(k)
    goal = (k + 1) ** 2 - 1
    expected = math.comb(2 * k, k)  # choose which k of the 2k steps go down
    paths = all_simple_paths(graph, 0, goal, 2 * k, MAX_PATHS)
    assert len(paths) == expected and all(len(p) == 2 * k + 1 for p in paths)
    shortest = yen_k_shortest(graph, 0, goal, expected + 5)
    assert sorted(shortest) == sorted(paths) == shortest


def hypercube(d: int) -> CallGraph:
    return CallGraph.from_edges((v, v ^ (1 << bit)) for v in range(1 << d) for bit in range(d))


@pytest.mark.parametrize("d", [3, 4])
def test_shortest_paths_between_hypercube_antipodes_number_d_factorial(d):
    graph = hypercube(d)
    goal = (1 << d) - 1
    result = search_k_shortest(graph, 0, goal, math.factorial(d) + 1)
    lengths = [len(p) - 1 for p in result.paths]
    assert lengths[: math.factorial(d)] == [d] * math.factorial(d)
    assert lengths[math.factorial(d)] == d + 2  # bipartite: the next one is two calls longer
    assert result.truncated and result.reason == "k"


# ------------------------------------------------------------- BFS family


def test_bfs_trivial_and_missing_cases():
    graph = CallGraph.from_edges([(1, 2)], nodes=[3])
    assert bfs_shortest(graph, 1, 1) == [1]
    assert bfs_shortest(graph, 1, 3) is None
    assert bfs_shortest(graph, 2, 1) is None
    assert bfs_shortest(graph, 1, 99) is None
    assert bfs_shortest(graph, 99, 1) is None
    with pytest.raises(GraphError):
        bfs_shortest(graph, -1, 2)
    with pytest.raises(GraphError):
        bfs_shortest(graph, 1, "2")


def test_bfs_returns_the_lexicographically_smallest_shortest_path():
    graph = CallGraph.from_edges([(0, 5), (0, 1), (5, 9), (1, 9), (1, 7), (7, 9)])
    assert bfs_shortest(graph, 0, 9) == [0, 1, 9]
    ordered = CallGraph.from_edges([(0, 2), (0, 1), (1, 4), (2, 3), (3, 9), (4, 9)])
    assert bfs_shortest(ordered, 0, 9) == [0, 1, 4, 9]


def test_bfs_depth_limit():
    chain = CallGraph.from_edges([(0, 1), (1, 2), (2, 3)])
    assert bfs_shortest(chain, 0, 3, 3) == [0, 1, 2, 3]
    assert bfs_shortest(chain, 0, 3, 2) is None
    assert bfs_shortest(chain, 0, 0, 0) == [0]
    assert bfs_shortest(chain, 0, 1, 0) is None
    for bad in (-1, MAX_DEPTH + 1, True, 2.0, "3"):
        with pytest.raises(GraphError):
            bfs_shortest(chain, 0, 3, bad)


def test_bfs_handles_cycles_and_self_loops():
    graph = CallGraph.from_edges([(0, 0), (0, 1), (1, 0), (1, 2)])
    assert bfs_shortest(graph, 0, 2) == [0, 1, 2]


def test_shortest_path_lengths_forward_and_reverse():
    graph = CallGraph.from_edges([(0, 1), (1, 2), (3, 2)])
    assert shortest_path_lengths(graph, 0) == {0: 0, 1: 1, 2: 2}
    assert shortest_path_lengths(graph, 2, reverse=True) == {0: 2, 1: 1, 2: 0, 3: 1}
    assert shortest_path_lengths(graph, 0, 1) == {0: 0, 1: 1}
    assert shortest_path_lengths(graph, 42) == {}


def test_paths_to_targets_single_bfs():
    graph = CallGraph.from_edges([(0, 1), (1, 2), (2, 3), (0, 4), (4, 3), (5, 6)])
    found = shortest_paths_to_targets(graph, 0, [3, 2, 6, 99])
    assert found == {2: [0, 1, 2], 3: [0, 4, 3]}
    assert shortest_paths_to_targets(graph, 0, [0, 1]) == {0: [0], 1: [0, 1]}
    assert shortest_paths_to_targets(graph, 0, [3], 1) == {}
    assert shortest_paths_to_targets(graph, 99, [3]) == {}
    assert shortest_paths_to_targets(graph, 0, []) == {}
    with pytest.raises(GraphError):
        shortest_paths_to_targets(graph, 0, "3")
    with pytest.raises(GraphError):
        shortest_paths_to_targets(graph, 0, 3)
    with pytest.raises(GraphError):
        shortest_paths_to_targets(graph, 0, [-3])


def test_paths_through_other_targets_are_allowed():
    graph = CallGraph.from_edges([(0, 1), (1, 2)])
    assert shortest_paths_to_targets(graph, 0, [1, 2]) == {1: [0, 1], 2: [0, 1, 2]}


def test_paths_from_sources_single_backward_bfs():
    graph = CallGraph.from_edges([(0, 1), (1, 3), (2, 3), (4, 0), (5, 6)])
    found = shortest_paths_from_sources(graph, [4, 2, 5, 3], 3)
    assert found == {2: [2, 3], 3: [3], 4: [4, 0, 1, 3]}
    assert shortest_paths_from_sources(graph, [4], 3, 2) == {}
    assert shortest_paths_from_sources(graph, [4], 99) == {}
    with pytest.raises(GraphError):
        shortest_paths_from_sources(graph, None, 3)


# ----------------------------------------------------------- simple paths


def test_all_simple_paths_depth_limit_and_order():
    graph = CallGraph.from_edges([(0, 1), (1, 2), (2, 3), (0, 2), (1, 3), (0, 3)])
    assert all_simple_paths(graph, 0, 3, 1, 10) == [[0, 3]]
    assert all_simple_paths(graph, 0, 3, 2, 10) == [[0, 3], [0, 1, 3], [0, 2, 3]]
    assert all_simple_paths(graph, 0, 3, 3, 10) == [[0, 3], [0, 1, 3], [0, 2, 3], [0, 1, 2, 3]]
    assert all_simple_paths(graph, 0, 3, 0, 10) == []
    assert all_simple_paths(graph, 3, 3, 0, 10) == [[3]]


def test_all_simple_paths_never_repeat_nodes():
    graph = CallGraph.from_edges([(0, 1), (1, 0), (1, 2), (2, 1), (2, 3), (3, 0)])
    for path in all_simple_paths(graph, 0, 3, 10, 100):
        assert len(set(path)) == len(path)


def test_all_simple_paths_count_limit_reports_truncation():
    result = search_simple_paths(complete(6), 0, 5, 10, 7)
    assert len(result.paths) == 7 and result.truncated and result.reason == "max_count"
    exact = search_simple_paths(complete(4), 0, 3, 10, 5)
    assert len(exact.paths) == 5 and not exact.truncated and exact.reason == ""


def test_all_simple_paths_step_budget():
    result = search_simple_paths(complete(8), 0, 7, 10, MAX_PATHS, max_steps=50)
    assert result.truncated and result.reason == "max_steps"
    assert result.steps == 50
    assert all(path[0] == 0 and path[-1] == 7 for path in result.paths)


def test_all_simple_paths_missing_nodes_and_unreachable_targets():
    graph = CallGraph.from_edges([(0, 1)], nodes=[2])
    assert all_simple_paths(graph, 0, 2, 5, 5) == []
    assert all_simple_paths(graph, 0, 9, 5, 5) == []
    assert all_simple_paths(graph, 9, 0, 5, 5) == []


@pytest.mark.parametrize(
    "depth, count, steps",
    [
        (None, 5, 10),
        (-1, 5, 10),
        (MAX_DEPTH + 1, 5, 10),
        (5, 0, 10),
        (5, MAX_PATHS + 1, 10),
        (5, "5", 10),
        (5, 5, 0),
        (5, 5, True),
    ],
)
def test_all_simple_paths_validates_parameters(depth, count, steps):
    with pytest.raises(GraphError):
        search_simple_paths(complete(3), 0, 2, depth, count, max_steps=steps)


def test_all_simple_paths_on_a_deep_chain_does_not_recurse():
    chain = CallGraph.from_edges((i, i + 1) for i in range(MAX_DEPTH))
    assert all_simple_paths(chain, 0, MAX_DEPTH, MAX_DEPTH, 1) == [list(range(MAX_DEPTH + 1))]


# ------------------------------------------------------------------- Yen


def test_yen_on_a_hand_crafted_graph():
    #   0 -> 1 -> 4, 0 -> 2 -> 4, 0 -> 3 -> 4, 1 -> 2, 2 -> 3, 0 -> 4
    graph = CallGraph.from_edges([(0, 1), (1, 4), (0, 2), (2, 4), (0, 3), (3, 4), (1, 2), (2, 3), (0, 4)])
    assert yen_k_shortest(graph, 0, 4, 1) == [[0, 4]]
    assert yen_k_shortest(graph, 0, 4, 4) == [[0, 4], [0, 1, 4], [0, 2, 4], [0, 3, 4]]
    assert yen_k_shortest(graph, 0, 4, 100) == [
        [0, 4],
        [0, 1, 4],
        [0, 2, 4],
        [0, 3, 4],
        [0, 1, 2, 4],
        [0, 2, 3, 4],
        [0, 1, 2, 3, 4],
    ]


def test_yen_depth_limit_and_truncation_flags():
    graph = CallGraph.from_edges([(0, 1), (1, 2), (0, 2), (2, 3), (1, 3)])
    full = search_k_shortest(graph, 0, 3, 10)
    assert full.paths == ((0, 1, 3), (0, 2, 3), (0, 1, 2, 3)) and not full.truncated
    limited = search_k_shortest(graph, 0, 3, 10, 2)
    assert limited.paths == ((0, 1, 3), (0, 2, 3)) and not limited.truncated
    cut = search_k_shortest(graph, 0, 3, 2)
    assert cut.paths == ((0, 1, 3), (0, 2, 3)) and cut.truncated and cut.reason == "k"
    exact = search_k_shortest(graph, 0, 3, 3)
    assert len(exact.paths) == 3 and not exact.truncated


def test_yen_trivial_and_missing_cases():
    graph = CallGraph.from_edges([(0, 1)], nodes=[5])
    assert yen_k_shortest(graph, 0, 0, 3) == [[0]]
    assert yen_k_shortest(graph, 0, 5, 3) == []
    assert yen_k_shortest(graph, 0, 9, 3) == []
    assert yen_k_shortest(graph, 1, 0, 3) == []
    assert yen_k_shortest(graph, 0, 1, 3, 0) == []


def test_yen_step_budget():
    result = search_k_shortest(complete(7), 0, 6, 500, max_steps=40)
    assert result.truncated and result.reason == "max_steps"
    assert result.paths and result.paths[0] == (0, 6)
    starved = search_k_shortest(grid(3), 0, 15, 5, max_steps=1)
    assert starved.paths == () and starved.reason == "max_steps"


@pytest.mark.parametrize("k", [0, -1, MAX_K + 1, True, 1.0])
def test_yen_validates_k(k):
    with pytest.raises(GraphError):
        yen_k_shortest(complete(3), 0, 2, k)


# ------------------------------------------------------------ components


def test_tarjan_on_dag_and_isolated_nodes():
    graph = CallGraph.from_edges([(1, 2), (2, 3)], nodes=[7])
    assert tarjan_scc(graph) == [[3], [2], [1], [7]]
    assert recursive_components(graph) == []
    assert tarjan_scc(CallGraph()) == []


def test_tarjan_on_a_long_cycle_does_not_recurse():
    size = 20_000
    graph = CallGraph.from_edges((i, (i + 1) % size) for i in range(size))
    components = tarjan_scc(graph)
    assert len(components) == 1 and components[0] == list(range(size))


def test_every_node_is_in_exactly_one_component():
    rng = random.Random(42)
    graph = CallGraph.from_edges((rng.randrange(60), rng.randrange(60)) for _ in range(150))
    members = [node for component in tarjan_scc(graph) for node in component]
    assert sorted(members) == list(graph.nodes())


def test_recursive_components_order():
    graph = CallGraph.from_edges([(1, 2), (2, 1), (5, 5), (7, 8), (8, 9), (9, 7), (3, 4)])
    assert recursive_components(graph) == [[7, 8, 9], [1, 2], [5]]


# ----------------------------------------------------------- connections

# main -> handle -> read -> recv ; handle -> process -> copy -> strcpy ; process -> system
CONNECT = [(0, 1), (1, 2), (2, 10), (1, 3), (3, 4), (4, 20), (3, 21), (5, 20)]


def test_connections_link_a_source_and_a_sink_through_a_common_caller():
    graph = CallGraph.from_edges(CONNECT)
    connections = find_connections(graph, [10], [20, 21])
    assert connections == [
        Connection(1, 10, 21, (1, 2, 10), (1, 3, 21)),
        Connection(1, 10, 20, (1, 2, 10), (1, 3, 4, 20)),
    ]
    assert [c.cost for c in connections] == [4, 5]


def test_connections_where_the_source_or_sink_is_the_connector():
    graph = CallGraph.from_edges([(1, 2), (2, 3), (4, 5)])
    # the source itself calls on to the sink
    assert find_connections(graph, [1], [3]) == [Connection(1, 1, 3, (1,), (1, 2, 3))]
    # the sink itself reaches the source
    assert find_connections(graph, [3], [1]) == [Connection(1, 3, 1, (1, 2, 3), (1,))]
    assert find_connections(graph, [5], [3]) == []


def test_connections_prefer_the_cheapest_connector():
    #  far: 0 -> 1 -> 2 -> 3(src) and 0 -> 9(sink); near: 4 -> 3 and 4 -> 9
    graph = CallGraph.from_edges([(0, 1), (1, 2), (2, 3), (0, 9), (4, 3), (4, 9)])
    assert find_connections(graph, [3], [9]) == [Connection(4, 3, 9, (4, 3), (4, 9))]


def test_connections_tie_break_prefers_the_shorter_sink_leg():
    #  c1 -> s (1) and c1 -> a -> b -> t (3); c2 -> x -> y -> s (3) and c2 -> t (1): both cost 4
    graph = CallGraph.from_edges([(1, 100), (1, 2), (2, 3), (3, 200), (5, 6), (6, 7), (7, 100), (5, 200)])
    (connection,) = find_connections(graph, [100], [200])
    assert connection.cost == 4 and connection.connector == 5 and connection.sink_path == (5, 200)


def test_connections_depth_limit_and_result_cap():
    graph = CallGraph.from_edges(CONNECT)
    assert [c.sink for c in find_connections(graph, [10], [20, 21], 4)] == [21]
    assert find_connections(graph, [10], [20, 21], 3) == []
    assert [c.sink for c in find_connections(graph, [10], [20, 21], max_results=1)] == [21]


def test_connections_group_by_source():
    graph = CallGraph.from_edges([(1, 10), (1, 50), (2, 11), (2, 3), (3, 50), (4, 12)])
    connections = find_connections(graph, [10, 11, 12], [50], group_by="source")
    assert [(c.source, c.connector, c.cost) for c in connections] == [(10, 1, 2), (11, 2, 3)]
    assert all(c.sink == 50 for c in connections)
    with pytest.raises(GraphError):
        find_connections(graph, [10], [50], group_by="nodes")


def test_connections_overlap_and_missing_inputs():
    graph = CallGraph.from_edges([(1, 2), (1, 3)])
    assert find_connections(graph, [2, 3], [3]) == []  # 3 is treated as a source only
    assert find_connections(graph, [], [3]) == []
    assert find_connections(graph, [2], [99]) == []
    with pytest.raises(GraphError):
        find_connections(graph, [2], [3], max_results=0)


def test_connection_model_validates_legs():
    with pytest.raises(GraphError):
        Connection(1, 2, 3, (9, 2), (1, 3))
    with pytest.raises(GraphError):
        Connection(1, 2, 3, (1, 2), (1, 4))
    with pytest.raises(GraphError):
        Connection(1, 2, 3, (), (1, 3))
    item = Connection(1, 2, 3, [1, 2], [1, 5, 3])
    assert item.source_path == (1, 2) and item.nodes() == (1, 2, 5, 3) and item.cost == 3


# --------------------------------------------------------- cancellation


def test_should_stop_cancels_long_searches(monkeypatch):
    monkeypatch.setattr(algorithms, "CHECK_INTERVAL", 2)
    graph = grid(6)
    calls = []

    def stop() -> bool:
        calls.append(1)
        return len(calls) > 1

    for search in (
        lambda: bfs_shortest(graph, 0, 48, should_stop=stop),
        lambda: shortest_path_lengths(graph, 0, should_stop=stop),
        lambda: shortest_paths_to_targets(graph, 0, [48], should_stop=stop),
        lambda: shortest_paths_from_sources(graph, [0], 48, should_stop=stop),
        lambda: search_simple_paths(graph, 0, 48, 12, 1000, should_stop=stop),
        lambda: search_k_shortest(graph, 0, 48, 50, should_stop=stop),
        lambda: tarjan_scc(graph, should_stop=stop),
        lambda: find_connections(graph, [48], [47], should_stop=stop),
    ):
        calls.clear()
        with pytest.raises(SearchCancelled):
            search()


def test_should_stop_must_be_callable():
    with pytest.raises(GraphError):
        bfs_shortest(complete(3), 0, 2, should_stop=True)


def test_a_false_should_stop_changes_nothing():
    graph = grid(4)
    assert yen_k_shortest(graph, 0, 24, 30, should_stop=lambda: False) == yen_k_shortest(graph, 0, 24, 30)


def test_search_result_helpers():
    result = SearchResult(paths=((1, 2),))
    assert len(result) == 1 and result.as_lists() == [[1, 2]]


# ----------------------------------------------------------- performance


def random_graph(nodes: int, degree: int, seed: int) -> CallGraph:
    rng = random.Random(seed)
    graph = CallGraph()
    for node in range(nodes):
        graph.add_node(node)
    for node in range(nodes):
        for _ in range(degree):
            graph.add_edge(node, rng.randrange(nodes))
    return graph


@pytest.fixture(scope="module")
def big_graph() -> CallGraph:
    graph = random_graph(100_000, 5, 42)
    graph.add_node(100_000)  # isolated: unreachable, forces a full traversal
    return graph


def test_bfs_on_a_100k_node_random_graph_is_correct_and_scales(big_graph):
    # A generous wall-clock ceiling: a correct linear-time BFS finishes this in
    # well under a second (about 0.2s, ~0.4s under coverage), so the bound only
    # trips on an algorithmic regression (e.g. an accidental O(n^2) rewrite). It
    # is kept loose on purpose so a slow or busy CI runner never flakes.
    budget = 30.0

    started = time.perf_counter()
    unreachable = bfs_shortest(big_graph, 0, 100_000)
    elapsed = time.perf_counter() - started
    assert unreachable is None
    if os.environ.get("CALL_PATHS_PERF"):
        assert elapsed < budget, f"full BFS took {elapsed:.3f}s (regression?)"

    started = time.perf_counter()
    path = bfs_shortest(big_graph, 0, 99_999)
    elapsed = time.perf_counter() - started
    assert path is not None and path[0] == 0 and path[-1] == 99_999
    assert all(big_graph.has_edge(a, b) for a, b in zip(path, path[1:]))
    if os.environ.get("CALL_PATHS_PERF"):
        assert elapsed < budget, f"BFS took {elapsed:.3f}s (regression?)"


def test_bounded_searches_on_the_big_graph_finish_quickly(big_graph):
    started = time.perf_counter()
    paths = yen_k_shortest(big_graph, 0, 99_999, 5, 12)
    simple = search_simple_paths(big_graph, 0, 99_999, 9, 20)
    elapsed = time.perf_counter() - started
    assert len(paths) == 5 and [len(p) for p in paths] == sorted(len(p) for p in paths)
    assert simple.paths and all(len(p) <= 10 for p in simple.paths)
    # Loose ceiling (runs in ~1s): only an algorithmic regression trips it.
    if os.environ.get("CALL_PATHS_PERF"):
        assert elapsed < 60.0, f"bounded searches took {elapsed:.1f}s"


def test_tarjan_on_the_big_graph(big_graph):
    started = time.perf_counter()
    components = tarjan_scc(big_graph)
    elapsed = time.perf_counter() - started
    assert sum(len(c) for c in components) == big_graph.node_count
    # Loose ceiling (runs in ~1s): only an algorithmic regression trips it.
    if os.environ.get("CALL_PATHS_PERF"):
        assert elapsed < 60.0, f"tarjan took {elapsed:.1f}s"


def test_lexicographic_order_of_yen_matches_itertools_on_complete_graph():
    graph = complete(5)
    every = []
    for size in range(0, 4):
        for middle in itertools.permutations([1, 2, 3], size):
            every.append([0, *middle, 4])
    every.sort(key=lambda p: (len(p), p))
    assert yen_k_shortest(graph, 0, 4, 100) == every


def test_shortest_path_with_count_consumes_a_one_shot_avoid_once():
    graph = CallGraph([(0, 1), (1, 2), (0, 5), (5, 2)])
    assert shortest_path_with_count(graph, 0, 2, avoid=[1]) == ([0, 5, 2], 1)
    assert shortest_path_with_count(graph, 0, 2, avoid=iter([1])) == ([0, 5, 2], 1)
    assert shortest_path_with_count(graph, 0, 2, avoid=(n for n in [5])) == ([0, 1, 2], 1)


def test_find_connections_on_a_long_chain_without_a_depth_limit_is_not_quadratic():
    # One Dial bucket per chain level: choosing the next level with min() over the buckets made this O(L^2),
    # about two minutes for 100k levels.
    length = 100_000
    graph = CallGraph([(i, i + 1) for i in range(length)])
    graph.add_edge(0, length + 5)
    started = time.monotonic()
    found = find_connections(graph, [length], [length + 5])
    elapsed = time.monotonic() - started
    if os.environ.get("CALL_PATHS_PERF"):
        assert elapsed < 30
    assert len(found) == 1
    assert found[0].connector == 0 and found[0].cost == length + 1
