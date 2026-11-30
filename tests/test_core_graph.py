"""CallGraph: construction, validation, limits, ordering and derived graphs."""

from __future__ import annotations

import random

import pytest

from call_paths.core.errors import CallPathsError, GraphError, LimitError
from call_paths.core.graph import MAX_NODE_ID, CallGraph, check_node

EDGES = [(1, 2), (2, 3), (1, 3), (3, 1), (4, 4), (5, 2)]


def test_from_edges_collects_nodes_and_edges():
    graph = CallGraph.from_edges(EDGES, nodes=[9])
    assert graph.nodes() == (1, 2, 3, 4, 5, 9)
    assert list(graph.edges()) == [(1, 2), (1, 3), (2, 3), (3, 1), (4, 4), (5, 2)]
    assert graph.node_count == len(graph) == 6
    assert graph.edge_count == 6
    assert list(graph) == [1, 2, 3, 4, 5, 9]
    assert repr(graph) == "<CallGraph nodes=6 edges=6>"


def test_neighbours_are_sorted_and_unknown_nodes_are_empty():
    graph = CallGraph.from_edges([(1, 30), (1, 10), (1, 20), (7, 10), (3, 10)])
    assert graph.successors(1) == (10, 20, 30)
    assert graph.predecessors(10) == (1, 3, 7)
    assert graph.successors(999) == () and graph.predecessors(999) == ()
    assert graph.out_degree(1) == 3 and graph.in_degree(10) == 3
    assert graph.out_degree(999) == 0 and graph.in_degree(999) == 0


def test_parallel_edges_collapse_and_self_loops_are_kept():
    graph = CallGraph()
    assert graph.add_edge(1, 2) is True
    assert graph.add_edge(1, 2) is False
    assert graph.add_edge(4, 4) is True
    assert graph.edge_count == 2
    assert graph.has_self_loop(4) and not graph.has_self_loop(1)
    assert graph.successors(4) == (4,) and graph.predecessors(4) == (4,)


def test_add_node_reports_novelty_and_isolated_nodes_exist():
    graph = CallGraph()
    assert graph.add_node(5) is True
    assert graph.add_node(5) is False
    assert graph.has_node(5) and 5 in graph
    assert graph.successors(5) == ()


def test_add_edges_counts_only_new_edges():
    graph = CallGraph()
    assert graph.add_edges([(1, 2), (1, 2), (2, 1)]) == 2


@pytest.mark.parametrize("pair", [(1,), (1, 2, 3), 5, None, "ab"])
def test_add_edges_rejects_malformed_pairs(pair):
    with pytest.raises(GraphError):
        CallGraph().add_edges([pair])


@pytest.mark.parametrize("value", [-1, MAX_NODE_ID + 1, 1 << 70, True, False, 1.0, "0x10", None, b"\x01", [1]])
def test_invalid_node_ids_are_rejected(value):
    with pytest.raises(GraphError):
        check_node(value)
    with pytest.raises(GraphError):
        CallGraph().add_node(value)
    with pytest.raises(GraphError):
        CallGraph().add_edge(1, value)
    assert not CallGraph.from_edges([(1, 2)]).has_node(value)


def test_boundary_node_ids_are_accepted():
    graph = CallGraph.from_edges([(0, MAX_NODE_ID)])
    assert graph.has_edge(0, MAX_NODE_ID)
    assert check_node(MAX_NODE_ID) == MAX_NODE_ID


def test_int_subclasses_are_normalised():
    import enum

    class Address(enum.IntEnum):
        START = 0x10

    graph = CallGraph()
    graph.add_node(Address.START)
    assert graph.nodes() == (16,) and type(graph.nodes()[0]) is int


def test_has_edge_with_foreign_values_is_false():
    graph = CallGraph.from_edges([(1, 2)])
    assert graph.has_edge(1, 2)
    assert not graph.has_edge(2, 1)
    assert not graph.has_edge("1", 2)
    assert not graph.has_edge(1, None)


def test_errors_share_a_base_class():
    assert issubclass(GraphError, CallPathsError) and issubclass(GraphError, ValueError)
    assert issubclass(LimitError, GraphError)


def test_node_limit_is_enforced_without_partial_updates():
    graph = CallGraph(max_nodes=3)
    graph.add_edge(1, 2)
    graph.add_node(3)
    with pytest.raises(LimitError):
        graph.add_node(4)
    with pytest.raises(LimitError):
        graph.add_edge(4, 5)
    with pytest.raises(LimitError):
        graph.add_edge(1, 4)
    assert graph.nodes() == (1, 2, 3)
    assert graph.edge_count == 1
    graph.add_edge(3, 3)  # no new node needed
    graph.add_edge(2, 3)
    assert graph.edge_count == 3


def test_edge_limit_is_enforced():
    graph = CallGraph(max_edges=2)
    graph.add_edges([(1, 2), (2, 3)])
    assert graph.add_edge(1, 2) is False  # an existing edge is fine
    with pytest.raises(LimitError):
        graph.add_edge(3, 1)
    assert graph.edge_count == 2 and not graph.has_node(4)


@pytest.mark.parametrize("limit", [0, -1, True, 1.5, "10", 1 << 41])
def test_limit_parameters_are_validated(limit):
    with pytest.raises(GraphError):
        CallGraph(max_nodes=limit)
    with pytest.raises(GraphError):
        CallGraph(max_edges=limit)


def test_limits_are_exposed():
    graph = CallGraph(max_nodes=10, max_edges=20)
    assert (graph.max_nodes, graph.max_edges) == (10, 20)


def test_caches_follow_mutations():
    graph = CallGraph.from_edges([(1, 3)])
    assert graph.nodes() == (1, 3)
    assert graph.successors(1) == (3,)
    assert graph.predecessors(3) == (1,)
    graph.add_edge(1, 2)
    graph.add_edge(0, 3)
    assert graph.nodes() == (0, 1, 2, 3)
    assert graph.successors(1) == (2, 3)
    assert graph.predecessors(3) == (0, 1)


def test_order_does_not_depend_on_insertion_order():
    rng = random.Random(42)
    edges = [(rng.randrange(50), rng.randrange(50)) for _ in range(300)]
    reference = CallGraph.from_edges(edges)
    for _ in range(5):
        shuffled = edges[:]
        rng.shuffle(shuffled)
        other = CallGraph.from_edges(shuffled)
        assert other == reference
        assert list(other.edges()) == list(reference.edges())
        assert [other.successors(n) for n in other.nodes()] == [reference.successors(n) for n in reference.nodes()]


def test_subgraph_is_induced_and_ignores_unknown_nodes():
    graph = CallGraph.from_edges(EDGES)
    sub = graph.subgraph([1, 2, 3, 77, "x"])
    assert sub.nodes() == (1, 2, 3)
    assert list(sub.edges()) == [(1, 2), (1, 3), (2, 3), (3, 1)]


def test_reversed_and_copy():
    graph = CallGraph.from_edges(EDGES, nodes=[9])
    flipped = graph.reversed()
    assert flipped.nodes() == graph.nodes()
    assert sorted(flipped.edges()) == sorted((b, a) for a, b in graph.edges())
    assert flipped.reversed() == graph
    duplicate = graph.copy()
    assert duplicate == graph and duplicate is not graph
    duplicate.add_edge(9, 1)
    assert duplicate != graph


def test_equality_with_other_types_and_hashing():
    graph = CallGraph()
    assert (graph == 5) is False
    assert graph != "graph"
    with pytest.raises(TypeError):
        hash(graph)
