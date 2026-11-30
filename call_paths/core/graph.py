"""A compact directed call graph keyed by function (or import) addresses.

Nodes are non-negative integers below 2**64.  An edge ``caller -> callee`` means
"``caller`` contains at least one call to ``callee``"; parallel edges collapse
into one and self-loops (direct recursion) are kept.

Neighbour queries return *sorted* tuples, so every traversal built on top of the
graph visits nodes in the same order no matter in which order edges were added.
The sorted tuples are computed lazily and cached until the node changes.
"""

from __future__ import annotations

from typing import Iterable, Iterator

from .errors import GraphError, LimitError

__all__ = [
    "DEFAULT_MAX_EDGES",
    "DEFAULT_MAX_NODES",
    "MAX_NODE_ID",
    "CallGraph",
    "check_node",
]

MAX_NODE_ID = (1 << 64) - 1
DEFAULT_MAX_NODES = 4_000_000
DEFAULT_MAX_EDGES = 40_000_000
_ABSOLUTE_MAX = 1 << 40


def check_node(node: object, what: str = "node") -> int:
    """Return ``node`` as an ``int`` or raise :class:`GraphError`.

    Valid node ids are integers (``bool`` excluded) in ``0 .. 2**64 - 1``.
    """
    if isinstance(node, bool) or not isinstance(node, int):
        raise GraphError(f"{what} must be an integer address, not {type(node).__name__}")
    value = int(node)
    if value < 0 or value > MAX_NODE_ID:
        raise GraphError(f"{what} {value} is outside 0 .. 2**64-1")
    return value


def _check_limit(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise GraphError(f"{what} must be an integer")
    if not 1 <= value <= _ABSOLUTE_MAX:
        raise GraphError(f"{what} must be between 1 and {_ABSOLUTE_MAX}")
    return int(value)


class CallGraph:
    """Directed graph with O(1) edge insertion and sorted neighbour queries."""

    __slots__ = (
        "_succ",
        "_pred",
        "_succ_sorted",
        "_pred_sorted",
        "_nodes_sorted",
        "_edge_count",
        "_max_nodes",
        "_max_edges",
    )

    def __init__(
        self,
        edges: Iterable[tuple[int, int]] = (),
        *,
        nodes: Iterable[int] = (),
        max_nodes: int = DEFAULT_MAX_NODES,
        max_edges: int = DEFAULT_MAX_EDGES,
    ) -> None:
        self._max_nodes = _check_limit(max_nodes, "max_nodes")
        self._max_edges = _check_limit(max_edges, "max_edges")
        self._succ: dict[int, set[int]] = {}
        self._pred: dict[int, set[int]] = {}
        self._succ_sorted: dict[int, tuple[int, ...]] = {}
        self._pred_sorted: dict[int, tuple[int, ...]] = {}
        self._nodes_sorted: tuple[int, ...] | None = ()
        self._edge_count = 0
        for node in nodes:
            self.add_node(node)
        self.add_edges(edges)

    # ------------------------------------------------------------ construction

    @classmethod
    def from_edges(
        cls,
        pairs: Iterable[tuple[int, int]],
        *,
        nodes: Iterable[int] = (),
        max_nodes: int = DEFAULT_MAX_NODES,
        max_edges: int = DEFAULT_MAX_EDGES,
    ) -> CallGraph:
        """Build a graph from ``(caller, callee)`` pairs (plus optional isolated nodes)."""
        return cls(pairs, nodes=nodes, max_nodes=max_nodes, max_edges=max_edges)

    def add_node(self, node: int) -> bool:
        """Add ``node``; return ``True`` when it was not present yet."""
        value = check_node(node)
        if value in self._succ:
            return False
        if len(self._succ) >= self._max_nodes:
            raise LimitError(f"the graph is limited to {self._max_nodes} nodes")
        self._succ[value] = set()
        self._pred[value] = set()
        self._nodes_sorted = None
        return True

    def add_edge(self, caller: int, callee: int) -> bool:
        """Add the edge ``caller -> callee``; return ``True`` when it is new."""
        source = check_node(caller, "caller")
        target = check_node(callee, "callee")
        targets = self._succ.get(source)
        if targets is not None and target in targets:
            return False
        if self._edge_count >= self._max_edges:
            raise LimitError(f"the graph is limited to {self._max_edges} edges")
        missing = (source not in self._succ) + (target not in self._succ and target != source)
        if missing and len(self._succ) + missing > self._max_nodes:
            raise LimitError(f"the graph is limited to {self._max_nodes} nodes")
        self.add_node(source)
        self.add_node(target)
        self._succ[source].add(target)
        self._pred[target].add(source)
        self._succ_sorted.pop(source, None)
        self._pred_sorted.pop(target, None)
        self._edge_count += 1
        return True

    def add_edges(self, pairs: Iterable[tuple[int, int]]) -> int:
        """Add every ``(caller, callee)`` pair; return how many edges were new."""
        added = 0
        for pair in pairs:
            try:
                caller, callee = pair
            except (TypeError, ValueError):
                raise GraphError(f"an edge must be a (caller, callee) pair, not {pair!r}") from None
            if self.add_edge(caller, callee):
                added += 1
        return added

    def remove_node(self, node: int) -> bool:
        """Remove ``node`` and every edge touching it; return ``True`` when it existed."""
        value = check_node(node)
        targets = self._succ.get(value)
        if targets is None:
            return False
        sources = self._pred[value]
        removed = len(targets) + len(sources) - (1 if value in targets else 0)
        for callee in targets:
            if callee != value:
                self._pred[callee].discard(value)
                self._pred_sorted.pop(callee, None)
        for caller in sources:
            if caller != value:
                self._succ[caller].discard(value)
                self._succ_sorted.pop(caller, None)
        del self._succ[value]
        del self._pred[value]
        self._succ_sorted.pop(value, None)
        self._pred_sorted.pop(value, None)
        self._edge_count -= removed
        self._nodes_sorted = None
        return True

    def merge_into(self, node: int, target: int) -> list[tuple[tuple[int, int], tuple[int, int]]]:
        """Contract ``node`` into ``target`` (for example a jump thunk into the function it jumps to).

        Every caller of ``node`` becomes a caller of ``target`` and every other
        callee of ``node`` a callee of ``target``; the edges between the two
        and a self-loop on ``node`` disappear, and so does ``node``.  Returns
        ``(old_edge, new_edge)`` for every edge that was moved, so per-edge data
        can follow.  The edge count never grows, so no limit can be hit.
        """
        source = check_node(node)
        goal = check_node(target, "target")
        if source == goal:
            raise GraphError("a node cannot be merged into itself")
        if source not in self._succ or goal not in self._succ:
            raise GraphError("both nodes must be in the graph")
        moves: list[tuple[tuple[int, int], tuple[int, int]]] = []
        for caller in sorted(self._pred[source]):
            if caller != source and caller != goal:
                moves.append(((caller, source), (caller, goal)))
            elif caller == goal:
                moves.append(((goal, source), (goal, goal)))  # target -> thunk -> target is recursion
        for callee in sorted(self._succ[source]):
            if callee != source and callee != goal:
                moves.append(((source, callee), (goal, callee)))
        self.remove_node(source)
        for _, (caller, callee) in moves:
            self.add_edge(caller, callee)
        return moves

    # ------------------------------------------------------------------ queries

    @property
    def node_count(self) -> int:
        return len(self._succ)

    @property
    def edge_count(self) -> int:
        return self._edge_count

    @property
    def max_nodes(self) -> int:
        return self._max_nodes

    @property
    def max_edges(self) -> int:
        return self._max_edges

    def __len__(self) -> int:
        return len(self._succ)

    def __contains__(self, node: object) -> bool:
        return self.has_node(node)

    def __iter__(self) -> Iterator[int]:
        return iter(self.nodes())

    def has_node(self, node: object) -> bool:
        if isinstance(node, bool) or not isinstance(node, int):
            return False
        return node in self._succ

    def has_edge(self, caller: object, callee: object) -> bool:
        if not self.has_node(caller) or not self.has_node(callee):
            return False
        return callee in self._succ[caller]  # type: ignore[index]

    def has_self_loop(self, node: object) -> bool:
        return self.has_edge(node, node)

    def nodes(self) -> tuple[int, ...]:
        """Every node, in ascending order."""
        cached = self._nodes_sorted
        if cached is None:
            cached = tuple(sorted(self._succ))
            self._nodes_sorted = cached
        return cached

    def edges(self) -> Iterator[tuple[int, int]]:
        """Every edge, ordered by caller and then callee."""
        for caller in self.nodes():
            for callee in self.successors(caller):
                yield caller, callee

    def successors(self, node: int) -> tuple[int, ...]:
        """Callees of ``node`` in ascending order (empty for unknown nodes)."""
        cached = self._succ_sorted.get(node)
        if cached is None:
            targets = self._succ.get(node)
            if targets is None:
                return ()
            cached = tuple(sorted(targets))
            self._succ_sorted[node] = cached
        return cached

    def _adjacency(self, reverse: bool = False) -> dict[int, set[int]]:
        """The raw, unordered neighbour sets (callees, or callers if ``reverse``).

        Package-internal fast path for traversals that do not need sorted
        neighbours; callers must treat the mapping and its sets as read-only.
        """
        return self._pred if reverse else self._succ

    def predecessors(self, node: int) -> tuple[int, ...]:
        """Callers of ``node`` in ascending order (empty for unknown nodes)."""
        cached = self._pred_sorted.get(node)
        if cached is None:
            sources = self._pred.get(node)
            if sources is None:
                return ()
            cached = tuple(sorted(sources))
            self._pred_sorted[node] = cached
        return cached

    def out_degree(self, node: int) -> int:
        targets = self._succ.get(node)
        return 0 if targets is None else len(targets)

    def in_degree(self, node: int) -> int:
        sources = self._pred.get(node)
        return 0 if sources is None else len(sources)

    # ------------------------------------------------------------ derivations

    def copy(self) -> CallGraph:
        return self.subgraph(self._succ)

    def subgraph(self, nodes: Iterable[int]) -> CallGraph:
        """The subgraph induced by ``nodes`` (unknown nodes are ignored)."""
        keep = {node for node in nodes if self.has_node(node)}
        result = CallGraph(max_nodes=self._max_nodes, max_edges=self._max_edges)
        for node in sorted(keep):
            result.add_node(node)
        for node in sorted(keep):
            for callee in self.successors(node):
                if callee in keep:
                    result.add_edge(node, callee)
        return result

    def reversed(self) -> CallGraph:
        """A new graph with every edge reversed."""
        result = CallGraph(nodes=self.nodes(), max_nodes=self._max_nodes, max_edges=self._max_edges)
        for caller, callee in self.edges():
            result.add_edge(callee, caller)
        return result

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CallGraph):
            return NotImplemented
        return self._succ == other._succ

    __hash__ = None  # type: ignore[assignment]

    def __repr__(self) -> str:
        return f"<CallGraph nodes={self.node_count} edges={self.edge_count}>"
