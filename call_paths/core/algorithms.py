"""Bounded path searches and strongly connected components on a :class:`CallGraph`.

Everything here is iterative (no recursion, so no ``RecursionError`` on deep
graphs), bounded by explicit limits, and deterministic: neighbours are always
visited in ascending order, so equal inputs give equal outputs.

Path lengths are counted in calls (edges): ``[main, parse, strcpy]`` has length 2.

Ordering guarantees
-------------------
* :func:`bfs_shortest` returns the lexicographically smallest of the shortest
  paths.
* :func:`yen_k_shortest` returns the first ``k`` simple paths in
  ``(length, lexicographic)`` order.
* :func:`all_simple_paths` returns paths sorted by ``(length, lexicographic)``;
  when ``max_count`` stops the search early, the paths kept are the first ones
  met by the depth-first search.
* :func:`search_constrained` (paths through waypoints, and cycles) returns its
  paths in ``(length, lexicographic)`` order.

Every search accepts ``avoid``: nodes that a path must not pass through (the
start, the end and any waypoint are never avoided).

Long-running functions accept ``should_stop``: a callable polled every few
thousand steps; when it returns true the search raises :class:`SearchCancelled`.
"""

from __future__ import annotations

import heapq
from typing import Callable, Iterable, Optional

from .errors import GraphError, SearchCancelled
from .graph import CallGraph, check_node
from .models import Connection, SearchResult

__all__ = [
    "CHECK_INTERVAL",
    "DEFAULT_MAX_STEPS",
    "MAX_DEPTH",
    "MAX_K",
    "MAX_PATHS",
    "MAX_STEPS",
    "MAX_WAYPOINTS",
    "PATH_COUNT_CAP",
    "all_simple_paths",
    "bfs_shortest",
    "find_connections",
    "recursive_components",
    "search_constrained",
    "search_k_shortest",
    "search_simple_paths",
    "shortest_path_lengths",
    "shortest_path_with_count",
    "shortest_paths_from_sources",
    "shortest_paths_to_targets",
    "tarjan_scc",
    "yen_k_shortest",
]

MAX_DEPTH = 256
"""Largest accepted ``max_depth`` (calls per path)."""
MAX_PATHS = 100_000
"""Largest accepted ``max_count`` / ``max_results``."""
MAX_K = 1_000
"""Largest accepted ``k`` for :func:`yen_k_shortest`."""
DEFAULT_MAX_STEPS = 2_000_000
"""Default work budget of the enumerating searches."""
MAX_STEPS = 200_000_000
CHECK_INTERVAL = 2048
"""How many steps pass between two ``should_stop`` polls."""
MAX_WAYPOINTS = 16
"""Most waypoints :func:`search_constrained` accepts."""
PATH_COUNT_CAP = 10**18
""":func:`shortest_path_with_count` counts shortest paths up to this value."""
_HEAP_SLACK = 64

StopCallback = Optional[Callable[[], bool]]

_ROOT = -1  # parent marker; never a valid node id


# ------------------------------------------------------------------ helpers


def _int_param(value: object, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise GraphError(f"{name} must be an integer")
    if value < low or value > high:
        raise GraphError(f"{name} must be between {low} and {high}")
    return int(value)


def _depth(max_depth: object, *, required: bool = False) -> int | None:
    if max_depth is None:
        if required:
            raise GraphError("max_depth is required")
        return None
    return _int_param(max_depth, "max_depth", 0, MAX_DEPTH)


def _node_set(nodes: Iterable[int], what: str) -> set[int]:
    if isinstance(nodes, (str, bytes)):
        raise GraphError(f"{what} must be a collection of node ids")
    try:
        return {check_node(node, what) for node in nodes}
    except TypeError:
        raise GraphError(f"{what} must be a collection of node ids") from None


def _avoid_set(avoid: Iterable[int] | None, *keep: int) -> frozenset[int]:
    """``avoid`` as validated node ids, without the nodes in ``keep``."""
    if avoid is None:
        return frozenset()
    nodes = _node_set(avoid, "avoided node")
    nodes.difference_update(keep)
    return frozenset(nodes)


class _Stopper:
    """Polls ``should_stop`` every :data:`CHECK_INTERVAL` ticks."""

    __slots__ = ("_callback", "_countdown")

    def __init__(self, callback: StopCallback) -> None:
        if callback is not None and not callable(callback):
            raise GraphError("should_stop must be callable")
        self._callback = callback
        self._countdown = CHECK_INTERVAL

    @property
    def active(self) -> bool:
        """Whether a ``should_stop`` callback is being polled."""
        return self._callback is not None

    def tick(self) -> None:
        if self._callback is None:
            return
        self._countdown -= 1
        if self._countdown <= 0:
            self._countdown = CHECK_INTERVAL
            if self._callback():
                raise SearchCancelled("the search was cancelled")


class _Budget:
    """Node expansions left to a search; ``cut`` records that a search gave up for lack of them."""

    __slots__ = ("limit", "used", "cut")

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0
        self.cut = False


def _walk_back(parent: dict[int, int], node: int) -> list[int]:
    path = []
    while node != _ROOT:
        path.append(node)
        node = parent[node]
    path.reverse()
    return path


def _distances(
    graph: CallGraph,
    roots: Iterable[int],
    limit: int | None,
    reverse: bool,
    stopper: _Stopper,
    blocked: frozenset[int] = frozenset(),
) -> dict[int, int]:
    """Level-synchronous BFS distances from ``roots`` (towards them if ``reverse``), never entering ``blocked``."""
    neighbours = graph.predecessors if reverse else graph.successors
    dist: dict[int, int] = {}
    frontier = []
    for root in roots:
        if graph.has_node(root) and root not in dist:
            dist[root] = 0
            frontier.append(root)
    depth = 0
    while frontier and (limit is None or depth < limit):
        depth += 1
        next_frontier = []
        for node in frontier:
            stopper.tick()
            for other in neighbours(node):
                if other not in dist and other not in blocked:
                    dist[other] = depth
                    next_frontier.append(other)
        frontier = next_frontier
    return dist


# --------------------------------------------------------- shortest paths


def _shortest_layers(
    graph: CallGraph, source: int, target: int, limit: int | None, blocked: frozenset[int], stopper: _Stopper
) -> list[set[int]] | None:
    """Per level, the nodes on some shortest ``source -> target`` path (``None`` if there is none).

    ``source != target``; both are in the graph.
    """
    # Phase 1: level-synchronous BFS over the unordered neighbour sets (no
    # per-node sorting) until the target's level is reached.
    succ = graph._adjacency()
    pred = graph._adjacency(reverse=True)
    tick = stopper.tick if stopper.active else None
    dist = {source: 0}
    frontier = [source]
    depth = 0
    found = False
    while frontier and not found:
        if limit is not None and depth >= limit:
            return None
        depth += 1
        next_frontier = []
        append = next_frontier.append
        for node in frontier:
            if tick is not None:
                tick()
            for callee in succ[node]:
                if callee not in dist and callee not in blocked:
                    dist[callee] = depth
                    append(callee)
        found = target in dist
        frontier = next_frontier
    if not found:
        return None
    # Phase 2: collect, level by level, the nodes lying on some shortest path
    # (walking back from the target through callers one level closer).
    on_path: list[set[int]] = [set() for _ in range(depth + 1)]
    on_path[depth].add(target)
    for level in range(depth, 0, -1):
        wanted = level - 1
        layer = on_path[wanted]
        for node in on_path[level]:
            if tick is not None:
                tick()
            for caller in pred[node]:
                if dist.get(caller) == wanted:
                    layer.add(caller)
    return on_path


def bfs_shortest(
    graph: CallGraph,
    src: int,
    dst: int,
    max_depth: int | None = None,
    *,
    avoid: Iterable[int] | None = None,
    should_stop: StopCallback = None,
) -> list[int] | None:
    """Shortest call path from ``src`` to ``dst`` or ``None``.

    ``[src]`` is returned when ``src == dst``.  ``max_depth`` (optional) bounds
    the number of calls; the path never passes through a node of ``avoid``.
    Among several shortest paths the lexicographically smallest is returned.
    """
    source = check_node(src, "src")
    target = check_node(dst, "dst")
    limit = _depth(max_depth)
    blocked = _avoid_set(avoid, source, target)
    stopper = _Stopper(should_stop)
    if not graph.has_node(source) or not graph.has_node(target):
        return None
    if source == target:
        return [source]
    on_path = _shortest_layers(graph, source, target, limit, blocked, stopper)
    if on_path is None:
        return None
    # Phase 3: greedy walk from the source, always taking the smallest callee
    # still on a shortest path, which yields the lexicographically smallest one.
    succ = graph._adjacency()
    path = [source]
    node = source
    for level in range(1, len(on_path)):
        layer = on_path[level]
        node = min(callee for callee in succ[node] if callee in layer)
        path.append(node)
    return path


def shortest_path_with_count(
    graph: CallGraph,
    src: int,
    dst: int,
    max_depth: int | None = None,
    *,
    avoid: Iterable[int] | None = None,
    should_stop: StopCallback = None,
) -> tuple[list[int] | None, int]:
    """:func:`bfs_shortest` plus the number of distinct shortest paths.

    The count is ``0`` when there is no path and saturates at
    :data:`PATH_COUNT_CAP`; a count above 1 means other, equally short paths
    exist.
    """
    blocked = _avoid_set(avoid, check_node(src, "src"), check_node(dst, "dst"))  # consume ``avoid`` once
    path = bfs_shortest(graph, src, dst, max_depth, avoid=blocked, should_stop=should_stop)
    if path is None:
        return None, 0
    if len(path) == 1:
        return path, 1
    source, target = path[0], path[-1]
    on_path = _shortest_layers(graph, source, target, _depth(max_depth), blocked, _Stopper(should_stop))
    assert on_path is not None
    pred = graph._adjacency(reverse=True)
    ways = {source: 1}
    for level in range(1, len(on_path)):
        previous = on_path[level - 1]
        for node in on_path[level]:
            total = 0
            for caller in pred[node]:
                if caller in previous:
                    total += ways[caller]
            ways[node] = min(total, PATH_COUNT_CAP)
    return path, ways[target]


def shortest_path_lengths(
    graph: CallGraph,
    src: int,
    max_depth: int | None = None,
    *,
    reverse: bool = False,
    should_stop: StopCallback = None,
) -> dict[int, int]:
    """BFS distance from ``src`` to every node it reaches.

    With ``reverse=True`` the distances run the other way: from every node that
    reaches ``src`` to ``src``.  The result is sorted by node.
    """
    source = check_node(src, "src")
    limit = _depth(max_depth)
    dist = _distances(graph, [source], limit, bool(reverse), _Stopper(should_stop))
    return dict(sorted(dist.items()))


def shortest_paths_to_targets(
    graph: CallGraph,
    src: int,
    targets: Iterable[int],
    max_depth: int | None = None,
    *,
    avoid: Iterable[int] | None = None,
    expand_targets: bool = True,
    should_stop: StopCallback = None,
) -> dict[int, list[int]]:
    """One shortest path from ``src`` to each reachable node of ``targets``.

    A single BFS serves every target.  Paths may pass through other targets
    unless ``expand_targets`` is false: then the search stops at the first
    target on every path, so a target reachable only through another one is
    not reported.  No path passes through a node of ``avoid``.  ``src``
    itself maps to ``[src]`` when it is a target.
    """
    source = check_node(src, "src")
    goals = {node for node in _node_set(targets, "target") if graph.has_node(node)}
    limit = _depth(max_depth)
    blocked = _avoid_set(avoid, source)
    goals -= blocked
    stopper = _Stopper(should_stop)
    if not graph.has_node(source) or not goals:
        return {}
    result: dict[int, list[int]] = {}
    if source in goals:
        result[source] = [source]
    remaining = len(goals) - len(result)
    successors = graph.successors
    parent = {source: _ROOT}
    frontier = [source]
    depth = 0
    while frontier and remaining and (limit is None or depth < limit):
        depth += 1
        next_frontier = []
        for node in frontier:
            stopper.tick()
            for callee in successors(node):
                if callee in parent or callee in blocked:
                    continue
                parent[callee] = node
                if callee in goals:
                    result[callee] = _walk_back(parent, callee)
                    remaining -= 1
                    if not expand_targets:
                        continue
                next_frontier.append(callee)
        frontier = next_frontier
    return dict(sorted(result.items()))


def shortest_paths_from_sources(
    graph: CallGraph,
    sources: Iterable[int],
    dst: int,
    max_depth: int | None = None,
    *,
    avoid: Iterable[int] | None = None,
    should_stop: StopCallback = None,
) -> dict[int, list[int]]:
    """One shortest path to ``dst`` from each node of ``sources`` that reaches it.

    A single backward BFS from ``dst`` serves every source.  Paths may pass
    through other sources but never through a node of ``avoid``.
    """
    target = check_node(dst, "dst")
    starts = {node for node in _node_set(sources, "source") if graph.has_node(node)}
    limit = _depth(max_depth)
    blocked = _avoid_set(avoid, target)
    starts -= blocked
    stopper = _Stopper(should_stop)
    if not graph.has_node(target) or not starts:
        return {}
    result: dict[int, list[int]] = {}
    if target in starts:
        result[target] = [target]
    remaining = len(starts) - len(result)
    predecessors = graph.predecessors
    toward = {target: _ROOT}  # toward[n]: next node from n on the way to dst
    frontier = [target]
    depth = 0
    while frontier and remaining and (limit is None or depth < limit):
        depth += 1
        next_frontier = []
        for node in frontier:
            stopper.tick()
            for caller in predecessors(node):
                if caller in toward or caller in blocked:
                    continue
                toward[caller] = node
                next_frontier.append(caller)
                if caller in starts:
                    path = [caller]
                    step = node
                    while step != _ROOT:
                        path.append(step)
                        step = toward[step]
                    result[caller] = path
                    remaining -= 1
        frontier = next_frontier
    return dict(sorted(result.items()))


# ------------------------------------------------------------ all paths


def search_simple_paths(
    graph: CallGraph,
    src: int,
    dst: int,
    max_depth: int,
    max_count: int,
    *,
    avoid: Iterable[int] | None = None,
    max_steps: int = DEFAULT_MAX_STEPS,
    should_stop: StopCallback = None,
) -> SearchResult:
    """Simple paths from ``src`` to ``dst`` with at most ``max_depth`` calls.

    Depth-first, pruned by the exact (unconstrained) distance of every node to
    ``dst``, so only nodes that can still reach ``dst`` inside the remaining
    budget are ever entered.  Nodes of ``avoid`` are never entered.  At most
    ``max_count`` paths are returned; the search also stops after
    ``max_steps`` neighbour examinations.  The result says whether a limit cut
    the search short.
    """
    source = check_node(src, "src")
    target = check_node(dst, "dst")
    limit = _depth(max_depth, required=True)
    assert limit is not None
    count = _int_param(max_count, "max_count", 1, MAX_PATHS)
    step_limit = _int_param(max_steps, "max_steps", 1, MAX_STEPS)
    blocked = _avoid_set(avoid, source, target)
    stopper = _Stopper(should_stop)
    if not graph.has_node(source) or not graph.has_node(target):
        return SearchResult()
    if source == target:
        return SearchResult(paths=((source,),))
    remaining = _distances(graph, [target], limit, True, stopper, blocked)
    if source not in remaining:
        return SearchResult()

    successors = graph.successors
    found: list[tuple[int, ...]] = []
    path = [source]
    on_path = {source}
    stack = [iter(successors(source))]
    steps = 0
    reason = ""
    while stack and not reason:
        descended = False
        for callee in stack[-1]:
            steps += 1
            if steps > step_limit:
                reason = "max_steps"
                break
            stopper.tick()
            if callee in on_path:
                continue
            distance = remaining.get(callee)
            if distance is None or len(path) + distance > limit:
                continue
            if callee == target:
                found.append(tuple(path) + (target,))
                if len(found) > count:
                    reason = "max_count"
                    break
                continue
            path.append(callee)
            on_path.add(callee)
            stack.append(iter(successors(callee)))
            descended = True
            break
        if not descended and not reason:
            stack.pop()
            on_path.discard(path.pop())
    paths = sorted(found[:count], key=lambda item: (len(item), item))
    return SearchResult(paths=tuple(paths), truncated=bool(reason), reason=reason, steps=min(steps, step_limit))


def all_simple_paths(
    graph: CallGraph,
    src: int,
    dst: int,
    max_depth: int,
    max_count: int,
    *,
    avoid: Iterable[int] | None = None,
    max_steps: int = DEFAULT_MAX_STEPS,
    should_stop: StopCallback = None,
) -> list[list[int]]:
    """Bounded depth-first enumeration of simple paths (see :func:`search_simple_paths`)."""
    return search_simple_paths(
        graph, src, dst, max_depth, max_count, avoid=avoid, max_steps=max_steps, should_stop=should_stop
    ).as_lists()


# ------------------------------------------------------- k shortest paths


def _spur_bfs(
    graph: CallGraph,
    start: int,
    goal: int,
    limit: int | None,
    relevant: set[int],
    to_goal: dict[int, int],
    blocked_nodes: set[int],
    blocked_next: Iterable[int],
    budget: _Budget,
    stopper: _Stopper,
) -> list[int] | None:
    """Shortest ``start -> goal`` path avoiding ``blocked_nodes`` and the edges
    from ``start`` to ``blocked_next``.  Sets ``budget.cut`` when it gives up."""
    successors = graph.successors
    parent = {start: _ROOT}
    frontier = [start]
    depth = 0
    while frontier:
        if limit is not None and depth >= limit:
            return None
        depth += 1
        next_frontier = []
        for node in frontier:
            if budget.used >= budget.limit:
                budget.cut = True
                return None
            budget.used += 1
            stopper.tick()
            for callee in successors(node):
                if callee in parent or callee in blocked_nodes or callee not in relevant:
                    continue
                if node == start and callee in blocked_next:
                    continue
                if limit is not None and depth + to_goal[callee] > limit:
                    continue
                parent[callee] = node
                if callee == goal:
                    return _walk_back(parent, goal)
                next_frontier.append(callee)
        frontier = next_frontier
    return None


def _spur_candidates(
    graph: CallGraph,
    previous: tuple[int, ...],
    trie: dict[int, dict],
    goal: int,
    limit: int | None,
    relevant: set[int],
    to_goal: dict[int, int],
    budget: _Budget,
    stopper: _Stopper,
) -> list[tuple[int, ...]]:
    """Yen's deviation step for the most recently accepted path ``previous``.

    ``trie`` holds every accepted path; the children of the trie node reached
    by a root prefix are exactly the next nodes Yen's algorithm must block at
    that spur node.  Root nodes before the spur node are blocked as well.
    """
    found = []
    branch = trie
    blocked_nodes: set[int] = set()
    for index in range(len(previous) - 1):
        spur = previous[index]
        branch = branch[spur]
        spur_limit = None if limit is None else limit - index
        spur_path = _spur_bfs(
            graph, spur, goal, spur_limit, relevant, to_goal, blocked_nodes, branch.keys(), budget, stopper
        )
        if budget.cut:
            break
        if spur_path is not None:
            found.append(previous[:index] + tuple(spur_path))
        blocked_nodes.add(spur)
    return found


def _remember(trie: dict[int, dict], path: tuple[int, ...]) -> None:
    branch = trie
    for node in path:
        branch = branch.setdefault(node, {})


def search_k_shortest(
    graph: CallGraph,
    src: int,
    dst: int,
    k: int,
    max_depth: int | None = None,
    *,
    avoid: Iterable[int] | None = None,
    max_steps: int = DEFAULT_MAX_STEPS,
    should_stop: StopCallback = None,
) -> SearchResult:
    """Yen's algorithm on the unweighted graph: the ``k`` shortest simple paths.

    The search is confined to nodes that lie on some ``src -> dst`` walk within
    ``max_depth`` (and are not in ``avoid``) and every spur search is pruned by
    the distance to ``dst``.  ``max_steps`` bounds the total number of node
    expansions.  ``truncated`` is set when more than ``k`` paths exist or the
    step budget ran out.
    """
    source = check_node(src, "src")
    target = check_node(dst, "dst")
    count = _int_param(k, "k", 1, MAX_K)
    limit = _depth(max_depth)
    step_limit = _int_param(max_steps, "max_steps", 1, MAX_STEPS)
    blocked = _avoid_set(avoid, source, target)
    stopper = _Stopper(should_stop)
    if not graph.has_node(source) or not graph.has_node(target):
        return SearchResult()
    if source == target:
        return SearchResult(paths=((source,),))
    forward = _distances(graph, [source], limit, False, stopper, blocked)
    if target not in forward:
        return SearchResult()
    to_goal = _distances(graph, [target], limit, True, stopper, blocked)
    relevant = {
        node
        for node, distance in forward.items()
        if node in to_goal and (limit is None or distance + to_goal[node] <= limit)
    }
    budget = _Budget(step_limit)
    first = _spur_bfs(graph, source, target, limit, relevant, to_goal, set(), (), budget, stopper)
    if first is None:
        # Only the budget can stop this search: the target is reachable inside ``relevant``.
        return SearchResult(truncated=True, reason="max_steps", steps=budget.used)
    accepted: list[tuple[int, ...]] = [tuple(first)]
    trie: dict[int, dict] = {}
    _remember(trie, accepted[0])
    seen = {accepted[0]}
    heap: list[tuple[int, tuple[int, ...]]] = []
    reason = ""
    while True:
        candidates = _spur_candidates(graph, accepted[-1], trie, target, limit, relevant, to_goal, budget, stopper)
        for candidate in candidates:
            if candidate not in seen:
                seen.add(candidate)
                heapq.heappush(heap, (len(candidate), candidate))
        # At most ``count - len(accepted)`` more candidates will be accepted, so only
        # that many (plus one, to know whether more paths exist) can matter.  Keeping
        # the best ones bounds memory without changing the result.
        keep = count - len(accepted) + 1
        if len(heap) > 2 * keep + _HEAP_SLACK:
            survivors = heapq.nsmallest(keep, heap)
            kept = {candidate for _, candidate in survivors}
            seen.difference_update(candidate for _, candidate in heap if candidate not in kept)
            heap = survivors
            heapq.heapify(heap)
        if budget.cut:
            reason = "max_steps"
            break
        if not heap:
            break
        if len(accepted) >= count:
            reason = "k"
            break
        best = heapq.heappop(heap)[1]
        accepted.append(best)
        _remember(trie, best)
    return SearchResult(paths=tuple(accepted), truncated=bool(reason), reason=reason, steps=budget.used)


def yen_k_shortest(
    graph: CallGraph,
    src: int,
    dst: int,
    k: int,
    max_depth: int | None = None,
    *,
    avoid: Iterable[int] | None = None,
    max_steps: int = DEFAULT_MAX_STEPS,
    should_stop: StopCallback = None,
) -> list[list[int]]:
    """The ``k`` shortest simple paths (see :func:`search_k_shortest`)."""
    return search_k_shortest(
        graph, src, dst, k, max_depth, avoid=avoid, max_steps=max_steps, should_stop=should_stop
    ).as_lists()


# ------------------------------------------------- waypoints and cycles


def search_constrained(
    graph: CallGraph,
    src: int,
    dst: int,
    max_count: int,
    max_depth: int,
    *,
    via: Iterable[int] = (),
    avoid: Iterable[int] | None = None,
    shortest_first: bool = True,
    max_steps: int = DEFAULT_MAX_STEPS,
    should_stop: StopCallback = None,
) -> SearchResult:
    """Simple paths from ``src`` to ``dst`` that visit every node of ``via`` in order.

    With ``src == dst`` the paths are the *cycles* through ``src``: they start
    and end there and repeat no other node (a self-call is a cycle of one
    call).  Paths never pass through ``avoid``.

    Finding a shortest simple path through a given node is NP-hard on
    directed graphs, so this is an exhaustive but bounded depth-first search,
    pruned by the BFS distance to the next waypoint plus the shortest
    distances between the remaining waypoints.  With ``shortest_first`` it
    deepens the length limit one call at a time and returns the first
    ``max_count`` paths in ``(length, lexicographic)`` order (``reason="k"``
    when more exist); otherwise it returns the first ``max_count`` paths the
    depth-first search meets (``reason="max_count"``), sorted.  ``max_steps``
    bounds the neighbour examinations of all rounds together
    (``reason="max_steps"``).
    """
    source = check_node(src, "src")
    target = check_node(dst, "dst")
    limit = _depth(max_depth, required=True)
    assert limit is not None
    count = _int_param(max_count, "max_count", 1, MAX_PATHS)
    step_limit = _int_param(max_steps, "max_steps", 1, MAX_STEPS)
    if isinstance(via, (str, bytes)):
        raise GraphError("via must be a sequence of node ids")
    try:
        waypoints = tuple(check_node(node, "waypoint") for node in via)
    except TypeError:
        raise GraphError("via must be a sequence of node ids") from None
    if len(waypoints) > MAX_WAYPOINTS:
        raise GraphError(f"at most {MAX_WAYPOINTS} waypoints are supported")
    if len(set(waypoints)) != len(waypoints):
        raise GraphError("a waypoint may appear only once")
    if source in waypoints or target in waypoints:
        raise GraphError("waypoints must differ from the start and the end")
    blocked = _avoid_set(avoid, source, target, *waypoints)
    stopper = _Stopper(should_stop)
    if not all(graph.has_node(node) for node in (source, target) + waypoints):
        return SearchResult()
    goals = waypoints + (target,)
    stages = len(waypoints)
    to_goal = [_distances(graph, [goal], limit, True, stopper, blocked) for goal in goals]
    # suffix[j]: fewest calls from goals[j] through every later goal to the end.
    suffix = [0] * (stages + 1)
    for index in range(stages - 1, -1, -1):
        step = to_goal[index + 1].get(goals[index])
        if step is None:
            return SearchResult()
        suffix[index] = suffix[index + 1] + step
    position = {node: index for index, node in enumerate(waypoints)}
    first = to_goal[0].get(source)
    if first is None or first + suffix[0] > limit:
        return SearchResult()
    successors = graph.successors
    found: list[tuple[int, ...]] = []
    steps = 0

    def run(cap: int, exact: bool) -> tuple[str, bool]:
        """Collect paths of at most ``cap`` calls (exactly ``cap`` if ``exact``).

        Returns the limit that stopped the round (``""``, ``"count"`` or
        ``"max_steps"``) and whether the length cap pruned anything.
        """
        nonlocal steps
        pruned = False
        path = [source]
        on_path = {source}
        stage_of = [0]
        stack = [iter(successors(source))]
        while stack:
            stage = stage_of[-1]
            descended = False
            for callee in stack[-1]:
                steps += 1
                if steps > step_limit:
                    return "max_steps", pruned
                stopper.tick()
                if callee == target:
                    if stage == stages and (not exact or len(path) == cap):
                        found.append(tuple(path) + (target,))
                        if len(found) > count:
                            return "count", pruned
                    continue
                if callee in on_path or callee in blocked:
                    continue
                next_stage = stage
                index = position.get(callee)
                if index is not None:
                    if index != stage:
                        continue  # a later waypoint met too early can never be visited in order
                    next_stage = stage + 1
                distance = to_goal[next_stage].get(callee)
                if distance is None:
                    continue
                if len(path) + distance + suffix[next_stage] > cap:
                    pruned = True
                    continue
                path.append(callee)
                on_path.add(callee)
                stage_of.append(next_stage)
                stack.append(iter(successors(callee)))
                descended = True
                break
            if not descended:
                stack.pop()
                stage_of.pop()
                on_path.discard(path.pop())
        return "", pruned

    reason = ""
    if shortest_first:
        cap = max(first + suffix[0], 1)
        while cap <= limit:
            outcome, pruned = run(cap, True)
            if outcome:
                reason = "k" if outcome == "count" else outcome
                break
            if not pruned:
                break  # the whole bounded search space was seen: no longer path exists
            cap += 1
        paths = found[:count]
    else:
        outcome, _ = run(limit, False)
        reason = "max_count" if outcome == "count" else outcome
        paths = sorted(found[:count], key=lambda item: (len(item), item))
    return SearchResult(paths=tuple(paths), truncated=bool(reason), reason=reason, steps=min(steps, step_limit))


# ------------------------------------------------------------ components


def tarjan_scc(graph: CallGraph, *, should_stop: StopCallback = None) -> list[list[int]]:
    """Strongly connected components (iterative Tarjan).

    Components come out in Tarjan's completion order, which is a reverse
    topological order of the condensation (callees before callers); the nodes
    of each component are sorted.  Every node belongs to exactly one component.
    """
    stopper = _Stopper(should_stop)
    successors = graph.successors
    index_of: dict[int, int] = {}
    low: dict[int, int] = {}
    on_stack: set[int] = set()
    stack: list[int] = []
    components: list[list[int]] = []
    counter = 0
    for root in graph.nodes():
        if root in index_of:
            continue
        index_of[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        work = [(root, iter(successors(root)))]
        while work:
            node, children = work[-1]
            stopper.tick()
            descended = False
            for child in children:
                if child not in index_of:
                    index_of[child] = low[child] = counter
                    counter += 1
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(successors(child))))
                    descended = True
                    break
                if child in on_stack and index_of[child] < low[node]:
                    low[node] = index_of[child]
            if descended:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                if low[node] < low[parent]:
                    low[parent] = low[node]
            if low[node] == index_of[node]:
                component = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                component.sort()
                components.append(component)
    return components


def recursive_components(graph: CallGraph, *, should_stop: StopCallback = None) -> list[list[int]]:
    """Components that contain a cycle: two or more nodes, or one with a self-loop.

    Sorted by size (largest first) and then by their smallest node.
    """
    groups = [
        component
        for component in tarjan_scc(graph, should_stop=should_stop)
        if len(component) > 1 or graph.has_self_loop(component[0])
    ]
    groups.sort(key=lambda component: (-len(component), component[0]))
    return groups


# ----------------------------------------------------------- connections


def _toward_roots(
    graph: CallGraph, roots: list[int], limit: int | None, stopper: _Stopper, blocked: frozenset[int]
) -> tuple[dict[int, int], dict[int, int]]:
    """Backward BFS: distance from each node down to the nearest root, plus the next hop."""
    dist = {root: 0 for root in roots}
    hop = {root: _ROOT for root in roots}
    frontier = list(roots)
    depth = 0
    predecessors = graph.predecessors
    while frontier and (limit is None or depth < limit):
        depth += 1
        next_frontier = []
        for node in frontier:
            stopper.tick()
            for caller in predecessors(node):
                if caller not in dist and caller not in blocked:
                    dist[caller] = depth
                    hop[caller] = node
                    next_frontier.append(caller)
        frontier = next_frontier
    return dist, hop


def _meet(
    graph: CallGraph,
    roots: set[int],
    targets: set[int],
    limit: int | None,
    stopper: _Stopper,
    blocked: frozenset[int] = frozenset(),
) -> list[tuple[tuple[int, ...], tuple[int, ...]]]:
    """For each reachable target, ``(root_leg, target_leg)`` of minimal total length.

    Both legs start at the same connector and run down the call graph, one to
    the nearest root and one to the target.  First a backward BFS gives every
    node its distance down to a root; then Dial's algorithm (a bucketed BFS)
    starts every such connector at that distance and propagates along calls,
    so each node's label is ``min(distance_to_root(c) + distance(c, node))``.
    Connectors enter their bucket before nodes reached by propagation, so ties
    prefer the shorter target leg.
    """
    down, hop = _toward_roots(graph, sorted(roots), limit, stopper, blocked)
    label = dict(down)
    via: dict[int, int] = {}
    buckets: dict[int, list[int]] = {}
    for node in sorted(down):
        buckets.setdefault(down[node], []).append(node)
    levels = sorted(buckets)  # the bucket keys as a heap: O(log L) per level, not a min() scan
    settled: set[int] = set()
    pending = len(targets)
    successors = graph.successors
    while levels and pending:
        level = heapq.heappop(levels)
        for node in buckets.pop(level):
            if node in settled or label[node] != level:
                continue
            settled.add(node)
            stopper.tick()
            if node in targets:
                pending -= 1
                if not pending:
                    break
            if limit is not None and level >= limit:
                continue
            following = level + 1
            for callee in successors(node):
                if callee in blocked:
                    continue
                current = label.get(callee)
                if current is None or current > following:
                    label[callee] = following
                    via[callee] = node
                    bucket = buckets.get(following)
                    if bucket is None:
                        buckets[following] = bucket = []
                        heapq.heappush(levels, following)
                    bucket.append(callee)

    legs = []
    for target in sorted(targets):
        if target not in settled:
            continue
        target_leg = [target]
        node = target
        while node in via:
            node = via[node]
            target_leg.append(node)
        target_leg.reverse()
        root_leg = [target_leg[0]]
        node = root_leg[0]
        while hop[node] != _ROOT:
            node = hop[node]
            root_leg.append(node)
        legs.append((tuple(root_leg), tuple(target_leg)))
    return legs


def find_connections(
    graph: CallGraph,
    sources: Iterable[int],
    sinks: Iterable[int],
    max_depth: int | None = None,
    *,
    group_by: str = "sink",
    max_results: int | None = None,
    avoid: Iterable[int] | None = None,
    should_stop: StopCallback = None,
) -> list[Connection]:
    """Shortest source-to-sink chains through a common caller.

    Input APIs are usually leaves of the call graph (``recv`` calls nothing), so
    a source never *calls* a sink.  What links them is a *connector*: a function
    that reaches a source along one call chain and a sink along another.  The
    connector may be the source itself when a source has callees, or the sink
    itself when a sink reaches a source.

    With ``group_by="sink"`` every reachable sink gets the connection with the
    fewest calls in both legs together; with ``group_by="source"`` every source
    that reaches a sink does.  Ties prefer the shorter leg to the grouped node,
    then smaller addresses.  ``max_depth`` bounds the total number of calls.  A
    node in both ``sources`` and ``sinks`` is treated as a source only.  Results
    are sorted by cost and then by the grouped node and cut to ``max_results``.
    No leg passes through a node of ``avoid``, and avoided nodes are neither
    sources nor sinks.
    """
    if group_by not in ("sink", "source"):
        raise GraphError("group_by must be 'sink' or 'source'")
    limit = _depth(max_depth)
    cap = None if max_results is None else _int_param(max_results, "max_results", 1, MAX_PATHS)
    stopper = _Stopper(should_stop)
    blocked = _avoid_set(avoid)
    source_set = {node for node in _node_set(sources, "source") if graph.has_node(node)} - blocked
    sink_set = {node for node in _node_set(sinks, "sink") if graph.has_node(node)} - source_set - blocked
    if not source_set or not sink_set:
        return []
    connections = []
    if group_by == "sink":
        for source_leg, sink_leg in _meet(graph, source_set, sink_set, limit, stopper, blocked):
            connections.append(Connection(sink_leg[0], source_leg[-1], sink_leg[-1], source_leg, sink_leg))
        connections.sort(key=lambda item: (item.cost, item.sink))
    else:
        for sink_leg, source_leg in _meet(graph, sink_set, source_set, limit, stopper, blocked):
            connections.append(Connection(source_leg[0], source_leg[-1], sink_leg[-1], source_leg, sink_leg))
        connections.sort(key=lambda item: (item.cost, item.source))
    if cap is not None:
        del connections[cap:]
    return connections
