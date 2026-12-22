"""Immutable result models shared by the algorithms, exporters and the adapter."""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Iterable, Mapping, Sequence

from .errors import GraphError
from .graph import CallGraph, check_node

__all__ = [
    "EDGE_CALL",
    "EDGE_KINDS",
    "EDGE_REFERENCE",
    "EDGE_TAIL_CALL",
    "GAP_REASONS",
    "GAP_SKIPPED",
    "GAP_UNRESOLVED",
    "KIND_FUNCTION",
    "KIND_IMPORT",
    "LABEL_BY",
    "Connection",
    "Gap",
    "PathReport",
    "SearchResult",
    "Snapshot",
    "freeze_path",
    "freeze_paths",
    "node_label",
]

KIND_FUNCTION = "function"
KIND_IMPORT = "import"

EDGE_CALL = "call"
EDGE_TAIL_CALL = "tail call"
EDGE_REFERENCE = "reference"
EDGE_KINDS = (EDGE_CALL, EDGE_TAIL_CALL, EDGE_REFERENCE)
"""Edge kinds: a call, a tail call (a jump to the callee), or a reference (the
callee's address is taken, for example passed to ``CreateThread`` or stored in
a table, so the function may be called from there)."""

GAP_UNRESOLVED = "unresolved"
GAP_SKIPPED = "skipped"
GAP_REASONS = (GAP_UNRESOLVED, GAP_SKIPPED)

LABEL_BY = ("", "start", "end", "source", "cycle")
"""How report headings name their items: ``""`` numbers paths and names a
connection by its sink, ``"start"``/``"end"`` name each path by its first/last
function, ``"source"`` names connections by their source, ``"cycle"`` numbers
cycles."""

_EMPTY: Mapping = MappingProxyType({})


def freeze_path(path: Iterable[int]) -> tuple[int, ...]:
    """Validate a path (a non-empty node sequence) and return it as a tuple."""
    if isinstance(path, (str, bytes)):
        raise GraphError("a path must be a sequence of node ids")
    try:
        nodes = tuple(check_node(node) for node in path)
    except TypeError:
        raise GraphError("a path must be a sequence of node ids") from None
    if not nodes:
        raise GraphError("a path must contain at least one node")
    return nodes


def freeze_paths(paths: Iterable[Iterable[int]]) -> tuple[tuple[int, ...], ...]:
    if isinstance(paths, (str, bytes)):
        raise GraphError("paths must be a sequence of paths")
    try:
        return tuple(freeze_path(path) for path in paths)
    except TypeError:
        raise GraphError("paths must be a sequence of paths") from None


def node_label(node: int, names: Mapping[int, str] | None = None) -> str:
    """``name @ 0x...`` (or just the address when the node has no name)."""
    name = names.get(node) if names else None
    if name:
        return f"{name} @ {node:#x}"
    return f"{node:#x}"


@dataclass(frozen=True)
class SearchResult:
    """Paths found by a bounded search.

    ``truncated`` is ``True`` when a limit stopped the search before it had
    proven that no further path exists; ``reason`` names that limit.
    """

    paths: tuple[tuple[int, ...], ...] = ()
    truncated: bool = False
    reason: str = ""
    steps: int = 0

    def as_lists(self) -> list[list[int]]:
        return [list(path) for path in self.paths]

    def __len__(self) -> int:
        return len(self.paths)


@dataclass(frozen=True)
class Connection:
    """A function that (transitively) calls both a source and a sink.

    ``source_path`` runs from ``connector`` down to ``source`` and ``sink_path``
    from ``connector`` down to ``sink``; both are real call chains and they share
    no node other than ``connector``.
    """

    connector: int
    source: int
    sink: int
    source_path: tuple[int, ...]
    sink_path: tuple[int, ...]

    def __post_init__(self) -> None:
        source_path = freeze_path(self.source_path)
        sink_path = freeze_path(self.sink_path)
        object.__setattr__(self, "source_path", source_path)
        object.__setattr__(self, "sink_path", sink_path)
        object.__setattr__(self, "connector", check_node(self.connector, "connector"))
        object.__setattr__(self, "source", check_node(self.source, "source"))
        object.__setattr__(self, "sink", check_node(self.sink, "sink"))
        if source_path[0] != self.connector or sink_path[0] != self.connector:
            raise GraphError("both legs of a connection must start at the connector")
        if source_path[-1] != self.source or sink_path[-1] != self.sink:
            raise GraphError("a connection leg must end at its source or sink")

    @property
    def cost(self) -> int:
        """Number of calls in both legs together."""
        return len(self.source_path) + len(self.sink_path) - 2

    def nodes(self) -> tuple[int, ...]:
        seen: dict[int, None] = {}
        for node in self.source_path + self.sink_path:
            seen.setdefault(node, None)
        return tuple(seen)


@dataclass(frozen=True)
class Gap:
    """A function whose calls are not fully known.

    ``reason`` is :data:`GAP_UNRESOLVED` (``sites`` lists call instructions
    without a resolved target) or :data:`GAP_SKIPPED` (Binary Ninja skipped the
    function's analysis; ``detail`` may say why).
    """

    function: int
    reason: str
    sites: tuple[int, ...] = ()
    detail: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "function", check_node(self.function, "function"))
        if self.reason not in GAP_REASONS:
            raise GraphError(f"a gap reason must be one of {', '.join(GAP_REASONS)}")
        sites = freeze_path(self.sites) if self.sites else ()
        object.__setattr__(self, "sites", tuple(sorted(set(sites))))
        object.__setattr__(self, "detail", str(self.detail))


def _frozen_mapping(value: Mapping | None) -> Mapping:
    if not value:
        return _EMPTY
    return MappingProxyType(dict(value))


@dataclass(frozen=True)
class PathReport:
    """Everything needed to render or export one query result.

    ``paths`` are call chains, ``connections`` source/sink connections,
    ``components`` groups of nodes (e.g. recursive functions) and
    ``extra_edges`` edges to draw besides those on the chains (e.g. the calls
    inside a component).  ``names``, ``kinds`` and ``sites`` are cut down to the
    nodes and edges the report mentions.  ``edge_kinds`` marks edges that are
    not plain calls (see :data:`EDGE_KINDS`), ``gaps`` lists functions near
    the result whose calls are incomplete, and ``label_by`` (see
    :data:`LABEL_BY`) chooses how item headings are written.  ``roles``
    describes what some nodes are in this result (for example ``"entry
    point"`` or ``"export"`` for the start of a path); headings that name such
    a node say so.
    """

    title: str
    paths: tuple[tuple[int, ...], ...] = ()
    connections: tuple[Connection, ...] = ()
    components: tuple[tuple[int, ...], ...] = ()
    extra_edges: tuple[tuple[int, int], ...] = ()
    names: Mapping[int, str] = field(default_factory=dict)
    kinds: Mapping[int, str] = field(default_factory=dict)
    sites: Mapping[tuple[int, int], tuple[int, ...]] = field(default_factory=dict)
    summary: tuple[tuple[str, str], ...] = ()
    notes: tuple[str, ...] = ()
    edge_kinds: Mapping[tuple[int, int], str] = field(default_factory=dict)
    gaps: tuple[Gap, ...] = ()
    label_by: str = ""
    roles: Mapping[int, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "title", str(self.title))
        object.__setattr__(self, "paths", freeze_paths(self.paths))
        object.__setattr__(self, "components", freeze_paths(self.components))
        edges = []
        for edge in self.extra_edges:
            pair = freeze_path(edge)
            if len(pair) != 2:
                raise GraphError("an edge must be a (caller, callee) pair")
            edges.append(pair)
        object.__setattr__(self, "extra_edges", tuple(sorted(set(edges))))
        connections = tuple(self.connections)
        if not all(isinstance(item, Connection) for item in connections):
            raise GraphError("connections must be Connection objects")
        object.__setattr__(self, "connections", connections)
        gaps = tuple(self.gaps)
        if not all(isinstance(item, Gap) for item in gaps):
            raise GraphError("gaps must be Gap objects")
        object.__setattr__(self, "gaps", gaps)
        if self.label_by not in LABEL_BY:
            raise GraphError(f"label_by must be one of {', '.join(repr(item) for item in LABEL_BY)}")
        # Keep only what the report mentions: the inputs may describe a whole binary.
        used = self.nodes()
        named = used + tuple(gap.function for gap in gaps)
        names, kinds, sites = self.names or {}, self.kinds or {}, self.sites or {}
        object.__setattr__(
            self, "names", _frozen_mapping({n: str(names[n]) for n in named if n in names})
        )
        object.__setattr__(
            self, "kinds", _frozen_mapping({n: str(kinds[n]) for n in named if n in kinds})
        )
        roles = self.roles or {}
        if not isinstance(roles, Mapping):
            raise GraphError("roles must map nodes to descriptions")
        object.__setattr__(
            self, "roles", _frozen_mapping({n: str(roles[n]) for n in used if n in roles and str(roles[n])})
        )
        kept_sites = {}
        for edge in self.edges():
            if edge in sites:
                addresses = freeze_path(sites[edge]) if sites[edge] else ()
                if addresses:
                    kept_sites[edge] = tuple(sorted(set(addresses)))
        object.__setattr__(self, "sites", _frozen_mapping(kept_sites))
        edge_kinds = self.edge_kinds or {}
        kept_kinds = {}
        for edge in self.edges():
            kind = edge_kinds.get(edge)
            if kind is None or kind == EDGE_CALL:
                continue
            if kind not in EDGE_KINDS:
                raise GraphError(f"an edge kind must be one of {', '.join(EDGE_KINDS)}")
            kept_kinds[edge] = kind
        object.__setattr__(self, "edge_kinds", _frozen_mapping(kept_kinds))
        object.__setattr__(self, "summary", tuple((str(k), str(v)) for k, v in self.summary))
        object.__setattr__(self, "notes", tuple(str(note) for note in self.notes))

    def nodes(self) -> tuple[int, ...]:
        """Every node mentioned by the report, in first-seen order."""
        seen: dict[int, None] = {}
        for path in self.paths:
            for node in path:
                seen.setdefault(node, None)
        for connection in self.connections:
            for node in connection.nodes():
                seen.setdefault(node, None)
        for component in self.components:
            for node in component:
                seen.setdefault(node, None)
        for caller, callee in self.extra_edges:
            seen.setdefault(caller, None)
            seen.setdefault(callee, None)
        return tuple(seen)

    def edges(self) -> tuple[tuple[int, int], ...]:
        """Every edge on a path or connection leg plus ``extra_edges``, sorted."""
        found: set[tuple[int, int]] = set(self.extra_edges)
        for chain in self.chains():
            found.update(zip(chain, chain[1:]))
        return tuple(sorted(found))

    def chains(self) -> tuple[tuple[int, ...], ...]:
        """Paths followed by both legs of every connection."""
        result = list(self.paths)
        for connection in self.connections:
            result.append(connection.source_path)
            result.append(connection.sink_path)
        return tuple(result)

    def edge_kind(self, caller: int, callee: int) -> str:
        """The kind of the edge ``caller -> callee`` (:data:`EDGE_CALL` unless marked)."""
        return self.edge_kinds.get((caller, callee), EDGE_CALL)

    @property
    def is_empty(self) -> bool:
        return not (self.paths or self.connections or self.components or self.extra_edges)


@dataclass
class Snapshot:
    """A call graph read from an analysis database plus display metadata.

    ``names`` maps every node to its display name, ``aliases`` to further names
    (raw/mangled, full) used for matching, ``kinds`` marks import nodes, and
    ``sites`` lists the call instructions behind each edge (capped per edge).

    What the graph does not show is recorded as well: ``unresolved_sites``
    (per caller, the call sites without a resolved target), ``skipped``
    (functions whose analysis Binary Ninja skipped, with the reason),
    ``outside_count`` (resolved call targets that are neither in a function
    nor a symbol), ``excluded_import_calls`` (calls to imports left out by
    the import option) and ``analysis_state`` (non-empty when analysis was
    still running while the graph was read).  ``edge_kinds`` marks reference
    edges; ``thunks`` maps every detected thunk to its target and ``merged``
    the thunks that were contracted into their targets.  When ``truncated``,
    ``unread_functions`` counts the functions whose calls were not read
    because the graph reached its size limit; ``capped_reference_targets``
    counts the functions whose references were read only partially because
    there were more than the per-function reference cap.
    """

    graph: CallGraph
    names: dict[int, str] = field(default_factory=dict)
    aliases: dict[int, tuple[str, ...]] = field(default_factory=dict)
    kinds: dict[int, str] = field(default_factory=dict)
    sites: dict[tuple[int, int], tuple[int, ...]] = field(default_factory=dict)
    function_count: int = 0
    import_count: int = 0
    call_site_count: int = 0
    unresolved_count: int = 0
    error_count: int = 0
    truncated: bool = False
    fingerprint: tuple = ()
    edge_kinds: dict[tuple[int, int], str] = field(default_factory=dict)
    unresolved_sites: dict[int, tuple[int, ...]] = field(default_factory=dict)
    skipped: dict[int, str] = field(default_factory=dict)
    thunks: dict[int, int] = field(default_factory=dict)
    merged: dict[int, int] = field(default_factory=dict)
    outside_count: int = 0
    excluded_import_calls: int = 0
    reference_count: int = 0
    analysis_state: str = ""
    include_imports: bool = True
    include_references: bool = False
    watched: bool = False
    generation: int = 0
    name_digest: int = 0
    unread_functions: int = 0
    capped_reference_targets: int = 0

    def kind(self, node: int) -> str:
        return self.kinds.get(node, KIND_FUNCTION)

    def canonical(self, node: int) -> int:
        """``node``, or the function a merged thunk at ``node`` was contracted into."""
        return self.merged.get(node, node)

    def gaps_in(
        self, nodes: Iterable[int], limit: int | None = None, *, rank: Mapping[int, int] | None = None
    ) -> tuple[Gap, ...]:
        """:class:`Gap` records for the functions among ``nodes`` whose calls are incomplete.

        Sorted by address (a skipped function before its unresolved sites);
        at most ``limit`` records.  With ``rank`` (for example the distance of
        every node from the search's start), lower-ranked nodes come first,
        nodes without a rank after all ranked ones, and the address breaks ties,
        so a ``limit`` keeps the records most relevant to a result.
        """
        found: list[Gap] = []
        order = rank or {}
        unranked = max(order.values(), default=0) + 1
        for node in sorted(set(nodes), key=lambda node: (order.get(node, unranked), node)):
            if node in self.skipped:
                found.append(Gap(node, GAP_SKIPPED, (), self.skipped[node]))
            if node in self.unresolved_sites:
                found.append(Gap(node, GAP_UNRESOLVED, self.unresolved_sites[node]))
            if limit is not None and len(found) >= limit:
                return tuple(found[:limit])
        return tuple(found)

    def label(self, node: int) -> str:
        return node_label(node, self.names)

    def sites_for(self, path: Sequence[int]) -> dict[tuple[int, int], tuple[int, ...]]:
        return {edge: self.sites[edge] for edge in zip(path, path[1:]) if edge in self.sites}
