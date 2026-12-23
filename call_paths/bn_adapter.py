"""Bridge between Binary Ninja objects and the pure-Python core.

Reading: :func:`build_snapshot` turns a ``BinaryView`` into a core
:class:`~.core.models.Snapshot` (call graph, names, call sites).  An edge
``caller -> callee`` is added for every target Binary Ninja reports for a call
site of ``caller`` (``Function.call_sites`` and ``BinaryView.get_callees``,
which include tail calls).  A target that is not the start of a function but
carries an import or function symbol (an IAT slot, an ``extern`` symbol)
becomes a node of its own; a target inside a function becomes an edge to that
function.  What cannot be shown is recorded instead: call sites without a
resolved target (per caller), functions whose analysis Binary Ninja skipped,
targets outside every function, and whether analysis was still running.

Thunks (a function that only jumps to another one, such as an ELF PLT stub or
a PE ``j_`` stub) are detected and, by default, merged into their targets so
every API is one node.  Optionally, *references* (a function's address taken
by code or stored in data, as for thread start routines and callbacks) become
edges of their own kind.

Caching: a snapshot is reused while the function list is unchanged and,
through a ``BinaryDataNotification``, Binary Ninja has reported no added,
removed or updated function, symbol or data variable since it was read.  A
notification lives as long as the ``BinaryView`` wrapper it was registered
with; when that wrapper is gone (Binary Ninja may hand each command a new
one), the snapshot is from then on also checked against the current names,
and reports say that changed calls need a rebuild.

Writing: results are shown as Markdown reports (with links that navigate the
view) and optionally as flow graphs.  :func:`render_report` is pure and runs
on a worker thread; only :func:`present_report` needs the UI thread.
"""

from __future__ import annotations

import threading
import time
import weakref
from collections import OrderedDict
from dataclasses import dataclass
from itertools import islice
from typing import Any, Callable, Iterable, Iterator

import binaryninja as bn

from .core.errors import LimitError, ParseError, SearchCancelled
from .core.exporters import report_to_markdown, report_to_text
from .core.graph import DEFAULT_MAX_EDGES, DEFAULT_MAX_NODES, MAX_NODE_ID, CallGraph
from .core.image import UNKNOWN_IMAGE, ImageInfo, classify_image
from .core.models import EDGE_REFERENCE, EDGE_TAIL_CALL, KIND_IMPORT, PathReport, Snapshot

__all__ = [
    "MAX_SITES_PER_EDGE",
    "analysis_status",
    "build_flow_graph",
    "build_snapshot",
    "cached_snapshot_count",
    "clear_cache",
    "data_address",
    "data_range",
    "edge_kinds_for",
    "entry_points",
    "fetch_snapshot",
    "function_names",
    "get_snapshot",
    "image_info",
    "invalidate",
    "link_for",
    "present_graph",
    "present_report",
    "referenced_addresses",
    "reference_cap_text",
    "referenced_function",
    "referencing_functions",
    "render_report",
    "session_key",
    "show_graph",
    "show_report",
    "tail_call_budget_text",
    "truncation_text",
    "wait_for_analysis",
]

MAX_SITES_PER_EDGE = 16
MAX_UNRESOLVED_PER_FUNCTION = 16
MAX_CODE_REFS = 256
"""Most code references read per function (and per data item pointing at it)."""
MAX_DATA_REFS = 64
"""Most data references read per function."""
MAX_IL_CHECKS = 4096
"""Most call sites :func:`edge_kinds_for` examines for one report."""
SNAPSHOT_CACHE_SIZE = 2
LINK_PREFIX = "binaryninja://?expr="
_PROGRESS_EVERY = 256
_CANCEL_EVERY = 32
_SITE_CANCEL_EVERY = 256
_IL_CANCEL_EVERY = 64
_ANALYSIS_POLL_SECONDS = 0.5

_IMPORT_SYMBOLS = ("ImportAddressSymbol", "ImportedFunctionSymbol", "ExternalSymbol", "ImportedDataSymbol")
_FUNCTION_SYMBOLS = ("FunctionSymbol", "LibraryFunctionSymbol", "SymbolicFunctionSymbol")
_EXPORT_BINDINGS = ("GlobalBinding", "WeakBinding")
_RUNNING_STATES = ("DiscoveryState", "DisassembleState", "AnalyzeState", "ExtendedAnalyzeState")
_SKIP_REASONS = {
    "AlwaysSkipReason": "analysis is turned off for it",
    "ExceedFunctionSizeSkipReason": "too large",
    "ExceedFunctionAnalysisTimeSkipReason": "analysis time limit reached",
    "ExceedFunctionUpdateCountSkipReason": "update limit reached",
    "NewAutoFunctionAnalysisSuppressedReason": "analysis of new functions is suppressed",
    "BasicAnalysisSkipReason": "basic analysis only",
    "IntermediateAnalysisSkipReason": "intermediate analysis only",
    "AnalysisPipelineSuspendedReason": "analysis is suspended",
}
_WATCHED_EVENTS = ("FunctionUpdates", "SymbolUpdates", "DataVariableUpdates")


def _same_view(first: Any, second: Any) -> bool:
    """Whether two ``BinaryView`` wrappers stand for the same view (they compare by core handle)."""
    if first is second:
        return True
    try:
        return bool(first == second)
    except Exception:
        return False


@dataclass
class _Entry:
    snapshot: Snapshot
    watcher: Any
    view: Any  # weakref to the view wrapper the watcher is registered with, or None

    def state(self, bv: Any) -> str:
        """``"watched"``, ``"lost"`` (the wrapper died and took the watcher with it), ``"unwatched"``
        or ``"other"`` (the entry belongs to another view of the same file, such as the Raw view)."""
        if self.view is None:
            return "unwatched"
        view = self.view()
        if view is None:
            return "lost"
        return "watched" if _same_view(view, bv) else "other"


_CACHE: OrderedDict[int, _Entry] = OrderedDict()
_CACHE_LOCK = threading.Lock()
_BUILD_LOCKS: OrderedDict[int, threading.Lock] = OrderedDict()
_MAX_BUILD_LOCKS = 64
_LOCK_POLL_SECONDS = 0.25

ProgressCallback = Callable[[str], None]
StopCallback = Callable[[], bool]


# ------------------------------------------------------------------ helpers


def session_key(bv: Any) -> int:
    """A key identifying the analysis session ``bv`` belongs to."""
    try:
        value = bv.file.session_id
    except Exception:
        value = None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return id(bv)


def link_for(address: int) -> str:
    """URL that makes Binary Ninja's report view navigate to ``address``."""
    return f"{LINK_PREFIX}{address:#x}"


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else ""


def _enum_members(enum_name: str, names: Iterable[str]) -> tuple[Any, ...]:
    enum_type = getattr(bn, enum_name, None)
    return tuple(getattr(enum_type, name) for name in names if hasattr(enum_type, name))


def _symbol_type_names(names: Iterable[str]) -> tuple[Any, ...]:
    return _enum_members("SymbolType", names)


def _symbol_names(symbol: Any) -> tuple[str, tuple[str, ...]]:
    """Display name (short name) plus distinct full/raw names as aliases."""
    short = full = raw = ""
    try:
        short = _text(symbol.short_name)
        full = _text(symbol.full_name)
        raw = _text(symbol.raw_name) or _text(symbol.name)
    except Exception:
        pass
    display = short or full or raw
    aliases = tuple(dict.fromkeys(name for name in (full, raw) if name and name != display))
    return display, aliases


def _function_symbol(func: Any) -> Any:
    try:
        return func.symbol
    except Exception:
        return None


def _names_with_symbol(func: Any, symbol: Any) -> tuple[str, tuple[str, ...]]:
    display, aliases = _symbol_names(symbol) if symbol is not None else ("", ())
    if not display:
        try:
            display = _text(func.name)
        except Exception:
            display = ""
    if not display:
        display = f"sub_{int(func.start):x}"
    return display, aliases


def function_names(func: Any) -> tuple[str, tuple[str, ...]]:
    """Display name and aliases of a ``Function``."""
    return _names_with_symbol(func, _function_symbol(func))


def _check(should_stop: StopCallback | None) -> None:
    if should_stop is not None and should_stop():
        raise SearchCancelled("reading the call graph was cancelled")


def _report_progress(progress: ProgressCallback | None, text: str) -> None:
    if progress is not None:
        try:
            progress(text)
        except Exception:
            pass


def _address(value: Any) -> int | None:
    """``value`` as a node id, or ``None`` when it is not an address in 0 .. 2**64-1."""
    if isinstance(value, bool):
        return None
    try:
        address = int(value)
    except Exception:
        return None
    return address if 0 <= address <= MAX_NODE_ID else None


def _function_list(bv: Any) -> list[tuple[int, Any]]:
    """``(start, function)`` pairs sorted by start; duplicates at one address collapse."""
    found: dict[int, Any] = {}
    for func in bv.functions:
        try:
            start = _address(func.start)
        except Exception:
            continue
        if start is not None:
            found.setdefault(start, func)
    return sorted(found.items(), key=lambda item: item[0])


def _fingerprint(functions: list[tuple[int, Any]], options: tuple) -> tuple:
    return (len(functions), hash(tuple(start for start, _ in functions)), tuple(bool(item) for item in options))


def _name_digest(functions: Iterable[tuple[int, Any]]) -> int:
    return hash(tuple((start, function_names(func)[0]) for start, func in functions))


def _skip_reason(func: Any) -> str | None:
    """Why Binary Ninja skipped the analysis of ``func`` (``None`` when it did not)."""
    try:
        if not func.analysis_skipped:
            return None
    except Exception:
        return None
    try:
        name = getattr(func.analysis_skip_reason, "name", "")
    except Exception:
        name = ""
    return _SKIP_REASONS.get(name, "")


def _is_thunk(func: Any) -> bool:
    try:
        return bool(func.is_thunk)
    except Exception:
        return False


# ----------------------------------------------------------------- analysis


def analysis_status(bv: Any) -> str:
    """``""`` when analysis is idle (or its state is unknown), else Binary Ninja's text for it."""
    try:
        current = bv.analysis_progress
        state = current.state
    except Exception:
        return ""
    idle = getattr(getattr(bn, "AnalysisState", None), "IdleState", None)
    if idle is None or state == idle:
        return ""
    try:
        text = str(current)
    except Exception:
        text = ""
    return text or str(getattr(state, "name", state))


def wait_for_analysis(
    bv: Any,
    *,
    should_stop: StopCallback | None = None,
    progress: ProgressCallback | None = None,
    poll_seconds: float | None = None,
) -> str:
    """Wait while Binary Ninja is discovering or analysing functions; cancellable.

    A paused (``HoldState``) or never started (``InitialState``) analysis is
    not waited for.  Returns :func:`analysis_status` at the end.
    """
    running = _enum_members("AnalysisState", _RUNNING_STATES)
    delay = _ANALYSIS_POLL_SECONDS if poll_seconds is None else poll_seconds
    while True:
        try:
            current = bv.analysis_progress
            state = current.state
        except Exception:
            return ""
        if state not in running:
            return analysis_status(bv)
        _check(should_stop)
        _report_progress(progress, f"Call Paths: waiting for analysis to finish ({current}); cancel to stop")
        time.sleep(delay)


# ----------------------------------------------------------------- watching


def _notification_flags() -> Any:
    kinds = getattr(bn, "NotificationType", None)
    flags = None
    for name in _WATCHED_EVENTS:
        value = getattr(kinds, name, None)
        if value is None:
            return None  # an older API: receive everything rather than miss an event
        flags = value if flags is None else flags | value
    return flags


class _Watcher(bn.BinaryDataNotification):
    """Counts the analysis events that can change a call graph or its names.

    The callbacks run while Binary Ninja holds a global lock, so they only
    increment a counter.
    """

    def __init__(self) -> None:
        bn.BinaryDataNotification.__init__(self, _notification_flags())
        self.generation = 0

    def _changed(self, *args: Any) -> None:
        self.generation += 1

    function_added = function_removed = function_updated = _changed
    symbol_added = symbol_updated = symbol_removed = _changed
    data_var_added = data_var_removed = data_var_updated = _changed


def _watch(bv: Any) -> tuple[Any, Any]:
    """A registered watcher and a weak reference to ``bv``, or ``(None, None)``."""
    try:
        view = weakref.ref(bv)
    except TypeError:
        return None, None
    watcher = _Watcher()
    try:
        bv.register_notification(watcher)
    except Exception:
        return None, None
    return watcher, view


def _release(entry: _Entry | None) -> None:
    if entry is None or entry.watcher is None or entry.view is None:
        return
    view = entry.view()
    if view is None:
        return  # the view is gone and took its notifications with it
    try:
        view.unregister_notification(entry.watcher)
    except Exception:
        pass


# ------------------------------------------------------------------ reading


class _Builder:
    """State of one :func:`build_snapshot` run."""

    def __init__(self, bv: Any, snapshot: Snapshot, functions: list[tuple[int, Any]], *, include_imports: bool,
                 max_sites_per_edge: int) -> None:
        self.bv = bv
        self.snapshot = snapshot
        self.graph = snapshot.graph
        self.functions = functions
        self.starts = {start for start, _ in functions}
        self.include_imports = include_imports
        self.max_sites = max_sites_per_edge
        self.import_types = _symbol_type_names(_IMPORT_SYMBOLS)
        self.function_types = _symbol_type_names(_FUNCTION_SYMBOLS)
        self.targets: dict[int, tuple[str, int | None, tuple[str, tuple[str, ...], bool] | None]] = {}
        self.sites: dict[tuple[int, int], list[int]] = {}
        self.stubs: set[int] = set()

    # -- nodes -------------------------------------------------------------------

    def add_edge(self, caller: int, callee: int, site: int, kind: str | None = None) -> bool:
        """Add an edge (``False`` when a graph cap was hit)."""
        try:
            self.graph.add_edge(caller, callee)
        except LimitError:
            self.snapshot.truncated = True
            return False
        if kind is not None:
            self.snapshot.edge_kinds[(caller, callee)] = kind
        edge_sites = self.sites.setdefault((caller, callee), [])
        if len(edge_sites) < self.max_sites and site not in edge_sites:
            edge_sites.append(site)
        return True

    def target(self, caller: int, address: int) -> tuple[str, int | None]:
        """Classify a resolved call target of ``caller``.

        ``("node", id)`` for a graph node (added on first use), else
        ``("import-excluded", None)``, ``("outside", None)``, ``("self", None)``
        (a call into the caller's own body) or ``("limit", None)``.
        """
        if address in self.starts:
            return ("node", address) if address in self.snapshot.names else ("limit", None)
        known = self.targets.get(address)
        if known is None:
            known = self._classify(address)
            self.targets[address] = known
        kind, node, info = known
        if kind == "symbol":
            assert node is not None and info is not None
            if node not in self.snapshot.names:
                try:
                    self.graph.add_node(node)
                except LimitError:
                    self.snapshot.truncated = True
                    return "limit", None
                display, aliases, is_import = info
                self.snapshot.names[node] = display
                if aliases:
                    self.snapshot.aliases[node] = aliases
                if is_import:
                    self.snapshot.kinds[node] = KIND_IMPORT
            return "node", node
        if kind == "inside":
            return ("self", None) if node == caller else ("node", node)
        return kind, None

    def _classify(self, address: int) -> tuple[str, int | None, tuple[str, tuple[str, ...], bool] | None]:
        try:
            symbol = self.bv.get_symbol_at(address)
        except Exception:
            symbol = None
        if symbol is not None:
            try:
                symbol_type = symbol.type
            except Exception:
                symbol_type = None
            is_import = symbol_type in self.import_types
            if is_import or symbol_type in self.function_types:
                if is_import and not self.include_imports:
                    return "import-excluded", None, None
                display, aliases = _symbol_names(symbol)
                return "symbol", address, (display or f"sub_{address:x}", aliases, is_import)
        try:
            containing = sorted(
                start for start in (_address(func.start) for func in self.bv.get_functions_containing(address))
                if start in self.starts
            )
        except Exception:
            containing = []
        if containing and containing[0] in self.snapshot.names:
            return "inside", containing[0], None
        return "outside", None, None


def build_snapshot(
    bv: Any,
    *,
    include_imports: bool = True,
    include_references: bool = False,
    merge_thunks: bool = True,
    should_stop: StopCallback | None = None,
    progress: ProgressCallback | None = None,
    max_sites_per_edge: int = MAX_SITES_PER_EDGE,
    max_nodes: int = DEFAULT_MAX_NODES,
    max_edges: int = DEFAULT_MAX_EDGES,
    functions: list[tuple[int, Any]] | None = None,
) -> Snapshot:
    """Read the call graph of ``bv``.

    Functions whose call sites cannot be read are skipped and counted in
    ``error_count``; when a graph cap is reached the snapshot is marked
    ``truncated``.  Raises :class:`SearchCancelled` when ``should_stop`` says so.
    """
    status_before = analysis_status(bv)
    function_list = _function_list(bv) if functions is None else functions
    options = (include_imports, include_references, merge_thunks)
    graph = CallGraph(max_nodes=max_nodes, max_edges=max_edges)
    snapshot = Snapshot(
        graph=graph,
        fingerprint=_fingerprint(function_list, options),
        include_imports=bool(include_imports),
        include_references=bool(include_references),
    )
    builder = _Builder(bv, snapshot, function_list, include_imports=bool(include_imports),
                       max_sites_per_edge=max_sites_per_edge)
    digest = []
    total = len(function_list)
    for index, (start, func) in enumerate(function_list):
        if index % _CANCEL_EVERY == 0:
            _check(should_stop)
        try:
            graph.add_node(start)
        except LimitError:
            snapshot.truncated = True
            snapshot.unread_functions = total - index
            break
        symbol = _function_symbol(func)
        display, aliases = _names_with_symbol(func, symbol)
        snapshot.names[start] = display
        digest.append((start, display))
        if aliases:
            snapshot.aliases[start] = aliases
        try:
            symbol_type = symbol.type if symbol is not None else None
        except Exception:
            symbol_type = None
        if symbol_type in builder.import_types:
            snapshot.kinds[start] = KIND_IMPORT  # a PLT or import stub
            builder.stubs.add(start)
        reason = _skip_reason(func)
        if reason is not None:
            snapshot.skipped[start] = reason
    snapshot.name_digest = hash(tuple(digest))

    single_targets: dict[int, int] = {}
    call_sites: set[int] = set()
    for index, (caller, func) in enumerate(function_list):
        if snapshot.truncated:
            break
        if index % _CANCEL_EVERY == 0:
            _check(should_stop)
        if index % _PROGRESS_EVERY == 0:
            _report_progress(progress, f"Call Paths: reading calls ({index}/{total} functions)")
        if caller not in snapshot.names:
            continue
        try:
            references = list(func.call_sites)
        except Exception:
            snapshot.error_count += 1
            continue
        unresolved: list[int] = []
        callees: set[int] = set()
        read = 0
        for site_index, reference in enumerate(references):
            if site_index and site_index % _SITE_CANCEL_EVERY == 0:
                _check(should_stop)  # one function can have thousands of call sites
            try:
                site = _address(reference.address)
                targets = list(bv.get_callees(site, func, reference.arch)) if site is not None else None
            except Exception:
                targets = None
            if site is None or targets is None:
                snapshot.error_count += 1
                continue
            read += 1
            snapshot.call_site_count += 1
            if include_references:
                call_sites.add(site)
            if not targets:
                snapshot.unresolved_count += 1
                if len(unresolved) < MAX_UNRESOLVED_PER_FUNCTION:
                    unresolved.append(site)  # the first ones; unresolved_count has the total
            for target in targets:
                address = _address(target)
                if address is None:
                    continue
                kind, callee = builder.target(caller, address)
                if kind == "limit":
                    break
                if kind == "import-excluded":
                    snapshot.excluded_import_calls += 1
                    continue
                if kind == "outside":
                    snapshot.outside_count += 1
                    continue
                if kind != "node" or callee is None:
                    continue
                callees.add(callee)
                if not builder.add_edge(caller, callee, site):
                    break
            if snapshot.truncated:
                break
        if snapshot.truncated and not snapshot.unread_functions:
            snapshot.unread_functions = total - index  # this function was read only in part, the rest not at all
        if unresolved:
            snapshot.unresolved_sites[caller] = tuple(sorted(unresolved))
        if read == 1 and not unresolved and len(callees) == 1:
            (only,) = callees
            if only != caller:
                single_targets[caller] = only

    if include_references and not snapshot.truncated:
        _read_references(builder, call_sites, should_stop, progress)

    for start, target in sorted(single_targets.items()):
        if start in builder.stubs or _is_thunk(_function_at(function_list, start)):
            snapshot.thunks[start] = target
    if merge_thunks:
        _merge_thunks(builder)

    snapshot.sites = {edge: tuple(sorted(values)) for edge, values in builder.sites.items() if graph.has_edge(*edge)}
    snapshot.edge_kinds = {edge: kind for edge, kind in snapshot.edge_kinds.items() if graph.has_edge(*edge)}
    snapshot.reference_count = sum(1 for kind in snapshot.edge_kinds.values() if kind == EDGE_REFERENCE)
    snapshot.function_count = sum(1 for node in snapshot.names if node in builder.starts)
    snapshot.import_count = sum(
        1 for node, kind in snapshot.kinds.items() if kind == KIND_IMPORT and node not in builder.starts
    )
    snapshot.analysis_state = analysis_status(bv) or status_before
    _warn_about_limits(snapshot)
    _report_progress(progress, "Call Paths: call graph ready")
    return snapshot


def truncation_text(snapshot: Snapshot) -> str:
    """What the graph size limit left out of ``snapshot`` (``""`` when it was not reached)."""
    if not snapshot.truncated:
        return ""
    graph = snapshot.graph
    text = (f"The call graph reached its size limit and is incomplete. The limit is {graph.max_nodes} nodes and "
            f"{graph.max_edges} edges.")
    if snapshot.unread_functions:
        count = snapshot.unread_functions
        text += f" The calls of at least {count} function{'' if count == 1 else 's'} were not read."
    elif snapshot.include_references:
        text += " Some reference edges were not read."
    return text


def reference_cap_text(snapshot: Snapshot) -> str:
    """Which reference lists were read only in part (``""`` when none was)."""
    count = snapshot.capped_reference_targets
    if not count:
        return ""
    return (
        f"The references of at least {count} function{'' if count == 1 else 's'} were read only partially "
        f"(at most {MAX_CODE_REFS} code and {MAX_DATA_REFS} data references each), so some reference edges "
        "are missing."
    )


def _warn_about_limits(snapshot: Snapshot) -> None:
    for text in (truncation_text(snapshot), reference_cap_text(snapshot)):
        if text:
            try:
                bn.log_warn(f"Call Paths: {text}")
            except Exception:
                pass


def _function_at(functions: list[tuple[int, Any]], start: int) -> Any:
    low, high = 0, len(functions)
    while low < high:
        middle = (low + high) // 2
        if functions[middle][0] < start:
            low = middle + 1
        else:
            high = middle
    return functions[low][1] if low < len(functions) and functions[low][0] == start else None


def _capped_list(items: Any, cap: int) -> tuple[list[Any], bool]:
    """At most ``cap`` items of ``items`` and whether there were more (one extra item is read to tell)."""
    taken = list(islice(items, cap + 1))
    if len(taken) > cap:
        return taken[:cap], True
    return taken, False


def _reference_sources(bv: Any, target: int) -> tuple[list[tuple[int, Any]], bool]:
    """``(site, function)`` for code that takes ``target``'s address, directly or through one data item.

    The second value is ``True`` when a reference list was longer than
    :data:`MAX_CODE_REFS` or :data:`MAX_DATA_REFS`, so some sources were not read.
    """
    sources: list[tuple[int, Any]] = []
    # max_items makes Binary Ninja's core stop after the references read here instead of building every one.
    code_refs, capped = _capped_list(bv.get_code_refs(target, max_items=MAX_CODE_REFS + 1), MAX_CODE_REFS)
    for reference in code_refs:
        sources.append((reference.address, reference.function))
    data_refs, more = _capped_list(bv.get_data_refs(target, max_items=MAX_DATA_REFS + 1), MAX_DATA_REFS)
    capped = capped or more
    for data in data_refs:
        holders = [data]
        try:
            variable = bv.get_data_var_at(data)
        except Exception:
            variable = None
        holder = _address(getattr(variable, "address", None)) if variable is not None else None
        if holder is not None and holder != data:
            holders.append(holder)  # a table or vtable: code refers to its start
        for address in holders:
            holder_refs, more = _capped_list(bv.get_code_refs(address, max_items=MAX_CODE_REFS + 1), MAX_CODE_REFS)
            capped = capped or more
            for reference in holder_refs:
                sources.append((reference.address, reference.function))
    return sources, capped


def _read_references(
    builder: _Builder, call_sites: set[int], should_stop: StopCallback | None, progress: ProgressCallback | None
) -> None:
    """Add a reference edge from every function that takes a function's address without calling it."""
    snapshot, graph = builder.snapshot, builder.graph
    total = len(builder.functions)
    for index, (target, _) in enumerate(builder.functions):
        if index % _CANCEL_EVERY == 0:
            _check(should_stop)
        if index % _PROGRESS_EVERY == 0:
            _report_progress(progress, f"Call Paths: reading references ({index}/{total} functions)")
        if target not in snapshot.names:
            continue
        try:
            sources, capped = _reference_sources(builder.bv, target)
        except Exception:
            snapshot.error_count += 1
            continue
        if capped:
            snapshot.capped_reference_targets += 1
        for raw_site, func in sources:
            site = _address(raw_site)
            try:
                caller = _address(func.start) if func is not None else None
            except Exception:
                caller = None
            if site is None or caller is None or caller == target or caller not in snapshot.names:
                continue
            if caller not in builder.starts or site in call_sites:
                continue  # not code of a function in the graph, or the call instruction itself
            if graph.has_edge(caller, target) and snapshot.edge_kinds.get((caller, target)) != EDGE_REFERENCE:
                continue  # already a call edge
            if not builder.add_edge(caller, target, site, EDGE_REFERENCE):
                return


def _merge_thunks(builder: _Builder) -> None:
    """Contract every detected thunk into the function or import it jumps to."""
    snapshot, graph = builder.snapshot, builder.graph
    merged = snapshot.merged

    def final(node: int) -> int:
        seen = set()
        while node in merged and node not in seen:
            seen.add(node)
            node = merged[node]
        return node

    for thunk in sorted(snapshot.thunks):
        target = final(snapshot.thunks[thunk])
        if target == thunk or not graph.has_node(thunk) or not graph.has_node(target):
            continue
        for old, new in graph.merge_into(thunk, target):
            _move_edge_data(builder, old, new)
        aliases = list(snapshot.aliases.get(target, ()))
        for name in (snapshot.names.get(thunk, ""), *snapshot.aliases.get(thunk, ())):
            if name and name != snapshot.names.get(target) and name not in aliases:
                aliases.append(name)
        if aliases:
            snapshot.aliases[target] = tuple(aliases)
        for table in (snapshot.names, snapshot.aliases, snapshot.kinds, snapshot.skipped, snapshot.unresolved_sites):
            table.pop(thunk, None)  # type: ignore[attr-defined]
        merged[thunk] = target
    for thunk in list(merged):
        merged[thunk] = final(thunk)


def _move_edge_data(builder: _Builder, old: tuple[int, int], new: tuple[int, int]) -> None:
    """Move the sites and kind of edge ``old`` onto ``new``; a call wins over a reference."""
    kinds = builder.snapshot.edge_kinds
    old_sites = builder.sites.pop(old, [])
    old_is_call = kinds.pop(old, None) is None
    existed = new in builder.sites
    new_is_call = existed and new not in kinds
    if not existed:
        builder.sites[new] = list(old_sites)
        if not old_is_call:
            kinds[new] = EDGE_REFERENCE
        return
    if old_is_call != new_is_call:
        if old_is_call:  # the reference becomes a call: keep only call sites
            kinds.pop(new, None)
            builder.sites[new] = list(old_sites)
        return  # a reference does not add sites to a call
    new_sites = builder.sites[new]
    for site in old_sites:
        if len(new_sites) < builder.max_sites and site not in new_sites:
            new_sites.append(site)


def fetch_snapshot(
    bv: Any,
    *,
    include_imports: bool = True,
    include_references: bool = False,
    merge_thunks: bool = True,
    use_cache: bool = True,
    should_stop: StopCallback | None = None,
    progress: ProgressCallback | None = None,
) -> tuple[Snapshot, bool]:
    """The call graph of ``bv`` and whether it was reused from the cache.

    The cache key is the analysis session.  A snapshot is reused only while
    the function list and the options are the same and nothing that can
    change calls or names happened since it was read (see the module
    docstring).  A snapshot read while analysis was running is never cached.
    """
    key = session_key(bv)
    lock = _build_lock(key)
    while not lock.acquire(timeout=_LOCK_POLL_SECONDS):
        _check(should_stop)  # another task is reading this view; wait for its result
    try:
        _report_progress(progress, "Call Paths: listing functions")
        functions = _function_list(bv)
        options = (include_imports, include_references, merge_thunks)
        with _CACHE_LOCK:
            entry = _CACHE.get(key)
        state = entry.state(bv) if entry is not None else ""
        if state == "other":
            with _CACHE_LOCK:
                if _CACHE.get(key) is entry:
                    del _CACHE[key]
            _release(entry)
            entry = None
        elif state == "lost":
            # Events since the wrapper died were missed: from now on also compare names.
            assert entry is not None
            entry.watcher = entry.view = None
            entry.snapshot.watched = False
        if use_cache and entry is not None and entry.snapshot.fingerprint == _fingerprint(functions, options):
            fresh = entry.watcher is None or entry.watcher.generation == entry.snapshot.generation
            if fresh and not entry.snapshot.watched:
                fresh = entry.snapshot.name_digest == _name_digest(functions)
            if fresh:
                if entry.watcher is None:
                    entry.watcher, entry.view = _watch(bv)
                    if entry.watcher is not None:
                        entry.snapshot.generation = entry.watcher.generation
                with _CACHE_LOCK:
                    if key in _CACHE:
                        _CACHE.move_to_end(key)
                return entry.snapshot, True
        watcher = view = None
        if use_cache:
            if entry is not None and entry.watcher is not None:
                watcher, view = entry.watcher, entry.view
            else:
                watcher, view = _watch(bv)
        generation = watcher.generation if watcher is not None else 0
        snapshot = build_snapshot(
            bv,
            include_imports=include_imports,
            include_references=include_references,
            merge_thunks=merge_thunks,
            should_stop=should_stop,
            progress=progress,
            functions=functions,
        )
        snapshot.generation = generation
        snapshot.watched = watcher is not None
        if not use_cache:
            return snapshot, False
        evicted = []
        new_entry = _Entry(snapshot, watcher, view)
        with _CACHE_LOCK:
            if snapshot.analysis_state:
                _CACHE.pop(key, None)  # never reuse a graph of unfinished analysis
                evicted.append(new_entry)
            else:
                _CACHE[key] = new_entry
                _CACHE.move_to_end(key)
                while len(_CACHE) > SNAPSHOT_CACHE_SIZE:
                    evicted.append(_CACHE.popitem(last=False)[1])
        for item in evicted:
            _release(item)
        return snapshot, False
    finally:
        lock.release()


def get_snapshot(
    bv: Any,
    *,
    include_imports: bool = True,
    include_references: bool = False,
    merge_thunks: bool = True,
    use_cache: bool = True,
    should_stop: StopCallback | None = None,
    progress: ProgressCallback | None = None,
) -> Snapshot:
    """The cached snapshot of ``bv`` if it is still current, else a new one (see :func:`fetch_snapshot`)."""
    return fetch_snapshot(
        bv,
        include_imports=include_imports,
        include_references=include_references,
        merge_thunks=merge_thunks,
        use_cache=use_cache,
        should_stop=should_stop,
        progress=progress,
    )[0]


def _build_lock(key: int) -> threading.Lock:
    with _CACHE_LOCK:
        lock = _BUILD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _BUILD_LOCKS[key] = lock
            while len(_BUILD_LOCKS) > _MAX_BUILD_LOCKS:
                stale_key, stale = next(iter(_BUILD_LOCKS.items()))
                if stale.locked():
                    break
                del _BUILD_LOCKS[stale_key]
        return lock


def invalidate(bv: Any) -> bool:
    """Forget the cached snapshot of ``bv``; ``True`` if there was one."""
    with _CACHE_LOCK:
        entry = _CACHE.pop(session_key(bv), None)
    _release(entry)
    return entry is not None


def clear_cache() -> None:
    with _CACHE_LOCK:
        entries = list(_CACHE.values())
        _CACHE.clear()
        for key in [key for key, lock in _BUILD_LOCKS.items() if not lock.locked()]:
            del _BUILD_LOCKS[key]
    for entry in entries:
        _release(entry)


def cached_snapshot_count() -> int:
    with _CACHE_LOCK:
        return len(_CACHE)


# ------------------------------------------------------------ querying


def _raw_views(bv: Any) -> Iterator[Any]:
    """Views that hold the bytes of the file ``bv`` was loaded from: its parent, then the file's Raw view."""
    seen: list[Any] = []
    for getter in (lambda: bv.parent_view, lambda: bv.file.raw):
        try:
            view = getter()
        except Exception:
            continue
        if view is not None and not any(_same_view(view, other) for other in seen):
            seen.append(view)
            yield view


def image_info(bv: Any) -> ImageInfo:
    """What kind of file ``bv`` was loaded from (executable, library, object), read from its header.

    :data:`UNKNOWN_IMAGE` (with the reason) when no view holds the file's
    bytes or the header is of an unknown format or malformed.
    """
    failure = UNKNOWN_IMAGE
    for raw in _raw_views(bv):
        try:
            base = int(raw.start)
        except Exception:
            base = 0

        def read(offset: int, length: int, raw: Any = raw, base: int = base) -> bytes:
            return raw.read(base + offset, length)

        try:
            info = classify_image(read)
        except ParseError as exc:
            failure = ImageInfo(reason=f"unreadable header: {exc}")
            continue
        if info.known:
            return info
        if info.format or info.reason:
            failure = info
    return failure


def entry_points(bv: Any, snapshot: Snapshot, *, exports: bool = True) -> dict[int, str]:
    """Graph nodes where execution can start: ``{node: "entry point" | "export"}``.

    Entry points are ``BinaryView.entry_functions`` (the entry point, TLS
    callbacks, init arrays, user-added entries); with ``exports``, function
    symbols with global or weak binding are added as exports (the caller
    decides whether they are exports in this file: see
    :func:`~.core.image.global_symbols_are_exports`).
    """
    found: dict[int, str] = {}
    try:
        functions = list(bv.entry_functions)
    except Exception:
        functions = []
    if not functions:
        try:
            single = bv.entry_function
        except Exception:
            single = None
        functions = [single] if single is not None else []
    for func in functions:
        try:
            start = _address(func.start)
        except Exception:
            start = None
        if start is not None and snapshot.graph.has_node(snapshot.canonical(start)):
            found.setdefault(snapshot.canonical(start), "entry point")
    if not exports:
        return dict(sorted(found.items()))
    bindings =_enum_members("SymbolBinding", _EXPORT_BINDINGS)
    for symbol_type in _symbol_type_names(("FunctionSymbol",)):
        try:
            symbols = list(bv.get_symbols_of_type(symbol_type))
        except Exception:
            symbols = []
        for symbol in symbols:
            try:
                if symbol.binding not in bindings:
                    continue
                address = _address(symbol.address)
            except Exception:
                continue
            if address is None:
                continue
            node = snapshot.canonical(address)
            if snapshot.graph.has_node(node) and snapshot.kind(node) != KIND_IMPORT:
                found.setdefault(node, "export")
    return dict(sorted(found.items()))


def _is_code_target(bv: Any, address: int) -> bool:
    """Whether ``address`` is a function, lies in one, or carries a function or import symbol."""
    try:
        if bv.get_function_at(address) is not None:
            return True
    except Exception:
        pass
    try:
        symbol = bv.get_symbol_at(address)
        if symbol is not None and symbol.type in _symbol_type_names(_IMPORT_SYMBOLS + _FUNCTION_SYMBOLS):
            return True
    except Exception:
        pass
    try:
        return bool(list(bv.get_functions_containing(address)))
    except Exception:
        return False


def referenced_addresses(bv: Any, address: int) -> list[int]:
    """Code addresses (functions, imports) the instruction at ``address`` calls or references.

    In the order Binary Ninja lists them: call targets first, then other
    code references; data such as strings is left out.
    """
    try:
        functions = list(bv.get_functions_containing(address))
    except Exception:
        functions = []
    found: list[int] = []
    for func in functions:
        for reader in (bv.get_callees, bv.get_code_refs_from):
            try:
                values = list(reader(address, func, func.arch))
            except Exception:
                continue
            for value in values:
                target = _address(value)
                if target is not None and target not in found and _is_code_target(bv, target):
                    found.append(target)
    return found


def referenced_function(bv: Any, address: int, snapshot: Snapshot) -> int | None:
    """The graph node called or referenced by the instruction at ``address`` (``None`` if there is none).

    A target inside a function (not at its start) stands for that function.
    """
    candidates = referenced_addresses(bv, address)
    for candidate in candidates:
        node = snapshot.canonical(candidate)
        if snapshot.graph.has_node(node):
            return node
    for candidate in candidates:
        try:
            starts = sorted(_address(func.start) for func in bv.get_functions_containing(candidate))
        except Exception:
            starts = []
        for start in starts:
            if start is not None and snapshot.graph.has_node(snapshot.canonical(start)):
                return snapshot.canonical(start)
    return None


def data_range(bv: Any, address: int) -> tuple[int, int]:
    """``(start, length)`` of the data variable containing ``address`` (``(address, 1)`` when there is none)."""
    try:
        variable = bv.get_data_var_at(address)
    except Exception:
        variable = None
    start = _address(getattr(variable, "address", None)) if variable is not None else None
    if start is None:
        return address, 1
    try:
        length = int(len(variable))
    except Exception:
        length = 1
    return start, max(length, 1)


def data_address(bv: Any, address: int) -> int:
    """The start of the data variable containing ``address`` (``address`` itself when there is none)."""
    return data_range(bv, address)[0]


@dataclass(frozen=True)
class ReferencingFunctions:
    """What :func:`referencing_functions` read.

    ``starts`` are the referencing functions' starts, sorted; ``capped`` is
    ``True`` when there were more references than were read; ``unreadable`` is
    ``True`` when the reference list itself could not be read; ``failed``
    counts the references read whose function could not be resolved.
    """

    starts: list[int]
    capped: bool = False
    unreadable: bool = False
    failed: int = 0

    @property
    def incomplete(self) -> bool:
        """Whether some referencing functions may be missing."""
        return self.capped or self.unreadable or self.failed > 0


def referencing_functions(
    bv: Any, address: int, *, length: int = 1, cap: int | None = None
) -> ReferencingFunctions:
    """The functions whose code references any byte in ``address .. address + length - 1``.

    At most ``cap`` (default :data:`MAX_CODE_REFS`) references are read.
    References from code outside every function are left out.  A failed read
    is reported in the result (``unreadable``, ``failed``) for the caller to
    log and note, never dropped silently.
    """
    limit = MAX_CODE_REFS if cap is None else max(cap, 1)
    try:
        references, capped = _capped_list(
            bv.get_code_refs(address, max(int(length), 1), max_items=limit + 1), limit
        )
    except Exception:
        return ReferencingFunctions([], unreadable=True)
    starts: set[int] = set()
    failed = 0
    for reference in references:
        try:
            func = reference.function
            if func is None:
                continue  # code outside every function
            start = _address(func.start)
        except Exception:
            start = None
        if start is None:
            failed += 1
        else:
            starts.add(start)
    return ReferencingFunctions(sorted(starts), capped, False, failed)


def _is_tail_call(bv: Any, caller: int, site: int, functions: dict[int, Any]) -> bool:
    try:
        func = functions.get(caller)
        if func is None:
            func = bv.get_function_at(caller)
            functions[caller] = func
        instruction = func.get_llil_at(site) if func is not None else None
        return instruction is not None and getattr(instruction.operation, "name", "") == "LLIL_TAILCALL"
    except Exception:
        return False


def edge_kinds_for(
    bv: Any,
    snapshot: Snapshot,
    edges: Iterable[tuple[int, int]],
    *,
    max_checks: int | None = None,
    should_stop: StopCallback | None = None,
    unchecked: list[tuple[int, int]] | None = None,
) -> dict[tuple[int, int], str]:
    """Kinds of ``edges``: reference edges from the snapshot, plus tail calls found in the IL.

    An edge is a tail call when every recorded call site of it is one.  Only
    the edges of a report are examined, and at most ``max_checks`` call sites
    (default :data:`MAX_IL_CHECKS`) are looked up, so large reports stay fast;
    edges beyond that are left as calls and, when ``unchecked`` is given,
    appended to it.  ``should_stop`` is polled while looking up call sites
    (each look-up may make Binary Ninja generate IL); :class:`SearchCancelled`
    is raised when it says so.
    """
    budget = MAX_IL_CHECKS if max_checks is None else max_checks
    kinds: dict[tuple[int, int], str] = {}
    functions: dict[int, Any] = {}
    checked = 0
    for edge in edges:
        kind = snapshot.edge_kinds.get(edge)
        if kind is not None:
            kinds[edge] = kind
            continue
        sites = snapshot.sites.get(edge, ())
        if not sites:
            continue
        if budget < len(sites):
            if unchecked is not None:
                unchecked.append(edge)
            continue
        budget -= len(sites)
        tail = True
        for site in sites:
            if checked % _IL_CANCEL_EVERY == 0:
                _check(should_stop)
            checked += 1
            if not _is_tail_call(bv, edge[0], site, functions):
                tail = False
                break
        if tail:
            kinds[edge] = EDGE_TAIL_CALL
    return kinds


def tail_call_budget_text(count: int) -> str:
    """Why ``count`` edges of a report were not checked for tail calls (``""`` when none was skipped)."""
    if not count:
        return ""
    return (
        f"Tail calls were looked up for at most {MAX_IL_CHECKS} call sites per report, so at least "
        f"{count} edge{'' if count == 1 else 's'} {'is' if count == 1 else 'are'} shown as "
        f"{'a call' if count == 1 else 'calls'} without that check."
    )


# ------------------------------------------------------------------ showing


def render_report(report: PathReport, *, footer: str = "") -> tuple[str, str, str]:
    """``(title, markdown, plaintext)`` of ``report``; ``footer`` is appended to the Markdown.

    Pure Python and possibly slow for large reports, so callers run it on a
    worker thread and pass the result to :func:`present_report`.
    """
    markdown = report_to_markdown(report, link=link_for)
    if footer:
        markdown += f"\n---\n\n{footer}\n"
    return report.title or "Call Paths", markdown, report_to_text(report)


def present_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """Show an already rendered report (plain text on the command line); a UI call only."""
    show = getattr(bv, "show_markdown_report", None)
    if callable(show):
        show(title, markdown, plaintext)
    else:
        bn.show_markdown_report(title, markdown, plaintext)


def show_report(bv: Any, report: PathReport, *, footer: str = "") -> None:
    """Show ``report`` as Markdown (plain text on the command line); ``footer`` is appended to the Markdown."""
    present_report(bv, *render_report(report, footer=footer))


def _color(name: str) -> Any:
    colors = getattr(bn, "HighlightStandardColor", None)
    return getattr(colors, name, None)


_EDGE_PENS = {EDGE_TAIL_CALL: "DotLine", EDGE_REFERENCE: "DashLine"}


def _edge_style(kind: str) -> Any:
    pen = getattr(getattr(bn, "EdgePenStyle", None), _EDGE_PENS.get(kind, ""), None)
    style_type = getattr(bn, "EdgeStyle", None)
    if pen is None or style_type is None:
        return None
    try:
        return style_type(pen)
    except Exception:
        return None


def build_flow_graph(report: PathReport) -> Any:
    """A ``FlowGraph`` with one node per function of ``report`` and its call edges.

    Path starts and sources are green, path ends and sinks red, connectors
    yellow.  Node text is clickable: it carries the function address.  Tail
    calls are dotted and references dashed.
    """
    graph = bn.FlowGraph()
    starts = {path[0] for path in report.paths}
    ends = {path[-1] for path in report.paths}
    connectors = set()
    for connection in report.connections:
        starts.add(connection.source)
        ends.add(connection.sink)
        connectors.add(connection.connector)
    token_type = bn.InstructionTextTokenType
    nodes: dict[int, Any] = {}
    for address in sorted(report.nodes()):
        node = bn.FlowGraphNode(graph)
        name = report.names.get(address) or f"sub_{address:x}"
        tokens = [
            bn.InstructionTextToken(token_type.CodeSymbolToken, name, value=address, address=address),
            bn.InstructionTextToken(token_type.TextToken, "  "),
            bn.InstructionTextToken(token_type.PossibleAddressToken, f"{address:#x}", value=address, address=address),
        ]
        if report.kinds.get(address) == KIND_IMPORT:
            tokens.append(bn.InstructionTextToken(token_type.TextToken, "  (import)"))
        if address in report.roles:
            tokens.append(bn.InstructionTextToken(token_type.TextToken, f"  ({report.roles[address]})"))
        node.lines = [bn.DisassemblyTextLine(tokens, address)]
        if address in connectors or (address in starts and address in ends):
            color = _color("YellowHighlightColor")
        elif address in starts:
            color = _color("GreenHighlightColor")
        elif address in ends:
            color = _color("RedHighlightColor")
        else:
            color = None
        if color is not None:
            node.highlight = color
        graph.append(node)
        nodes[address] = node
    for caller, callee in report.edges():
        style = _edge_style(report.edge_kind(caller, callee))
        if style is None:
            nodes[caller].add_outgoing_edge(bn.BranchType.UnconditionalBranch, nodes[callee])
        else:  # Binary Ninja draws custom styles only on user-defined edges
            nodes[caller].add_outgoing_edge(bn.BranchType.UserDefinedBranch, nodes[callee], style)
    return graph


def present_graph(bv: Any, title: str, graph: Any) -> None:
    """Show an already built flow graph (no effect outside the UI); a UI call only."""
    show = getattr(bv, "show_graph_report", None)
    if callable(show):
        show(title, graph)
    else:
        bn.show_graph_report(title, graph)


def show_graph(bv: Any, report: PathReport) -> None:
    """Show ``report`` as a flow graph (no effect outside the UI).

    Building the graph can take a while for large results, so callers on a
    worker thread call :func:`build_flow_graph` there and pass the graph to
    :func:`present_graph` on the UI thread instead.
    """
    present_graph(bv, report.title or "Call Paths", build_flow_graph(report))
