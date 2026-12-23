"""Binary Ninja registration for Call Paths: settings and plugin commands.

Every command asks for its parameters on the calling (UI) thread, then runs the
search in a cancellable ``BackgroundTaskThread`` and shows the result as a
Markdown report (optionally also as a flow graph).  The last result of each
file can be shown as a graph later or exported to Graphviz DOT, JSON or
Markdown.
"""

from __future__ import annotations

import dataclasses
import functools
import json
import os
import pathlib
import re
import tempfile
import threading
import traceback
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

import binaryninja as bn

from . import bn_adapter as adapter
from .core.algorithms import (
    DEFAULT_MAX_STEPS,
    MAX_DEPTH,
    MAX_K,
    MAX_STEPS,
    MAX_WAYPOINTS,
    PATH_COUNT_CAP,
    find_connections,
    recursive_components,
    search_constrained,
    search_k_shortest,
    search_simple_paths,
    shortest_path_lengths,
    shortest_path_with_count,
    shortest_paths_from_sources,
    shortest_paths_to_targets,
)
from .core.errors import CallPathsError, PatternError, ResolveError, SearchCancelled
from .core.exporters import report_to_dot, report_to_json, report_to_markdown
from .core.image import IMAGE_EXECUTABLE, UNKNOWN_IMAGE, ImageInfo, global_symbols_are_exports
from .core.matching import (
    MAX_CUBIC_MATCH_NAME_LENGTH,
    MAX_MATCH_NAME_LENGTH,
    PRESET_CATEGORIES,
    PRESETS,
    CombinedMatcher,
    NameMatcher,
    earlier_same_name,
    parse_address,
    resolve_function,
    split_references,
)
from .core.models import KIND_IMPORT, PathReport, SearchResult, Snapshot

__all__ = ["COMMANDS", "SETTINGS", "register"]

TITLE = "Call Paths"
MENU = "Call Paths\\"
SETTINGS_GROUP = "call_paths"
SETTING_MAX_DEPTH = "call_paths.maxDepth"
SETTING_MAX_PATHS = "call_paths.maxPaths"
SETTING_INCLUDE_IMPORTS = "call_paths.includeImports"
SETTING_MERGE_THUNKS = "call_paths.mergeThunks"
SETTING_INCLUDE_REFERENCES = "call_paths.includeReferences"
SETTING_WAIT_FOR_ANALYSIS = "call_paths.waitForAnalysis"
SETTING_SHOW_GRAPH = "call_paths.showGraph"
SETTING_CACHE_GRAPH = "call_paths.cacheGraph"
SETTING_STEP_LIMIT = "call_paths.stepLimit"
SETTING_EXTRA_SOURCES = "call_paths.extraSources"
SETTING_EXTRA_SINKS = "call_paths.extraSinks"

DEFAULT_DEPTH = 12
DEFAULT_PATHS = 10
MAX_CHOICES = 50
MAX_CHOICE_LABEL = 200
MAX_REPORTED_GROUPS = 500
MAX_REPORTED_PATHS = 5000
"""Largest number of paths or results a dialog accepts (reports stay readable)."""
MAX_PATHS_PER_SINK = 100
MAX_GRAPH_NODES = 2000
"""Largest number of functions a result may have to be drawn as a flow graph."""
MAX_ALTERNATIVES = 10
MAX_LAST_RESULTS = 16
MAX_GAPS_SHOWN = 50
MAX_EXTRA_NAMES = 1000

_UI_ONLY_SCOPES = ["SettingsProjectScope", "SettingsResourceScope"]

SETTINGS: tuple[tuple[str, dict[str, Any]], ...] = (
    (
        SETTING_MAX_DEPTH,
        {
            "title": "Default Maximum Calls per Path",
            "type": "number",
            "default": DEFAULT_DEPTH,
            "minValue": 1,
            "maxValue": MAX_DEPTH,
            "description": "Default upper bound on the number of calls in a path, offered in every search dialog.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_MAX_PATHS,
        {
            "title": "Default Number of Results",
            "type": "number",
            "default": DEFAULT_PATHS,
            "minValue": 1,
            "maxValue": MAX_K,
            "description": "Default number of paths (K) or results offered in every search dialog.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_INCLUDE_IMPORTS,
        {
            "title": "Include Imported Functions",
            "type": "boolean",
            "default": True,
            "description": "Add call targets that are imports (IAT slots, extern symbols) as nodes of the call graph. "
            "Without them, the Input APIs and Dangerous Sinks presets mostly find nothing.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_MERGE_THUNKS,
        {
            "title": "Merge Thunks Into Their Targets",
            "type": "boolean",
            "default": True,
            "description": "Treat a function that only jumps to another one (an ELF PLT stub, a PE j_ stub) as the "
            "function or import it jumps to, so every API appears once in results.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_INCLUDE_REFERENCES,
        {
            "title": "Include Address-Taken References",
            "type": "boolean",
            "default": False,
            "description": "Also add an edge from every function that takes another function's address without "
            "calling it (thread start routines, callbacks, function tables), directly or through one data item. "
            "These edges are marked as references; they make reading the call graph slower.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_WAIT_FOR_ANALYSIS,
        {
            "title": "Wait for Analysis to Finish",
            "type": "boolean",
            "default": True,
            "description": "When a search starts while Binary Ninja is still analysing the file, wait for the "
            "analysis to finish (the search can be cancelled meanwhile). Otherwise search the partial call graph; "
            "the report then says that it may be incomplete.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_SHOW_GRAPH,
        {
            "title": "Also Show Results as a Graph",
            "type": "boolean",
            "default": False,
            "description": "Open a flow graph of every result in addition to the Markdown report. "
            "'Show Last Result as Graph' does this for one result on demand.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_CACHE_GRAPH,
        {
            "title": "Reuse the Call Graph Between Searches",
            "type": "boolean",
            "default": True,
            "description": "Keep the call graph of a file in memory and reuse it until Binary Ninja reports a "
            "change to a function, symbol or data variable. 'Rebuild Call Graph' reads it again on demand.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_STEP_LIMIT,
        {
            "title": "Search Step Limit",
            "type": "number",
            "default": DEFAULT_MAX_STEPS,
            "minValue": 1000,
            "maxValue": MAX_STEPS,
            "description": "Work budget of the K-shortest, all-paths, waypoint and cycle searches. A search that "
            "exhausts it reports the paths found so far and says that it stopped early.",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_EXTRA_SOURCES,
        {
            "title": "Additional Input APIs",
            "type": "array",
            "elementType": "string",
            "default": [],
            "description": "Function names added to the 'All input APIs' preset, for example your own wrappers "
            "around recv. Names are compared like the preset's (base names, case-sensitive).",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
    (
        SETTING_EXTRA_SINKS,
        {
            "title": "Additional Dangerous Sinks",
            "type": "array",
            "elementType": "string",
            "default": [],
            "description": "Function names added to the 'All dangerous sinks' preset, for example in-house copy "
            "helpers. Names are compared like the preset's (base names, case-sensitive).",
            "ignore": _UI_ONLY_SCOPES,
        },
    ),
)
_SETTING_TITLES = {key: properties["title"] for key, properties in SETTINGS}

MODE_SHORTEST = 0
MODE_K_SHORTEST = 1
MODE_ALL = 2
MODE_LABELS = ("Shortest path (one)", "K shortest paths", "All simple paths (stop after the number of paths)")
COUNT_LABEL = (
    f"Number of paths (K shortest: up to {MAX_K}; all simple paths: stop after, up to {MAX_REPORTED_PATHS}; "
    "not used by 'Shortest path')"
)
AVOID_LABEL = "Avoid functions (optional: names, addresses or /regex/, separated by commas)"
VIA_LABEL = "Pass through, in this order (optional: names or addresses, separated by commas)"

START_ENTRY_ONLY = 0
START_ENTRY_POINTS = 1
START_WITH_UNCALLED = 2
START_PATTERN = 3
START_LABELS = (
    "Entry points only",
    "Entry points and exported functions",
    "Entry points, exports and functions nobody calls",
    "Functions matching the pattern below",
)
START_DESCRIPTIONS = (
    "entry points",
    "entry points and exported functions",
    "entry points, exports and functions nobody calls",
    "",  # the pattern's own label
)
ROLE_ENTRY_POINT = "entry point"
ROLE_EXPORT = "export"
ROLE_UNCALLED = "uncalled"
ROLE_MATCHING = "matching"
ROLE_ORDER = (ROLE_ENTRY_POINT, ROLE_EXPORT, ROLE_UNCALLED, ROLE_MATCHING)
"""Starting points are listed in this order of their roles, each group closest first."""
ROLE_HEADINGS = {ROLE_ENTRY_POINT: "entry point", ROLE_EXPORT: "export", ROLE_UNCALLED: "uncalled function"}
"""How a path heading introduces its starting point ("Path 1 from entry point main")."""
ROLE_GROUPS = {ROLE_ENTRY_POINT: "entry points", ROLE_EXPORT: "exports", ROLE_UNCALLED: "uncalled functions",
               ROLE_MATCHING: "matching functions"}

_REGISTERED = False
_LAST_RESULTS: OrderedDict[int, PathReport] = OrderedDict()
_LAST_LOCK = threading.Lock()

_FOOTER = (
    "*Plugins > Call Paths > Show Last Result as Graph* draws this result; "
    "*Export Last Result* saves it as Graphviz DOT, JSON or Markdown."
)


class _Cancelled(Exception):
    """The user dismissed a prompt."""


class _UserError(CallPathsError):
    """Invalid input; the message is shown to the user as is."""


@dataclass(frozen=True)
class _Referenced:
    """The function called or referenced by the instruction at ``address`` (resolved in the task)."""

    address: int


@dataclass(frozen=True)
class PathQuery:
    source: Any  # str typed by the user, an already resolved node or a _Referenced
    target: Any
    mode: int
    count: int
    depth: int
    avoid: str = ""
    via: str = ""


@dataclass(frozen=True)
class MatchQuery:
    sources: Any  # NameMatcher | CombinedMatcher | None
    sinks: Any
    source_label: str
    sink_label: str
    depth: int
    count: int
    per_sink: int = 1
    stop_at_first: bool = False
    avoid: str = ""
    source_preset: bool = False
    sink_preset: bool = False
    per_group: int = 1


@dataclass(frozen=True)
class ReferencingQuery:
    """Paths from ``source`` to the functions whose code references the data at ``address``."""

    source: str
    address: int
    count: int
    depth: int
    avoid: str = ""


@dataclass(frozen=True)
class EntryQuery:
    start: int
    matcher: Any
    pattern_label: str
    depth: int
    count: int
    avoid: str = ""
    image: ImageInfo = UNKNOWN_IMAGE


# ------------------------------------------------------------------- helpers


def _ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:
        return False


def _interact(func: Callable[[], Any]) -> Any:
    """Run ``func`` on the UI thread (waiting for it) when called from a worker."""
    runner = getattr(bn, "execute_on_main_thread_and_wait", None)
    try:
        on_main = bool(bn.is_main_thread())
    except Exception:
        on_main = True
    if not _ui_enabled() or on_main or not callable(runner):
        return func()
    box: dict[str, Any] = {}

    def call() -> None:
        try:
            box["value"] = func()
        except BaseException as exc:  # re-raised on the worker thread below
            box["error"] = exc

    runner(call)
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _message(title: str, text: str, *, error: bool = False) -> None:
    """Log ``text`` and, in the UI, also show it in a message box."""
    (bn.log_error if error else bn.log_info)(f"{TITLE}: {text}")
    if _ui_enabled():
        icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
        _interact(lambda: bn.show_message_box(title, text, bn.MessageBoxButtonSet.OKButtonSet, icon))


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _setting_name(key: str) -> str:
    """How the Settings view shows ``key``: ``Settings > Call Paths > <title>``."""
    return f"Settings > {TITLE} > {_SETTING_TITLES[key]}"


def _settings() -> Any:
    return bn.Settings()


def _setting_bool(key: str, default: bool) -> bool:
    try:
        return bool(_settings().get_bool(key))
    except Exception:
        return default


def _setting_int(key: str, default: int, low: int, high: int) -> int:
    try:
        value = int(_settings().get_integer(key))
    except Exception:
        return default
    return min(max(value, low), high)


def _setting_names(key: str) -> tuple[str, ...]:
    """A string-list setting as distinct, non-empty names (at most :data:`MAX_EXTRA_NAMES`)."""
    try:
        values = list(_settings().get_string_list(key))
    except Exception:
        return ()
    names = [_as_text(value).strip() for value in values]
    return tuple(dict.fromkeys(name for name in names if name))[:MAX_EXTRA_NAMES]


def _default_depth() -> int:
    return _setting_int(SETTING_MAX_DEPTH, DEFAULT_DEPTH, 1, MAX_DEPTH)


def _default_count() -> int:
    return _setting_int(SETTING_MAX_PATHS, DEFAULT_PATHS, 1, MAX_K)


def _step_limit() -> int:
    return _setting_int(SETTING_STEP_LIMIT, DEFAULT_MAX_STEPS, 1000, MAX_STEPS)


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _field_text(field: Any, what: str) -> str:
    text = _as_text(field.result).strip()
    if not text:
        raise _UserError(f"{what}: enter a function name or address.")
    return text


def _field_int(field: Any, what: str, low: int, high: int, default: int) -> int:
    value = field.result
    if value is None or (isinstance(value, str) and not value.strip()):
        return default
    if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
        raise _UserError(f"{what} must be a whole number.")
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        raise _UserError(f"{what} must be a whole number.") from None
    if not low <= number <= high:
        raise _UserError(f"{what} must be between {low} and {high}.")
    return number


def _field_choice(field: Any, count: int, default: int = 0) -> int:
    try:
        index = int(field.result)
    except (TypeError, ValueError):
        return default
    return index if 0 <= index < count else default


def _choice_label(text: str) -> str:
    # get_choice_input encodes its choices with the 'charmap' codec (Latin-1).
    if len(text) > MAX_CHOICE_LABEL:
        text = text[: MAX_CHOICE_LABEL - 3] + "..."
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _ask_choice(prompt: str, title: str, labels: list[str]) -> int:
    choices = [_choice_label(label) for label in labels]
    index = _interact(lambda: bn.get_choice_input(prompt, title, choices))
    if index is None:
        raise _Cancelled()
    index = int(index)
    if not 0 <= index < len(labels):
        raise _Cancelled()
    return index


def _short(text: str, limit: int = 80) -> str:
    """``text`` cut to ``limit`` characters for messages."""
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _names_list(snapshot: Snapshot, nodes: Iterable[int], limit: int = 5) -> str:
    items = sorted(nodes)
    text = ", ".join(_short(snapshot.label(node), 60) for node in items[:limit])
    if len(items) > limit:
        text += f" and {len(items) - limit} more"
    return text


# ------------------------------------------------------------ the call graph


def _graph_summary(snapshot: Snapshot, reused: bool = False) -> str:
    text = (
        f"{_plural(snapshot.function_count, 'function')}, {_plural(snapshot.import_count, 'import')}, "
        f"{_plural(snapshot.graph.edge_count - snapshot.reference_count, 'call edge')}"
    )
    if snapshot.include_references:
        text += f", {_plural(snapshot.reference_count, 'reference edge')}"
    if snapshot.merged:
        text += f", {_plural(len(snapshot.merged), 'thunk')} merged"
    if reused:
        if snapshot.watched:
            text += "; reused from an earlier search (Binary Ninja reported no changes since)"
        else:
            text += "; reused from an earlier search (run Rebuild Call Graph if you changed calls or names)"
    return text


def _snapshot_notes(snapshot: Snapshot) -> list[str]:
    notes = []
    if snapshot.analysis_state:
        notes.append(
            f"Binary Ninja's analysis was not finished ({snapshot.analysis_state}) when the call graph was read, "
            "so calls may be missing; search again when the analysis has finished."
        )
    if snapshot.unresolved_count:
        notes.append(
            f"{_plural(snapshot.unresolved_count, 'call site')} had no resolved target (for example "
            "indirect calls), so paths through them are not visible."
        )
    if snapshot.skipped:
        notes.append(
            f"Binary Ninja skipped the analysis of {_plural(len(snapshot.skipped), 'function')} (for example "
            "because they are too large), so their calls are missing."
        )
    if snapshot.outside_count:
        one = snapshot.outside_count == 1
        notes.append(
            f"{_plural(snapshot.outside_count, 'resolved call target')} {'lies' if one else 'lie'} outside every "
            f"function and {'has' if one else 'have'} no symbol, so {'that call is' if one else 'those calls are'} "
            "not in the graph."
        )
    if snapshot.excluded_import_calls:
        one = snapshot.excluded_import_calls == 1
        notes.append(
            f"{_plural(snapshot.excluded_import_calls, 'call')} to imported functions {'is' if one else 'are'} left "
            f"out ({_setting_name(SETTING_INCLUDE_IMPORTS)} is off)."
        )
    if snapshot.error_count:
        notes.append(f"{_plural(snapshot.error_count, 'function or call site')} could not be read.")
    if snapshot.truncated:
        notes.append(adapter.truncation_text(snapshot))
    if snapshot.capped_reference_targets:
        notes.append(adapter.reference_cap_text(snapshot))
    return notes


def _remember(bv: Any, report: PathReport) -> None:
    key = adapter.session_key(bv)
    with _LAST_LOCK:
        _LAST_RESULTS[key] = report
        _LAST_RESULTS.move_to_end(key)
        while len(_LAST_RESULTS) > MAX_LAST_RESULTS:
            _LAST_RESULTS.popitem(last=False)


def _last_report(bv: Any) -> PathReport | None:
    with _LAST_LOCK:
        return _LAST_RESULTS.get(adapter.session_key(bv))


def _too_large_for_a_graph(report: PathReport) -> str | None:
    """Why ``report`` is not drawn as a flow graph (too many functions), or ``None`` when it can be."""
    count = len(report.nodes())
    if count <= MAX_GRAPH_NODES:
        return None
    return (
        f"“{_short(report.title or 'Call paths', 60)}” has {count} functions, too many to draw as a graph "
        f"(at most {MAX_GRAPH_NODES}); use Export Last Result to save it as Graphviz DOT instead."
    )


def _publish(bv: Any, report: PathReport) -> None:
    """Remember and show ``report``; called on the worker thread, so only the showing runs on the UI thread."""
    _remember(bv, report)
    title, markdown, plaintext = adapter.render_report(report, footer=_FOOTER)
    _interact(lambda: adapter.present_report(bv, title, markdown, plaintext))
    if _setting_bool(SETTING_SHOW_GRAPH, False) and report.nodes():
        too_large = _too_large_for_a_graph(report)
        if too_large is not None:
            bn.log_info(f"{TITLE}: {too_large}")
        else:
            _present_graph(bv, report)


def _present_graph(bv: Any, report: PathReport) -> None:
    """Build the flow graph of ``report`` on the calling (worker) thread; only showing it runs on the UI thread."""
    graph = adapter.build_flow_graph(report)
    title = report.title or TITLE
    _interact(lambda: adapter.present_graph(bv, title, graph))


def _snapshot(task: Any, bv: Any) -> tuple[Snapshot, bool]:
    def progress(text: str) -> None:
        task.progress = text

    stop = _stopper(task)
    if _setting_bool(SETTING_WAIT_FOR_ANALYSIS, True):
        adapter.wait_for_analysis(bv, should_stop=stop, progress=progress)
    return adapter.fetch_snapshot(
        bv,
        include_imports=_setting_bool(SETTING_INCLUDE_IMPORTS, True),
        include_references=_setting_bool(SETTING_INCLUDE_REFERENCES, False),
        merge_thunks=_setting_bool(SETTING_MERGE_THUNKS, True),
        use_cache=_setting_bool(SETTING_CACHE_GRAPH, True),
        should_stop=stop,
        progress=progress,
    )


def _build_report(
    bv: Any,
    snapshot: Snapshot,
    reused: bool,
    *,
    title: str,
    summary: Iterable[tuple[str, str]],
    notes: Iterable[str],
    region: Mapping[int, int] | None = None,
    should_stop: Callable[[], bool] | None = None,
    **content: Any,
) -> PathReport:
    """A report of ``content`` with the call-graph summary, notes, edge kinds and gaps added.

    ``region`` maps further functions (for example everything reachable when
    nothing was found) to their call distance from the search's start or end;
    their incomplete calls are listed too.  Gaps are ordered by relevance:
    functions on the result first (in the order the result mentions them),
    then the region closest first, so the cap keeps the records most likely
    to explain the result.  ``should_stop`` is polled while tail calls are
    looked up.
    """
    report = PathReport(
        title=title,
        names=snapshot.names,
        kinds=snapshot.kinds,
        sites=snapshot.sites,
        summary=tuple(summary) + (("Call graph", _graph_summary(snapshot, reused)),),
        **content,
    )
    mentioned = report.nodes()
    rank = {node: index for index, node in enumerate(mentioned)}
    for node, distance in sorted((region or {}).items()):
        rank.setdefault(node, len(mentioned) + distance)
    gaps = snapshot.gaps_in(rank, rank=rank)
    all_notes = list(notes) + _snapshot_notes(snapshot)
    if len(gaps) > MAX_GAPS_SHOWN:
        if mentioned and region:
            which = "on the result first, then those the fewest calls away"
        elif mentioned:
            which = "that come first in the result"
        else:
            which = "the fewest calls away"
        all_notes.append(
            f"{len(gaps)} records of incomplete calls concern functions near this result; "
            f"the {MAX_GAPS_SHOWN} listed are about the functions {which}."
        )
        gaps = gaps[:MAX_GAPS_SHOWN]
    unchecked: list[tuple[int, int]] = []
    edge_kinds = adapter.edge_kinds_for(bv, snapshot, report.edges(), should_stop=should_stop, unchecked=unchecked)
    budget_note = adapter.tail_call_budget_text(len(unchecked))
    if budget_note:
        bn.log_warn(f"{TITLE}: {budget_note}")
        all_notes.append(budget_note)
    return dataclasses.replace(report, notes=tuple(all_notes), edge_kinds=edge_kinds, gaps=gaps)


def _containing_function(bv: Any, address: int) -> int | None:
    try:
        starts = sorted(int(func.start) for func in bv.get_functions_containing(address))
    except Exception:
        return None
    return starts[0] if starts else None


def _prefer_targets(snapshot: Snapshot, candidates: tuple[int, ...]) -> list[int]:
    """Drop thunks whose target is among ``candidates`` (the ``strcpy`` stub when the import matches too)."""
    wanted = set(candidates)
    return [node for node in candidates if snapshot.thunks.get(node) not in wanted]


def _imports_hint(snapshot: Snapshot) -> str:
    if snapshot.include_imports:
        return ""
    return f" Imported functions are not in the call graph ({_setting_name(SETTING_INCLUDE_IMPORTS)} is off)."


def _resolve(
    bv: Any, snapshot: Snapshot, value: Any, role: str, *, should_stop: Callable[[], bool] | None = None
) -> int:
    """A node of the call graph for ``value`` (a node already, text typed by the user, or a _Referenced)."""
    if isinstance(value, _Referenced):
        node = adapter.referenced_function(bv, value.address, snapshot)
        if node is None:
            raise _UserError(
                f"{role}: the instruction at {value.address:#x} calls or references no function of the call graph."
                + _imports_hint(snapshot)
            )
        return node
    if isinstance(value, int) and not isinstance(value, bool):
        node = snapshot.canonical(value)
        if not snapshot.graph.has_node(node):
            raise _UserError(f"{role}: {value:#x} is not in the call graph.")
        return node
    text = _as_text(value).strip()
    try:
        return resolve_function(text, snapshot.names, aliases=snapshot.aliases, should_stop=should_stop)
    except ResolveError as exc:
        if exc.candidates:
            preferred = _prefer_targets(snapshot, exc.candidates)
            if len(preferred) == 1:
                return preferred[0]
            choices = preferred[:MAX_CHOICES]
            prompt = f"{role}: {_plural(len(preferred), 'function')} match {_short(text)!r}"
            if len(preferred) > len(choices):
                prompt += f" (the first {len(choices)} are listed)"
            index = _ask_choice(prompt, f"{TITLE}: choose a function", [snapshot.label(node) for node in choices])
            return choices[index]
        return _resolve_unmatched(bv, snapshot, text, role, exc)


def _resolve_unmatched(bv: Any, snapshot: Snapshot, text: str, role: str, exc: ResolveError) -> int:
    """The node for ``text`` that matched no name: an address in the graph or inside a function, else an error.

    ``exc`` is the :class:`ResolveError` the name look-up raised; its suggestions
    go into the error message.
    """
    address = parse_address(text)
    if address is not None:
        node = snapshot.canonical(address)
        if snapshot.graph.has_node(node):
            return node  # for example the address of a merged thunk
        containing = _containing_function(bv, address)
        if containing is not None and snapshot.graph.has_node(snapshot.canonical(containing)):
            return snapshot.canonical(containing)
    similar = ", ".join(_short(snapshot.names[node]) for node in exc.suggestions[:5])
    hint = f" Similar names: {similar}." if similar else ""
    raise _UserError(f"{role}: no function matches {_short(text)!r}.{hint}{_imports_hint(snapshot)}") from None


def _split(text: str, role: str) -> list[str]:
    try:
        return split_references(text)
    except PatternError as exc:
        raise _UserError(f"{role}: {exc}") from None


def _unchecked_note(what: str, count: int) -> str:
    one = count == 1
    return (
        f"At least {_plural(count, 'function')} with {'a name' if one else 'names'} longer than "
        f"{MAX_CUBIC_MATCH_NAME_LENGTH} or {MAX_MATCH_NAME_LENGTH} characters (the limit depends on the pattern) "
        f"{'was' if one else 'were'} not fully checked against {what}."
    )


def _match_names(
    matcher: NameMatcher | CombinedMatcher, snapshot: Snapshot, what: str, notes: list[str],
    *, should_stop: Callable[[], bool] | None = None,
) -> set[int]:
    """The nodes ``matcher`` matches; names too long to check are logged at warn level and noted in ``notes``."""
    skipped: set[int] = set()
    matched = matcher.match_all(snapshot.names, snapshot.aliases, should_stop=should_stop, skipped=skipped)
    if skipped:
        note = _unchecked_note(what, len(skipped))
        bn.log_warn(f"{TITLE}: {note}")
        notes.append(note)
    return matched


def _avoid_nodes(
    bv: Any, snapshot: Snapshot, text: str, keep: Iterable[int], *, should_stop: Callable[[], bool] | None = None
) -> tuple[frozenset[int], str]:
    """The nodes named by an *Avoid* field (``/regex/`` entries match names) and a summary label.

    An ambiguous name avoids every function it matches.  Nodes in ``keep`` (the
    endpoints of the search) are never avoided.
    """
    nodes: set[int] = set()
    labels = []
    for entry in _split(text, "Avoid"):
        if len(entry) >= 2 and entry.startswith("/") and entry.endswith("/"):
            try:
                matcher = NameMatcher.from_pattern(entry[1:-1])
            except PatternError as exc:
                raise _UserError(f"Avoid: {entry}: {exc}") from None
            unchecked: list[str] = []
            matched = _match_names(matcher, snapshot, f"the Avoid pattern {entry}", unchecked,
                                   should_stop=should_stop)
            nodes |= matched
            extra = "".join(f"; {note.rstrip('.')}" for note in unchecked)
            labels.append(f"{entry} ({_plural(len(matched), 'function')}{extra})")
            continue
        try:
            node = resolve_function(entry, snapshot.names, aliases=snapshot.aliases, should_stop=should_stop)
            nodes.add(node)
            labels.append(snapshot.label(node))
        except ResolveError as exc:
            if exc.candidates:
                nodes.update(exc.candidates)
                labels.append(f"{_short(entry)} ({_plural(len(exc.candidates), 'function')})")
                continue
            node = _resolve_unmatched(bv, snapshot, entry, "Avoid", exc)  # an address inside a function, or an error
            nodes.add(node)
            labels.append(snapshot.label(node))
    kept = set(keep)
    result = frozenset(nodes - kept)
    label = "; ".join(labels)
    if nodes & kept:
        label += " (functions the search starts, ends or passes through are never avoided)"
    return result, label


def _via_nodes(
    bv: Any, snapshot: Snapshot, text: str, *, should_stop: Callable[[], bool] | None = None
) -> list[int]:
    nodes: list[int] = []
    for entry in _split(text, "Pass through"):
        if entry.startswith("/") and entry.endswith("/") and len(entry) >= 2:
            raise _UserError("Pass through: name each function; patterns are only supported for Avoid.")
        node = _resolve(bv, snapshot, entry, "Pass through", should_stop=should_stop)
        if node in nodes:
            raise _UserError(f"Pass through: {snapshot.label(node)} is listed twice.")
        nodes.append(node)
    if len(nodes) > MAX_WAYPOINTS:
        raise _UserError(f"Pass through: at most {MAX_WAYPOINTS} functions are supported.")
    return nodes


# -------------------------------------------------------------------- dialogs


def _ask_path_query(
    title: str, *, source: Any = None, target: Any = None, source_default: str | None = None
) -> PathQuery:
    fields: list[Any] = []
    source_field = target_field = None
    if source is None:
        source_field = bn.TextLineField("From function (name or address)", source_default)
        fields.append(source_field)
    if target is None:
        target_field = bn.TextLineField("To function (name or address)")
        fields.append(target_field)
    mode_field = bn.ChoiceField("Search", list(MODE_LABELS), MODE_K_SHORTEST)
    count_field = bn.IntegerField(COUNT_LABEL, _default_count())
    depth_field = bn.IntegerField("Maximum calls per path", _default_depth())
    avoid_field = bn.TextLineField(AVOID_LABEL)
    via_field = bn.TextLineField(VIA_LABEL)
    fields.extend([mode_field, count_field, depth_field, avoid_field, via_field])
    if not bn.get_form_input(fields, title):
        raise _Cancelled()
    source_value = source if source_field is None else _field_text(source_field, "From")
    target_value = target if target_field is None else _field_text(target_field, "To")
    mode = _field_choice(mode_field, len(MODE_LABELS))
    if mode == MODE_SHORTEST:
        count = 1  # the field is not used by this search, so whatever it holds is not an error
    else:
        count_limit = MAX_K if mode == MODE_K_SHORTEST else MAX_REPORTED_PATHS
        count = _field_int(count_field, "Number of paths", 1, count_limit, _default_count())
    depth = _field_int(depth_field, "Maximum calls per path", 1, MAX_DEPTH, _default_depth())
    return PathQuery(
        source=source_value,
        target=target_value,
        mode=mode,
        count=count,
        depth=depth,
        avoid=_as_text(avoid_field.result).strip(),
        via=_as_text(via_field.result).strip(),
    )


def _preset_choices(preset: str) -> list[tuple[str, tuple[str, ...], str]]:
    """``(dialog label, names, summary label)`` for every choice of a preset field (the last: no preset)."""
    noun = "input APIs" if preset == "input_apis" else "dangerous sinks"
    extra_key = SETTING_EXTRA_SOURCES if preset == "input_apis" else SETTING_EXTRA_SINKS
    extras = tuple(name for name in _setting_names(extra_key) if name not in PRESETS[preset])
    everything = PRESETS[preset] + extras
    own = f" + {len(extras)} from settings" if extras else ""
    choices = [(f"All {noun} ({len(PRESETS[preset])} names{own})", everything,
                f"all {noun} ({len(PRESETS[preset])} names{own})")]
    for _, label, names in PRESET_CATEGORIES[preset]:
        choices.append((f"{label} ({len(names)} names)", names, f"{label.lower()} ({len(names)} names)"))
    choices.append(("No preset: the pattern below only", (), ""))
    return choices


def _matcher(choice: Any, pattern: Any, ignore_case: bool, preset: str, what: str) -> tuple[Any, str, bool]:
    """The matcher a preset field and its pattern field describe, its label, and whether a preset is used."""
    choices = _preset_choices(preset)
    index = _field_choice(choice, len(choices))
    _, names, preset_label = choices[index]
    text = _as_text(pattern.result).strip()
    matchers: list[Any] = []
    parts = []
    if names:
        matchers.append(NameMatcher.from_names(names, ignore_case=ignore_case))
        parts.append(f"preset: {preset_label}")
    if text:
        try:
            matchers.append(NameMatcher.from_pattern(text, ignore_case=ignore_case))
        except PatternError as exc:
            raise _UserError(f"{what}: {exc}") from None
        parts.append(f"/{text}/")
    if not matchers:
        raise _UserError(f"{what}: enter a pattern or choose a preset.")
    label = " + ".join(parts) + (" (ignoring case)" if ignore_case else "")
    matcher = matchers[0] if len(matchers) == 1 else CombinedMatcher(matchers, description=label)
    return matcher, label, bool(names)


def _preset_fields(preset: str, noun: str) -> tuple[Any, Any]:
    labels = [label for label, _, _ in _preset_choices(preset)]
    choice = bn.ChoiceField(f"{noun}s", [_choice_label(label) for label in labels], 0)
    pattern = bn.TextLineField(f"Additional {noun.lower()} pattern (optional regular expression, whole name; "
                               "added to the preset)")
    return choice, pattern


def _ask_match_query(title: str, *, sources: bool, sinks: bool) -> MatchQuery:
    fields: list[Any] = []
    source_choice = source_pattern = sink_choice = sink_pattern = None
    if sources:
        source_choice, source_pattern = _preset_fields("input_apis", "Source")
        fields.extend([source_choice, source_pattern])
    if sinks:
        sink_choice, sink_pattern = _preset_fields("dangerous_sinks", "Sink")
        fields.extend([sink_choice, sink_pattern])
    case_field = bn.CheckboxField("Ignore case in names and patterns", False)
    count_field = bn.IntegerField("Maximum number of results", _default_count())
    connection = sources
    depth_label = "Maximum calls (both chains together)" if connection else "Maximum calls per path"
    depth_field = bn.IntegerField(depth_label, _default_depth())
    fields.extend([case_field, count_field, depth_field])
    per_sink_field = stop_field = per_group_field = None
    group_noun = "sink" if sinks else "source"
    if connection:
        per_group_field = bn.IntegerField(
            f"Connections per {group_noun} (each further one through a different connector)", 1
        )
        fields.append(per_group_field)
    else:
        per_sink_field = bn.IntegerField("Paths per sink (K shortest)", 1)
        stop_field = bn.CheckboxField("Stop at the first matching sink on a path", False)
        fields.extend([per_sink_field, stop_field])
    avoid_field = bn.TextLineField(AVOID_LABEL)
    fields.append(avoid_field)
    if not bn.get_form_input(fields, title):
        raise _Cancelled()
    ignore_case = bool(case_field.result)
    source_matcher = sink_matcher = None
    source_label = sink_label = ""
    source_preset = sink_preset = False
    if sources:
        source_matcher, source_label, source_preset = _matcher(
            source_choice, source_pattern, ignore_case, "input_apis", "Sources"
        )
    if sinks:
        sink_matcher, sink_label, sink_preset = _matcher(
            sink_choice, sink_pattern, ignore_case, "dangerous_sinks", "Sinks"
        )
    count = _field_int(count_field, "Maximum number of results", 1, MAX_REPORTED_PATHS, _default_count())
    depth = _field_int(depth_field, depth_label, 1, MAX_DEPTH, _default_depth())
    per_sink = per_group = 1
    stop_at_first = False
    if per_sink_field is not None:
        per_sink = _field_int(per_sink_field, "Paths per sink", 1, MAX_PATHS_PER_SINK, 1)
        stop_at_first = bool(stop_field.result)
    if per_group_field is not None:
        per_group = _field_int(per_group_field, f"Connections per {group_noun}", 1, MAX_ALTERNATIVES, 1)
    return MatchQuery(
        source_matcher, sink_matcher, source_label, sink_label, depth, count, per_sink, stop_at_first,
        _as_text(avoid_field.result).strip(), source_preset, sink_preset, per_group,
    )


def _ask_referencing_query(title: str, address: int) -> ReferencingQuery:
    source_field = bn.TextLineField("From function (name or address)")
    count_field = bn.IntegerField("Maximum number of results", _default_count())
    depth_field = bn.IntegerField("Maximum calls per path", _default_depth())
    avoid_field = bn.TextLineField(AVOID_LABEL)
    if not bn.get_form_input([source_field, count_field, depth_field, avoid_field], title):
        raise _Cancelled()
    return ReferencingQuery(
        source=_field_text(source_field, "From"),
        address=address,
        count=_field_int(count_field, "Maximum number of results", 1, MAX_REPORTED_PATHS, _default_count()),
        depth=_field_int(depth_field, "Maximum calls per path", 1, MAX_DEPTH, _default_depth()),
        avoid=_as_text(avoid_field.result).strip(),
    )


def _default_start(image: ImageInfo) -> int:
    """The 'Start from' choice offered first: entry points only in executables, with exports otherwise.

    In an executable the program starts at its entry points; its exported (or,
    in ELF and Mach-O files, merely global) functions would mostly add direct
    callers of the target as starting points.
    """
    return START_ENTRY_ONLY if image.kind == IMAGE_EXECUTABLE else START_ENTRY_POINTS


def _ask_entry_query(title: str, image: ImageInfo = UNKNOWN_IMAGE) -> EntryQuery:
    default = _default_start(image)
    start_field = bn.ChoiceField(f"Start from (this file: {image.describe()})", list(START_LABELS), default)
    pattern_field = bn.TextLineField("Pattern (regular expression, whole name; for the last choice)")
    case_field = bn.CheckboxField("Ignore case in the pattern", False)
    count_field = bn.IntegerField("Maximum number of results", _default_count())
    depth_field = bn.IntegerField("Maximum calls per path", _default_depth())
    avoid_field = bn.TextLineField(AVOID_LABEL)
    if not bn.get_form_input([start_field, pattern_field, case_field, count_field, depth_field, avoid_field], title):
        raise _Cancelled()
    start = _field_choice(start_field, len(START_LABELS), default)
    text = _as_text(pattern_field.result).strip()
    matcher = None
    label = ""
    if start == START_PATTERN:
        if not text:
            raise _UserError("Start from: enter a pattern for 'Functions matching the pattern below'.")
        ignore_case = bool(case_field.result)
        try:
            matcher = NameMatcher.from_pattern(text, ignore_case=ignore_case)
        except PatternError as exc:
            raise _UserError(f"Pattern: {exc}") from None
        label = f"/{text}/" + (" (ignoring case)" if ignore_case else "")
    elif text:
        raise _UserError("Pattern: a pattern is only used with 'Functions matching the pattern below'; "
                         "choose that or clear the field.")
    count = _field_int(count_field, "Maximum number of results", 1, MAX_REPORTED_PATHS, _default_count())
    depth = _field_int(depth_field, "Maximum calls per path", 1, MAX_DEPTH, _default_depth())
    return EntryQuery(start, matcher, label, depth, count, _as_text(avoid_field.result).strip(), image)


# ---------------------------------------------------------------- background


class _SearchTask(bn.BackgroundTaskThread):
    """Runs ``work(task)`` off the UI thread and reports every outcome."""

    def __init__(self, label: str, work: Callable[[Any], None]) -> None:
        bn.BackgroundTaskThread.__init__(self, f"{TITLE}: {label}", True)
        self._label = label
        self._work = work

    def run(self) -> None:
        try:
            self._work(self)
        except _Cancelled:
            pass
        except SearchCancelled:
            bn.log_info(f"{TITLE}: {self._label} was cancelled")
        except (CallPathsError, OSError) as exc:
            _message(TITLE, f"{self._label}: {exc}", error=True)
        except Exception as exc:
            bn.log_error(f"{TITLE}: {self._label} failed:\n{traceback.format_exc()}")
            _message(TITLE, f"{self._label} failed unexpectedly: {exc}", error=True)


def _start(label: str, work: Callable[[Any], None]) -> _SearchTask:
    task = _SearchTask(label, work)
    task.start()
    return task


def _stopper(task: Any) -> Callable[[], bool]:
    return lambda: bool(task.cancelled)


# ------------------------------------------------------------------ searches


def _result_notes(result: SearchResult, query: PathQuery) -> list[str]:
    if result.reason == "k":
        shown = "only the shortest one is" if query.count == 1 or query.mode == MODE_SHORTEST else (
            f"only the {query.count} shortest are"
        )
        return [f"More paths exist; {shown} shown."]
    if result.reason == "max_count":
        return [
            f"More paths exist; the search stopped after the first {_plural(query.count, 'path')} it found. "
            "Use 'K shortest paths' to get the shortest ones."
        ]
    if result.reason == "max_steps":
        return [_budget_note()]
    return []


def _budget_note() -> str:
    return (
        f"The search used up its step budget ({_setting_name(SETTING_STEP_LIMIT)}, currently {_step_limit()}); "
        "more paths may exist."
    )


def _reachable(
    snapshot: Snapshot, node: int, depth: int, *, reverse: bool = False, should_stop: Callable[[], bool] | None = None
) -> dict[int, int]:
    """Every function ``node`` reaches (or, with ``reverse``, that reaches it) with its call distance."""
    return shortest_path_lengths(snapshot.graph, node, depth, reverse=reverse, should_stop=should_stop)


def _run_paths(task: Any, bv: Any, query: PathQuery) -> PathReport:
    snapshot, reused = _snapshot(task, bv)
    stop = _stopper(task)
    source = _resolve(bv, snapshot, query.source, "From", should_stop=stop)
    target = _resolve(bv, snapshot, query.target, "To", should_stop=stop)
    via = _via_nodes(bv, snapshot, query.via, should_stop=stop)
    for node in via:
        if node in (source, target):
            raise _UserError(f"Pass through: {snapshot.label(node)} is the start or the end of the path.")
    avoid, avoid_label = _avoid_nodes(bv, snapshot, query.avoid, {source, target, *via}, should_stop=stop)
    task.progress = f"{TITLE}: searching paths"
    graph = snapshot.graph
    cycle = source == target
    notes: list[str] = []
    if cycle or via:
        wanted = 1 if query.mode == MODE_SHORTEST else query.count
        result = search_constrained(
            graph, source, target, wanted, query.depth, via=via, avoid=avoid,
            shortest_first=query.mode != MODE_ALL, max_steps=_step_limit(), should_stop=stop,
        )
        noun = "cycle" if cycle else "path"
        if query.mode == MODE_SHORTEST:
            search = f"shortest {noun}"
        elif query.mode == MODE_K_SHORTEST:
            search = f"{query.count} shortest {noun}s"
        else:
            search = f"all simple {noun}s (at most {query.count})"
    elif query.mode == MODE_SHORTEST:
        path, ways = shortest_path_with_count(graph, source, target, query.depth, avoid=avoid, should_stop=stop)
        result = SearchResult(paths=(tuple(path),) if path else ())
        search = "shortest path"
        if ways > 1:
            others = "more than 10**18" if ways >= PATH_COUNT_CAP else str(ways - 1)
            notes.append(
                f"{others} other {'path is' if ways == 2 else 'paths are'} equally short; this is the one with the "
                "lowest addresses. Choose 'K shortest paths' to list them."
            )
    elif query.mode == MODE_K_SHORTEST:
        result = search_k_shortest(
            graph, source, target, query.count, query.depth, avoid=avoid, max_steps=_step_limit(), should_stop=stop
        )
        search = f"{query.count} shortest paths"
    else:
        result = search_simple_paths(
            graph, source, target, query.depth, query.count, avoid=avoid, max_steps=_step_limit(), should_stop=stop
        )
        search = f"all simple paths (at most {query.count})"
    region: dict[int, int] = {}
    if not result.paths:
        constraint = ""
        if via:
            constraint += f" passing through {_names_list(snapshot, via, MAX_WAYPOINTS)} in that order"
        if avoid:
            constraint += " and avoiding the listed functions" if via else " avoiding the listed functions"
        if cycle:
            notes.append(
                f"{snapshot.label(source)} is on no call cycle of at most {_plural(query.depth, 'call')}{constraint}. "
                "'Recursive Function Groups' lists every group of mutually recursive functions."
            )
        else:
            notes.append(
                f"No call path from {snapshot.label(source)} to {snapshot.label(target)} "
                f"with at most {_plural(query.depth, 'call')}{constraint}."
            )
        if result.reason != "max_steps":
            region = _reachable(snapshot, source, query.depth, should_stop=stop)
    notes.extend(_result_notes(result, query))
    summary = [("From", snapshot.label(source)), ("To", snapshot.label(target))]
    if cycle:
        summary = [("Function", snapshot.label(source))]
    summary.append(("Search", f"{search}, at most {_plural(query.depth, 'call')} each"))
    if via:
        summary.append(("Pass through", " → ".join(snapshot.label(node) for node in via)))
    if avoid_label:
        summary.append(("Avoiding", avoid_label))
    source_name = snapshot.names.get(source, hex(source))
    title = (f"Call cycles through {source_name}" if cycle
             else f"Call paths: {source_name} to {snapshot.names.get(target, hex(target))}")
    report = _build_report(
        bv, snapshot, reused, title=title, summary=summary, notes=notes, region=region,
        paths=result.paths, label_by="cycle" if cycle else "", should_stop=stop,
    )
    _publish(bv, report)
    return report


def _run_sinks_from(task: Any, bv: Any, start: int, query: MatchQuery) -> PathReport:
    snapshot, reused = _snapshot(task, bv)
    source = _resolve(bv, snapshot, start, "From")
    assert query.sinks is not None
    stop = _stopper(task)
    task.progress = f"{TITLE}: matching sinks"
    match_notes: list[str] = []
    sinks = _match_names(query.sinks, snapshot, "the sink definition", match_notes, should_stop=stop)
    sinks.discard(source)
    avoid, avoid_label = _avoid_nodes(bv, snapshot, query.avoid, {source}, should_stop=stop)
    matched = len(sinks)
    sinks -= avoid
    task.progress = f"{TITLE}: searching paths"
    found = shortest_paths_to_targets(
        snapshot.graph, source, sinks, query.depth, avoid=avoid, expand_targets=not query.stop_at_first,
        should_stop=stop,
    )
    redundant = {
        sink for sink, path in found.items()
        if earlier_same_name(path, sinks, snapshot.names, snapshot.aliases) is not None
    }
    ordered = sorted((path for sink, path in found.items() if sink not in redundant),
                     key=lambda path: (len(path), path[-1]))
    shown = ordered[: query.count]
    paths: list[tuple[int, ...]] = [tuple(path) for path in shown]
    notes = match_notes
    if query.per_sink > 1 and shown:
        paths = []
        budget = _step_limit()
        exhausted = False
        # Further paths share what is left of the report cap; every shown sink keeps its first path.
        room = MAX_REPORTED_PATHS - len(shown)
        capped = False
        for path in shown:
            wanted = min(query.per_sink, 1 + room)
            if budget <= 0 or wanted <= 1:
                exhausted = exhausted or budget <= 0
                capped = capped or wanted < query.per_sink
                paths.append(tuple(path))
                continue
            blocked = avoid | (sinks - {path[-1]}) if query.stop_at_first else avoid
            result = search_k_shortest(
                snapshot.graph, source, path[-1], wanted, query.depth, avoid=blocked,
                max_steps=budget, should_stop=stop,
            )
            budget -= max(result.steps, 1)
            exhausted = exhausted or result.reason == "max_steps"
            found = result.paths or (tuple(path),)
            room -= len(found) - 1
            capped = capped or wanted < query.per_sink
            paths.extend(found)
        if exhausted:
            notes.append(_budget_note())
        if capped:
            notes.append(
                f"A report lists at most {MAX_REPORTED_PATHS} paths, so some sinks show fewer than "
                f"{query.per_sink} paths."
            )
    if not sinks:
        if matched:
            notes.append(f"Every function matching the sink definition ({matched}) is avoided.")
        else:
            notes.append("No function matches the sink definition." + _imports_hint(snapshot))
    elif not ordered:
        notes.append(
            f"None of the {_plural(len(sinks), 'matching function')} is reachable within "
            f"{_plural(query.depth, 'call')}."
        )
    if redundant:
        notes.append(
            f"{_plural(len(redundant), 'matching function')} reached only through a matching function of the same "
            "name (a wrapper or thunk of the same API) "
            f"{'is' if len(redundant) == 1 else 'are'} not listed separately: {_names_list(snapshot, redundant)}."
        )
    if len(ordered) > query.count:
        notes.append(f"{len(ordered)} sinks are reachable; these are the {query.count} closest.")
    if query.sink_preset and not snapshot.include_imports:
        notes.append(_imports_hint(snapshot).strip())
    search = f"shortest path to each sink, at most {_plural(query.depth, 'call')}"
    if query.per_sink > 1:
        search = f"{query.per_sink} shortest paths to each sink, at most {_plural(query.depth, 'call')}"
    if query.stop_at_first:
        search += "; stopping at the first matching sink"
    summary = [
        ("From", snapshot.label(source)),
        ("Sinks", f"{query.sink_label}: {_plural(len(sinks), 'matching function')}"),
        ("Search", search),
    ]
    if avoid_label:
        summary.append(("Avoiding", avoid_label))
    region = {} if paths else _reachable(snapshot, source, query.depth, should_stop=stop)
    report = _build_report(
        bv, snapshot, reused, title=f"Sinks reachable from {snapshot.names.get(source, hex(source))}",
        summary=summary, notes=notes, region=region, paths=tuple(paths), label_by="end", should_stop=stop,
    )
    _publish(bv, report)
    return report


def _run_connections(task: Any, bv: Any, query: MatchQuery, sink: int | None = None) -> PathReport:
    """Source-to-sink connections; with ``sink`` given, one connection per source reaching it."""
    snapshot, reused = _snapshot(task, bv)
    stop = _stopper(task)
    assert query.sources is not None
    task.progress = f"{TITLE}: matching functions"
    match_notes: list[str] = []
    sources = _match_names(query.sources, snapshot, "the source definition", match_notes, should_stop=stop)
    if sink is None:
        assert query.sinks is not None
        sinks = _match_names(query.sinks, snapshot, "the sink definition", match_notes, should_stop=stop)
        group_by = "sink"
    else:
        target = _resolve(bv, snapshot, sink, "To")
        sinks = {target}
        sources.discard(target)
        group_by = "source"
    avoid, avoid_label = _avoid_nodes(
        bv, snapshot, query.avoid, sinks if sink is not None else (), should_stop=stop
    )
    sources -= avoid
    sinks -= avoid
    sink_text = (f"{query.sink_label}: {_plural(len(sinks), 'matching function')}" if sink is None
                 else snapshot.label(next(iter(sinks))))
    task.progress = f"{TITLE}: connecting sources and sinks"
    found = find_connections(
        snapshot.graph, sources, sinks, query.depth, group_by=group_by, avoid=avoid, should_stop=stop
    )
    if group_by == "sink":
        connections = [item for item in found
                       if earlier_same_name(item.sink_path, sinks, snapshot.names, snapshot.aliases) is None]
    else:
        connections = [item for item in found
                       if earlier_same_name(item.source_path, sources, snapshot.names, snapshot.aliases) is None]
    dropped = len(found) - len(connections)
    shown = connections[: query.count]
    capped = False
    if query.per_group > 1 and shown:
        task.progress = f"{TITLE}: finding alternative connections"
        # Further connections share what is left of the report cap; every shown group keeps its first one.
        room = MAX_REPORTED_PATHS - len(shown)
        expanded = []
        for first in shown:
            wanted = min(query.per_group, 1 + room)
            capped = capped or wanted < query.per_group
            group = _alternative_connections(snapshot, first, sources, sinks, query, group_by, avoid, stop, wanted)
            room -= len(group) - 1
            expanded.extend(group)
        shown = expanded
    notes = match_notes
    if not sources:
        notes.append("No function matches the source definition." + _imports_hint(snapshot))
    if not sinks - sources:
        notes.append("No function matches the sink definition (functions matching both count as sources).")
    if sources and sinks - sources and not connections:
        notes.append(
            "No function reaches both a source and a sink within "
            f"{_plural(query.depth, 'call')} in total."
        )
    if dropped:
        notes.append(
            f"{_plural(dropped, 'connection')} that only extended another one through a function of the same "
            f"name (a wrapper or thunk) {'is' if dropped == 1 else 'are'} not listed."
        )
    if len(connections) > query.count:
        notes.append(f"{len(connections)} connections exist; these are the {query.count} shortest.")
    if capped:
        notes.append(
            f"A report lists at most {MAX_REPORTED_PATHS} connections, so some {group_by}s show fewer than "
            f"{query.per_group} connections."
        )
    if (query.source_preset or query.sink_preset) and not snapshot.include_imports:
        notes.append(_imports_hint(snapshot).strip())
    if sink is None:
        title = "Sources to sinks"
    else:
        title = f"Sources reaching {snapshot.names.get(next(iter(sinks)), 'function')}"
    search = f"shortest connection per {group_by}, at most {_plural(query.depth, 'call')} in total"
    if query.per_group > 1:
        search = (f"up to {query.per_group} connections per {group_by}, each further one through a different "
                  f"connector, at most {_plural(query.depth, 'call')} in total")
    summary = [
        ("Sources", f"{query.source_label}: {_plural(len(sources), 'matching function')}"),
        ("Sinks" if sink is None else "Sink", sink_text),
        ("Search", search),
    ]
    if avoid_label:
        summary.append(("Avoiding", avoid_label))
    report = _build_report(
        bv, snapshot, reused, title=title, summary=summary, notes=notes,
        connections=tuple(shown), label_by="source" if sink is not None else "", should_stop=stop,
    )
    _publish(bv, report)
    return report


def _alternative_connections(
    snapshot: Snapshot, first: Any, sources: set[int], sinks: set[int], query: MatchQuery, group_by: str,
    avoid: frozenset[int], stop: Callable[[], bool], wanted: int,
) -> list[Any]:
    """``first`` and up to ``wanted - 1`` further connections for the same sink (or source).

    Each further connection is the shortest one that avoids the connectors of
    the earlier ones, so it is a genuinely different route, not a longer
    variation of the same one.
    """
    found = [first]
    blocked = set(avoid)
    for _ in range(wanted - 1):
        blocked.add(found[-1].connector)
        if group_by == "sink":
            group_sources, group_sinks = sources - blocked, {first.sink} - blocked
        else:
            group_sources, group_sinks = {first.source} - blocked, sinks - blocked
        result = find_connections(
            snapshot.graph, group_sources, group_sinks, query.depth, group_by=group_by, max_results=1,
            avoid=blocked, should_stop=stop,
        )
        if not result:
            break
        found.append(result[0])
    return found


def _starting_points(bv: Any, snapshot: Snapshot, query: EntryQuery, stop: Callable[[], bool]) -> tuple[
    dict[int, str], str, list[str]
]:
    """``({node: role}, description, notes)`` of the starting points ``query`` asks for."""
    graph = snapshot.graph
    if query.start == START_PATTERN:
        assert query.matcher is not None
        match_notes: list[str] = []
        matched = _match_names(query.matcher, snapshot, "the pattern", match_notes, should_stop=stop)
        return {node: ROLE_MATCHING for node in matched}, f"functions matching {query.pattern_label}", match_notes
    wants_exports = query.start in (START_ENTRY_POINTS, START_WITH_UNCALLED)
    exports = wants_exports and global_symbols_are_exports(query.image)
    roots = adapter.entry_points(bv, snapshot, exports=exports)
    notes = []
    if wants_exports and not exports:
        notes.append(
            f"In this file ({query.image.describe()}), function symbols with global binding are ordinary functions, "
            "not exports, so they are not used as starting points."
        )
    elif exports and not query.image.known and ROLE_EXPORT in roots.values():
        notes.append(
            "The type of this file could not be determined, so every function symbol with global or weak binding "
            "counts as an export."
        )
    if query.start == START_WITH_UNCALLED:
        for node in graph.nodes():
            if graph.in_degree(node) == 0 and snapshot.kind(node) != KIND_IMPORT:
                roots.setdefault(node, ROLE_UNCALLED)
    return roots, START_DESCRIPTIONS[query.start], notes


def _run_entry_paths(task: Any, bv: Any, end: int, query: EntryQuery) -> PathReport:
    snapshot, reused = _snapshot(task, bv)
    target = _resolve(bv, snapshot, end, "To")
    stop = _stopper(task)
    task.progress = f"{TITLE}: finding starting points"
    roots, what, notes = _starting_points(bv, snapshot, query, stop)
    own_role = roots.pop(target, None)
    avoid, avoid_label = _avoid_nodes(bv, snapshot, query.avoid, {target}, should_stop=stop)
    task.progress = f"{TITLE}: searching paths"
    found = shortest_paths_from_sources(snapshot.graph, roots, target, query.depth, avoid=avoid, should_stop=stop)
    # Entry points first, then exports, then uncalled functions; each group closest first.
    ordered = sorted(found.values(), key=lambda path: (ROLE_ORDER.index(roots[path[0]]), len(path), path[0]))
    shown = [tuple(path) for path in ordered[: query.count]]
    if own_role is not None:
        described = {ROLE_ENTRY_POINT: "an entry point", ROLE_EXPORT: "exported", ROLE_UNCALLED: "called by no function",
                     ROLE_MATCHING: "a match of the pattern"}[own_role]
        notes.insert(0, f"{snapshot.label(target)} is itself {described}.")
    if not roots:
        notes.append(f"No other starting point was found among the {what}.")
    elif not ordered:
        notes.append(
            f"None of the {_plural(len(roots), 'starting point')} reaches {snapshot.label(target)} within "
            f"{_plural(query.depth, 'call')}."
        )
    if len(ordered) > query.count:
        groups = [ROLE_GROUPS[role] for role in ROLE_ORDER if any(roots[path[0]] == role for path in ordered)]
        if len(groups) > 1:
            listed = "only 1 path is listed" if query.count == 1 else f"only {query.count} paths are listed"
            order = f"{groups[0]} first, then " + ", then ".join(groups[1:])
            notes.append(f"{len(ordered)} starting points reach it; {listed}: {order}, each group closest first.")
        else:
            notes.append(f"{len(ordered)} starting points reach it; these are the {query.count} closest.")
    counts: dict[str, int] = {}
    for role in roots.values():
        counts[role] = counts.get(role, 0) + 1
    breakdown = ", ".join(
        f"{counts[role]} {role if counts[role] == 1 or role in (ROLE_UNCALLED, ROLE_MATCHING) else role + 's'}"
        for role in ROLE_ORDER if role in counts
    )
    summary = [
        ("To", snapshot.label(target)),
        ("Start from", f"{what}: {_plural(len(roots), 'function')}" + (f" ({breakdown})" if breakdown else "")),
        ("Search", f"shortest path from each starting point, at most {_plural(query.depth, 'call')}"),
        ("File", query.image.describe()),
    ]
    if avoid_label:
        summary.append(("Avoiding", avoid_label))
    region = {} if ordered else _reachable(snapshot, target, query.depth, reverse=True, should_stop=stop)
    roles = {path[0]: ROLE_HEADINGS[roots[path[0]]] for path in shown if roots[path[0]] in ROLE_HEADINGS}
    report = _build_report(
        bv, snapshot, reused, title=f"Paths from entry points to {snapshot.names.get(target, hex(target))}",
        summary=summary, notes=notes, region=region, paths=tuple(shown), label_by="start", roles=roles,
        should_stop=stop,
    )
    _publish(bv, report)
    return report


def _run_referencing_paths(task: Any, bv: Any, query: ReferencingQuery) -> PathReport:
    """The shortest call path from ``query.source`` to each function whose code references ``query.address``."""
    snapshot, reused = _snapshot(task, bv)
    stop = _stopper(task)
    source = _resolve(bv, snapshot, query.source, "From", should_stop=stop)
    task.progress = f"{TITLE}: reading references"
    where = f"{query.address:#x}"
    start, length = adapter.data_range(bv, query.address)
    found_refs = adapter.referencing_functions(bv, start, length=length)
    starts = found_refs.starts
    targets = {snapshot.canonical(start) for start in starts if snapshot.graph.has_node(snapshot.canonical(start))}
    avoid, avoid_label = _avoid_nodes(bv, snapshot, query.avoid, {source}, should_stop=stop)
    in_graph = len(targets)
    targets -= avoid
    task.progress = f"{TITLE}: searching paths"
    found = shortest_paths_to_targets(snapshot.graph, source, targets, query.depth, avoid=avoid, should_stop=stop)
    ordered = sorted(found.values(), key=lambda path: (len(path), path[-1]))
    shown = [tuple(path) for path in ordered[: query.count]]
    notes: list[str] = []
    if found_refs.capped:
        note = (
            f"The code references to {where} were read only partially (at most {adapter.MAX_CODE_REFS}), so "
            "some functions referencing it may be missing."
        )
        bn.log_warn(f"{TITLE}: {note}")
        notes.append(note)
    if found_refs.unreadable:
        note = f"The code references to {where} could not be read; the result may be incomplete."
        bn.log_warn(f"{TITLE}: {note}")
        notes.append(note)
    elif found_refs.failed:
        note = (
            f"The code references to {where} could not all be read ({found_refs.failed} failed); the result may "
            "be incomplete."
        )
        bn.log_warn(f"{TITLE}: {note}")
        notes.append(note)
    if not starts:
        if not (found_refs.unreadable or found_refs.failed):
            notes.append(f"No function's code references {where}.")
    elif not in_graph:
        notes.append(f"None of the {_plural(len(starts), 'function')} referencing {where} is in the call graph.")
    elif not targets:
        notes.append(f"Every function referencing {where} ({in_graph}) is avoided.")
    elif not ordered:
        notes.append(
            f"None of the {_plural(len(targets), 'function')} referencing {where} is reachable within "
            f"{_plural(query.depth, 'call')}."
        )
    if len(ordered) > query.count:
        notes.append(
            f"{len(ordered)} functions referencing {where} are reachable; these are the {query.count} closest."
        )
    summary = [
        ("From", snapshot.label(source)),
        ("Referencing", f"{where}: {'at least ' if found_refs.incomplete else ''}{_plural(len(targets), 'function')}"),
        ("Search", f"shortest path to each referencing function, at most {_plural(query.depth, 'call')}"),
    ]
    if avoid_label:
        summary.append(("Avoiding", avoid_label))
    region = {} if shown else _reachable(snapshot, source, query.depth, should_stop=stop)
    report = _build_report(
        bv, snapshot, reused, title=f"Paths to functions referencing {where}", summary=summary, notes=notes,
        region=region, paths=tuple(shown), label_by="end", should_stop=stop,
    )
    _publish(bv, report)
    return report


def _run_recursion(task: Any, bv: Any) -> PathReport:
    snapshot, reused = _snapshot(task, bv)
    task.progress = f"{TITLE}: finding recursion"
    graph = snapshot.graph
    groups = recursive_components(graph, should_stop=_stopper(task))
    shown = groups[:MAX_REPORTED_GROUPS]
    edges = []
    for group in shown:
        members = set(group)
        edges.extend((caller, callee) for caller in group for callee in graph.successors(caller) if callee in members)
    notes = []
    if not groups:
        notes.append("No recursive functions: the call graph has no cycles.")
    if len(groups) > len(shown):
        notes.append(f"{len(groups)} groups exist; these are the {len(shown)} largest.")
    report = _build_report(
        bv, snapshot, reused, title="Recursive function groups",
        summary=(("Groups", str(len(groups))), ("Functions in groups", str(sum(len(group) for group in groups)))),
        notes=notes, components=tuple(tuple(group) for group in shown), extra_edges=tuple(edges),
        should_stop=_stopper(task),
    )
    _publish(bv, report)
    return report


def _run_rebuild(task: Any, bv: Any) -> Snapshot:
    snapshot, _ = _snapshot(task, bv)
    text = f"Call graph rebuilt: {_graph_summary(snapshot)}."
    notes = _snapshot_notes(snapshot)
    if notes:
        text += " " + " ".join(notes)
    _message(TITLE, text)
    return snapshot


# ------------------------------------------------------------------ exporting

_EXPORTS: tuple[tuple[str, str, Callable[[PathReport], str]], ...] = (
    ("Graphviz DOT", "dot", report_to_dot),
    ("JSON", "json", report_to_json),
    ("Markdown", "md", report_to_markdown),
)
_UNSAFE_FILE_CHARACTERS = re.compile(r"[^A-Za-z0-9._-]+")
_TEMPORARY_PREFIX = ".call-paths-"
_TEMPORARY_SUFFIX = ".tmp"


# ------------------------------------------------------------- file deletion
#
# This helper is the ONLY place where Call Paths deletes a file, and it works as
# an allowlist. A path is deleted only when both hold:
#   1. the caller created that very file during the current call and passes it
#      in ``created`` (today only _write_text, for its own mkstemp file), and
#   2. its name is one of Call Paths' temporary names (".call-paths-*.tmp").
# Any other path is refused with ValueError and left untouched, so an export
# target, a user file or anything else on disk is never deleted.


def _delete_own_temporary_file(path: str, created: Iterable[str]) -> bool:
    """Delete ``path`` only if it is a temporary file the current call created.

    Returns whether the file was deleted; a file that is already gone or cannot
    be deleted is left as it is (``False``), so the caller's own error is kept.
    """
    if path not in frozenset(created):
        raise ValueError(f"refusing to delete {path!r}: the current call did not create it")
    name = os.path.basename(path)
    if not (name.startswith(_TEMPORARY_PREFIX) and name.endswith(_TEMPORARY_SUFFIX)):
        raise ValueError(f"refusing to delete {path!r}: it is not a {TITLE} temporary file")
    try:
        pathlib.Path(path).unlink()
    except OSError:
        return False
    return True


def _write_text(path: str, text: str) -> None:
    """Write ``text`` as UTF-8 through a temporary file, replacing ``path`` atomically.

    The temporary file gets a random name created exclusively (``mkstemp``), so
    a file or link planted in the directory is never followed or overwritten.
    When the write fails, that temporary file (and nothing else) is deleted
    through :func:`_delete_own_temporary_file`.
    """
    directory = os.path.dirname(os.path.abspath(path))
    handle, temporary = tempfile.mkstemp(prefix=_TEMPORARY_PREFIX, suffix=_TEMPORARY_SUFFIX, dir=directory)
    created = (temporary,)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(temporary, path)
    except BaseException:
        _delete_own_temporary_file(temporary, created)
        raise


def _default_file_name(bv: Any, report: PathReport, extension: str) -> str:
    """``<binary>-<report title>.<extension>`` with only portable characters."""
    try:
        binary = os.path.splitext(os.path.basename(_as_text(bv.file.filename)))[0]
    except Exception:
        binary = ""
    stem = "-".join(part for part in (binary, report.title or "call-paths") if part)
    stem = _UNSAFE_FILE_CHARACTERS.sub("-", stem.replace(": ", "-")).strip("-.")[:120] or "call-paths"
    return f"{stem}.{extension}"


def _export(bv: Any) -> str | None:
    report = _last_report(bv)
    if report is None:
        _message(TITLE, "Run a Call Paths search first; its result can then be exported.")
        return None
    name = _short(report.title or "Call paths", 60)
    index = _ask_choice(f"Export “{name}” as", f"{TITLE}: export", [label for label, _, _ in _EXPORTS])
    label, extension, render = _EXPORTS[index]
    path = _as_text(
        bn.get_save_filename_input(
            f"Export “{name}” as {label}", f"{label} (*.{extension})",
            _default_file_name(bv, report, extension),
        )
    ).strip()
    if not path:
        raise _Cancelled()
    if not os.path.splitext(path)[1]:
        path += f".{extension}"

    def work(task: Any) -> None:  # rendering a large report takes a while: off the UI thread
        _write_text(path, render(report))
        _message(TITLE, f"Exported “{name}” as {label} to {path}")

    _start("Export Last Result", work)
    return path


# ------------------------------------------------------------------ commands


def _command(title: str) -> Callable[[Callable[..., Any]], Callable[..., None]]:
    """Wrap a command: dismissed prompts are silent, errors are logged and shown."""

    def decorate(func: Callable[..., Any]) -> Callable[..., None]:
        @functools.wraps(func)
        def wrapper(bv: Any, *args: Any) -> None:
            try:
                func(bv, *args)
            except _Cancelled:
                return
            except (CallPathsError, OSError) as exc:
                _message(title, f"{title}: {exc}", error=True)
            except Exception as exc:
                bn.log_error(f"{TITLE}: {title} failed:\n{traceback.format_exc()}")
                _message(title, f"{title} failed unexpectedly: {exc}", error=True)

        return wrapper

    return decorate


def _guard(predicate: Callable[..., bool]) -> Callable[..., bool]:
    """``is_valid`` callbacks must never raise."""

    @functools.wraps(predicate)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(predicate(*args))
        except Exception:
            return False

    return wrapper


def _function_start(func: Any) -> int:
    start = int(func.start)
    if start < 0:
        raise _UserError("the current function has an invalid address")
    return start


@_command("Paths Between Functions")
def cmd_paths_between(bv: Any) -> None:
    query = _ask_path_query(f"{TITLE}: paths between functions")
    _start("finding paths", lambda task: _run_paths(task, bv, query))


@_command("Paths From This Function")
def cmd_paths_from_here(bv: Any, func: Any) -> None:
    query = _ask_path_query(f"{TITLE}: paths from this function", source=_function_start(func))
    _start("finding paths", lambda task: _run_paths(task, bv, query))


@_command("Paths To This Function")
def cmd_paths_to_here(bv: Any, func: Any) -> None:
    query = _ask_path_query(f"{TITLE}: paths to this function", target=_function_start(func))
    _start("finding paths", lambda task: _run_paths(task, bv, query))


@_command("Paths From Entry Points To This Function")
def cmd_entry_paths(bv: Any, func: Any) -> None:
    end = _function_start(func)
    query = _ask_entry_query(f"{TITLE}: paths from entry points to this function", adapter.image_info(bv))
    _start("finding paths from entry points", lambda task: _run_entry_paths(task, bv, end, query))


@_command("Paths To The Function Referenced Here")
def cmd_paths_to_referenced(bv: Any, address: int) -> None:
    if not adapter.referenced_addresses(bv, address):
        raise _UserError(f"the instruction at {address:#x} calls or references no function.")
    containing = _containing_function(bv, address)
    default = None
    if containing is not None:
        func = bv.get_function_at(containing)
        default = adapter.function_names(func)[0] if func is not None else f"{containing:#x}"
    query = _ask_path_query(
        f"{TITLE}: paths to the function referenced at {address:#x}", target=_Referenced(address),
        source_default=default,
    )
    _start("finding paths", lambda task: _run_paths(task, bv, query))


@_command("Paths To Functions Referencing Here")
def cmd_paths_to_referencing(bv: Any, address: int) -> None:
    target, length = adapter.data_range(bv, address)
    found = adapter.referencing_functions(bv, target, length=length)
    if not found.starts:
        if found.unreadable or found.failed:
            raise _UserError(f"the code references to {target:#x} could not be read.")
        raise _UserError(f"no function's code references {target:#x}.")
    query = _ask_referencing_query(f"{TITLE}: paths to functions referencing {target:#x}", target)
    _start("finding paths", lambda task: _run_referencing_paths(task, bv, query))


@_command("Sinks Reachable From This Function")
def cmd_sinks_from_here(bv: Any, func: Any) -> None:
    start = _function_start(func)
    query = _ask_match_query(f"{TITLE}: sinks reachable from this function", sources=False, sinks=True)
    _start("finding sinks", lambda task: _run_sinks_from(task, bv, start, query))


@_command("Sources Reaching This Function")
def cmd_sources_to_here(bv: Any, func: Any) -> None:
    start = _function_start(func)
    query = _ask_match_query(f"{TITLE}: sources reaching this function", sources=True, sinks=False)
    _start("finding sources", lambda task: _run_connections(task, bv, query, sink=start))


@_command("Sources To Sinks")
def cmd_sources_to_sinks(bv: Any) -> None:
    query = _ask_match_query(f"{TITLE}: sources to sinks", sources=True, sinks=True)
    _start("connecting sources and sinks", lambda task: _run_connections(task, bv, query))


@_command("Recursive Function Groups")
def cmd_recursion(bv: Any) -> None:
    _start("finding recursion", lambda task: _run_recursion(task, bv))


@_command("Show Last Result as Graph")
def cmd_show_graph(bv: Any) -> None:
    report = _last_report(bv)
    if report is None:
        _message(TITLE, "Run a Call Paths search first; its result can then be shown as a graph.")
    elif not report.nodes():
        _message(TITLE, f"“{_short(report.title, 60)}” found nothing, so there is no graph to show.")
    else:
        too_large = _too_large_for_a_graph(report)
        if too_large is not None:
            _message(TITLE, too_large)
        else:  # building a graph of up to MAX_GRAPH_NODES functions takes a while: off the UI thread
            _start("drawing the last result", lambda task: _present_graph(bv, report))


@_command("Export Last Result")
def cmd_export(bv: Any) -> None:
    _export(bv)


@_command("Rebuild Call Graph")
def cmd_rebuild(bv: Any) -> None:
    adapter.invalidate(bv)
    _start("reading the call graph", lambda task: _run_rebuild(task, bv))


def _view_is_valid(bv: Any) -> bool:
    if bv is None:
        return False
    return bool(getattr(bv, "has_functions", True))


def _function_is_valid(bv: Any, func: Any) -> bool:
    return bv is not None and func is not None and isinstance(int(func.start), int)


def _address_is_valid(bv: Any, address: Any) -> bool:
    return bv is not None and isinstance(address, int) and bool(adapter.referenced_addresses(bv, address))


def _data_is_referenced(bv: Any, address: Any) -> bool:
    """Whether ``address`` is data (outside every function) that code of some function references."""
    if bv is None or not isinstance(address, int) or isinstance(address, bool):
        return False
    if list(bv.get_functions_containing(address)):
        return False
    start, length = adapter.data_range(bv, address)
    found = adapter.referencing_functions(bv, start, length=length, cap=1)
    # a failed read keeps the command enabled: the command then reports the failure instead of hiding it
    return bool(found.starts) or found.unreadable or found.failed > 0


def _has_last_result(bv: Any) -> bool:
    return bv is not None and _last_report(bv) is not None


COMMANDS: tuple[tuple[str, str, str, Callable[..., None], Callable[..., bool]], ...] = (
    ("global", MENU + "Paths Between Functions...",
     "Find call paths from one function to another", cmd_paths_between, _view_is_valid),
    ("function", MENU + "Paths From This Function...",
     "Find call paths from the current function to another function", cmd_paths_from_here, _function_is_valid),
    ("function", MENU + "Paths To This Function...",
     "Find call paths from another function to the current function", cmd_paths_to_here, _function_is_valid),
    ("function", MENU + "Paths From Entry Points To This Function...",
     "Shortest call path from each entry point or exported function to the current function", cmd_entry_paths,
     _function_is_valid),
    ("address", MENU + "Paths To The Function Referenced Here...",
     "Find call paths to the function called or referenced by the instruction at the cursor",
     cmd_paths_to_referenced, _address_is_valid),
    ("address", MENU + "Paths To Functions Referencing Here...",
     "Find call paths to the functions whose code references the data at the cursor",
     cmd_paths_to_referencing, _data_is_referenced),
    ("function", MENU + "Sinks Reachable From This Function...",
     "Shortest call path from the current function to each matching sink", cmd_sinks_from_here, _function_is_valid),
    ("function", MENU + "Sources Reaching This Function...",
     "Functions that reach both a matching source and the current function", cmd_sources_to_here,
     _function_is_valid),
    ("global", MENU + "Sources To Sinks...",
     "Shortest source-to-sink connection through a common caller for each sink", cmd_sources_to_sinks,
     _view_is_valid),
    ("global", MENU + "Recursive Function Groups",
     "List groups of mutually recursive functions (cycles in the call graph)", cmd_recursion, _view_is_valid),
    ("global", MENU + "Show Last Result as Graph",
     "Open the last Call Paths result of this file as a flow graph", cmd_show_graph, _has_last_result),
    ("global", MENU + "Export Last Result...",
     "Save the last Call Paths result as Graphviz DOT, JSON or Markdown", cmd_export, _has_last_result),
    ("global", MENU + "Rebuild Call Graph",
     "Read the call graph of this file again", cmd_rebuild, _view_is_valid),
)

_REGISTRARS = {"global": "register", "function": "register_for_function", "address": "register_for_address"}


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for key, properties in SETTINGS:
        if not settings.register_setting(key, json.dumps(properties)):
            bn.log_warn(f"{TITLE}: could not register setting {key}")


def register() -> bool:
    """Register settings and commands once; later calls do nothing and return ``False``."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _register_settings()
    for kind, name, description, action, is_valid in COMMANDS:
        getattr(bn.PluginCommand, _REGISTRARS[kind])(name, description, action, _guard(is_valid))
    _REGISTERED = True
    return True
