"""Exporters for path results: Graphviz DOT, JSON (with a strict reader), Markdown, text.

The ``to_*`` functions take plain paths (sequences of node ids) plus optional
names; ``report_to_*`` take a :class:`PathReport`.  Every exporter is
deterministic: nodes and edges are emitted in ascending order and paths in the
order given.

JSON documents (``"format": "call-paths"``, ``"version": 1``) store addresses
as ``"0x..."`` strings so consumers with 53-bit numbers (JavaScript, older
``jq``) do not lose precision.  :func:`from_json` reads them back into a
:class:`PathReport`; ``from_json(report_to_json(r)) == r`` for every report
whose document fits the reader's caps (:data:`MAX_JSON_CHARS` and the item
caps).
"""

from __future__ import annotations

import json
import re
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping, Sequence

from .errors import GraphError, ParseError
from .graph import MAX_NODE_ID
from .models import (
    EDGE_CALL,
    EDGE_KINDS,
    EDGE_REFERENCE,
    EDGE_TAIL_CALL,
    GAP_REASONS,
    GAP_SKIPPED,
    KIND_FUNCTION,
    KIND_IMPORT,
    LABEL_BY,
    Connection,
    Gap,
    PathReport,
    node_label,
)

__all__ = [
    "FORMAT_ID",
    "FORMAT_VERSION",
    "MAX_JSON_CHARS",
    "MAX_JSON_NESTING",
    "from_json",
    "report_to_dot",
    "report_to_json",
    "report_to_markdown",
    "report_to_text",
    "to_dot",
    "to_json",
    "to_markdown",
    "to_text",
]

FORMAT_ID = "call-paths"
FORMAT_VERSION = 1

MAX_JSON_CHARS = 64 * 1024 * 1024
MAX_JSON_NESTING = 16
MAX_DOC_ITEMS = 100_000
MAX_DOC_EDGES = 1_000_000
MAX_DOC_PATH_NODES = 4096
MAX_DOC_COMPONENT_NODES = 1_000_000
MAX_DOC_NAMES = 2_000_000
MAX_DOC_TOTAL_NODES = 5_000_000
MAX_NAME_LENGTH = MAX_JSON_CHARS  # the writer has no per-string cap; the document size still bounds it
MAX_TEXT_LENGTH = MAX_JSON_CHARS  # the writer has no per-string cap; the document size still bounds it
MAX_SUMMARY_ITEMS = 64
MAX_NOTES = 64
MAX_SITES_PER_EDGE = MAX_DOC_TOTAL_NODES  # the writer has no per-edge cap; the document total still bounds it
MAX_SITES_SHOWN = 3
MAX_DOC_GAPS = 10_000
MAX_ROLE_LENGTH = 200

LinkFunction = Callable[[int], str]

_KINDS = (KIND_FUNCTION, KIND_IMPORT)
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_SAFE_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:[A-Za-z0-9\-._~:/?#@!$&'*+,;=%]*")


def _report(
    paths: Iterable[Sequence[int]],
    names: Mapping[int, str] | None,
    *,
    title: str = "",
    connections: Iterable[Connection] = (),
    components: Iterable[Sequence[int]] = (),
    edges: Iterable[Sequence[int]] = (),
    kinds: Mapping[int, str] | None = None,
    sites: Mapping[tuple[int, int], Sequence[int]] | None = None,
    summary: Iterable[tuple[str, str]] = (),
    notes: Iterable[str] = (),
) -> PathReport:
    return PathReport(
        title=title,
        paths=tuple(paths),
        connections=tuple(connections),
        components=tuple(components),
        extra_edges=tuple(tuple(edge) for edge in edges),
        names=names or {},
        kinds=kinds or {},
        sites=sites or {},
        summary=tuple(summary),
        notes=tuple(notes),
    )


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _roles(report: PathReport) -> tuple[set[int], set[int], set[int]]:
    starts = {path[0] for path in report.paths}
    ends = {path[-1] for path in report.paths}
    connectors = set()
    for connection in report.connections:
        starts.add(connection.source)
        ends.add(connection.sink)
        connectors.add(connection.connector)
    return starts, ends, connectors


# ---------------------------------------------------------------------- DOT

_DOT_START = "#d5f5d5"
_DOT_END = "#f8d0d0"
_DOT_BOTH = "#fff2b3"


def _dot_text(text: str) -> str:
    """Body of a DOT double-quoted string; control characters become visible ``\\xNN``."""
    out = []
    for char in text:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif char < " " or "\x7f" <= char <= "\x9f":
            out.append(f"\\\\x{ord(char):02x}")
        elif "\ud800" <= char <= "\udfff":
            out.append("\ufffd")
        else:
            out.append(char)
    return "".join(out)


def _dot_id(node: int) -> str:
    return f'"{node:#x}"'


def report_to_dot(report: PathReport) -> str:
    """Graphviz ``digraph`` of every node and edge in ``report``.

    Path starts and sources are green, path ends and sinks red, connectors (and
    nodes that are both) yellow; imports are ellipses; components become
    ``cluster`` subgraphs.  Edges are labelled with their first call site;
    tail calls are bold and references dashed.
    """
    starts, ends, connectors = _roles(report)
    lines = ["digraph call_paths {"]
    if report.title:
        lines.append(f'  graph [label="{_dot_text(report.title)}", labelloc=t];')
    lines.append('  node [shape=box, fontname="Courier"];')
    for node in sorted(report.nodes()):
        name = report.names.get(node)
        label = f"{_dot_text(name)}\\n{node:#x}" if name else f"{node:#x}"
        if node in report.roles:
            label += f"\\n({_dot_text(report.roles[node])})"
        attributes = [f'label="{label}"']
        if report.kinds.get(node) == KIND_IMPORT:
            attributes.append("shape=ellipse")
        is_start, is_end = node in starts, node in ends
        if node in connectors or (is_start and is_end):
            fill = _DOT_BOTH
        elif is_start:
            fill = _DOT_START
        elif is_end:
            fill = _DOT_END
        else:
            fill = ""
        if fill:
            attributes.append(f'style=filled, fillcolor="{fill}"')
        lines.append(f"  {_dot_id(node)} [{', '.join(attributes)}];")
    for index, component in enumerate(report.components, 1):
        lines.append(f"  subgraph cluster_{index} {{")
        lines.append(f'    label="group {index}";')
        for node in component:
            lines.append(f"    {_dot_id(node)};")
        lines.append("  }")
    for caller, callee in report.edges():
        attributes = _dot_edge_attributes(report, caller, callee)
        suffix = f" [{', '.join(attributes)}]" if attributes else ""
        lines.append(f"  {_dot_id(caller)} -> {_dot_id(callee)}{suffix};")
    lines.append("}")
    return "\n".join(lines) + "\n"


_DOT_EDGE_STYLES: Mapping[str, str] = MappingProxyType({EDGE_TAIL_CALL: "bold", EDGE_REFERENCE: "dashed"})


def _dot_edge_attributes(report: PathReport, caller: int, callee: int) -> list[str]:
    """Label an edge with its first call site (and how many more there are) and style it by kind."""
    kind = report.edge_kind(caller, callee)
    sites = report.sites.get((caller, callee), ())
    words = [] if kind == EDGE_CALL else [kind]
    if sites:
        words.append(f"{sites[0]:#x}" + (f" (+{len(sites) - 1})" if len(sites) > 1 else ""))
    attributes = [f'label="{_dot_text(" ".join(words))}"'] if words else []
    if kind in _DOT_EDGE_STYLES:
        attributes.append(f"style={_DOT_EDGE_STYLES[kind]}")
    return attributes


def to_dot(
    paths: Iterable[Sequence[int]],
    names: Mapping[int, str] | None = None,
    *,
    title: str = "",
    connections: Iterable[Connection] = (),
    components: Iterable[Sequence[int]] = (),
    edges: Iterable[Sequence[int]] = (),
    kinds: Mapping[int, str] | None = None,
) -> str:
    """Graphviz DOT for the union of ``paths`` (see :func:`report_to_dot`)."""
    return report_to_dot(
        _report(paths, names, title=title, connections=connections, components=components, edges=edges, kinds=kinds)
    )


# --------------------------------------------------------------------- JSON


def _hex(node: int) -> str:
    return f"{node:#x}"


def report_to_json(report: PathReport, *, indent: int | None = 2) -> str:
    """Serialise ``report`` (ASCII-only JSON, newline-terminated)."""
    document: dict[str, Any] = {
        "format": FORMAT_ID,
        "version": FORMAT_VERSION,
        "title": report.title,
        "summary": [[key, value] for key, value in report.summary],
        "notes": list(report.notes),
        "paths": [[_hex(node) for node in path] for path in report.paths],
        "connections": [
            {
                "connector": _hex(item.connector),
                "source": _hex(item.source),
                "sink": _hex(item.sink),
                "source_path": [_hex(node) for node in item.source_path],
                "sink_path": [_hex(node) for node in item.sink_path],
            }
            for item in report.connections
        ],
        "components": [[_hex(node) for node in component] for component in report.components],
        "edges": [[_hex(caller), _hex(callee)] for caller, callee in report.extra_edges],
        "names": {_hex(node): report.names[node] for node in sorted(report.names)},
        "kinds": {_hex(node): report.kinds[node] for node in sorted(report.kinds)},
        "sites": [
            {"caller": _hex(caller), "callee": _hex(callee), "at": [_hex(site) for site in report.sites[(caller, callee)]]}
            for caller, callee in sorted(report.sites)
        ],
        "edge_kinds": [
            {"caller": _hex(caller), "callee": _hex(callee), "kind": report.edge_kinds[(caller, callee)]}
            for caller, callee in sorted(report.edge_kinds)
        ],
        "gaps": [
            {"function": _hex(gap.function), "reason": gap.reason, "at": [_hex(site) for site in gap.sites],
             "detail": gap.detail}
            for gap in report.gaps
        ],
        "label_by": report.label_by,
        "roles": {_hex(node): report.roles[node] for node in sorted(report.roles)},
    }
    return json.dumps(document, indent=indent, ensure_ascii=True) + "\n"


def to_json(
    paths: Iterable[Sequence[int]],
    names: Mapping[int, str] | None = None,
    *,
    title: str = "",
    connections: Iterable[Connection] = (),
    components: Iterable[Sequence[int]] = (),
    edges: Iterable[Sequence[int]] = (),
    kinds: Mapping[int, str] | None = None,
    sites: Mapping[tuple[int, int], Sequence[int]] | None = None,
    summary: Iterable[tuple[str, str]] = (),
    notes: Iterable[str] = (),
    indent: int | None = 2,
) -> str:
    """JSON document for ``paths`` (see :func:`report_to_json`)."""
    report = _report(
        paths,
        names,
        title=title,
        connections=connections,
        components=components,
        edges=edges,
        kinds=kinds,
        sites=sites,
        summary=summary,
        notes=notes,
    )
    return report_to_json(report, indent=indent)


_STRUCTURE = re.compile(r'["\\\[\]{}]')
_HEX_ADDRESS = re.compile(r"0[xX][0-9a-fA-F]{1,16}")


def _check_nesting(text: str) -> None:
    depth = 0
    in_string = False
    skip_until = -1
    for match in _STRUCTURE.finditer(text):
        position = match.start()
        char = text[position]
        if in_string:
            if position < skip_until:
                continue
            if char == "\\":
                skip_until = position + 2
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_NESTING:
                raise ParseError(f"the document is nested deeper than {MAX_JSON_NESTING} levels")
        elif char in "]}":
            depth -= 1


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise ParseError(f"{name} is not valid JSON")


def _parse_int(text: str) -> int:
    if len(text) > 24:
        raise ParseError("integer literal too long")
    return int(text)


class _Reader:
    def __init__(self) -> None:
        self.total = 0

    def address(self, value: Any, where: str) -> int:
        if isinstance(value, str):
            if _HEX_ADDRESS.fullmatch(value):
                return int(value, 16)
        elif isinstance(value, int) and not isinstance(value, bool):
            if 0 <= value <= MAX_NODE_ID:
                return value
        raise ParseError(f"{where}: expected an address such as \"0x401000\"")

    def addresses(self, value: Any, where: str, limit: int) -> tuple[int, ...]:
        if not isinstance(value, list):
            raise ParseError(f"{where}: expected a list of addresses")
        if not value:
            raise ParseError(f"{where}: must not be empty")
        if len(value) > limit:
            raise ParseError(f"{where}: more than {limit} entries")
        self.total += len(value)
        if self.total > MAX_DOC_TOTAL_NODES:
            raise ParseError(f"the document lists more than {MAX_DOC_TOTAL_NODES} nodes")
        return tuple(self.address(item, f"{where}[{index}]") for index, item in enumerate(value))

    @staticmethod
    def text(value: Any, where: str, limit: int) -> str:
        if not isinstance(value, str):
            raise ParseError(f"{where}: expected a string")
        if len(value) > limit:
            raise ParseError(f"{where}: longer than {limit} characters")
        return value

    @staticmethod
    def array(document: dict[str, Any], key: str, limit: int) -> list[Any]:
        value = document.get(key, [])
        if not isinstance(value, list):
            raise ParseError(f"{key}: expected a list")
        if len(value) > limit:
            raise ParseError(f"{key}: more than {limit} entries")
        return value

    @staticmethod
    def mapping(document: dict[str, Any], key: str, limit: int) -> dict[str, Any]:
        value = document.get(key, {})
        if not isinstance(value, dict):
            raise ParseError(f"{key}: expected an object")
        if len(value) > limit:
            raise ParseError(f"{key}: more than {limit} entries")
        return value


def _decode(data: Any) -> str:
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        if len(raw) > MAX_JSON_CHARS:
            raise ParseError(f"the document is larger than {MAX_JSON_CHARS} bytes")
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ParseError(f"the document is not UTF-8 (byte {exc.start})") from None
    if not isinstance(data, str):
        raise ParseError("expected JSON text")
    if len(data) > MAX_JSON_CHARS:
        raise ParseError(f"the document is longer than {MAX_JSON_CHARS} characters")
    return data[1:] if data.startswith("\ufeff") else data


def from_json(data: str | bytes) -> PathReport:
    """Parse a document written by :func:`report_to_json` / :func:`to_json`.

    Strict: duplicate keys, ``NaN``/``Infinity``, wrong types, unknown formats
    or versions and documents over the size caps raise :class:`ParseError`.
    Unknown top-level keys are ignored.
    """
    text = _decode(data)
    _check_nesting(text)
    try:
        document = json.loads(
            text, object_pairs_hook=_unique_object, parse_constant=_reject_constant, parse_int=_parse_int
        )
    except ParseError:
        raise
    except (ValueError, RecursionError, OverflowError, TypeError) as exc:
        raise ParseError(f"invalid JSON: {exc}") from None
    except MemoryError:
        raise ParseError("the document is too large to load") from None
    if not isinstance(document, dict):
        raise ParseError("the document must be a JSON object")
    if document.get("format") != FORMAT_ID:
        raise ParseError(f"not a {FORMAT_ID} document")
    version = document.get("version")
    if isinstance(version, bool) or version != FORMAT_VERSION:
        raise ParseError(f"unsupported document version {version!r}")

    reader = _Reader()
    title = reader.text(document.get("title", ""), "title", MAX_TEXT_LENGTH)
    summary = []
    for index, item in enumerate(reader.array(document, "summary", MAX_SUMMARY_ITEMS)):
        if not isinstance(item, list) or len(item) != 2:
            raise ParseError(f"summary[{index}]: expected a [key, value] pair")
        summary.append(
            (
                reader.text(item[0], f"summary[{index}][0]", MAX_TEXT_LENGTH),
                reader.text(item[1], f"summary[{index}][1]", MAX_TEXT_LENGTH),
            )
        )
    notes = [
        reader.text(item, f"notes[{index}]", MAX_TEXT_LENGTH)
        for index, item in enumerate(reader.array(document, "notes", MAX_NOTES))
    ]
    paths = [
        reader.addresses(item, f"paths[{index}]", MAX_DOC_PATH_NODES)
        for index, item in enumerate(reader.array(document, "paths", MAX_DOC_ITEMS))
    ]
    connections = []
    for index, item in enumerate(reader.array(document, "connections", MAX_DOC_ITEMS)):
        where = f"connections[{index}]"
        if not isinstance(item, dict):
            raise ParseError(f"{where}: expected an object")
        for key in ("connector", "source", "sink", "source_path", "sink_path"):
            if key not in item:
                raise ParseError(f"{where}: missing {key}")
        try:
            connections.append(
                Connection(
                    connector=reader.address(item["connector"], f"{where}.connector"),
                    source=reader.address(item["source"], f"{where}.source"),
                    sink=reader.address(item["sink"], f"{where}.sink"),
                    source_path=reader.addresses(item["source_path"], f"{where}.source_path", MAX_DOC_PATH_NODES),
                    sink_path=reader.addresses(item["sink_path"], f"{where}.sink_path", MAX_DOC_PATH_NODES),
                )
            )
        except GraphError as exc:
            raise ParseError(f"{where}: {exc}") from None
    components = [
        reader.addresses(item, f"components[{index}]", MAX_DOC_COMPONENT_NODES)
        for index, item in enumerate(reader.array(document, "components", MAX_DOC_ITEMS))
    ]
    edges = []
    for index, item in enumerate(reader.array(document, "edges", MAX_DOC_EDGES)):
        pair = reader.addresses(item, f"edges[{index}]", 2)
        if len(pair) != 2:
            raise ParseError(f"edges[{index}]: expected a [caller, callee] pair")
        edges.append(pair)
    names = {}
    for key, value in reader.mapping(document, "names", MAX_DOC_NAMES).items():
        names[reader.address(key, f"names[{key[:32]!r}]")] = reader.text(value, f"names[{key[:32]!r}]", MAX_NAME_LENGTH)
    kinds = {}
    for key, value in reader.mapping(document, "kinds", MAX_DOC_NAMES).items():
        if value not in _KINDS:
            raise ParseError(f"kinds[{key[:32]!r}]: expected one of {', '.join(_KINDS)}")
        kinds[reader.address(key, f"kinds[{key[:32]!r}]")] = value
    sites: dict[tuple[int, int], tuple[int, ...]] = {}
    for index, item in enumerate(reader.array(document, "sites", MAX_DOC_EDGES)):
        where = f"sites[{index}]"
        if not isinstance(item, dict) or not {"caller", "callee", "at"} <= set(item):
            raise ParseError(f"{where}: expected an object with caller, callee and at")
        edge = (reader.address(item["caller"], f"{where}.caller"), reader.address(item["callee"], f"{where}.callee"))
        if edge in sites:
            raise ParseError(f"{where}: duplicate edge")
        sites[edge] = reader.addresses(item["at"], f"{where}.at", MAX_SITES_PER_EDGE)
    edge_kinds: dict[tuple[int, int], str] = {}
    for index, item in enumerate(reader.array(document, "edge_kinds", MAX_DOC_EDGES)):
        where = f"edge_kinds[{index}]"
        if not isinstance(item, dict) or not {"caller", "callee", "kind"} <= set(item):
            raise ParseError(f"{where}: expected an object with caller, callee and kind")
        edge = (reader.address(item["caller"], f"{where}.caller"), reader.address(item["callee"], f"{where}.callee"))
        if edge in edge_kinds:
            raise ParseError(f"{where}: duplicate edge")
        if item["kind"] not in EDGE_KINDS:
            raise ParseError(f"{where}.kind: expected one of {', '.join(EDGE_KINDS)}")
        edge_kinds[edge] = item["kind"]
    gaps = []
    for index, item in enumerate(reader.array(document, "gaps", MAX_DOC_GAPS)):
        where = f"gaps[{index}]"
        if not isinstance(item, dict) or not {"function", "reason"} <= set(item):
            raise ParseError(f"{where}: expected an object with function and reason")
        if item["reason"] not in GAP_REASONS:
            raise ParseError(f"{where}.reason: expected one of {', '.join(GAP_REASONS)}")
        at = item.get("at", [])
        gaps.append(
            Gap(
                reader.address(item["function"], f"{where}.function"),
                item["reason"],
                reader.addresses(at, f"{where}.at", MAX_SITES_PER_EDGE) if at != [] else (),
                reader.text(item.get("detail", ""), f"{where}.detail", MAX_TEXT_LENGTH),
            )
        )
    label_by = document.get("label_by", "")
    if label_by not in LABEL_BY:
        raise ParseError(f"label_by: expected one of {', '.join(repr(item) for item in LABEL_BY)}")
    roles = {}
    for key, value in reader.mapping(document, "roles", MAX_DOC_NAMES).items():
        where = f"roles[{key[:32]!r}]"
        role = reader.text(value, where, MAX_ROLE_LENGTH)
        if not role:
            raise ParseError(f"{where}: must not be empty")
        roles[reader.address(key, where)] = role
    try:
        return PathReport(
            title=title,
            paths=tuple(paths),
            connections=tuple(connections),
            components=tuple(components),
            extra_edges=tuple(edges),
            names=names,
            kinds=kinds,
            sites=sites,
            summary=tuple(summary),
            notes=tuple(notes),
            edge_kinds=edge_kinds,
            gaps=tuple(gaps),
            label_by=label_by,
            roles=roles,
        )
    except GraphError as exc:
        raise ParseError(str(exc)) from None


# ----------------------------------------------------------------- Markdown

_MD_TABLE: Mapping[int, str] = MappingProxyType(
    {**{ord(char): "\\" + char for char in "\\`*_[]{}|~#"}, ord("<"): "&lt;", ord(">"): "&gt;", ord("&"): "&amp;"}
)


def _md(text: str) -> str:
    return _CONTROL.sub("\ufffd", text).translate(_MD_TABLE)


def _url(link: LinkFunction | None, node: int) -> str | None:
    if link is None:
        return None
    url = link(node)
    if not isinstance(url, str) or not _SAFE_URL.fullmatch(url):
        return None
    return url


def _md_node(node: int, report: PathReport, link: LinkFunction | None, *, address: bool = True) -> str:
    name = report.names.get(node)
    url = _url(link, node)
    if name:
        text = f"[{_md(name)}]({url})" if url else _md(name)
        if address:
            text += f" `{node:#x}`"
    else:
        code = f"`{node:#x}`"
        text = f"[{code}]({url})" if url else code
    if report.kinds.get(node) == KIND_IMPORT:
        text += " *(import)*"
    return text


def _md_sites(sites: Sequence[int], link: LinkFunction | None) -> str:
    shown = []
    for site in sites[:MAX_SITES_SHOWN]:
        url = _url(link, site)
        shown.append(f"[`{site:#x}`]({url})" if url else f"`{site:#x}`")
    text = ", ".join(shown)
    if len(sites) > MAX_SITES_SHOWN:
        text += f" (+{len(sites) - MAX_SITES_SHOWN} more)"
    return text


_SITE_VERBS: Mapping[str, str] = MappingProxyType(
    {EDGE_CALL: "called at", EDGE_TAIL_CALL: "tail call at", EDGE_REFERENCE: "referenced at"}
)


def _path_word(report: PathReport) -> str:
    return "cycle" if report.label_by == "cycle" else "path"


def _path_heading(
    report: PathReport,
    number: int,
    path: Sequence[int],
    render: Callable[[int], str],
    escape: Callable[[str], str],
    *,
    dot: str = " \xb7 ",
    arrow: str = "\u2192",
) -> str:
    """``Path 2 from entry point main \xb7 4 calls``: the heading of one path.

    The node a heading names is preceded by its role in the report when it has
    one (see :attr:`PathReport.roles`); ``escape`` makes that text safe for the
    output format.  ``dot`` and ``arrow`` are the heading's own punctuation, so
    a format can choose them without touching the names.
    """
    calls = _plural(len(path) - 1, "call")

    def named(node: int) -> str:
        role = report.roles.get(node)
        return f"{escape(role)} {render(node)}" if role else render(node)

    if report.label_by == "cycle":
        return f"Cycle {number}{dot}{calls}"
    if report.label_by == "end":
        return f"Path {number} {arrow} {named(path[-1])}{dot}{calls}"
    if report.label_by == "start":
        return f"Path {number} from {named(path[0])}{dot}{calls}"
    return f"Path {number}{dot}{calls}"


def _connection_heading(report: PathReport, item: Connection, render: Callable[[int], str]) -> str:
    named = item.source if report.label_by == "source" else item.sink
    heading = render(named)
    if item.connector != named:
        heading += f" via {render(item.connector)}"
    return heading


def _hop_sites(report: PathReport, caller: int, callee: int) -> tuple[str, Sequence[int]]:
    return _SITE_VERBS[report.edge_kind(caller, callee)], report.sites.get((caller, callee), ())


def _md_chain(chain: Sequence[int], report: PathReport, link: LinkFunction | None) -> str:
    """``a \u2192 b (at 0x...) \u2192 c (at 0x...)``: every hop with its first call site."""
    parts = [_md_node(chain[0], report, link, address=False)]
    for caller, callee in zip(chain, chain[1:]):
        text = _md_node(callee, report, link, address=False)
        verb, sites = _hop_sites(report, caller, callee)
        if sites:
            text += f" ({verb.replace('called ', '')} {_md_sites(sites[:1], link)}"
            text += f" +{len(sites) - 1})" if len(sites) > 1 else ")"
        elif verb != _SITE_VERBS[EDGE_CALL]:
            text += f" ({verb[:-3]})"
        parts.append(text)
    return " \u2192 ".join(parts)


def _gap_text(gap: Gap) -> str:
    if gap.reason == GAP_SKIPPED:
        return "analysis was skipped" + (f" ({gap.detail})" if gap.detail else "") + ", so its calls are missing"
    return f"{_plural(len(gap.sites), 'call')} without a resolved target"


def report_to_markdown(report: PathReport, *, link: LinkFunction | None = None) -> str:
    """Markdown rendering; ``link(address)`` may return a URL for every node/site."""
    out = [f"# {_md(report.title or 'Call paths')}", ""]
    if report.summary:
        out.extend(f"- **{_md(key)}:** {_md(value)}" for key, value in report.summary)
        out.append("")
    for note in report.notes:
        out.extend([f"> {_md(note)}", ""])

    def short(node: int) -> str:
        return _md_node(node, report, link, address=False)

    if report.paths:
        out.extend([f"## {_plural(len(report.paths), _path_word(report))}", ""])
        for number, path in enumerate(report.paths, 1):
            out.extend([f"### {_path_heading(report, number, path, short, _md)}", ""])
            for position, node in enumerate(path, 1):
                line = f"{position}. {_md_node(node, report, link)}"
                if position > 1:
                    verb, sites = _hop_sites(report, path[position - 2], node)
                    if sites:
                        line += f" \xb7 {verb} {_md_sites(sites, link)}"
                    elif verb != _SITE_VERBS[EDGE_CALL]:
                        line += f" \xb7 {verb[:-3]}"
                out.append(line)
            out.append("")
    if report.connections:
        out.extend([f"## {_plural(len(report.connections), 'connection')}", ""])
        for number, item in enumerate(report.connections, 1):
            heading = _connection_heading(report, item, short)
            out.extend([f"### {number}. {heading} \xb7 {_plural(item.cost, 'call')}", ""])
            out.append(f"- **Connector:** {_md_node(item.connector, report, link)}")
            out.append(f"- **Reaches source:** {_md_chain(item.source_path, report, link)}")
            out.append(f"- **Reaches sink:** {_md_chain(item.sink_path, report, link)}")
            out.append("")
    if report.components:
        out.extend([f"## {_plural(len(report.components), 'group')}", ""])
        loops = set(report.extra_edges)
        for number, component in enumerate(report.components, 1):
            heading = f"### Group {number} \xb7 {_plural(len(component), 'function')}"
            if len(component) == 1 and (component[0], component[0]) in loops:
                heading += " (calls itself)"
            out.extend([heading, ""])
            out.extend(f"- {_md_node(node, report, link)}" for node in component)
            out.append("")
    if report.gaps:
        out.extend(["## Incomplete call information", ""])
        out.append("Calls of these functions are not fully known, so paths through them may be missing:")
        out.append("")
        for gap in report.gaps:
            line = f"- {_md_node(gap.function, report, link)} \xb7 {_gap_text(gap)}"
            if gap.sites:
                line += f" at {_md_sites(gap.sites, link)}"
            out.append(line)
        out.append("")
    if report.is_empty:
        out.extend(["*Nothing found.*", ""])
    return "\n".join(out).rstrip("\n") + "\n"


def to_markdown(
    paths: Iterable[Sequence[int]],
    names: Mapping[int, str] | None = None,
    *,
    title: str = "Call paths",
    connections: Iterable[Connection] = (),
    components: Iterable[Sequence[int]] = (),
    kinds: Mapping[int, str] | None = None,
    sites: Mapping[tuple[int, int], Sequence[int]] | None = None,
    summary: Iterable[tuple[str, str]] = (),
    notes: Iterable[str] = (),
    link: LinkFunction | None = None,
) -> str:
    """Markdown report for ``paths`` (see :func:`report_to_markdown`)."""
    report = _report(
        paths,
        names,
        title=title,
        connections=connections,
        components=components,
        kinds=kinds,
        sites=sites,
        summary=summary,
        notes=notes,
    )
    return report_to_markdown(report, link=link)


# --------------------------------------------------------------------- text


def _plain(text: str) -> str:
    return _CONTROL.sub("\ufffd", text)


def _text_node(node: int, report: PathReport, *, address: bool = True) -> str:
    name = report.names.get(node)
    text = (node_label(node, {node: _plain(name)}) if address else _plain(name)) if name else f"{node:#x}"
    if report.kinds.get(node) == KIND_IMPORT:
        text += " (import)"
    return text


def _text_sites(sites: Sequence[int]) -> str:
    text = ", ".join(f"{site:#x}" for site in sites[:MAX_SITES_SHOWN])
    if len(sites) > MAX_SITES_SHOWN:
        text += f" (+{len(sites) - MAX_SITES_SHOWN} more)"
    return text


def _text_chain(chain: Sequence[int], report: PathReport) -> str:
    parts = [_text_node(chain[0], report, address=False)]
    for caller, callee in zip(chain, chain[1:]):
        text = _text_node(callee, report, address=False)
        verb, sites = _hop_sites(report, caller, callee)
        if sites:
            text += f" ({verb.replace('called ', '')} {sites[0]:#x}" + (f" +{len(sites) - 1})" if len(sites) > 1 else ")")
        elif verb != _SITE_VERBS[EDGE_CALL]:
            text += f" ({verb[:-3]})"
        parts.append(text)
    return " -> ".join(parts)


def report_to_text(report: PathReport) -> str:
    """Plain-text rendering (ASCII punctuation, one item per line)."""
    title = _plain(report.title or "Call paths")
    out = [title, "=" * max(len(title), 1)]
    out.extend(f"{_plain(key)}: {_plain(value)}" for key, value in report.summary)
    out.extend(f"Note: {_plain(note)}" for note in report.notes)

    def short(node: int) -> str:
        return _text_node(node, report, address=False)

    if report.paths:
        heading = _plural(len(report.paths), _path_word(report))
        out.extend(["", heading, "-" * len(heading)])
        for number, path in enumerate(report.paths, 1):
            out.append(_path_heading(report, number, path, short, _plain, dot=" (", arrow="->") + "):")
            for position, node in enumerate(path):
                if position == 0:
                    out.append(f"  {_text_node(node, report)}")
                    continue
                line = f"  -> {_text_node(node, report)}"
                verb, sites = _hop_sites(report, path[position - 1], node)
                if sites:
                    line += f"  [{verb} {_text_sites(sites)}]"
                elif verb != _SITE_VERBS[EDGE_CALL]:
                    line += f"  [{verb[:-3]}]"
                out.append(line)
    if report.connections:
        heading = _plural(len(report.connections), "connection")
        out.extend(["", heading, "-" * len(heading)])
        for number, item in enumerate(report.connections, 1):
            named = item.source if report.label_by == "source" else item.sink
            title_line = f"Connection {number}: {_text_node(named, report)}"
            if item.connector != named:
                title_line += f" via {_text_node(item.connector, report, address=False)}"
            out.append(f"{title_line} ({_plural(item.cost, 'call')})")
            out.append(f"  connector: {_text_node(item.connector, report)}")
            out.append("  source:    " + _text_chain(item.source_path, report))
            out.append("  sink:      " + _text_chain(item.sink_path, report))
    if report.components:
        heading = _plural(len(report.components), "group")
        out.extend(["", heading, "-" * len(heading)])
        loops = set(report.extra_edges)
        for number, component in enumerate(report.components, 1):
            line = f"Group {number} ({_plural(len(component), 'function')}"
            if len(component) == 1 and (component[0], component[0]) in loops:
                line += ", calls itself"
            out.append(line + "):")
            out.extend(f"  {_text_node(node, report)}" for node in component)
    if report.gaps:
        heading = "Incomplete call information"
        out.extend(["", heading, "-" * len(heading)])
        for gap in report.gaps:
            line = f"  {_text_node(gap.function, report)}: {_gap_text(gap)}"
            if gap.sites:
                line += f" at {_text_sites(gap.sites)}"
            out.append(line)
    if report.is_empty:
        out.extend(["", "Nothing found."])
    return "\n".join(out) + "\n"


def to_text(
    paths: Iterable[Sequence[int]],
    names: Mapping[int, str] | None = None,
    *,
    title: str = "Call paths",
    connections: Iterable[Connection] = (),
    components: Iterable[Sequence[int]] = (),
    kinds: Mapping[int, str] | None = None,
    sites: Mapping[tuple[int, int], Sequence[int]] | None = None,
    summary: Iterable[tuple[str, str]] = (),
    notes: Iterable[str] = (),
) -> str:
    """Plain-text report for ``paths`` (see :func:`report_to_text`)."""
    report = _report(
        paths,
        names,
        title=title,
        connections=connections,
        components=components,
        kinds=kinds,
        sites=sites,
        summary=summary,
        notes=notes,
    )
    return report_to_text(report)
