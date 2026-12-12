"""Exporters: DOT golden output and syntax, JSON round trips and strict parsing,
Markdown and plain-text rendering."""

from __future__ import annotations

import json
import re

import pytest

from call_paths.core import exporters
from call_paths.core.errors import GraphError, ParseError
from call_paths.core.exporters import (
    FORMAT_ID,
    MAX_JSON_NESTING,
    from_json,
    report_to_dot,
    report_to_json,
    report_to_markdown,
    report_to_text,
    to_dot,
    to_json,
    to_markdown,
    to_text,
)
from call_paths.core.models import Connection, Gap, PathReport

NAMES = {
    0x401000: "main",
    0x401200: "handle_client",
    0x401600: "copy_field",
    0x401700: "log_msg",
    0x500010: "recv",
}
KINDS = {0x500010: "import"}
PATHS = [[0x401000, 0x401200, 0x401600, 0x500010], [0x401000, 0x401200, 0x401700]]

GOLDEN_DOT = """\
digraph call_paths {
  graph [label="main to recv", labelloc=t];
  node [shape=box, fontname="Courier"];
  "0x401000" [label="main\\n0x401000", style=filled, fillcolor="#d5f5d5"];
  "0x401200" [label="handle_client\\n0x401200"];
  "0x401600" [label="copy_field\\n0x401600"];
  "0x401700" [label="log_msg\\n0x401700", style=filled, fillcolor="#f8d0d0"];
  "0x500010" [label="recv\\n0x500010", shape=ellipse, style=filled, fillcolor="#f8d0d0"];
  "0x401000" -> "0x401200";
  "0x401200" -> "0x401600";
  "0x401200" -> "0x401700";
  "0x401600" -> "0x500010";
}
"""

# ----------------------------------------------------------- DOT checking

_DOT_TOKEN = re.compile(r'\s*(?:(->)|([{}\[\]=,;])|"((?:[^"\\]|\\.)*)"|([A-Za-z_][A-Za-z0-9_]*|#[0-9a-f]+))', re.S)


def dot_tokens(text: str) -> list[tuple[str, str]]:
    tokens, position = [], 0
    while position < len(text):
        if text[position:].strip() == "":
            break
        match = _DOT_TOKEN.match(text, position)
        assert match, f"bad DOT at {position}: {text[position:position + 30]!r}"
        arrow, punct, quoted, ident = match.groups()
        if arrow:
            tokens.append(("op", "->"))
        elif punct:
            tokens.append(("op", punct))
        elif quoted is not None:
            assert "\n" not in quoted
            tokens.append(("id", quoted))
        else:
            tokens.append(("id", ident))
        position = match.end()
    return tokens


def check_dot(text: str) -> dict:
    """Minimal DOT grammar check; returns the declared nodes and edges."""
    tokens = dot_tokens(text)
    position = 0
    nodes, edges = set(), set()

    def take(kind=None, value=None):
        nonlocal position
        assert position < len(tokens), "unexpected end"
        token = tokens[position]
        if kind:
            assert token[0] == kind, (token, kind)
        if value:
            assert token[1] == value, (token, value)
        position += 1
        return token

    def attributes():
        take("op", "[")
        while tokens[position] != ("op", "]"):
            take("id")
            take("op", "=")
            take("id")
            if tokens[position] == ("op", ","):
                take()
        take("op", "]")

    def statements():
        while tokens[position] != ("op", "}"):
            kind, value = take("id")
            if value == "subgraph":
                take("id")
                take("op", "{")
                statements()
                take("op", "}")
                continue
            if value in ("graph", "node", "edge") and tokens[position] == ("op", "["):
                attributes()
            elif tokens[position] == ("op", "->"):
                take()
                _, target = take("id")
                edges.add((value, target))
            elif tokens[position] == ("op", "="):
                take()
                take("id")
            else:
                nodes.add(value)
                if tokens[position] == ("op", "["):
                    attributes()
            take("op", ";")

    take("id", "digraph")
    take("id")
    take("op", "{")
    statements()
    take("op", "}")
    assert position == len(tokens)
    return {"nodes": nodes, "edges": edges}


# ---------------------------------------------------------------------- DOT


def test_dot_golden_output():
    text = to_dot(PATHS, NAMES, title="main to recv", kinds=KINDS)
    assert text == GOLDEN_DOT
    parsed = check_dot(text)
    assert parsed["nodes"] == {f"{n:#x}" for n in NAMES}
    assert len(parsed["edges"]) == 4


def test_dot_is_deterministic_and_order_independent():
    first = to_dot(PATHS, NAMES)
    second = to_dot(list(reversed(PATHS)), dict(reversed(list(NAMES.items()))))
    assert first == second


def test_dot_escapes_hostile_names():
    names = {1: 'say "hi"\\now', 2: "line\nbreak\ttab\x00\x7f\x85", 3: "\ud800lone", 4: "<b>html</b>"}
    text = to_dot([[1, 2, 3, 4]], names)
    check_dot(text)
    assert 'say \\"hi\\"\\\\now' in text
    assert "line\\\\x0abreak\\\\x09tab\\\\x00\\\\x7f\\\\x85" in text
    assert "\ufffdlone" in text and "\ud800" not in text
    assert '"<b>html</b>\\n0x4"' in text  # quoted, so never an HTML-like label
    text.encode("utf-8")


def test_dot_without_names_title_or_paths():
    assert to_dot([]) == 'digraph call_paths {\n  node [shape=box, fontname="Courier"];\n}\n'
    text = to_dot([[5]])
    assert '"0x5" [label="0x5", style=filled, fillcolor="#fff2b3"];' in text
    check_dot(text)


def test_dot_connections_and_components():
    connection = Connection(1, 10, 20, (1, 2, 10), (1, 3, 20))
    text = to_dot([], {1: "conn", 10: "recv", 20: "strcpy"}, connections=[connection], components=[[2, 3]],
                  edges=[(2, 3), (3, 2)])
    parsed = check_dot(text)
    assert ('0x1', '0x2') in parsed["edges"] and ('0x3', '0x2') in parsed["edges"]
    assert '"0x1" [label="conn\\n0x1", style=filled, fillcolor="#fff2b3"];' in text
    assert '"0xa" [label="recv\\n0xa", style=filled, fillcolor="#d5f5d5"];' in text
    assert '"0x14" [label="strcpy\\n0x14", style=filled, fillcolor="#f8d0d0"];' in text
    assert "subgraph cluster_1 {" in text and 'label="group 1";' in text


def test_dot_rejects_invalid_paths():
    with pytest.raises(GraphError):
        to_dot([[]])
    with pytest.raises(GraphError):
        to_dot([["main"]])
    with pytest.raises(GraphError):
        to_dot("main")
    with pytest.raises(GraphError):
        to_dot([1, 2])


# --------------------------------------------------------------------- JSON


def full_report() -> PathReport:
    return PathReport(
        title="Sources to sinks \u2014 \xfcn\xefcode",
        paths=((0x401000, 0x401200, 0x500010), (0xFFFFFFFFFFFFFFFF,)),
        connections=(Connection(0x401200, 0x500010, 0x401A00, (0x401200, 0x500010), (0x401200, 0x401A00)),),
        components=((0x401700, 0x401750),),
        extra_edges=((0x401700, 0x401750), (0x401750, 0x401700)),
        names={0x401000: "main", 0x401200: 'han"dle\n', 0x500010: "recv", 0x401A00: "strcpy", 0xFFFFFFFFFFFFFFFF: "top",
               0x999: "unused"},
        kinds={0x500010: "import", 0x123: "import"},
        sites={(0x401000, 0x401200): (0x401020, 0x401010), (0x401700, 0x401750): (0x401710,), (1, 2): (3,)},
        summary=(("From", "main @ 0x401000"), ("Search", "3 shortest paths")),
        notes=("note one", "\ud800 surrogate"),
    )


def test_json_round_trip_of_a_full_report():
    report = full_report()
    text = report_to_json(report)
    assert text.isascii() and text.endswith("\n")
    assert from_json(text) == report
    assert from_json(text.encode("utf-8")) == report
    assert from_json(b"\xef\xbb\xbf" + text.encode("utf-8")) == report
    assert from_json("\ufeff" + text) == report
    assert report_to_json(from_json(text)) == text
    assert from_json(report_to_json(report, indent=None)) == report


def test_json_round_trip_of_more_than_64_sites_per_edge_and_gap():
    many = tuple(range(0x401000, 0x401000 + 4 * 300, 4))
    report = PathReport(title="t", paths=((0x1, 0x2),), sites={(0x1, 0x2): many},
                        gaps=(Gap(0x1, "unresolved", many),))
    assert len(many) == 300
    assert from_json(report_to_json(report)) == report


def test_json_keeps_only_what_the_report_mentions():
    document = json.loads(report_to_json(full_report()))
    assert "0x999" not in document["names"]
    assert document["kinds"] == {"0x500010": "import"}
    assert [site["caller"] for site in document["sites"]] == ["0x401000", "0x401700"]
    assert document["sites"][0]["at"] == ["0x401010", "0x401020"]


def test_to_json_with_plain_paths_round_trips():
    text = to_json(PATHS, NAMES, kinds=KINDS, title="t")
    report = from_json(text)
    assert [list(path) for path in report.paths] == PATHS
    assert dict(report.names) == NAMES
    assert dict(report.kinds) == KINDS
    document = json.loads(text)
    assert document["format"] == FORMAT_ID and document["version"] == 1
    assert document["paths"][0] == ["0x401000", "0x401200", "0x401600", "0x500010"]


def test_json_accepts_integer_addresses_and_missing_optional_keys():
    report = from_json('{"format": "call-paths", "version": 1, "paths": [[1, 2, "0X3"]], "names": {"0x1": "a"}}')
    assert report.paths == ((1, 2, 3),) and dict(report.names) == {1: "a"} and report.title == ""
    minimal = from_json('{"format": "call-paths", "version": 1, "future_key": {"x": [1, 2]}}')
    assert minimal.is_empty


def _document(**changes):
    document = {"format": "call-paths", "version": 1, "paths": [["0x1", "0x2"]], "names": {"0x1": "a"}}
    document.update(changes)
    return json.dumps(document)


BAD_DOCUMENTS = [
    ("", "invalid JSON"),
    ("{", "invalid JSON"),
    ("[]", "must be a JSON object"),
    ('"text"', "must be a JSON object"),
    ('{"format": "other", "version": 1}', "not a call-paths document"),
    ('{"version": 1}', "not a call-paths document"),
    ('{"format": "call-paths", "version": 2}', "unsupported document version"),
    ('{"format": "call-paths", "version": true}', "unsupported document version"),
    ('{"format": "call-paths", "version": "1"}', "unsupported document version"),
    ('{"format": "call-paths", "version": 1, "version": 1}', "duplicate key"),
    ('{"format": "call-paths", "version": 1, "paths": [[NaN]]}', "NaN is not valid JSON"),
    ('{"format": "call-paths", "version": 1, "paths": [[Infinity]]}', "Infinity is not valid JSON"),
    ('{"format": "call-paths", "version": 1, "paths": [[' + "9" * 30 + "]]}", "integer literal too long"),
    (_document(paths="0x1"), "paths: expected a list"),
    (_document(paths=[[]]), "must not be empty"),
    (_document(paths=[["main"]]), "expected an address"),
    (_document(paths=[[-1]]), "expected an address"),
    (_document(paths=[[1.5]]), "expected an address"),
    (_document(paths=[[True]]), "expected an address"),
    (_document(paths=[["0x10000000000000000"]]), "expected an address"),
    (_document(paths=[[18446744073709551616]]), "expected an address"),
    (_document(paths=[{"0x1": 1}]), "expected a list of addresses"),
    (_document(names=[]), "names: expected an object"),
    (_document(names={"main": "x"}), "expected an address"),
    (_document(names={"0x1": 5}), "expected a string"),
    (_document(title=5), "title: expected a string"),
    (_document(summary=[["a"]]), "expected a \\[key, value\\] pair"),
    (_document(summary="x"), "summary: expected a list"),
    (_document(summary=[["a", 1]]), "expected a string"),
    (_document(notes=[1]), "expected a string"),
    (_document(kinds={"0x1": "data"}), "expected one of"),
    (_document(kinds=[]), "kinds: expected an object"),
    (_document(edges=[["0x1"]]), "expected a \\[caller, callee\\] pair"),
    (_document(edges=[["0x1", "0x2", "0x3"]]), "more than 2 entries"),
    (_document(sites=[{"caller": "0x1", "callee": "0x2"}]), "expected an object with caller, callee and at"),
    (_document(sites=["x"]), "expected an object with caller, callee and at"),
    (_document(sites=[{"caller": "0x1", "callee": "0x2", "at": ["0x5"]}] * 2), "duplicate edge"),
    (_document(sites=[{"caller": "0x1", "callee": "0x2", "at": []}]), "must not be empty"),
    (_document(connections=["x"]), "expected an object"),
    (_document(connections=[{"connector": "0x1"}]), "missing source"),
    (
        _document(connections=[{"connector": "0x1", "source": "0x2", "sink": "0x3", "source_path": ["0x9", "0x2"],
                                "sink_path": ["0x1", "0x3"]}]),
        "must start at the connector",
    ),
    (_document(components=[[]]), "must not be empty"),
    ("[" * (MAX_JSON_NESTING + 1) + "]" * (MAX_JSON_NESTING + 1), "nested deeper"),
    ('{"a": "' + "[" * 100 + '", "format": "call-paths", "version": 3}', "unsupported document version"),
]


@pytest.mark.parametrize("text, message", BAD_DOCUMENTS)
def test_json_reader_rejects_malformed_documents(text, message):
    with pytest.raises(ParseError, match=message):
        from_json(text)


@pytest.mark.parametrize("data", [b"\xff\xfe{}", b"{\"a\": \"\xc3\"}", 5, None, ["x"]])
def test_json_reader_rejects_bad_input_types_and_encodings(data):
    with pytest.raises(ParseError):
        from_json(data)  # type: ignore[arg-type]


def test_json_reader_size_caps(monkeypatch):
    monkeypatch.setattr(exporters, "MAX_JSON_CHARS", 100)
    with pytest.raises(ParseError, match="longer than"):
        from_json(" " * 101)
    with pytest.raises(ParseError, match="larger than"):
        from_json(b" " * 101)
    monkeypatch.setattr(exporters, "MAX_JSON_CHARS", 64 * 1024 * 1024)
    monkeypatch.setattr(exporters, "MAX_DOC_TOTAL_NODES", 3)
    with pytest.raises(ParseError, match="more than 3 nodes"):
        from_json(_document(paths=[["0x1", "0x2"], ["0x3", "0x4"]]))
    monkeypatch.setattr(exporters, "MAX_DOC_ITEMS", 1)
    with pytest.raises(ParseError, match="more than 1 entries"):
        from_json(_document(paths=[["0x1"], ["0x2"]]))
    monkeypatch.setattr(exporters, "MAX_DOC_NAMES", 1)
    with pytest.raises(ParseError, match="names: more than 1 entries"):
        from_json(_document(names={"0x1": "a", "0x2": "b"}))
    monkeypatch.setattr(exporters, "MAX_NAME_LENGTH", 8)
    with pytest.raises(ParseError, match="longer than 8 characters"):
        from_json(_document(names={"0x1": "x" * 9}))
    from_json(_document(names={"0x1": "x" * 8}))
    monkeypatch.setattr(exporters, "MAX_TEXT_LENGTH", 8)
    with pytest.raises(ParseError, match="title: longer than 8 characters"):
        from_json(_document(title="t" * 9))
    with pytest.raises(ParseError, match=r"summary\[0\]\[1\]: longer than 8 characters"):
        from_json(_document(summary=[["k", "v" * 9]]))
    with pytest.raises(ParseError, match=r"notes\[0\]: longer than 8 characters"):
        from_json(_document(notes=["n" * 9]))


def test_long_names_titles_and_summaries_round_trip():
    """The writer has no per-string cap, so the reader must accept whatever fits in a document."""
    report = PathReport(
        title="Call paths: " + "t" * 10_000,
        paths=((0x401000, 0x401200),),
        names={0x401000: "n" * 20_000, 0x401200: "handle_client"},
        summary=(("Avoiding", "; ".join(f"avoided_function_{index} @ {0x401000 + index:#x}" for index in range(256))),),
        notes=("a note " * 1000,),
    )
    assert len(report.summary[0][1]) > 6000
    assert from_json(report_to_json(report)) == report


def test_json_nesting_check_ignores_brackets_inside_strings():
    text = _document(title="[[[[[[[[[[[[[[[[[[[[[[[[[[[[\\\"[[[[[[[[[[[[[[")
    assert from_json(text).title.startswith("[[[[")


def test_json_deep_nesting_never_raises_recursion_error():
    deep = "[" * 100_000 + "]" * 100_000
    with pytest.raises(ParseError):
        from_json(deep)


# ----------------------------------------------------------------- Markdown


def link(address: int) -> str:
    return f"binaryninja://?expr={address:#x}"


def test_markdown_rendering_of_paths():
    sites = {(0x401000, 0x401200): (0x401020, 0x401024, 0x401028, 0x40102C), (0x401600, 0x500010): (0x401610,)}
    text = to_markdown(PATHS[:1], NAMES, title="Call paths: main to recv", kinds=KINDS, sites=sites,
                       summary=[("From", "main @ 0x401000")], notes=["A note."], link=link)
    assert text == (
        "# Call paths: main to recv\n"
        "\n"
        "- **From:** main @ 0x401000\n"
        "\n"
        "> A note.\n"
        "\n"
        "## 1 path\n"
        "\n"
        "### Path 1 \xb7 3 calls\n"
        "\n"
        "1. [main](binaryninja://?expr=0x401000) `0x401000`\n"
        "2. [handle\\_client](binaryninja://?expr=0x401200) `0x401200` \xb7 called at "
        "[`0x401020`](binaryninja://?expr=0x401020), [`0x401024`](binaryninja://?expr=0x401024), "
        "[`0x401028`](binaryninja://?expr=0x401028) (+1 more)\n"
        "3. [copy\\_field](binaryninja://?expr=0x401600) `0x401600`\n"
        "4. [recv](binaryninja://?expr=0x500010) `0x500010` *(import)* \xb7 called at "
        "[`0x401610`](binaryninja://?expr=0x401610)\n"
    )


def test_markdown_escapes_names():
    names = {1: "std::vector<int>::operator[]", 2: "a*b_c`d|e&f~g#h{i}\\j", 3: "line\nbreak"}
    text = to_markdown([[1, 2, 3]], names)
    assert "std::vector&lt;int&gt;::operator\\[\\]" in text
    assert "a\\*b\\_c\\`d\\|e&amp;f\\~g\\#h\\{i\\}\\\\j" in text
    assert "line\ufffdbreak" in text
    assert "<int>" not in text


def test_markdown_drops_unsafe_links():
    text = to_markdown([[1, 2]], {1: "a"}, link=lambda address: "javascript:alert(1) )" if address == 1 else 5)
    assert "](" not in text and "[a]" not in text
    plain = to_markdown([[1]], {1: "a"}, link=lambda address: "https://example.com/x")
    assert "[a](https://example.com/x)" in plain


def test_markdown_connections_and_components():
    report = full_report()
    text = report_to_markdown(report, link=link)
    assert "## 1 connection" in text
    # The heading names the sink and the connector that links it to a source.
    assert ("### 1. [strcpy](binaryninja://?expr=0x401a00) via [han\"dle�](binaryninja://?expr=0x401200)"
            " \xb7 2 calls") in text
    assert "- **Connector:** [han\"dle\ufffd](binaryninja://?expr=0x401200) `0x401200`" in text
    assert "- **Reaches source:** [han\"dle\ufffd](binaryninja://?expr=0x401200) \u2192 [recv](binaryninja://?expr=0x500010) *(import)*" in text
    assert "## 1 group" in text and "### Group 1 \xb7 2 functions" in text
    loop = PathReport(title="r", components=((7,),), extra_edges=((7, 7),))
    assert "### Group 1 \xb7 1 function (calls itself)" in report_to_markdown(loop)
    assert "[`0x7`]" not in report_to_markdown(loop)


def test_markdown_of_an_empty_report():
    assert to_markdown([], title="") == "# Call paths\n\n*Nothing found.*\n"


# --------------------------------------------------------------------- text


def test_text_rendering_of_paths():
    sites = {(0x401000, 0x401200): (0x401020,), (0x401200, 0x401700): (1, 2, 3, 4, 5)}
    text = to_text(PATHS[1:], NAMES, title="Paths", sites=sites, summary=[("To", "log_msg")], notes=["n"])
    assert text == (
        "Paths\n"
        "=====\n"
        "To: log_msg\n"
        "Note: n\n"
        "\n"
        "1 path\n"
        "------\n"
        "Path 1 (2 calls):\n"
        "  main @ 0x401000\n"
        "  -> handle_client @ 0x401200  [called at 0x401020]\n"
        "  -> log_msg @ 0x401700  [called at 0x1, 0x2, 0x3 (+2 more)]\n"
    )


@pytest.mark.parametrize("label_by, heading", [
    ("end", "Path 1 -> a \xb7 b→c (1 call):"),
    ("start", "Path 1 from entry point a \xb7 b→c (1 call):"),
])
def test_text_headings_keep_names_verbatim(label_by, heading):
    """Only the heading's own punctuation becomes ASCII; a name with ' \xb7 ' or an arrow stays as it is."""
    name = "a \xb7 b→c"
    report = PathReport(title="t", paths=((1, 2),), names={1: name, 2: name}, label_by=label_by,
                        roles={1: "entry point"} if label_by == "start" else {})
    text = report_to_text(report)
    assert heading in text.splitlines()
    markdown = report_to_markdown(report)
    assert ("### Path 1 → a \xb7 b→c \xb7 1 call" if label_by == "end"
            else "### Path 1 from entry point a \xb7 b→c \xb7 1 call") in markdown


def test_text_connections_components_and_empty_reports():
    text = report_to_text(full_report())
    assert "Connection 1: strcpy @ 0x401a00 via han\"dle� (2 calls)" in text
    assert "  source:    han\"dle\ufffd -> recv (import)" in text
    assert "Group 1 (2 functions):" in text
    assert "top @ 0xffffffffffffffff" in text
    assert to_text([]) == "Call paths\n==========\n\nNothing found.\n"
    loop = PathReport(title="r", components=((7,),), extra_edges=((7, 7),))
    assert "Group 1 (1 function, calls itself):" in report_to_text(loop)


def test_report_dot_matches_to_dot():
    report = PathReport(title="main to recv", paths=tuple(map(tuple, PATHS)), names=NAMES, kinds=KINDS)
    assert report_to_dot(report) == GOLDEN_DOT


def test_report_model_validation():
    with pytest.raises(GraphError):
        PathReport(title="x", connections=("nope",))  # type: ignore[arg-type]
    with pytest.raises(GraphError):
        PathReport(title="x", extra_edges=((1, 2, 3),))
    report = PathReport(title="x", paths=((1, 2),), sites={(1, 2): ()})
    assert dict(report.sites) == {}
    assert report.chains() == ((1, 2),)


def test_json_reader_turns_memory_errors_into_parse_errors(monkeypatch):
    def exhausted(*args, **kwargs):
        raise MemoryError()

    monkeypatch.setattr(exporters.json, "loads", exhausted)
    with pytest.raises(ParseError, match="too large to load"):
        from_json(_document())


def test_freeze_path_validation():
    from call_paths.core.models import freeze_path, freeze_paths

    for bad in ("ab", b"ab", 5, None, [1, "x"], []):
        with pytest.raises(GraphError):
            freeze_path(bad)  # type: ignore[arg-type]
    for bad in ("ab", 5, [5], [[]]):
        with pytest.raises(GraphError):
            freeze_paths(bad)  # type: ignore[arg-type]
    assert freeze_paths([[1, 2], (3,)]) == ((1, 2), (3,))
