"""Report features: edge kinds, gaps, heading styles, combined matchers, reference lists, presets by category."""

from __future__ import annotations

import json
import re

import pytest

from call_paths.core.errors import GraphError, ParseError, PatternError
from call_paths.core.exporters import from_json, report_to_dot, report_to_json, report_to_markdown, report_to_text
from call_paths.core.graph import CallGraph
from call_paths.core.matching import (
    DANGEROUS_SINKS,
    INPUT_APIS,
    INPUT_CATEGORIES,
    MAX_QUERY_LENGTH,
    MAX_REFERENCES,
    PRESET_CATEGORIES,
    SINK_CATEGORIES,
    CombinedMatcher,
    NameMatcher,
    base_name,
    earlier_same_name,
    split_references,
)
from call_paths.core.models import (
    EDGE_REFERENCE,
    EDGE_TAIL_CALL,
    GAP_SKIPPED,
    GAP_UNRESOLVED,
    Connection,
    Gap,
    PathReport,
    Snapshot,
)

NAMES = {1: "main", 2: "spawn", 3: "worker", 4: "strcpy", 5: "big", 6: "unused"}


def link(address: int) -> str:
    return f"binaryninja://?expr={address:#x}"


def featured() -> PathReport:
    return PathReport(
        title="Sinks reachable from main",
        paths=((1, 2, 3, 4),),
        names=NAMES,
        kinds={4: "import"},
        sites={(1, 2): (0x10, 0x14), (2, 3): (0x20,), (3, 4): (0x30,)},
        edge_kinds={(2, 3): EDGE_REFERENCE, (3, 4): EDGE_TAIL_CALL, (1, 2): "call", (8, 9): EDGE_REFERENCE},
        gaps=(Gap(5, GAP_SKIPPED, (), "too large"), Gap(3, GAP_UNRESOLVED, (0x38, 0x34))),
        label_by="end",
    )


# ------------------------------------------------------------------- models


def test_gap_validation():
    gap = Gap(5, GAP_UNRESOLVED, [3, 1, 3])  # type: ignore[arg-type]
    assert gap.sites == (1, 3) and gap.detail == ""
    with pytest.raises(GraphError):
        Gap(5, "other")
    with pytest.raises(GraphError):
        Gap(-1, GAP_SKIPPED)
    with pytest.raises(GraphError):
        Gap(5, GAP_UNRESOLVED, ("x",))  # type: ignore[arg-type]


def test_report_keeps_only_relevant_edge_kinds_and_gap_names():
    report = featured()
    assert dict(report.edge_kinds) == {(2, 3): EDGE_REFERENCE, (3, 4): EDGE_TAIL_CALL}
    assert report.edge_kind(1, 2) == "call" and report.edge_kind(2, 3) == EDGE_REFERENCE
    assert 5 in report.names and 6 not in report.names  # gap functions keep their names
    assert 5 not in report.nodes()  # ... but are not drawn


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"edge_kinds": {(1, 2): "jump"}}, "edge kind"),
        ({"gaps": ("x",)}, "Gap objects"),
        ({"label_by": "middle"}, "label_by"),
    ],
)
def test_report_validation_of_new_fields(changes, message):
    with pytest.raises(GraphError, match=message):
        PathReport(title="t", paths=((1, 2),), **changes)


def test_snapshot_gaps_and_canonical_nodes():
    snapshot = Snapshot(graph=CallGraph.from_edges([(1, 2)]), skipped={2: "too large"},
                        unresolved_sites={1: (0x10,), 2: (0x20,)}, merged={7: 2})
    gaps = snapshot.gaps_in([2, 1, 9])
    assert [(gap.function, gap.reason) for gap in gaps] == [(1, "unresolved"), (2, "skipped"), (2, "unresolved")]
    assert len(snapshot.gaps_in([1, 2], limit=2)) == 2
    assert snapshot.canonical(7) == 2 and snapshot.canonical(1) == 1


# --------------------------------------------------------------------- DOT


def test_dot_labels_and_styles_edges():
    text = report_to_dot(featured())
    assert '"0x1" -> "0x2" [label="0x10 (+1)"];' in text
    assert '"0x2" -> "0x3" [label="reference 0x20", style=dashed];' in text
    assert '"0x3" -> "0x4" [label="tail call 0x30", style=bold];' in text
    bare = PathReport(title="", paths=((1, 2),), edge_kinds={(1, 2): EDGE_REFERENCE})
    assert '"0x1" -> "0x2" [label="reference", style=dashed];' in report_to_dot(bare)


# -------------------------------------------------------------------- JSON


def test_json_round_trip_of_new_fields():
    report = featured()
    text = report_to_json(report)
    document = json.loads(text)
    assert document["label_by"] == "end"
    assert document["edge_kinds"] == [
        {"caller": "0x2", "callee": "0x3", "kind": "reference"},
        {"caller": "0x3", "callee": "0x4", "kind": "tail call"},
    ]
    assert document["gaps"][0] == {"function": "0x5", "reason": "skipped", "at": [], "detail": "too large"}
    assert from_json(text) == report
    connection = Connection(1, 2, 3, (1, 2), (1, 3))
    grouped = PathReport(title="x", connections=(connection,), label_by="source")
    assert from_json(report_to_json(grouped)) == grouped


def _doc(**changes):
    document = {"format": "call-paths", "version": 1, "paths": [["0x1", "0x2"]]}
    document.update(changes)
    return json.dumps(document)


@pytest.mark.parametrize(
    "text, message",
    [
        (_doc(edge_kinds=[{"caller": "0x1", "callee": "0x2"}]), "caller, callee and kind"),
        (_doc(edge_kinds=["x"]), "caller, callee and kind"),
        (_doc(edge_kinds=[{"caller": "0x1", "callee": "0x2", "kind": "jump"}]), "kind: expected one of"),
        (_doc(edge_kinds=[{"caller": "0x1", "callee": "0x2", "kind": "reference"}] * 2), "duplicate edge"),
        (_doc(edge_kinds={"a": 1}), "edge_kinds: expected a list"),
        (_doc(gaps=[{"function": "0x1"}]), "function and reason"),
        (_doc(gaps=[5]), "function and reason"),
        (_doc(gaps=[{"function": "0x1", "reason": "lost"}]), "reason: expected one of"),
        (_doc(gaps=[{"function": "main", "reason": "skipped"}]), "expected an address"),
        (_doc(gaps=[{"function": "0x1", "reason": "skipped", "at": "0x5"}]), "list of addresses"),
        (_doc(gaps=[{"function": "0x1", "reason": "skipped", "detail": 5}]), "expected a string"),
        (_doc(label_by="middle"), "label_by: expected one of"),
        (_doc(label_by=5), "label_by: expected one of"),
    ],
)
def test_json_reader_rejects_bad_new_fields(text, message):
    with pytest.raises(ParseError, match=message):
        from_json(text)


def test_json_reader_accepts_documents_without_new_fields():
    report = from_json(_doc())
    assert report.label_by == "" and not report.gaps and not report.edge_kinds
    gap = from_json(_doc(gaps=[{"function": "0x1", "reason": "unresolved", "at": ["0x9"]}])).gaps[0]
    assert gap == Gap(1, GAP_UNRESOLVED, (9,))


# ---------------------------------------------------------------- Markdown


def test_markdown_headings_verbs_and_gaps():
    text = report_to_markdown(featured(), link=link)
    assert "### Path 1 → [strcpy](binaryninja://?expr=0x4) *(import)* \xb7 3 calls" in text
    assert "3. [worker](binaryninja://?expr=0x3) `0x3` \xb7 referenced at [`0x20`](binaryninja://?expr=0x20)" in text
    assert "\xb7 tail call at [`0x30`](binaryninja://?expr=0x30)" in text
    assert "## Incomplete call information" in text
    assert "- [big](binaryninja://?expr=0x5) `0x5` \xb7 analysis was skipped (too large), so its calls are missing" in text
    assert ("- [worker](binaryninja://?expr=0x3) `0x3` \xb7 2 calls without a resolved target at "
            "[`0x34`](binaryninja://?expr=0x34), [`0x38`](binaryninja://?expr=0x38)") in text


def test_markdown_start_and_cycle_headings():
    start = PathReport(title="t", paths=((1, 2),), names=NAMES, label_by="start")
    assert "### Path 1 from main \xb7 1 call" in report_to_markdown(start)
    cycle = PathReport(title="t", paths=((1, 2, 1),), names=NAMES, label_by="cycle")
    text = report_to_markdown(cycle)
    assert "## 1 cycle" in text and "### Cycle 1 \xb7 2 calls" in text
    bare = PathReport(title="t", paths=((1, 2),), edge_kinds={(1, 2): EDGE_REFERENCE})
    assert "2. `0x2` \xb7 referenced" in report_to_markdown(bare)
    gap = PathReport(title="t", gaps=(Gap(1, GAP_SKIPPED),))
    assert "analysis was skipped, so its calls are missing" in report_to_markdown(gap)


def test_markdown_connection_headings_and_hop_sites():
    connection = Connection(1, 3, 4, (1, 2, 3), (1, 4))
    report = PathReport(
        title="t", connections=(connection,), names=NAMES, kinds={4: "import"},
        sites={(1, 2): (0x10, 0x11), (2, 3): (0x20,)}, edge_kinds={(1, 4): EDGE_REFERENCE}, label_by="source",
    )
    text = report_to_markdown(report, link=link)
    assert "### 1. [worker](binaryninja://?expr=0x3) via [main](binaryninja://?expr=0x1) \xb7 3 calls" in text
    assert ("- **Reaches source:** [main](binaryninja://?expr=0x1) → [spawn](binaryninja://?expr=0x2) "
            "(at [`0x10`](binaryninja://?expr=0x10) +1) → [worker](binaryninja://?expr=0x3) "
            "(at [`0x20`](binaryninja://?expr=0x20))") in text
    assert "- **Reaches sink:** [main](binaryninja://?expr=0x1) → [strcpy](binaryninja://?expr=0x4) *(import)* (referenced)" in text
    sink_connects = PathReport(title="t", connections=(Connection(5, 4, 5, (5, 4), (5,)),), names=NAMES)
    assert "### 1. big \xb7 1 call" in report_to_markdown(sink_connects)  # the sink is its own connector
    source_connects = PathReport(title="t", connections=(Connection(4, 4, 5, (4,), (4, 5)),), names=NAMES)
    assert "### 1. big via strcpy \xb7 1 call" in report_to_markdown(source_connects)


# -------------------------------------------------------------------- text


def test_text_rendering_of_new_features():
    text = report_to_text(featured())
    assert "Path 1 -> strcpy (import) (3 calls):" in text
    assert "  -> worker @ 0x3  [referenced at 0x20]" in text
    assert "  -> strcpy @ 0x4 (import)  [tail call at 0x30]" in text
    assert "Incomplete call information" in text
    assert "  big @ 0x5: analysis was skipped (too large), so its calls are missing" in text
    assert "  worker @ 0x3: 2 calls without a resolved target at 0x34, 0x38" in text
    connection = Connection(1, 3, 4, (1, 2, 3), (1, 4))
    report = PathReport(title="t", connections=(connection,), names=NAMES, sites={(1, 2): (0x10, 0x11)},
                        edge_kinds={(1, 4): EDGE_REFERENCE}, label_by="source")
    text = report_to_text(report)
    assert "Connection 1: worker @ 0x3 via main (3 calls)" in text
    assert "  source:    main -> spawn (at 0x10 +1) -> worker" in text
    assert "  sink:      main -> strcpy (referenced)" in text
    cycle = report_to_text(PathReport(title="t", paths=((1, 1),), label_by="cycle"))
    assert "1 cycle" in cycle and "Cycle 1 (1 call):" in cycle
    bare = report_to_text(PathReport(title="t", paths=((1, 2),), edge_kinds={(1, 2): EDGE_REFERENCE}))
    assert "  -> 0x2  [referenced]" in bare


# ---------------------------------------------------------------- matching


def test_categories_make_up_the_presets():
    for categories, preset in ((INPUT_CATEGORIES, INPUT_APIS), (SINK_CATEGORIES, DANGEROUS_SINKS)):
        union = []
        for key, label, names in categories:
            assert re.fullmatch(r"[a-z_]+", key) and label and names
            assert len(names) == len(set(names)), key
            for name in names:
                assert base_name(name) == name, name
                assert re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name), name
            union.extend(name for name in names if name not in union)
        assert tuple(union) == preset
    assert dict(PRESET_CATEGORIES) == {"input_apis": INPUT_CATEGORIES, "dangerous_sinks": SINK_CATEGORIES}
    with pytest.raises(TypeError):
        PRESET_CATEGORIES["x"] = ()  # type: ignore[index]


def test_presets_cover_the_audited_families():
    for name in ("printf", "fprintf", "vfprintf", "syslog", "printf_chk", "fprintf_chk", "syslog_chk",
                 "snprintf", "vsnprintf", "sscanf", "realpath", "getwd", "dlopen", "LoadLibraryA",
                 "LoadLibraryExW", "wprintf", "err", "warnx"):
        assert name in DANGEROUS_SINKS, name
    for name in ("copy_from_user", "get_user", "ZwQueryValueKey", "NtQueryValueKey", "RtlQueryRegistryValues",
                 "GetPrivateProfileStringA", "GetPrivateProfileStringW", "accept", "getsockopt",
                 "URLDownloadToFileA", "URLDownloadToFileW", "WinHttpReceiveResponse"):
        assert name in INPUT_APIS, name
    assert NameMatcher.from_preset("dangerous_sinks").matches("__printf_chk")
    assert NameMatcher.from_preset("dangerous_sinks").matches("_snprintf")
    assert NameMatcher.from_preset("input_apis").matches("_copy_from_user")


def test_combined_matchers():
    preset = NameMatcher.from_names(["strcpy"])
    pattern = NameMatcher.from_pattern("my_copy.*")
    combined = CombinedMatcher([preset, pattern], description="both")
    assert combined.is_regex and combined.description == "both"
    assert combined.matches("_strcpy") and combined.matches("my_copy_v2") and not combined.matches("memcpy")
    assert combined.match_all({1: "strcpy", 2: "my_copy", 3: "x"}) == {1, 2}
    nested = CombinedMatcher([combined, NameMatcher.from_names(["memcpy"])])
    assert nested.match_all({1: "strcpy", 2: "memcpy"}, should_stop=lambda: False) == {1, 2}
    assert not CombinedMatcher([preset]).is_regex
    with pytest.raises(PatternError):
        CombinedMatcher([])
    with pytest.raises(PatternError):
        CombinedMatcher(["strcpy"])  # type: ignore[list-item]


@pytest.mark.parametrize(
    "text, expected",
    [
        ("", []),
        (" , ;", []),
        ("a, b;c", ["a", "b", "c"]),
        ("f(int, char), g", ["f(int, char)", "g"]),
        ("std::map<int, int>::find, x", ["std::map<int, int>::find", "x"]),
        ("operator<, b", ["operator<", "b"]),  # an unpaired '<' does not swallow the rest
        ("/a{1,2}/, b", ["/a{1,2}/", "b"]),
        ("/a\\/b,c/, d", ["/a\\/b,c/", "d"]),
        ("x/y, z", ["x/y", "z"]),
        ("arr[1,2], q", ["arr[1,2]", "q"]),
    ],
)
def test_split_references(text, expected):
    assert split_references(text) == expected


def test_split_references_limits():
    with pytest.raises(PatternError, match="longer than"):
        split_references("a" * (MAX_QUERY_LENGTH + 1))
    with pytest.raises(PatternError, match="more than"):
        split_references(",".join("f" for _ in range(MAX_REFERENCES + 1)))
    with pytest.raises(PatternError):
        split_references(5)  # type: ignore[arg-type]


def test_earlier_same_name():
    names = {1: "main", 2: "strcpy", 3: "strcpy", 4: "sprintf", 5: "vsprintf", 6: ""}
    assert earlier_same_name([1, 2, 3], {2, 3}, names) == 2
    assert earlier_same_name([1, 4, 5], {4, 5}, names) is None  # different APIs
    assert earlier_same_name([1, 2, 3], {3}, names) is None  # the earlier one is not a match
    assert earlier_same_name([3], {3}, names) is None
    assert earlier_same_name([1, 6], {1, 6}, names) is None  # no name at the end
    assert earlier_same_name([1, 7, 3], {7, 3}, names, {7: ("__imp_strcpy",)}) == 7


# ------------------------------------------------------------------- roles


def started() -> PathReport:
    return PathReport(
        title="Paths from entry points to worker",
        paths=((1, 2, 3), (5, 3)),
        names=NAMES,
        roles={1: "entry point", 5: "export", 6: "export", 3: ""},
        label_by="start",
    )


def test_roles_are_kept_for_mentioned_nodes_only():
    report = started()
    assert dict(report.roles) == {1: "entry point", 5: "export"}  # 6 is not in the report, 3 has no role
    with pytest.raises(GraphError, match="roles must map"):
        PathReport(title="t", paths=((1, 2),), roles=[(1, "entry point")])  # type: ignore[arg-type]
    assert not PathReport(title="t", paths=((1, 2),)).roles


def test_headings_name_the_role_of_the_starting_point():
    report = started()
    markdown = report_to_markdown(report, link=link)
    assert "### Path 1 from entry point [main](binaryninja://?expr=0x1) \xb7 2 calls" in markdown
    assert "### Path 2 from export [big](binaryninja://?expr=0x5) \xb7 1 call" in markdown
    text = report_to_text(report)
    assert "Path 1 from entry point main (2 calls):" in text and "Path 2 from export big (1 call):" in text
    ends = PathReport(title="t", paths=((1, 4),), names=NAMES, roles={4: "sink"}, label_by="end")
    assert "Path 1 -> sink strcpy (1 call):" in report_to_text(ends)
    unlabelled = PathReport(title="t", paths=((1, 4),), names=NAMES, roles={1: "entry point"})
    assert "Path 1 (1 call):" in report_to_text(unlabelled)  # numbered headings name no node


def test_roles_are_escaped_for_each_format():
    report = PathReport(title="t", paths=((1, 2),), names=NAMES, roles={1: "*odd* <role>\x07"}, label_by="start")
    assert "from \\*odd\\* &lt;role&gt;\ufffd main" in report_to_markdown(report)
    assert "Path 1 from *odd* <role>\ufffd main (1 call):" in report_to_text(report)
    assert 'label="main\\n0x1\\n(*odd* <role>\\\\x07)"' in report_to_dot(report)


def test_dot_labels_show_roles():
    text = report_to_dot(started())
    assert '"0x1" [label="main\\n0x1\\n(entry point)", style=filled' in text
    assert '"0x2" [label="spawn\\n0x2"];' in text


def test_json_round_trip_of_roles():
    report = started()
    document = json.loads(report_to_json(report))
    assert document["roles"] == {"0x1": "entry point", "0x5": "export"}
    assert from_json(report_to_json(report)) == report
    assert not from_json(_doc()).roles  # documents written before roles existed
    assert dict(from_json(_doc(roles={"0x1": "entry point", "0x9": "export"})).roles) == {1: "entry point"}


@pytest.mark.parametrize(
    "text, message",
    [
        (_doc(roles=["0x1"]), "roles: expected an object"),
        (_doc(roles={"0x1": 5}), r"roles\['0x1'\]: expected a string"),
        (_doc(roles={"0x1": ""}), r"roles\['0x1'\]: must not be empty"),
        (_doc(roles={"0x1": "x" * 201}), "longer than 200 characters"),
        (_doc(roles={"main": "entry point"}), "expected an address"),
    ],
)
def test_json_reader_rejects_bad_roles(text, message):
    with pytest.raises(ParseError, match=message):
        from_json(text)


# --------------------------------------------------------------- gap order


def test_ranked_gaps_put_the_most_relevant_first():
    snapshot = Snapshot(graph=CallGraph.from_edges([(1, 2), (2, 3), (3, 4)]), skipped={3: "too large"},
                        unresolved_sites={1: (0x10,), 3: (0x30,), 4: (0x40,), 9: (0x90,)})
    rank = {4: 0, 3: 1, 1: 5}
    gaps = snapshot.gaps_in([1, 3, 4, 9], rank=rank)
    assert [(gap.function, gap.reason) for gap in gaps] == [
        (4, "unresolved"), (3, "skipped"), (3, "unresolved"), (1, "unresolved"), (9, "unresolved"),
    ]  # unranked nodes come last
    assert [gap.function for gap in snapshot.gaps_in([1, 3, 4, 9], limit=2, rank=rank)] == [4, 3]
    tied = snapshot.gaps_in([9, 4, 1], rank={9: 2, 4: 2, 1: 2})
    assert [gap.function for gap in tied] == [1, 4, 9]  # equal ranks: by address
    assert snapshot.gaps_in([4, 1], rank={}) == snapshot.gaps_in([4, 1])  # an empty rank is address order
