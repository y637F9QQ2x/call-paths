"""bn_adapter against the fake Binary Ninja API: reading, caching and showing."""

from __future__ import annotations

import threading

import binaryninja as bn
import pytest

from call_paths import bn_adapter as adapter
from call_paths.core.errors import SearchCancelled
from call_paths.core.models import Connection, PathReport

ST = bn.SymbolType


# ------------------------------------------------------------------ reading


def test_snapshot_of_the_sample_program(program):
    snapshot = adapter.build_snapshot(program.view, merge_thunks=False)
    graph = snapshot.graph
    assert snapshot.function_count == 14
    assert snapshot.import_count == 6
    assert snapshot.call_site_count == 23
    assert snapshot.unresolved_count == 1  # main's indirect call
    assert snapshot.error_count == 0 and not snapshot.truncated
    assert graph.node_count == 20 and graph.edge_count == 20
    assert graph.successors(program["main"]) == (program["parse_args"], program["handle_client"], program["cleanup"])
    assert graph.has_edge(program["read_packet"], program["recv"])
    assert graph.has_edge(program["strcpy"], program["strcpy_extern"])
    assert graph.has_self_loop(program["walk_tree"])
    assert not graph.has_node(0x7FFF0000)  # a target with neither a function nor a symbol
    assert snapshot.names[program["recv"]] == "WS2_32!recv"
    assert snapshot.names[program["copy_field"]] == "copy_field"
    assert snapshot.aliases[program["copy_field"]] == ("copy_field(char*, char const*)", "_Z10copy_fieldPcPKc")
    # The PLT stub carries an imported-function symbol, so it is marked as an import too.
    assert snapshot.kinds == {program[name]: "import" for name in
                              ("recv", "memcpy", "sprintf", "free", "system", "strcpy_extern", "strcpy")}
    assert snapshot.thunks == {program["strcpy"]: program["strcpy_extern"]} and not snapshot.merged
    assert snapshot.outside_count == 1  # log_msg's call to 0x7fff0000
    assert snapshot.unresolved_sites == {program["main"]: (0x401040,)}
    assert snapshot.kind(program["main"]) == "function"
    assert snapshot.sites[(program["handle_client"], program["log_msg"])] == (0x401230, 0x401238)
    assert snapshot.sites_for([program["main"], program["handle_client"]]) == {
        (program["main"], program["handle_client"]): (0x401020,)
    }
    assert snapshot.label(program["main"]) == "main @ 0x401000"


def test_snapshot_without_imports(program):
    snapshot = adapter.build_snapshot(program.view, include_imports=False)
    assert snapshot.import_count == 0 and snapshot.kinds == {program["strcpy"]: "import"}
    assert snapshot.excluded_import_calls == 6 and not snapshot.merged  # the stub's only target is excluded
    assert snapshot.graph.node_count == 14
    assert snapshot.graph.has_edge(program["copy_field"], program["strcpy"])  # the thunk is a function


def test_function_symbols_at_non_function_addresses_become_function_nodes(program):
    program.view.add_symbol(0x700000, "lazy_helper", ST.FunctionSymbol)
    program.view.add_symbol(0x700100, "g_table", ST.DataSymbol)
    program.view.add_call(program["orphan"], 0x401C10, 0x700000, 0x700100)
    snapshot = adapter.build_snapshot(program.view)
    assert snapshot.graph.has_edge(program["orphan"], 0x700000)
    assert snapshot.kind(0x700000) == "function"
    assert not snapshot.graph.has_node(0x700100)


def test_broken_api_calls_are_counted_not_raised(program):
    view = program.view
    view.broken_call_sites.add(program["process"])
    view.broken_callees.add(0x401010)
    view.broken_symbol_lookups.add(program["recv"])
    view.broken_symbols.add(program["cleanup"])
    snapshot = adapter.build_snapshot(view)
    assert snapshot.error_count == 2
    assert not snapshot.graph.successors(program["process"])
    assert not snapshot.graph.has_edge(program["main"], program["parse_args"])
    assert not snapshot.graph.has_node(program["recv"])
    # Function.name goes through the symbol too (as in the real API), so the sub_ name is used.
    assert snapshot.names[program["cleanup"]] == "sub_401900"
    assert snapshot.graph.has_edge(program["handle_client"], program["process"])


def test_functions_without_usable_start_are_skipped(program):
    program.view.broken_starts.add(program["orphan"])
    snapshot = adapter.build_snapshot(program.view, merge_thunks=False)
    assert not snapshot.graph.has_node(program["orphan"])
    assert snapshot.function_count == 13


def test_duplicate_functions_at_one_address_collapse(program, monkeypatch):
    original = type(program.view).functions.fget

    def doubled(view):
        functions = original(view)
        return functions + functions[:3]

    monkeypatch.setattr(type(program.view), "functions", property(doubled))
    assert adapter.build_snapshot(program.view, merge_thunks=False).function_count == 14


def test_graph_caps_mark_the_snapshot_truncated(program):
    small = adapter.build_snapshot(program.view, max_nodes=16, merge_thunks=False)
    assert small.truncated and small.graph.node_count <= 16
    tiny = adapter.build_snapshot(program.view, max_nodes=5)
    assert tiny.truncated and tiny.graph.node_count == 5 and tiny.graph.edge_count == 0
    edges = adapter.build_snapshot(program.view, max_edges=3)
    assert edges.truncated and edges.graph.edge_count == 3


def test_sites_per_edge_are_capped(program):
    for index in range(10):
        program.view.add_call(program["main"], 0x401050 + index, program["cleanup"])
    snapshot = adapter.build_snapshot(program.view, max_sites_per_edge=4)
    assert len(snapshot.sites[(program["main"], program["cleanup"])]) == 4


def test_build_can_be_cancelled_and_reports_progress(program):
    messages = []
    adapter.build_snapshot(program.view, progress=messages.append)
    assert messages[0].startswith("Call Paths: reading calls") and messages[-1] == "Call Paths: call graph ready"
    with pytest.raises(SearchCancelled):
        adapter.build_snapshot(program.view, should_stop=lambda: True)

    def broken_progress(text: str) -> None:
        raise RuntimeError("UI gone")

    assert adapter.build_snapshot(program.view, progress=broken_progress).function_count == 13  # one thunk merged


def test_cancel_is_checked_inside_a_function_with_many_call_sites():
    view = bn.FakeBinaryView()
    view.add_function(0x1000, "big", size=0x1000)
    view.add_function(0x9000, "callee")
    for index in range(600):
        view.add_call(0x1000, 0x1004 + index * 4, 0x9000)
    assert adapter.build_snapshot(view).call_site_count == 600

    view.api_calls.clear()

    def stop() -> bool:
        return view.api_calls.get("get_callees", 0) > 0  # true once the call sites are being read

    with pytest.raises(SearchCancelled):
        adapter.build_snapshot(view, should_stop=stop)
    assert view.api_calls["get_callees"] == adapter._SITE_CANCEL_EVERY  # stopped inside the one function


def test_function_names_fallbacks(program):
    func = program.function("main")
    assert adapter.function_names(func) == ("main", ())

    class NoSymbol:
        start = 0x1234
        name = ""

        @property
        def symbol(self):
            raise RuntimeError("gone")

    assert adapter.function_names(NoSymbol()) == ("sub_1234", ())

    class BytesName:
        start = 0x10
        symbol = None
        name = b"bytes_name"

    assert adapter.function_names(BytesName()) == ("bytes_name", ())

    class BadName:
        start = 0x20
        symbol = None

        @property
        def name(self):
            raise RuntimeError("gone")

    assert adapter.function_names(BadName()) == ("sub_20", ())


def test_session_keys():
    view = bn.FakeBinaryView()
    assert adapter.session_key(view) == view.file.session_id

    class NoFile:
        pass

    lonely = NoFile()
    assert adapter.session_key(lonely) == id(lonely)

    class BoolSession:
        class file:
            session_id = True

    assert adapter.session_key(BoolSession) == id(BoolSession)


# ------------------------------------------------------------------ caching


def test_snapshots_are_cached_per_session(program):
    first = adapter.get_snapshot(program.view)
    assert adapter.get_snapshot(program.view) is first
    assert adapter.cached_snapshot_count() == 1
    assert adapter.get_snapshot(program.view, include_imports=False) is not first
    assert adapter.get_snapshot(program.view, use_cache=False) is not adapter.get_snapshot(program.view)


def test_a_changed_function_list_invalidates_the_cache(program):
    first = adapter.get_snapshot(program.view)
    program.view.add_function(0x402000, "new_function")
    second = adapter.get_snapshot(program.view)
    assert second is not first and second.graph.has_node(0x402000)


def test_invalidate_and_clear(program):
    first = adapter.get_snapshot(program.view)
    assert adapter.invalidate(program.view) is True
    assert adapter.invalidate(program.view) is False
    assert adapter.get_snapshot(program.view) is not first
    adapter.clear_cache()
    assert adapter.cached_snapshot_count() == 0


def test_cache_keeps_only_the_most_recent_sessions(program):
    views = [program.view] + [bn.FakeBinaryView() for _ in range(adapter.SNAPSHOT_CACHE_SIZE + 1)]
    for view in views:
        adapter.get_snapshot(view)
    assert adapter.cached_snapshot_count() == adapter.SNAPSHOT_CACHE_SIZE


def test_waiting_for_another_build_can_be_cancelled(program, monkeypatch):
    monkeypatch.setattr(adapter, "_LOCK_POLL_SECONDS", 0.01)
    lock = adapter._build_lock(adapter.session_key(program.view))
    lock.acquire()
    try:
        with pytest.raises(SearchCancelled):
            adapter.get_snapshot(program.view, should_stop=lambda: True)
    finally:
        lock.release()
    assert adapter.get_snapshot(program.view).function_count == 13


def test_concurrent_requests_share_one_build(program):
    results = []
    threads = [threading.Thread(target=lambda: results.append(adapter.get_snapshot(program.view))) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(results) == 4 and all(result is results[0] for result in results)
    assert program.view.api_calls["get_callees"] == 23  # the call sites were read once


def test_build_locks_are_bounded(monkeypatch):
    monkeypatch.setattr(adapter, "_MAX_BUILD_LOCKS", 3)
    for key in range(10):
        adapter._build_lock(key)
    assert len(adapter._BUILD_LOCKS) <= 3


# ------------------------------------------------------------------ showing


def report_for(program) -> PathReport:
    snapshot = adapter.build_snapshot(program.view)
    path = (program["main"], program["handle_client"], program["read_packet"], program["recv"])
    connection = Connection(program["handle_client"], program["recv"], program["system"],
                            (program["handle_client"], program["read_packet"], program["recv"]),
                            (program["handle_client"], program["process"], program["run_cmd"], program["system"]))
    return PathReport(title="Sample", paths=(path,), connections=(connection,), names=snapshot.names,
                      kinds=snapshot.kinds, sites=snapshot.sites)


def test_link_format():
    assert adapter.link_for(0x401000) == "binaryninja://?expr=0x401000"


def test_show_report_uses_the_view_and_links(program):
    adapter.show_report(program.view, report_for(program))
    (shown,) = bn.reports
    assert shown["kind"] == "markdown" and shown["view"] is program.view and shown["title"] == "Sample"
    assert "[main](binaryninja://?expr=0x401000)" in shown["contents"]
    assert "main @ 0x401000" in shown["plaintext"]


def test_show_report_falls_back_to_the_module_function(program):
    class Headless:
        pass

    adapter.show_report(Headless(), PathReport(title=""))
    assert bn.reports[-1]["view"] is None and bn.reports[-1]["title"] == "Call Paths"


def test_flow_graph_structure(program):
    report = report_for(program)
    graph = adapter.build_flow_graph(report)
    nodes = {node.lines[0].address: node for node in graph.nodes}
    assert set(nodes) == set(report.nodes())
    main = nodes[program["main"]]
    tokens = main.lines[0].tokens
    assert tokens[0].type == bn.InstructionTextTokenType.CodeSymbolToken and tokens[0].value == program["main"]
    assert tokens[2].text == "0x401000"
    assert main.highlight == bn.HighlightStandardColor.GreenHighlightColor
    assert nodes[program["system"]].highlight == bn.HighlightStandardColor.RedHighlightColor
    assert nodes[program["handle_client"]].highlight == bn.HighlightStandardColor.YellowHighlightColor
    assert nodes[program["recv"]].highlight == bn.HighlightStandardColor.YellowHighlightColor  # end and source
    assert nodes[program["process"]].highlight == bn.HighlightStandardColor.NoHighlightColor
    assert "(import)" in nodes[program["recv"]].text()
    edges = {(source, edge.target.lines[0].address) for source, node in nodes.items() for edge in node.outgoing_edges}
    assert edges == set(report.edges())
    assert all(edge.type == bn.BranchType.UnconditionalBranch for node in graph.nodes for edge in node.outgoing_edges)


def test_flow_graph_of_unnamed_nodes():
    graph = adapter.build_flow_graph(PathReport(title="x", paths=((1, 2),)))
    assert [node.lines[0].tokens[0].text for node in graph.nodes] == ["sub_1", "sub_2"]


def test_show_graph(program):
    adapter.show_graph(program.view, report_for(program))
    assert bn.reports[-1]["kind"] == "graph" and bn.reports[-1]["view"] is program.view

    class Headless:
        pass

    adapter.show_graph(Headless(), PathReport(title="", paths=((1,),)))
    assert bn.reports[-1]["view"] is None and bn.reports[-1]["title"] == "Call Paths"


def test_symbol_failures_and_import_aliases(program):
    class Flaky(bn.FakeSymbol):
        @property
        def short_name(self):
            raise RuntimeError("demangler crashed")

    class NoType(bn.FakeSymbol):
        @property
        def type(self):
            raise RuntimeError("type unavailable")

    view = program.view
    view._symbols[program["free"]] = Flaky(ST.ImportAddressSymbol, program["free"], "free")
    view._symbols[program["sprintf"]] = NoType(ST.ImportAddressSymbol, program["sprintf"], "sprintf")
    view.add_symbol(program["memcpy"], "memcpy", ST.ImportedFunctionSymbol, full_name="msvcrt!memcpy",
                    raw_name="__imp_memcpy")
    snapshot = adapter.build_snapshot(view)
    assert snapshot.names[program["free"]] == "sub_500028"  # no usable name: falls back to an address name
    assert not snapshot.graph.has_node(program["sprintf"])  # unknown symbol type: not a call target
    assert snapshot.aliases[program["memcpy"]] == ("msvcrt!memcpy", "__imp_memcpy")


def test_import_symbol_lookups_are_cached(program):
    for index, caller in enumerate(("main", "process", "orphan")):
        program.view.add_call(program[caller], program[caller] + 0x30 + index, program["free"])
    adapter.build_snapshot(program.view)
    # one lookup per distinct non-function target: 6 imports plus the unknown 0x7fff0000
    assert program.view.api_calls["get_symbol_at"] == 7


def test_non_integer_targets_are_ignored(program):
    program.view.add_call(program["orphan"], 0x401C08, "bogus", program["main"])  # type: ignore[arg-type]
    snapshot = adapter.build_snapshot(program.view)
    assert snapshot.graph.successors(program["orphan"]) == (program["main"],)


def test_build_lock_eviction_never_drops_a_held_lock(monkeypatch):
    monkeypatch.setattr(adapter, "_MAX_BUILD_LOCKS", 2)
    held = adapter._build_lock(1000)
    held.acquire()
    try:
        for key in range(1001, 1006):
            adapter._build_lock(key)
        assert adapter._BUILD_LOCKS.get(1000) is held
    finally:
        held.release()


def test_out_of_range_addresses_from_the_api_are_ignored(program):
    view = program.view
    view.add_call(program["orphan"], 0x401C04, -5, 1 << 64, True, program["main"])  # type: ignore[arg-type]
    huge = view.add_function(1 << 65, "impossible")
    view.add_call(1 << 65, (1 << 65) + 4, program["main"])
    view.calls[(program["orphan"], -8)] = [program["main"]]
    snapshot = adapter.build_snapshot(view)
    assert snapshot.graph.successors(program["orphan"]) == (program["main"],)
    assert not snapshot.graph.has_node(1 << 65) and huge.start == 1 << 65
    assert snapshot.error_count == 1  # the call site at a negative address
