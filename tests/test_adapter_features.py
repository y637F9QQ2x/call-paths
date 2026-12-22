"""bn_adapter: change tracking, analysis state, thunks, references, gaps, entry points and edge kinds."""

from __future__ import annotations

import weakref

import binaryninja as bn
import pytest

from call_paths import bn_adapter as adapter
from call_paths.core.errors import SearchCancelled
from call_paths.core.models import PathReport

ST = bn.SymbolType
AS = bn.AnalysisState


def small_view() -> bn.FakeBinaryView:
    view = bn.FakeBinaryView()
    view.add_function(0x1000, "main")
    view.add_function(0x2000, "helper")
    view.add_function(0x3000, "leaf")
    view.add_call(0x1000, 0x1004, 0x2000)
    view.add_call(0x2000, 0x2004, 0x3000)
    return view


# ----------------------------------------------------------------- caching


def test_a_rename_invalidates_the_cached_graph(program):
    first, reused = adapter.fetch_snapshot(program.view)
    assert not reused and first.watched and len(program.view.notifications) == 1
    again, reused = adapter.fetch_snapshot(program.view)
    assert again is first and reused
    program.view.rename(program["parse_header"], "parse_http_header")
    renamed, reused = adapter.fetch_snapshot(program.view)
    assert renamed is not first and not reused
    assert renamed.names[program["parse_header"]] == "parse_http_header"
    assert len(program.view.notifications) == 1  # the watcher is reused, not registered twice


@pytest.mark.parametrize("event", ["function_updated", "function_added", "symbol_added", "data_var_updated"])
def test_analysis_events_invalidate_the_cached_graph(program, event):
    first = adapter.get_snapshot(program.view)
    program.view.notify(event, None)
    assert adapter.get_snapshot(program.view) is not first


def test_a_new_call_inside_an_existing_function_is_seen(program):
    adapter.get_snapshot(program.view)
    program.view.add_call(program["orphan"], 0x401C20, program["main"])
    program.view.notify("function_updated", program.function("orphan"))
    assert adapter.get_snapshot(program.view).graph.has_edge(program["orphan"], program["main"])


def test_without_notifications_names_are_compared(program):
    program.view.broken_notifications = True
    first, _ = adapter.fetch_snapshot(program.view)
    assert not first.watched and not program.view.notifications
    assert adapter.fetch_snapshot(program.view) == (first, True)
    program.view._functions[program["cleanup"]]._symbol = bn.FakeSymbol(ST.FunctionSymbol, program["cleanup"], "teardown")
    renamed, reused = adapter.fetch_snapshot(program.view)
    assert not reused and renamed.names[program["cleanup"]] == "teardown"


def test_views_without_weak_references_are_not_watched(monkeypatch, program):
    def no_weakref(obj):
        raise TypeError("cannot create weak reference")

    monkeypatch.setattr(adapter.weakref, "ref", no_weakref)
    snapshot, _ = adapter.fetch_snapshot(program.view)
    assert not snapshot.watched and not program.view.notifications
    assert adapter.fetch_snapshot(program.view)[1] is True  # reused through the name comparison


def test_watchers_are_unregistered_when_entries_go(program, monkeypatch):
    adapter.get_snapshot(program.view)
    assert adapter.invalidate(program.view) and not program.view.notifications
    adapter.get_snapshot(program.view)
    adapter.clear_cache()
    assert not program.view.notifications
    views = [small_view() for _ in range(adapter.SNAPSHOT_CACHE_SIZE + 1)]
    for view in views:
        adapter.get_snapshot(view)
    assert not views[0].notifications and all(view.notifications for view in views[1:])


def test_unregistering_from_a_dead_or_broken_view_is_harmless(program, monkeypatch):
    adapter.get_snapshot(program.view)
    entry = adapter._CACHE[adapter.session_key(program.view)]

    def broken(notify):
        raise RuntimeError("view closing")

    monkeypatch.setattr(program.view, "unregister_notification", broken)
    adapter._release(entry)  # does not raise
    dead = adapter._Entry(entry.snapshot, entry.watcher, weakref.ref(bn.FakeBinaryView()))
    adapter._release(dead)
    adapter._release(None)


def test_another_view_of_the_same_session_gets_its_own_graph(program):
    first = adapter.get_snapshot(program.view)
    other = small_view()
    other.file = program.view.file  # e.g. the Raw view next to the ELF view
    second = adapter.get_snapshot(other)
    assert second is not first and second.function_count == 3
    assert not program.view.notifications and other.notifications


def test_the_cache_off_registers_nothing(program):
    snapshot, reused = adapter.fetch_snapshot(program.view, use_cache=False)
    assert not reused and not snapshot.watched and not program.view.notifications
    assert adapter.cached_snapshot_count() == 0


# ---------------------------------------------------------------- analysis


def test_a_graph_read_during_analysis_is_marked_and_not_cached(program):
    program.view.analysis_script = [bn.AnalysisProgress(AS.AnalyzeState, 3, 9)]
    snapshot, _ = adapter.fetch_snapshot(program.view)
    assert snapshot.analysis_state == "Analyzing (3/9)"
    assert adapter.cached_snapshot_count() == 0 and not program.view.notifications
    assert adapter.fetch_snapshot(program.view)[0] is not snapshot


def test_analysis_status_texts(program):
    view = program.view
    assert adapter.analysis_status(view) == ""
    view.analysis_script = [bn.AnalysisProgress(AS.HoldState, 0, 0)]
    assert adapter.analysis_status(view) == "Hold"

    class Broken:
        @property
        def analysis_progress(self):
            raise RuntimeError("closed")

    assert adapter.analysis_status(Broken()) == ""

    class Progress:
        state = "weird"

        def __str__(self):
            raise RuntimeError("no text")

    class Odd:
        analysis_progress = Progress()

    assert adapter.analysis_status(Odd()) == "weird"


def test_waiting_for_analysis(program):
    view = program.view
    view.analysis_script = [
        bn.AnalysisProgress(AS.DiscoveryState, 0, 0),
        bn.AnalysisProgress(AS.AnalyzeState, 5, 9),
        bn.AnalysisProgress(AS.IdleState, 0, 0),
    ]
    messages = []
    assert adapter.wait_for_analysis(view, progress=messages.append, poll_seconds=0) == ""
    assert messages == [
        "Call Paths: waiting for analysis to finish (Discovery); cancel to stop",
        "Call Paths: waiting for analysis to finish (Analyzing (5/9)); cancel to stop",
    ]
    view.analysis_script = [bn.AnalysisProgress(AS.HoldState, 0, 0)]
    assert adapter.wait_for_analysis(view, poll_seconds=0) == "Hold"  # a paused analysis is not waited for
    view.analysis_script = [bn.AnalysisProgress(AS.ExtendedAnalyzeState, 0, 0)]
    with pytest.raises(SearchCancelled):
        adapter.wait_for_analysis(view, should_stop=lambda: True, poll_seconds=0)

    class Broken:
        @property
        def analysis_progress(self):
            raise RuntimeError("closed")

    assert adapter.wait_for_analysis(Broken()) == ""


def test_skipped_functions_are_recorded(program):
    view = program.view
    view.skipped_functions[program["process"]] = bn.AnalysisSkipReason.ExceedFunctionSizeSkipReason
    view.skipped_functions[program["orphan"]] = bn.AnalysisSkipReason.NoSkipReason
    view.broken_skip_checks.add(program["cleanup"])
    snapshot = adapter.build_snapshot(view)
    assert snapshot.skipped == {program["process"]: "too large", program["orphan"]: ""}


# ------------------------------------------------------------ call targets


def test_calls_into_function_bodies_and_outside_every_function(program):
    view = program.view
    view.add_call(program["orphan"], 0x401C10, program["walk_tree"] + 8)  # into the middle of walk_tree
    view.add_call(program["orphan"], 0x401C14, program["orphan"] + 0x20)  # into its own body
    snapshot = adapter.build_snapshot(view)
    assert snapshot.graph.successors(program["orphan"]) == (program["walk_tree"],)
    assert snapshot.sites[(program["orphan"], program["walk_tree"])] == (0x401C10,)
    assert snapshot.outside_count == 1  # 0x7fff0000 from log_msg; the self call is not missing information


def test_containing_function_lookups_may_fail(program, monkeypatch):
    program.view.add_call(program["orphan"], 0x401C10, program["walk_tree"] + 8)

    def broken(address, plat=None):
        raise RuntimeError("closed")

    monkeypatch.setattr(program.view, "get_functions_containing", broken)
    snapshot = adapter.build_snapshot(program.view)
    assert not snapshot.graph.successors(program["orphan"]) and snapshot.outside_count == 2


def test_unresolved_sites_are_kept_per_caller(program, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_UNRESOLVED_PER_FUNCTION", 2)
    for offset in range(3):
        program.view.add_call(program["process"], 0x401440 + offset)
    snapshot = adapter.build_snapshot(program.view)
    assert snapshot.unresolved_sites[program["process"]] == (0x401440, 0x401441)
    assert snapshot.unresolved_count == 4


# ------------------------------------------------------------------ thunks


def test_plt_stubs_are_merged_into_their_import(program):
    snapshot = adapter.build_snapshot(program.view)
    stub, extern = program["strcpy"], program["strcpy_extern"]
    assert snapshot.merged == {stub: extern} and snapshot.thunks == {stub: extern}
    assert not snapshot.graph.has_node(stub)
    assert snapshot.graph.has_edge(program["copy_field"], extern)
    assert snapshot.sites[(program["copy_field"], extern)] == (0x401610,)
    assert snapshot.canonical(stub) == extern and snapshot.kind(extern) == "import"
    assert snapshot.function_count == 13 and snapshot.import_count == 6


def test_jump_thunks_found_by_binary_ninja_are_merged_with_their_names():
    view = small_view()
    view.add_function(0x4000, "j_leaf", raw_name="j_leaf_raw")
    view.add_call(0x4000, 0x4000, 0x3000)
    view.add_call(0x1000, 0x1008, 0x4000)
    view.thunk_starts.add(0x4000)
    view.add_function(0x5000, "j_j_leaf")  # a thunk to a thunk
    view.add_call(0x5000, 0x5000, 0x4000)
    view.add_call(0x2000, 0x2008, 0x5000)
    view.thunk_starts.add(0x5000)
    view.add_code_ref(0x4000, 0x2000, 0x200C)
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert snapshot.merged == {0x4000: 0x3000, 0x5000: 0x3000}
    assert set(snapshot.graph.edges()) == {(0x1000, 0x2000), (0x2000, 0x3000), (0x1000, 0x3000)}
    assert snapshot.aliases[0x3000] == ("j_leaf", "j_leaf_raw", "j_j_leaf")
    assert snapshot.sites[(0x2000, 0x3000)] == (0x2004, 0x2008)
    assert not snapshot.edge_kinds  # the reference to the thunk became part of a call edge


def test_thunk_detection_needs_one_target_and_a_thunk_body():
    view = small_view()
    view.add_function(0x4000, "wrapper")  # calls leaf once but is not a thunk
    view.add_call(0x4000, 0x4004, 0x3000)
    view.add_function(0x5000, "broken")
    view.add_call(0x5000, 0x5004, 0x3000)
    view.broken_thunk_checks.add(0x5000)
    view.add_function(0x6000, "self_thunk")
    view.add_call(0x6000, 0x6000, 0x6000)
    view.thunk_starts.add(0x6000)
    view.add_function(0x7000, "two_targets")
    view.add_call(0x7000, 0x7000, 0x3000, 0x2000)
    view.thunk_starts.add(0x7000)
    snapshot = adapter.build_snapshot(view)
    assert not snapshot.thunks and not snapshot.merged


def test_merging_can_be_switched_off(program):
    snapshot = adapter.build_snapshot(program.view, merge_thunks=False)
    assert snapshot.thunks == {program["strcpy"]: program["strcpy_extern"]} and not snapshot.merged
    assert snapshot.kind(program["strcpy"]) == "import"


def test_a_merge_with_a_reference_edge_keeps_its_kind():
    view = small_view()
    view.add_function(0x4000, "j_leaf")
    view.add_call(0x4000, 0x4000, 0x3000)
    view.thunk_starts.add(0x4000)
    view.add_code_ref(0x4000, 0x1000, 0x100C)  # main takes the thunk's address
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert snapshot.edge_kinds == {(0x1000, 0x3000): "reference"}
    assert snapshot.reference_count == 1


# -------------------------------------------------------------- references


def test_address_taken_functions_get_reference_edges():
    view = small_view()
    view.add_function(0x4000, "worker")
    view.add_function(0x5000, "CreateThread_caller")
    view.add_code_ref(0x4000, 0x5000, 0x5008)  # lea rcx, worker
    view.add_code_ref(0x3000, 0x2000, 0x2004)  # the call instruction itself is not a reference
    view.add_code_ref(0x3000, 0x3000, 0x3008)  # a function taking its own address
    view.add_code_ref(0x3000, 0x9999, 0x9999)  # code outside every function
    view.add_function(0x6000, "dispatch")
    view.data_vars[0x8000] = 0x20
    view.data_refs[0x2000] = [0x8008]  # the table at 0x8000 holds helper
    view.add_code_ref(0x8000, 0x6000, 0x6010)  # dispatch loads the table
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert snapshot.edge_kinds == {(0x5000, 0x4000): "reference", (0x6000, 0x2000): "reference"}
    assert snapshot.sites[(0x5000, 0x4000)] == (0x5008,) and snapshot.sites[(0x6000, 0x2000)] == (0x6010,)
    assert snapshot.reference_count == 2 and snapshot.include_references
    assert snapshot.graph.edge_count == 4
    assert "get_code_refs" not in small_view().api_calls
    plain = adapter.build_snapshot(view)
    assert not plain.edge_kinds and plain.graph.edge_count == 2


def test_a_call_edge_is_not_turned_into_a_reference():
    view = small_view()
    view.add_code_ref(0x2000, 0x1000, 0x1010)  # main also stores helper's address
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert not snapshot.edge_kinds and snapshot.sites[(0x1000, 0x2000)] == (0x1004,)


def test_reference_failures_are_counted(monkeypatch):
    view = small_view()
    view.broken_refs.add(0x2000)
    view.data_refs[0x3000] = [0x8000]

    def broken_var(address):
        raise RuntimeError("no data var")

    monkeypatch.setattr(view, "get_data_var_at", broken_var)
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert snapshot.error_count == 1


def test_references_stop_at_the_edge_limit():
    view = small_view()
    view.add_function(0x4000, "a")
    view.add_function(0x5000, "b")
    view.add_code_ref(0x4000, 0x5000, 0x5004)
    view.add_code_ref(0x5000, 0x4000, 0x4004)
    snapshot = adapter.build_snapshot(view, include_references=True, max_edges=3)
    assert snapshot.truncated and snapshot.graph.edge_count == 3


def test_reference_sources_with_broken_functions():
    class Gone:
        @property
        def start(self):
            raise RuntimeError("gone")

    class Ref:
        address = 0x10
        function = Gone()

    view = small_view()
    view.code_refs[0x3000] = []
    original = view.get_code_refs

    def refs(address, length=None, max_items=None):
        if address == 0x3000:
            return iter([Ref()])
        return original(address)

    view.get_code_refs = refs  # type: ignore[method-assign]
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert not snapshot.edge_kinds


# --------------------------------------------------------------- queries


def test_entry_points_and_exports(program):
    view = program.view
    view.entry_starts = [program["main"], 0x999999]
    view.add_symbol(program["handle_client"], "handle_client", ST.FunctionSymbol, binding=bn.SymbolBinding.GlobalBinding)
    view.add_symbol(program["cleanup"], "cleanup", ST.FunctionSymbol, binding=bn.SymbolBinding.WeakBinding)
    view.add_symbol(program["orphan"], "orphan", ST.FunctionSymbol, binding=bn.SymbolBinding.LocalBinding)
    view.add_symbol(program["strcpy"], "strcpy", ST.FunctionSymbol, binding=bn.SymbolBinding.GlobalBinding)
    snapshot = adapter.build_snapshot(view)
    assert adapter.entry_points(view, snapshot) == {
        program["main"]: "entry point", program["handle_client"]: "export", program["cleanup"]: "export",
    }  # the merged strcpy stub maps to an import, which is no starting point
    assert adapter.entry_points(view, snapshot, exports=False) == {program["main"]: "entry point"}
    view.entry_starts = []
    assert adapter.entry_points(view, snapshot, exports=False) == {}


ELF_EXEC = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00" + bytes(46)
PE_DLL = b"MZ" + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\x00\x00" + bytes(18) + (0x2102).to_bytes(2, "little")


def test_image_info_reads_the_file_header_from_the_parent_view():
    view = small_view()
    assert adapter.image_info(view) == adapter.UNKNOWN_IMAGE  # no view holds the file's bytes
    view.parent = bn.FakeBinaryView(ELF_EXEC, start=0)
    assert (adapter.image_info(view).format, adapter.image_info(view).kind) == ("ELF", "executable")
    view.parent = bn.FakeBinaryView(PE_DLL, start=0x10000)  # a raw view need not start at 0
    assert adapter.image_info(view).describe() == "PE DLL"


def test_image_info_falls_back_to_the_raw_view():
    view = small_view()
    view.file.raw = bn.FakeBinaryView(PE_DLL, start=0)
    assert adapter.image_info(view).kind == "library"
    view.parent = bn.FakeBinaryView(b"\x00" * 64, start=0)  # a parent of unknown format: the Raw view decides
    assert adapter.image_info(view).kind == "library"
    view.file.raw = view.parent  # the same view twice is read once
    reads = []
    original = view.parent.read
    view.parent.read = lambda address, length: reads.append(address) or original(address, length)
    assert adapter.image_info(view) == adapter.UNKNOWN_IMAGE and reads == [0]


def test_image_info_survives_broken_views(monkeypatch):
    view = small_view()

    def broken(self):
        raise RuntimeError("no parent")

    monkeypatch.setattr(type(view), "parent_view", property(broken))
    view.file.raw = bn.FakeBinaryView(ELF_EXEC[:17], start=0)  # truncated: a header error
    info = adapter.image_info(view)
    assert not info.known and info.reason.startswith("unreadable header: ELF header: the file ends")

    class NoStart:
        @property
        def start(self):
            raise RuntimeError("closed")

        def read(self, address, length):
            return ELF_EXEC[address : address + length]

    view.file.raw = NoStart()
    assert adapter.image_info(view).kind == "executable"
    view.file.raw = bn.FakeBinaryView(b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x04\x00" + bytes(46), start=0)
    assert adapter.image_info(view) == adapter.ImageInfo("ELF", "", "ELF type 4")  # a known format, unknown kind


def test_flow_graph_nodes_show_roles():
    report = PathReport(title="t", paths=((0x1000, 0x2000),), names={0x1000: "main"}, roles={0x1000: "entry point"},
                        label_by="start")
    graph = adapter.build_flow_graph(report)
    texts = ["".join(token.text for token in node.lines[0].tokens) for node in graph.nodes]
    assert texts == ["main  0x1000  (entry point)", "sub_2000  0x2000"]


def test_entry_points_fall_back_to_the_single_entry(program, monkeypatch):
    view = program.view
    snapshot = adapter.build_snapshot(view)

    def broken(self):
        raise RuntimeError("no entries")

    monkeypatch.setattr(type(view), "entry_functions", property(broken))
    monkeypatch.setattr(type(view), "entry_function", property(lambda self: program.function("main")))
    monkeypatch.setattr(view, "get_symbols_of_type", lambda sym_type: (_ for _ in ()).throw(RuntimeError("x")))
    assert adapter.entry_points(view, snapshot) == {program["main"]: "entry point"}
    monkeypatch.setattr(type(view), "entry_function", property(broken))
    assert adapter.entry_points(view, snapshot) == {}

    class BadFunction:
        @property
        def start(self):
            raise RuntimeError("gone")

    class BadSymbol:
        @property
        def binding(self):
            raise RuntimeError("gone")

    monkeypatch.setattr(type(view), "entry_functions", property(lambda self: [BadFunction()]))
    monkeypatch.setattr(view, "get_symbols_of_type", lambda sym_type: [BadSymbol()])
    assert adapter.entry_points(view, snapshot) == {}


def test_referenced_functions(program):
    view = program.view
    snapshot = adapter.build_snapshot(view)
    assert adapter.referenced_addresses(view, 0x401220) == [program["process"]]
    assert adapter.referenced_function(view, 0x401220, snapshot) == program["process"]
    assert adapter.referenced_function(view, 0x401610, snapshot) == program["strcpy_extern"]  # through the thunk
    view.add_code_ref(program["visit_node"], program["main"], 0x401034)  # main takes visit_node's address
    assert adapter.referenced_function(view, 0x401034, snapshot) == program["visit_node"]
    view.add_symbol(0x600100, "g_string", ST.DataSymbol)
    view.add_code_ref(0x600100, program["main"], 0x401038)  # data is not a code target
    assert adapter.referenced_addresses(view, 0x401038) == []
    assert adapter.referenced_function(view, 0x401038, snapshot) is None
    view.add_code_ref(program["walk_tree"] + 4, program["main"], 0x40103C)  # into a function body
    assert adapter.referenced_function(view, 0x40103C, snapshot) == program["walk_tree"]
    view.add_code_ref(0x700000, program["main"], 0x40103E)
    view.add_symbol(0x700000, "lazy", ST.FunctionSymbol)  # a function symbol outside the graph
    assert adapter.referenced_addresses(view, 0x40103E) == [0x700000]
    assert adapter.referenced_function(view, 0x40103E, snapshot) is None
    assert adapter.referenced_addresses(view, 0x123) == []


def test_referenced_function_lookups_may_fail(program, monkeypatch):
    view = program.view
    snapshot = adapter.build_snapshot(view)

    def broken(*args, **kwargs):
        raise RuntimeError("closed")

    monkeypatch.setattr(view, "get_code_refs_from", broken)
    assert adapter.referenced_addresses(view, 0x401220) == [program["process"]]
    monkeypatch.setattr(view, "get_function_at", broken)
    monkeypatch.setattr(view, "get_symbol_at", broken)
    assert adapter.referenced_addresses(view, 0x401220) == [program["process"]]  # found by containment
    monkeypatch.setattr(view, "get_functions_containing", broken)
    assert adapter.referenced_addresses(view, 0x401220) == []
    assert adapter.referenced_function(view, 0x401220, snapshot) is None
    assert adapter._is_code_target(view, 0x401220) is False


def test_edge_kinds_find_tail_calls(program):
    view = program.view
    view.tail_calls.add(0x401B10)  # run_cmd jumps to system
    snapshot = adapter.build_snapshot(view)
    edges = [(program["run_cmd"], program["system"]), (program["main"], program["handle_client"]), (1, 2)]
    assert adapter.edge_kinds_for(view, snapshot, edges) == {(program["run_cmd"], program["system"]): "tail call"}
    view.broken_il.add(0x401B10)
    assert adapter.edge_kinds_for(view, snapshot, edges) == {}


def test_edge_kinds_keep_reference_edges():
    view = small_view()
    view.add_function(0x4000, "worker")
    view.add_code_ref(0x4000, 0x1000, 0x1010)
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert adapter.edge_kinds_for(view, snapshot, [(0x1000, 0x4000)]) == {(0x1000, 0x4000): "reference"}
    assert adapter._is_tail_call(view, 0x9999, 0x1, {}) is False  # no function there


# ---------------------------------------------------------------- showing


def test_flow_graph_styles_edges_by_kind():
    report = PathReport(title="t", paths=((1, 2, 3),), edge_kinds={(1, 2): "reference", (2, 3): "tail call"})
    graph = adapter.build_flow_graph(report)
    edges = {(node.lines[0].address, edge.target.lines[0].address): edge for node in graph.nodes
             for edge in node.outgoing_edges}
    assert edges[(1, 2)].type == bn.BranchType.UserDefinedBranch
    assert edges[(1, 2)].style.style == bn.EdgePenStyle.DashLine
    assert edges[(2, 3)].style.style == bn.EdgePenStyle.DotLine


def test_flow_graph_without_custom_edge_styles(monkeypatch):
    monkeypatch.delattr(bn, "EdgePenStyle")
    report = PathReport(title="t", paths=((1, 2),), edge_kinds={(1, 2): "reference"})
    (edge,) = [edge for node in adapter.build_flow_graph(report).nodes for edge in node.outgoing_edges]
    assert edge.type == bn.BranchType.UnconditionalBranch
    monkeypatch.undo()

    def failing(*args, **kwargs):
        raise TypeError("old API")

    monkeypatch.setattr(bn, "EdgeStyle", failing)
    assert adapter._edge_style("reference") is None


def test_show_report_appends_a_footer(program):
    adapter.show_report(program.view, PathReport(title="t", paths=((1,),)), footer="*tip*")
    assert bn.reports[-1]["contents"].endswith("\n---\n\n*tip*\n")
    assert "tip" not in bn.reports[-1]["plaintext"]


def test_notification_flags_fall_back_to_everything(monkeypatch):
    assert adapter._notification_flags() == (
        bn.NotificationType.FunctionUpdates | bn.NotificationType.SymbolUpdates
        | bn.NotificationType.DataVariableUpdates
    )
    monkeypatch.setattr(bn, "NotificationType", object())
    assert adapter._notification_flags() is None


def test_function_lookup_by_start():
    functions = [(0x10, "a"), (0x20, "b")]
    assert adapter._function_at(functions, 0x20) == "b"
    assert adapter._function_at(functions, 0x15) is None and adapter._function_at(functions, 0x30) is None


# ------------------------------------------------------------ edge cases


def test_thunk_cycles_do_not_loop():
    view = small_view()
    view.add_function(0x4000, "t1")
    view.add_function(0x5000, "t2")
    view.add_call(0x4000, 0x4000, 0x5000)
    view.add_call(0x5000, 0x5000, 0x4000)
    view.thunk_starts.update({0x4000, 0x5000})
    view.add_call(0x1000, 0x1008, 0x4000)
    snapshot = adapter.build_snapshot(view)
    assert snapshot.merged == {0x4000: 0x5000}  # t2 would merge into itself
    assert snapshot.graph.has_edge(0x1000, 0x5000) and snapshot.graph.has_self_loop(0x5000)


def test_a_reference_becomes_a_call_when_a_thunk_is_merged():
    view = small_view()
    view.add_function(0x4000, "j_leaf")
    view.add_call(0x4000, 0x4000, 0x3000)
    view.thunk_starts.add(0x4000)
    view.add_code_ref(0x3000, 0x1000, 0x100C)  # main takes leaf's address ...
    view.add_call(0x1000, 0x1008, 0x4000)  # ... and calls it through the thunk
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert not snapshot.edge_kinds and snapshot.sites[(0x1000, 0x3000)] == (0x1008,)
    assert snapshot.reference_count == 0


def test_more_failure_paths(program, monkeypatch):
    class Flaky(bn.FakeSymbol):
        @property
        def type(self):
            raise RuntimeError("no type")

    view = program.view
    func = program.function("cleanup")
    func._symbol = Flaky(ST.FunctionSymbol, program["cleanup"], "cleanup")
    view.skipped_functions[program["orphan"]] = bn.AnalysisSkipReason.AlwaysSkipReason
    monkeypatch.setattr(bn.FakeFunction, "analysis_skip_reason",
                        property(lambda self: (_ for _ in ()).throw(RuntimeError("x"))))
    snapshot = adapter.build_snapshot(view)
    assert snapshot.names[program["cleanup"]] == "cleanup" and snapshot.kind(program["cleanup"]) == "function"
    assert snapshot.skipped == {program["orphan"]: ""}
    view.add_symbol(program["main"], "main", ST.FunctionSymbol, binding=bn.SymbolBinding.GlobalBinding)

    class Negative:
        binding = bn.SymbolBinding.GlobalBinding
        address = -1

    monkeypatch.setattr(view, "get_symbols_of_type", lambda sym_type: [Negative(), view.get_symbol_at(program["main"])])
    assert adapter.entry_points(view, snapshot) == {program["main"]: "export"}


def test_referenced_function_when_containment_fails(program, monkeypatch):
    view = program.view
    snapshot = adapter.build_snapshot(view)
    monkeypatch.setattr(adapter, "referenced_addresses", lambda bv, address: [0x77777777])
    original = view.get_functions_containing

    def containing(address, plat=None):
        if address == 0x77777777:
            raise RuntimeError("closed")
        return original(address)

    monkeypatch.setattr(view, "get_functions_containing", containing)
    assert adapter.referenced_function(view, 0x401220, snapshot) is None


def test_a_lost_watcher_falls_back_to_comparing_names(program):
    first = adapter.get_snapshot(program.view)
    entry = adapter._CACHE[adapter.session_key(program.view)]

    class Wrapper:
        pass

    program.view.notifications.clear()  # a dying wrapper unregisters its notifications ...
    entry.view = weakref.ref(Wrapper())  # ... and is gone
    again, reused = adapter.fetch_snapshot(program.view)
    assert again is first and reused and not first.watched
    assert len(program.view.notifications) == 1  # watching again from now on
    program.view.notify("function_updated", None)
    assert adapter.fetch_snapshot(program.view)[0] is not first


def test_a_lost_watcher_with_renamed_functions_rebuilds(program):
    first = adapter.get_snapshot(program.view)
    entry = adapter._CACHE[adapter.session_key(program.view)]
    entry.view = weakref.ref(type("Wrapper", (), {})())
    program.view._functions[program["orphan"]]._symbol = bn.FakeSymbol(ST.FunctionSymbol, program["orphan"], "lonely")
    renamed, reused = adapter.fetch_snapshot(program.view)
    assert renamed is not first and not reused and renamed.names[program["orphan"]] == "lonely"


def test_a_lost_watcher_without_a_new_one(program, monkeypatch):
    adapter.get_snapshot(program.view)
    entry = adapter._CACHE[adapter.session_key(program.view)]
    entry.view = weakref.ref(type("Wrapper", (), {})())
    program.view.broken_notifications = True
    snapshot, reused = adapter.fetch_snapshot(program.view)
    assert reused and not snapshot.watched and entry.watcher is None


def test_views_compare_by_handle():
    class Same:
        def __eq__(self, other):
            return True

    class Broken:
        def __eq__(self, other):
            raise RuntimeError("closed")

    assert adapter._same_view(Same(), object()) and not adapter._same_view(Broken(), object())
    view = small_view()
    assert adapter._same_view(view, view)


def test_tail_call_checks_are_capped(program):
    view = program.view
    view.tail_calls.update({0x401B10, 0x401510})
    snapshot = adapter.build_snapshot(view)
    edges = [(program["parse_header"], program["memcpy"]), (program["run_cmd"], program["system"])]
    assert len(adapter.edge_kinds_for(view, snapshot, edges)) == 2
    assert adapter.edge_kinds_for(view, snapshot, edges, max_checks=1) == {edges[0]: "tail call"}
    assert adapter.edge_kinds_for(view, snapshot, edges, max_checks=0) == {}


# ----------------------------------------------------------- limit reporting


def test_reference_caps_are_counted_and_logged(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_CODE_REFS", 2)
    monkeypatch.setattr(adapter, "MAX_DATA_REFS", 1)
    view = small_view()
    for start in (0x4000, 0x5000, 0x6000):
        view.add_function(start, f"user_{start:x}")
        view.add_code_ref(0x3000, start, start + 8)  # three functions take leaf's address: one over the cap
    view.data_refs[0x2000] = [0x8000, 0x9000]  # two data items point at helper: one over the cap
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert snapshot.capped_reference_targets == 2
    # leaf's code references are helper's call and the three users; only the first two were read.
    assert snapshot.reference_count == 1
    text = adapter.reference_cap_text(snapshot)
    assert text.startswith("The references of at least 2 functions were read only partially")
    assert "at most 2 code and 1 data references each" in text
    assert [message for message in bn.logged("warn") if "read only partially" in message] == [f"Call Paths: {text}"]


def test_reference_lists_at_the_cap_are_not_reported(monkeypatch):
    monkeypatch.setattr(adapter, "MAX_CODE_REFS", 4)
    view = small_view()
    for start in (0x4000, 0x5000, 0x6000):
        view.add_function(start, f"user_{start:x}")
        view.add_code_ref(0x3000, start, start + 8)  # with helper's call exactly the cap: nothing is left out
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert snapshot.capped_reference_targets == 0 and snapshot.reference_count == 3
    assert adapter.reference_cap_text(snapshot) == ""
    assert not bn.logged("warn")


def test_truncation_counts_the_functions_not_read_and_logs_it(program):
    total = len(program.view.functions)
    nodes = adapter.build_snapshot(program.view, max_nodes=5)
    assert nodes.truncated and nodes.unread_functions == total - 5
    text = adapter.truncation_text(nodes)
    assert text.startswith("The call graph reached its size limit and is incomplete.")
    assert "The limit is 5 nodes and " in text
    assert f"The calls of at least {total - 5} functions were not read." in text
    assert f"Call Paths: {text}" in bn.logged("warn")
    edges = adapter.build_snapshot(program.view, max_edges=3)
    assert edges.truncated and 1 <= edges.unread_functions <= total
    assert f"The calls of at least {edges.unread_functions} function" in adapter.truncation_text(edges)
    whole = adapter.build_snapshot(program.view)
    assert not whole.truncated and whole.unread_functions == 0 and adapter.truncation_text(whole) == ""


def test_truncation_while_reading_references_is_explained():
    view = small_view()
    view.add_function(0x4000, "a")
    view.add_function(0x5000, "b")
    view.add_code_ref(0x4000, 0x5000, 0x5004)
    view.add_code_ref(0x5000, 0x4000, 0x4004)
    snapshot = adapter.build_snapshot(view, include_references=True, max_edges=3)
    assert snapshot.truncated and snapshot.unread_functions == 0  # every call was read; references were cut
    assert adapter.truncation_text(snapshot).endswith("Some reference edges were not read.")
    assert any("Some reference edges were not read." in message for message in bn.logged("warn"))


def test_a_failing_log_does_not_break_the_build(program, monkeypatch):
    def broken(text, logger=""):
        raise RuntimeError("no log")

    monkeypatch.setattr(bn, "log_warn", broken)
    assert adapter.build_snapshot(program.view, max_nodes=5).truncated
