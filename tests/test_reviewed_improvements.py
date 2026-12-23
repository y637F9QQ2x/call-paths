"""Reference reading with max_items, cancellable and reported tail-call checks, flow graphs built off the
UI thread, the added input APIs, and Paths To Functions Referencing Here."""

from __future__ import annotations

import binaryninja as bn
import pytest

from call_paths import bn_adapter as adapter
from call_paths import plugin
from call_paths.core.errors import SearchCancelled
from call_paths.core.matching import INPUT_APIS, NameMatcher

MENU = "Call Paths\\"
DATA = 0x700000


def command(name: str) -> dict:
    return bn.PluginCommand.find(MENU + name)


def run(name: str, *args) -> None:
    command(name)["action"](*args)


def last_report() -> dict:
    markdown = [report for report in bn.reports if report["kind"] == "markdown"]
    assert markdown, "no report was shown"
    return markdown[-1]


def errors() -> list[str]:
    return [box["text"] for box in bn.message_boxes if box["icon"] == bn.MessageBoxIcon.ErrorIcon]


@pytest.fixture(autouse=True)
def _registered(registered):
    yield


def small_view() -> bn.FakeBinaryView:
    view = bn.FakeBinaryView()
    view.add_function(0x1000, "main")
    view.add_function(0x2000, "helper")
    view.add_function(0x3000, "leaf")
    view.add_call(0x1000, 0x1004, 0x2000)
    view.add_call(0x2000, 0x2004, 0x3000)
    return view


def with_data(program) -> None:
    """A data item at DATA referenced by copy_field and log_msg."""
    view = program.view
    view.data_vars[DATA] = 0x20
    view.add_code_ref(DATA, program["copy_field"], 0x401618)
    view.add_code_ref(DATA, program["log_msg"], 0x401818)


# ------------------------------------------------------------ max_items


def test_reference_lists_are_requested_with_max_items(monkeypatch):
    view = small_view()
    view.add_function(0x6000, "dispatch")
    view.data_vars[0x8000] = 0x20
    view.data_refs[0x2000] = [0x8008]
    view.add_code_ref(0x8000, 0x6000, 0x6010)
    asked: list[tuple[str, int, object]] = []
    code_refs, data_refs = view.get_code_refs, view.get_data_refs

    def code(addr, length=None, max_items=None):
        asked.append(("code", addr, max_items))
        return code_refs(addr, length, max_items)

    def data(addr, length=None, max_items=None):
        asked.append(("data", addr, max_items))
        return data_refs(addr, length, max_items)

    monkeypatch.setattr(view, "get_code_refs", code)
    monkeypatch.setattr(view, "get_data_refs", data)
    snapshot = adapter.build_snapshot(view, include_references=True)
    assert asked and all(limit is not None for _, _, limit in asked)
    assert {limit for kind, _, limit in asked if kind == "code"} == {adapter.MAX_CODE_REFS + 1}
    assert {limit for kind, _, limit in asked if kind == "data"} == {adapter.MAX_DATA_REFS + 1}
    assert ("code", 0x8000, adapter.MAX_CODE_REFS + 1) in asked  # the table holding helper
    assert snapshot.edge_kinds == {(0x6000, 0x2000): "reference"}  # the same edges as before


# ------------------------------------------------------------ tail calls


def test_tail_call_checks_poll_for_cancellation(program):
    view = program.view
    view.tail_calls.update({0x401B10, 0x401510})
    snapshot = adapter.build_snapshot(view)
    edges = [(program["parse_header"], program["memcpy"]), (program["run_cmd"], program["system"])]
    asked = []

    def never() -> bool:
        asked.append(True)
        return False

    assert len(adapter.edge_kinds_for(view, snapshot, edges, should_stop=never)) == 2
    assert asked  # polled before the first look-up
    with pytest.raises(SearchCancelled):
        adapter.edge_kinds_for(view, snapshot, edges, should_stop=lambda: True)
    # Without call sites to look up, nothing is polled.
    assert adapter.edge_kinds_for(view, snapshot, [], should_stop=lambda: True) == {}


def test_tail_call_polling_interval(program, monkeypatch):
    monkeypatch.setattr(adapter, "_IL_CANCEL_EVERY", 2)
    view = program.view
    snapshot = adapter.build_snapshot(view)
    edges = sorted(snapshot.sites)
    # No tail calls: every edge stops at its first call site, so there is one look-up per edge.
    total = len([edge for edge in edges if edge not in snapshot.edge_kinds and snapshot.sites[edge]])
    assert total > 4
    polls = []
    adapter.edge_kinds_for(view, snapshot, edges, should_stop=lambda: polls.append(1) and False)
    assert len(polls) == (total + 1) // 2


def test_unchecked_tail_call_edges_are_returned(program):
    view = program.view
    view.tail_calls.update({0x401B10, 0x401510})
    snapshot = adapter.build_snapshot(view)
    edges = [(program["parse_header"], program["memcpy"]), (program["run_cmd"], program["system"])]
    unchecked: list = []
    assert adapter.edge_kinds_for(view, snapshot, edges, max_checks=1, unchecked=unchecked) == {
        edges[0]: "tail call"
    }
    assert unchecked == [edges[1]]
    unchecked.clear()
    assert adapter.edge_kinds_for(view, snapshot, edges, max_checks=0, unchecked=unchecked) == {}
    assert unchecked == edges
    unchecked.clear()
    assert len(adapter.edge_kinds_for(view, snapshot, edges, unchecked=unchecked)) == 2 and unchecked == []


def test_tail_call_budget_text():
    assert adapter.tail_call_budget_text(0) == ""
    one = adapter.tail_call_budget_text(1)
    assert one.startswith(f"Tail calls were looked up for at most {adapter.MAX_IL_CHECKS} call sites per report")
    assert "at least 1 edge is shown as a call without that check." in one
    assert "at least 3 edges are shown as calls without that check." in adapter.tail_call_budget_text(3)


def test_reports_note_and_log_the_tail_call_budget(program, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_IL_CHECKS", 1)
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    report = plugin._last_report(program.view)
    (path,) = report.paths
    expected = adapter.tail_call_budget_text(len(path) - 2)  # the first edge is checked, the rest are not
    assert expected.startswith("Tail calls were looked up for at most 1 call sites per report, so at least 3 edges")
    assert expected in report.notes
    assert f"Call Paths: {expected}" in bn.logged("warn")
    assert "Tail calls were looked up" in " ".join(last_report()["plaintext"].split())


def test_reports_within_the_budget_have_no_tail_call_note(program):
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "Tail calls were looked up" not in last_report()["plaintext"]
    assert not [message for message in bn.logged("warn") if "Tail calls" in message]


def test_cancelling_during_tail_call_checks_reports_nothing(program, monkeypatch):
    original = adapter.edge_kinds_for

    def cancelled(bv, snapshot, edges, **kwargs):
        assert kwargs.get("should_stop") is not None  # the task's stopper is passed on
        return original(bv, snapshot, edges, **{**kwargs, "should_stop": lambda: True})

    monkeypatch.setattr(adapter, "edge_kinds_for", cancelled)
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert not bn.reports and not errors()
    assert any("was cancelled" in text for text in bn.logged("info"))


@pytest.mark.parametrize("name, answers, args", [
    ("Sinks Reachable From This Function...", [0, "", False, 10, 12], ("main",)),
    ("Sources To Sinks...", [0, "", 0, "", False, 10, 12], ()),
    ("Paths From Entry Points To This Function...", [plugin.START_WITH_UNCALLED, "", False, 10, 12], ("run_cmd",)),
])
def test_every_search_passes_the_stopper_to_tail_call_checks(program, monkeypatch, name, answers, args):
    seen = []
    original = adapter.edge_kinds_for

    def recorder(bv, snapshot, edges, **kwargs):
        seen.append(kwargs.get("should_stop"))
        return original(bv, snapshot, edges, **kwargs)

    monkeypatch.setattr(adapter, "edge_kinds_for", recorder)
    bn.queue_answers("get_form_input", answers)
    run(name, program.view, *[program.function(item) for item in args])
    assert seen and all(callable(stop) for stop in seen)


def test_recursion_passes_the_stopper_to_tail_call_checks(program, monkeypatch):
    seen = []
    original = adapter.edge_kinds_for

    def recorder(bv, snapshot, edges, **kwargs):
        seen.append(kwargs.get("should_stop"))
        return original(bv, snapshot, edges, **kwargs)

    monkeypatch.setattr(adapter, "edge_kinds_for", recorder)
    run("Recursive Function Groups", program.view)
    assert seen and all(callable(stop) for stop in seen)


# ------------------------------------------------------------ graphs off the UI thread


def _simulate_threads(monkeypatch):
    """Background tasks run as a worker; execute_on_main_thread_and_wait switches to the UI thread."""
    bn.set_ui_enabled(True)
    original_wait = bn.execute_on_main_thread_and_wait
    original_start = bn.BackgroundTaskThread.start

    def on_the_main_thread(func):
        was = bn.is_main_thread()
        bn.set_main_thread(True)
        try:
            original_wait(func)
        finally:
            bn.set_main_thread(was)

    def as_a_worker(self):
        was = bn.is_main_thread()
        bn.set_main_thread(False)
        try:
            original_start(self)
        finally:
            bn.set_main_thread(was)

    monkeypatch.setattr(bn, "execute_on_main_thread_and_wait", on_the_main_thread)
    monkeypatch.setattr(bn.BackgroundTaskThread, "start", as_a_worker)
    calls = []
    for name in ("build_flow_graph", "present_graph"):
        def recorder(*args, _name=name, _original=getattr(adapter, name), **kwargs):
            calls.append((_name, bn.is_main_thread()))
            return _original(*args, **kwargs)

        monkeypatch.setattr(adapter, name, recorder)
    return calls


def test_result_graphs_are_built_on_the_worker(program, monkeypatch):
    calls = _simulate_threads(monkeypatch)
    bn.Settings().set_bool(plugin.SETTING_SHOW_GRAPH, True)
    bn.set_main_thread(True)
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert calls == [("build_flow_graph", False), ("present_graph", True)]
    graph = bn.reports[-1]
    assert graph["kind"] == "graph" and graph["title"] == "Call paths: main to cleanup" and len(graph["graph"]) == 2


def test_show_last_result_builds_the_graph_in_a_task(program, monkeypatch):
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    calls = _simulate_threads(monkeypatch)
    bn.set_main_thread(True)
    started = len(bn.BackgroundTaskThread.started)
    run("Show Last Result as Graph", program.view)
    assert calls == [("build_flow_graph", False), ("present_graph", True)]
    (task,) = bn.BackgroundTaskThread.started[started:]
    assert task.progress_history[0] == "Call Paths: drawing the last result" and task.finished
    assert bn.reports[-1]["kind"] == "graph" and len(bn.reports[-1]["graph"]) == 2
    assert bn.is_main_thread()


def test_present_graph_without_a_view_method(program):
    class Headless:
        pass

    graph = adapter.build_flow_graph(plugin.PathReport(title="t", paths=((1, 2),)))
    adapter.present_graph(Headless(), "t", graph)
    assert bn.reports[-1]["kind"] == "graph" and bn.reports[-1]["view"] is None
    adapter.present_graph(program.view, "u", graph)
    assert bn.reports[-1]["view"] is program.view and bn.reports[-1]["title"] == "u"


# ------------------------------------------------------------ input presets


def test_added_windows_input_apis():
    for name in ("DeviceIoControl", "NtDeviceIoControlFile", "ZwDeviceIoControlFile", "NtReadVirtualMemory",
                 "ZwReadVirtualMemory", "RegEnumValueA", "RegEnumValueW", "NtQueryMultipleValueKey",
                 "ZwQueryMultipleValueKey"):
        assert name in INPUT_APIS, name
    matcher = NameMatcher.from_preset("input_apis")
    assert matcher.matches("KERNEL32!DeviceIoControl") and matcher.matches("__imp_NtReadVirtualMemory")
    assert not matcher.matches("ProbeForRead")  # validates a buffer; produces no input
    labels = [label for label, _, _ in plugin._preset_choices("input_apis")]
    assert labels[0] == f"All input APIs ({len(INPUT_APIS)} names)" and len(INPUT_APIS) == 138


# ------------------------------------------------------------ referencing functions


def test_data_address_is_the_start_of_the_data_item(program):
    with_data(program)
    assert adapter.data_address(program.view, DATA + 8) == DATA
    assert adapter.data_address(program.view, 0x123456) == 0x123456

    class Broken:
        def get_data_var_at(self, address):
            raise RuntimeError("closed")

    assert adapter.data_address(Broken(), 0x10) == 0x10


def test_referencing_functions(program, monkeypatch):
    with_data(program)
    view = program.view
    view.add_code_ref(DATA, program["log_msg"], 0x40181C)  # the same function twice
    view.add_code_ref(DATA, 0x9999, 0x9999)  # outside every function
    found = adapter.referencing_functions(view, DATA)
    assert found == adapter.ReferencingFunctions([program["copy_field"], program["log_msg"]], False, False, 0)
    assert not found.incomplete
    assert adapter.referencing_functions(view, 0x123456) == adapter.ReferencingFunctions([])
    monkeypatch.setattr(adapter, "MAX_CODE_REFS", 2)
    found = adapter.referencing_functions(view, DATA)
    assert found.capped and found.incomplete and len(found.starts) <= 2
    assert adapter.referencing_functions(view, DATA, cap=1).capped is True
    assert adapter.referencing_functions(view, DATA, cap=0).capped is True  # at least one reference is read
    view.broken_refs.add(DATA)
    found = adapter.referencing_functions(view, DATA)
    assert found == adapter.ReferencingFunctions([], unreadable=True) and found.incomplete


def test_referencing_functions_with_broken_references():
    class Gone:
        @property
        def start(self):
            raise RuntimeError("gone")

    class Ref:
        def __init__(self, function):
            self.function = function

    class NoStart:
        start = None

    class View:
        def get_code_refs(self, addr, length=None, max_items=None):
            return iter([Ref(Gone()), Ref(None), Ref(NoStart())])

    # Ref(None) is code outside every function (not a failure); the other two could not be resolved
    found = adapter.referencing_functions(View(), 0x10)
    assert found == adapter.ReferencingFunctions([], False, False, 2) and found.incomplete


def test_paths_to_functions_referencing_here(program):
    with_data(program)
    entry = command("Paths To Functions Referencing Here...")
    assert entry["kind"] == "address"
    assert entry["is_valid"](program.view, DATA + 4) is True
    assert entry["is_valid"](program.view, 0x401610) is False  # code, not data
    assert entry["is_valid"](program.view, 0x123456) is False  # nothing references it
    assert entry["is_valid"](program.view, True) is False
    bn.queue_answers("get_form_input", ["main", 10, 12, ""])
    run("Paths To Functions Referencing Here...", program.view, DATA + 4)
    report = plugin._last_report(program.view)
    assert report.title == f"Paths to functions referencing {DATA:#x}"
    assert report.paths == (
        (program["main"], program["handle_client"], program["log_msg"]),
        (program["main"], program["handle_client"], program["process"], program["copy_field"]),
    )
    text = last_report()["plaintext"]
    assert f"Referencing: {DATA:#x}: 2 functions" in text
    assert "shortest path to each referencing function, at most 12 calls" in text
    assert not errors()


def test_referencing_paths_count_avoid_and_reachability(program):
    with_data(program)
    bn.queue_answers("get_form_input", ["main", 1, 12, ""])
    run("Paths To Functions Referencing Here...", program.view, DATA)
    assert len(plugin._last_report(program.view).paths) == 1
    assert "2 functions referencing 0x700000 are reachable; these are the 1 closest." in last_report()["plaintext"]
    bn.queue_answers("get_form_input", ["main", 10, 12, "log_msg, copy_field"])
    run("Paths To Functions Referencing Here...", program.view, DATA)
    assert plugin._last_report(program.view).paths == ()
    assert "Every function referencing 0x700000 (2) is avoided." in last_report()["plaintext"]
    bn.queue_answers("get_form_input", ["orphan", 10, 12, ""])
    run("Paths To Functions Referencing Here...", program.view, DATA)
    assert plugin._last_report(program.view).paths == ()
    assert "None of the 2 functions referencing 0x700000 is reachable within 12 calls." in last_report()["plaintext"]


def test_referencing_paths_report_capped_and_missing_references(program, monkeypatch):
    with_data(program)
    monkeypatch.setattr(adapter, "MAX_CODE_REFS", 1)
    bn.queue_answers("get_form_input", ["main", 10, 12, ""])
    run("Paths To Functions Referencing Here...", program.view, DATA)
    text = last_report()["plaintext"]
    assert "The code references to 0x700000 were read only partially (at most 1)" in text
    assert any("read only partially (at most 1)" in message for message in bn.logged("warn"))
    view = program.view
    view.add_code_ref(0x710000, 0x9999, 0x9999)  # referenced only from outside every function
    plugin._run_referencing_paths(_Task(), view, plugin.ReferencingQuery("main", 0x710000, 10, 12))
    assert "No function's code references 0x710000." in last_report()["plaintext"]


def test_referencing_paths_when_the_referencing_function_is_not_in_the_graph(program, monkeypatch):
    with_data(program)
    monkeypatch.setattr(
        adapter, "referencing_functions",
        lambda bv, address, length=1, cap=None: adapter.ReferencingFunctions([0x7FFF0000]),
    )
    plugin._run_referencing_paths(_Task(), program.view, plugin.ReferencingQuery("main", DATA, 10, 12))
    assert "None of the 1 function referencing 0x700000 is in the call graph." in last_report()["plaintext"]


def test_referencing_command_refuses_unreferenced_data_and_dismissed_dialogs(program):
    run("Paths To Functions Referencing Here...", program.view, 0x123456)
    assert errors() == ["Paths To Functions Referencing Here: no function's code references 0x123456."]
    with_data(program)
    bn.queue_answers("get_form_input", False)
    run("Paths To Functions Referencing Here...", program.view, DATA)
    assert len(errors()) == 1 and not bn.reports
    bn.queue_answers("get_form_input", ["", 10, 12, ""])
    run("Paths To Functions Referencing Here...", program.view, DATA)
    assert errors()[-1] == "Paths To Functions Referencing Here: From: enter a function name or address."


def test_data_range_is_the_whole_data_item(program):
    with_data(program)
    assert adapter.data_range(program.view, DATA + 8) == (DATA, 0x20)
    assert adapter.data_range(program.view, 0x123456) == (0x123456, 1)

    class Variable:
        address = 0x40

        def __len__(self):
            raise RuntimeError("no type")

    class Empty(Variable):
        def __len__(self):
            return 0

    class View:
        def __init__(self, variable):
            self.variable = variable

        def get_data_var_at(self, address):
            return self.variable

    assert adapter.data_range(View(Variable()), 0x44) == (0x40, 1)
    assert adapter.data_range(View(Empty()), 0x44) == (0x40, 1)


def test_references_to_an_interior_field_are_counted(program):
    """Code that references only a field inside the data item still counts, and the command is enabled there."""
    view = program.view
    view.data_vars[DATA] = 0x20
    view.add_code_ref(DATA + 0x10, program["copy_field"], 0x401618)  # only the field at +0x10
    found = adapter.referencing_functions(view, DATA, length=0x20)
    assert found.starts == [program["copy_field"]]
    entry = command("Paths To Functions Referencing Here...")
    assert entry["is_valid"](view, DATA) is True
    assert entry["is_valid"](view, DATA + 0x10) is True
    bn.queue_answers("get_form_input", ["main", 10, 12, ""])
    run("Paths To Functions Referencing Here...", view, DATA + 4)
    assert not errors()
    report = plugin._last_report(view)
    assert report.paths == ((program["main"], program["handle_client"], program["process"], program["copy_field"]),)
    assert f"Referencing: {DATA:#x}: 1 function" in last_report()["plaintext"]
    # a reference just past the item does not count
    view.data_vars[0x720000] = 0x8
    view.add_code_ref(0x720008, program["log_msg"], 0x401818)
    assert adapter.referencing_functions(view, 0x720000, length=8).starts == []
    assert entry["is_valid"](view, 0x720000) is False


def test_unreadable_references_are_logged_and_noted(program):
    """A failed reference read is not reported as 'no function references it' (rule: no silent data loss)."""
    with_data(program)
    view = program.view
    view.broken_refs.add(DATA)
    entry = command("Paths To Functions Referencing Here...")
    assert entry["is_valid"](view, DATA) is True  # kept enabled so the failure is reported, not hidden
    run("Paths To Functions Referencing Here...", view, DATA)
    assert errors() == [f"Paths To Functions Referencing Here: the code references to {DATA:#x} could not be read."]
    plugin._run_referencing_paths(_Task(), view, plugin.ReferencingQuery("main", DATA, 10, 12))
    text = last_report()["plaintext"]
    assert f"The code references to {DATA:#x} could not be read; the result may be incomplete." in text
    assert "No function's code references" not in text
    assert f"Referencing: {DATA:#x}: at least 0 functions" in text
    assert any("could not be read; the result may be incomplete" in message for message in bn.logged("warn"))


def test_partly_unresolved_references_are_logged_and_noted(program, monkeypatch):
    with_data(program)
    view = program.view
    monkeypatch.setattr(
        adapter, "referencing_functions",
        lambda bv, address, length=1, cap=None: adapter.ReferencingFunctions([program["log_msg"]], failed=3),
    )
    plugin._run_referencing_paths(_Task(), view, plugin.ReferencingQuery("main", DATA, 10, 12))
    text = last_report()["plaintext"]
    assert f"The code references to {DATA:#x} could not all be read (3 failed)" in text
    assert f"Referencing: {DATA:#x}: at least 1 function" in text
    assert any("(3 failed)" in message for message in bn.logged("warn"))
    monkeypatch.setattr(
        adapter, "referencing_functions",
        lambda bv, address, length=1, cap=None: adapter.ReferencingFunctions([], failed=1),
    )
    plugin._run_referencing_paths(_Task(), view, plugin.ReferencingQuery("main", DATA, 10, 12))
    text = last_report()["plaintext"]
    assert "(1 failed)" in text and "No function's code references" not in text
    assert command("Paths To Functions Referencing Here...")["is_valid"](view, DATA) is True
    run("Paths To Functions Referencing Here...", view, DATA)
    assert errors()[-1] == f"Paths To Functions Referencing Here: the code references to {DATA:#x} could not be read."


class _Task:
    """A stand-in for the background task: never cancelled."""

    cancelled = False
    progress = ""
