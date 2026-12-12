"""Plugin commands end to end against the fake API (dialogs, background tasks, reports, export)."""

from __future__ import annotations

import os

import binaryninja as bn
import pytest

from call_paths import bn_adapter as adapter
from call_paths import plugin
from call_paths.core.exporters import from_json

MENU = "Call Paths\\"
SINK_NONE = len(plugin._preset_choices("dangerous_sinks")) - 1  # "No preset: the pattern below only"
SOURCE_NONE = len(plugin._preset_choices("input_apis")) - 1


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


def duplicate_view():
    """Two functions called ``dup`` that both call ``target``."""
    view = bn.FakeBinaryView()
    view.add_function(0x1000, "start")
    view.add_function(0x2000, "dup")
    view.add_function(0x3000, "dup")
    view.add_function(0x4000, "target")
    view.add_call(0x1000, 0x1004, 0x2000)
    view.add_call(0x1000, 0x1008, 0x3000)
    view.add_call(0x2000, 0x2004, 0x4000)
    view.add_call(0x3000, 0x3004, 0x4000)
    return view


@pytest.fixture(autouse=True)
def _registered(registered):
    yield


# ---------------------------------------------------------- paths between


def test_k_shortest_paths_between_functions(program):
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 5, 12])
    run("Paths Between Functions...", program.view)
    shown = last_report()
    assert shown["view"] is program.view
    assert shown["title"] == "Call paths: main to system"
    assert "[main](binaryninja://?expr=0x401000) `0x401000`" in shown["contents"]
    assert "[run\\_cmd](binaryninja://?expr=0x401b00)" in shown["contents"]
    assert "*(import)* \xb7 called at [`0x401b10`]".replace("\xb7", "\xb7") in shown["contents"]
    text = shown["plaintext"]
    assert "Path 1 (4 calls):" in text
    assert "  -> system @ 0x500030 (import)  [called at 0x401b10]" in text
    assert "Search: 5 shortest paths, at most 12 calls each" in text
    assert "1 call site had no resolved target" in text
    assert not errors()
    assert plugin._last_report(program.view).paths == (
        (program["main"], program["handle_client"], program["process"], program["run_cmd"], program["system"]),
    )


def test_every_search_mode(program):
    program.view.add_call(program["main"], 0x401060, program["process"])
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_SHORTEST, 9, 12])
    run("Paths Between Functions...", program.view)
    assert last_report()["plaintext"].count("Path ") == 1
    assert "Search: shortest path, at most 12 calls each" in last_report()["plaintext"]

    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "More paths exist; only the shortest one is shown." in last_report()["plaintext"]

    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_ALL, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "the search stopped after the first 1 path it found" in last_report()["plaintext"]

    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_ALL, 10, 12])
    run("Paths Between Functions...", program.view)
    text = last_report()["plaintext"]
    assert "2 paths" in text and "Path 1 (3 calls):" in text and "Path 2 (4 calls):" in text
    assert "Search: all simple paths (at most 10), at most 12 calls each" in text


def test_step_budget_note(program):
    bn.Settings().set_integer(plugin.SETTING_STEP_LIMIT, 1000)
    program.view.add_call(program["main"], 0x401060, program["process"])
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 5, 12])
    run("Paths Between Functions...", program.view)
    assert "Search: 5 shortest paths" in last_report()["plaintext"]


def test_no_path_is_reported(program):
    bn.queue_answers("get_form_input", ["orphan", "main", plugin.MODE_K_SHORTEST, 5, 12])
    run("Paths Between Functions...", program.view)
    text = last_report()["plaintext"]
    assert "No call path from orphan @ 0x401c00 to main @ 0x401000 with at most 12 calls." in text
    assert "Nothing found." in text


def test_ambiguous_names_ask_the_user():
    view = duplicate_view()
    bn.queue_answers("get_form_input", ["dup", "target", plugin.MODE_SHORTEST, 1, 12])
    bn.queue_answers("get_choice_input", 1)
    run("Paths Between Functions...", view)
    (_, (prompt, title, choices)) = [call for call in bn.interaction_calls if call[0] == "get_choice_input"][0]
    assert choices == ["dup @ 0x2000", "dup @ 0x3000"]
    assert "2 functions match 'dup'" in prompt
    assert plugin._last_report(view).paths == ((0x3000, 0x4000),)


def test_a_thunk_and_its_target_resolve_to_the_target_without_asking(program):
    bn.Settings().set_bool(plugin.SETTING_MERGE_THUNKS, False)
    bn.queue_answers("get_form_input", ["copy_field", "strcpy", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert not [call for call in bn.interaction_calls if call[0] == "get_choice_input"]
    assert plugin._last_report(program.view).paths == ((program["copy_field"], program["strcpy"], 0x600000),)


def test_dismissing_the_choice_cancels_quietly():
    view = duplicate_view()
    bn.queue_answers("get_form_input", ["dup", "target", plugin.MODE_SHORTEST, 1, 12])
    bn.queue_answers("get_choice_input", None)
    run("Paths Between Functions...", view)
    assert not bn.reports and not errors()


def test_out_of_range_choice_cancels_quietly():
    view = duplicate_view()
    bn.queue_answers("get_form_input", ["dup", "target", plugin.MODE_SHORTEST, 1, 12])
    bn.queue_answers("get_choice_input", 7)
    run("Paths Between Functions...", view)
    assert not bn.reports and not errors()


def test_unknown_names_show_suggestions(program):
    bn.queue_answers("get_form_input", ["walk", "main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    (message,) = errors()
    assert "From: no function matches 'walk'. Similar names: walk_tree." in message
    assert not bn.reports


def test_addresses_inside_functions_resolve_to_the_function(program):
    bn.queue_answers("get_form_input", ["0x401210", "0x401b04", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert plugin._last_report(program.view).paths[0][0] == program["handle_client"]
    assert plugin._last_report(program.view).paths[0][-1] == program["run_cmd"]


def test_an_address_outside_every_function_is_an_error(program):
    bn.queue_answers("get_form_input", ["0x123", "main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "From: no function matches '0x123'." in errors()[0]


@pytest.mark.parametrize(
    "answers, message",
    [
        (["", "main", 0, 1, 12], "From: enter a function name or address."),
        (["main", "  ", 0, 1, 12], "To: enter a function name or address."),
        (["main", "system", 1, 0, 12], "Number of paths must be between 1 and 1000."),
        (["main", "system", 2, 5001, 12], "Number of paths must be between 1 and 5000."),
        (["main", "system", 1, 5, 0], "Maximum calls per path must be between 1 and 256."),
        (["main", "system", 1, 5, 257], "Maximum calls per path must be between 1 and 256."),
        (["main", "system", 1, "many", 12], "Number of paths must be a whole number."),
    ],
)
def test_invalid_form_input_is_reported(program, answers, message):
    bn.queue_answers("get_form_input", answers)
    run("Paths Between Functions...", program.view)
    assert errors() == [f"Paths Between Functions: {message}"]
    assert not bn.BackgroundTaskThread.started


def test_lenient_form_values(program):
    bn.queue_answers("get_form_input", [b"main", "system", 99, "3", ""])
    run("Paths Between Functions...", program.view)  # odd mode index -> shortest; "" depth -> default
    assert "Search: shortest path, at most 12 calls each" in last_report()["plaintext"]


def test_a_dismissed_form_does_nothing(program):
    bn.queue_answers("get_form_input", False)
    run("Paths Between Functions...", program.view)
    assert not bn.BackgroundTaskThread.started and not bn.reports and not bn.message_boxes


def test_form_defaults_come_from_settings(program):
    settings = bn.Settings()
    settings.set_integer(plugin.SETTING_MAX_DEPTH, 3)
    settings.set_integer(plugin.SETTING_MAX_PATHS, 4)
    bn.queue_answers("get_form_input", ["main", "system"])  # keep the defaults of the other fields
    run("Paths Between Functions...", program.view)
    fields = bn.interaction_calls[0][1][0]
    assert [field.result for field in fields[2:]] == [plugin.MODE_K_SHORTEST, 4, 3, "", ""]
    assert "No call path from main @ 0x401000 to system @ 0x500030 with at most 3 calls." in last_report()["plaintext"]


def test_unreadable_settings_fall_back_to_defaults(program, monkeypatch):
    def broken(self, key, resource=None):
        raise RuntimeError("settings unavailable")

    monkeypatch.setattr(bn.Settings, "get_integer", broken)
    monkeypatch.setattr(bn.Settings, "get_bool", broken)
    bn.queue_answers("get_form_input", True)
    run("Paths From This Function...", program.view, program.function("main"))
    # True accepts every default: an empty To field is an error, but the defaults were read safely
    assert errors() == ["Paths From This Function: To: enter a function name or address."]
    fields = bn.interaction_calls[0][1][0]
    assert [field.result for field in fields[1:]] == [
        plugin.MODE_K_SHORTEST, plugin.DEFAULT_PATHS, plugin.DEFAULT_DEPTH, "", ""
    ]


# --------------------------------------------------- function commands


def test_paths_from_and_to_this_function(program):
    bn.queue_answers("get_form_input", ["memcpy", plugin.MODE_SHORTEST, 1, 12])
    run("Paths From This Function...", program.view, program.function("handle_client"))
    assert plugin._last_report(program.view).paths == (
        (program["handle_client"], program["process"], program["parse_header"], program["memcpy"]),
    )
    bn.queue_answers("get_form_input", ["main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths To This Function...", program.view, program.function("visit_node"))
    assert plugin._last_report(program.view).paths[0][-2:] == (program["walk_tree"], program["visit_node"])


def test_sinks_reachable_from_a_function_with_the_preset(program):
    bn.queue_answers("get_form_input", [0, "", False, 10, 12])
    run("Sinks Reachable From This Function...", program.view, program.function("handle_client"))
    report = plugin._last_report(program.view)
    # The strcpy PLT stub is merged into the strcpy import, so every API is listed once.
    assert [path[-1] for path in report.paths] == [
        program["sprintf"], program["memcpy"], program["system"], program["strcpy_extern"],
    ]
    text = last_report()["plaintext"]
    assert "Sinks: preset: all dangerous sinks" in text and "4 matching functions" in text
    assert "Path 1 -> sprintf (import) (2 calls):" in text
    assert last_report()["title"] == "Sinks reachable from handle_client"


def test_sinks_without_thunk_merging_list_the_stub_but_not_its_import_again(program):
    bn.Settings().set_bool(plugin.SETTING_MERGE_THUNKS, False)
    bn.queue_answers("get_form_input", [0, "", False, 10, 12])
    run("Sinks Reachable From This Function...", program.view, program.function("handle_client"))
    report = plugin._last_report(program.view)
    assert [path[-1] for path in report.paths] == [
        program["sprintf"], program["strcpy"], program["memcpy"], program["system"],
    ]
    text = last_report()["plaintext"]
    assert "1 matching function reached only through a matching function of the same name" in text
    assert "strcpy @ 0x600000" in text


def test_sinks_with_a_custom_pattern_and_limits(program):
    bn.queue_answers("get_form_input", [SINK_NONE, "sprintf|SYSTEM", True, 1, 12])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    report = plugin._last_report(program.view)
    assert [path[-1] for path in report.paths] == [program["sprintf"]]
    text = last_report()["plaintext"]
    assert "2 sinks are reachable; these are the 1 closest." in text
    assert "/sprintf|SYSTEM/ (ignoring case)" in text


def test_sinks_out_of_reach_or_missing(program):
    bn.queue_answers("get_form_input", [SINK_NONE, "system", False, 10, 1])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert "None of the 1 matching function is reachable within 1 call." in last_report()["plaintext"]
    bn.queue_answers("get_form_input", [SINK_NONE, "no_such_sink", False, 10, 5])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert "No function matches the sink definition." in last_report()["plaintext"]


@pytest.mark.parametrize(
    "answers, message",
    [
        ([SINK_NONE, "(a+)+", False, 10, 12], "Sinks: a repeated element must not contain"),
        ([SINK_NONE, "  ", False, 10, 12], "Sinks: enter a pattern or choose a preset."),
        ([SINK_NONE, "([", False, 10, 12], "Sinks: invalid regular expression"),
        ([0, "(a+)+", False, 10, 12], "Sinks: a repeated element must not contain"),
        ([0, "", False, 0, 12], "Maximum number of results must be between 1 and 5000."),
        ([0, "", False, 5001, 12], "Maximum number of results must be between 1 and 5000."),
        ([0, "", False, 10, 12, 0], "Paths per sink must be between 1 and 100."),
    ],
)
def test_invalid_sink_definitions(program, answers, message):
    bn.queue_answers("get_form_input", answers)
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    (text,) = errors()
    assert message in text
    assert not bn.BackgroundTaskThread.started


def test_sources_reaching_a_function(program):
    bn.queue_answers("get_form_input", [0, "", False, 10, 12])
    run("Sources Reaching This Function...", program.view, program.function("copy_field"))
    report = plugin._last_report(program.view)
    (connection,) = report.connections
    assert connection.connector == program["handle_client"]
    assert connection.source_path == (program["handle_client"], program["read_packet"], program["recv"])
    assert connection.sink_path == (program["handle_client"], program["process"], program["copy_field"])
    assert last_report()["title"] == "Sources reaching copy_field"
    assert "Sink: copy_field @ 0x401600" in last_report()["plaintext"]


def test_sources_to_sinks(program):
    bn.queue_answers("get_form_input", [0, "", 0, "", False, 10, 12])
    run("Sources To Sinks...", program.view)
    report = plugin._last_report(program.view)
    assert [(c.sink, c.cost) for c in report.connections] == [
        (program["sprintf"], 4),
        (program["memcpy"], 5),
        (program["system"], 5),
        (program["strcpy_extern"], 5),
    ]
    assert all(c.connector == program["handle_client"] for c in report.connections)
    markdown = last_report()["contents"]
    assert "## 4 connections" in markdown and "**Reaches source:**" in markdown
    assert "### 1. [sprintf](binaryninja://?expr=0x500020) *(import)* via [handle\\_client]" in markdown


def test_sources_to_sinks_without_matches(program):
    bn.queue_answers("get_form_input", [SOURCE_NONE, "nothing_here", SINK_NONE, "system", False, 10, 12])
    run("Sources To Sinks...", program.view)
    assert "No function matches the source definition." in last_report()["plaintext"]
    bn.queue_answers("get_form_input", [SOURCE_NONE, "system", SINK_NONE, "system", False, 10, 12])
    run("Sources To Sinks...", program.view)
    assert "No function matches the sink definition" in last_report()["plaintext"]
    bn.queue_answers("get_form_input", [SOURCE_NONE, "free", SINK_NONE, "system", False, 10, 5])  # 6 calls via main
    run("Sources To Sinks...", program.view)
    assert "No function reaches both a source and a sink within 5 calls in total." in last_report()["plaintext"]


def test_sources_to_sinks_result_cap(program):
    bn.queue_answers("get_form_input", [0, "", 0, "", False, 2, 12])
    run("Sources To Sinks...", program.view)
    assert len(plugin._last_report(program.view).connections) == 2
    assert "4 connections exist; these are the 2 shortest." in last_report()["plaintext"]


# ------------------------------------------------------------ recursion


def test_recursive_function_groups(program):
    run("Recursive Function Groups", program.view)
    report = plugin._last_report(program.view)
    assert report.components == ((program["walk_tree"], program["visit_node"]),)
    assert (program["walk_tree"], program["walk_tree"]) in report.extra_edges
    text = last_report()["plaintext"]
    assert "Groups: 1" in text and "Functions in groups: 2" in text


def test_recursion_report_without_cycles_and_with_many_groups(program, monkeypatch):
    view = bn.FakeBinaryView()
    view.add_function(0x1000, "a")
    run("Recursive Function Groups", view)
    assert "No recursive functions: the call graph has no cycles." in last_report()["plaintext"]
    monkeypatch.setattr(plugin, "MAX_REPORTED_GROUPS", 1)
    for start in (0x2000, 0x3000):
        view.add_function(start, f"r{start:x}")
        view.add_call(start, start + 4, start)
    run("Recursive Function Groups", view)
    assert "2 groups exist; these are the 1 largest." in last_report()["plaintext"]


# --------------------------------------------------------------- export


def search(program) -> None:
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 5, 12])
    run("Paths Between Functions...", program.view)


def test_export_needs_a_result(program):
    assert command("Export Last Result...")["is_valid"](program.view) is False
    run("Export Last Result...", program.view)
    assert "Run a Call Paths search first" in bn.message_boxes[-1]["text"]


@pytest.mark.parametrize("index, extension", [(0, "dot"), (1, "json"), (2, "md")])
def test_export_writes_every_format(program, tmp_path, index, extension):
    search(program)
    assert command("Export Last Result...")["is_valid"](program.view) is True
    target = tmp_path / "result"
    bn.queue_answers("get_choice_input", index)
    bn.queue_answers("get_save_filename_input", str(target))
    run("Export Last Result...", program.view)
    written = tmp_path / f"result.{extension}"
    assert written.is_file() and not list(tmp_path.glob(".*.tmp"))
    data = written.read_bytes()
    assert b"\r\n" not in data
    if extension == "json":
        assert from_json(data) == plugin._last_report(program.view)
    elif extension == "dot":
        assert data.startswith(b"digraph call_paths {") and b'"0x401000" -> "0x401200" [label="0x401020"];' in data
    else:
        assert data.startswith(b"# Call paths: main to system")
    assert str(written) in bn.message_boxes[-1]["text"]
    assert "\u201cCall paths: main to system\u201d" in bn.message_boxes[-1]["text"]
    (_, (choice_prompt, _, _)) = [call for call in bn.interaction_calls if call[0] == "get_choice_input"][-1]
    assert choice_prompt == "Export \u201cCall paths: main to system\u201d as"
    _, (prompt, extension_filter, default_name) = bn.interaction_calls[-1]
    assert extension_filter.endswith(f"(*.{extension})")
    assert default_name == f"server-Call-paths-main-to-system.{extension}"


def test_export_keeps_an_explicit_extension_and_can_be_cancelled(program, tmp_path):
    search(program)
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "named.txt"))
    run("Export Last Result...", program.view)
    assert (tmp_path / "named.txt").is_file()
    count = len(bn.message_boxes)
    bn.queue_answers("get_choice_input", None)
    run("Export Last Result...", program.view)
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", "")
    run("Export Last Result...", program.view)
    assert len(bn.message_boxes) == count


def test_export_errors_are_reported(program, tmp_path):
    search(program)
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "missing" / "dir" / "x.json"))
    run("Export Last Result...", program.view)
    assert errors() and errors()[0].startswith("Export Last Result:")
    assert not list((tmp_path).rglob("*.tmp"))


def test_failed_writes_remove_the_temporary_file(tmp_path, monkeypatch):
    def failing_replace(source, target):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(OSError):
        plugin._write_text(str(tmp_path / "x.json"), "{}")
    assert list(tmp_path.iterdir()) == []


def test_failed_writes_delete_only_their_own_temporary_file(tmp_path, monkeypatch):
    """The cleanup goes through the allowlist helper with exactly the file mkstemp created."""
    existing = tmp_path / "x.json"
    existing.write_text("previous export", encoding="utf-8")
    other = tmp_path / ".call-paths-unrelated.tmp"
    other.write_text("not ours", encoding="utf-8")
    deleted = []
    real_delete = plugin._delete_own_temporary_file

    def recording_delete(path, created):
        deleted.append((path, tuple(created)))
        return real_delete(path, created)

    def failing_replace(source, target):
        raise OSError("disk full")

    monkeypatch.setattr(plugin, "_delete_own_temporary_file", recording_delete)
    monkeypatch.setattr(os, "replace", failing_replace)
    with pytest.raises(OSError, match="disk full"):
        plugin._write_text(str(existing), "new text")
    ((path, created),) = deleted
    assert created == (path,)
    name = os.path.basename(path)
    assert name.startswith(".call-paths-") and name.endswith(".tmp") and name != other.name
    assert sorted(item.name for item in tmp_path.iterdir()) == [other.name, "x.json"]
    assert existing.read_text(encoding="utf-8") == "previous export"
    assert other.read_text(encoding="utf-8") == "not ours"


def test_the_delete_helper_refuses_every_file_the_call_did_not_create(tmp_path):
    user_file = tmp_path / "report.json"
    user_file.write_text("keep", encoding="utf-8")
    lookalike = tmp_path / ".call-paths-abc.tmp"
    lookalike.write_text("keep too", encoding="utf-8")
    with pytest.raises(ValueError, match="did not create it"):
        plugin._delete_own_temporary_file(str(lookalike), ())
    with pytest.raises(ValueError, match="did not create it"):
        plugin._delete_own_temporary_file(str(user_file), (str(lookalike),))
    with pytest.raises(ValueError, match="not a Call Paths temporary file"):
        plugin._delete_own_temporary_file(str(user_file), (str(user_file),))
    assert user_file.read_text(encoding="utf-8") == "keep"
    assert lookalike.read_text(encoding="utf-8") == "keep too"
    assert plugin._delete_own_temporary_file(str(lookalike), [str(lookalike)]) is True
    assert not lookalike.exists()
    assert plugin._delete_own_temporary_file(str(lookalike), [str(lookalike)]) is False  # already gone
    assert user_file.read_text(encoding="utf-8") == "keep"


def test_exports_never_follow_a_planted_temporary_file(tmp_path):
    """The temporary file is created exclusively under a random name, never at a guessable one."""
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")
    planted = tmp_path / f".x.json.{os.getpid()}.tmp"  # the name older versions wrote through
    try:
        os.symlink(victim, planted)
    except (OSError, NotImplementedError):
        pytest.skip("symbolic links cannot be created here")
    plugin._write_text(str(tmp_path / "x.json"), "report text")
    assert victim.read_text(encoding="utf-8") == "keep me"
    assert (tmp_path / "x.json").read_text(encoding="utf-8") == "report text"
    assert not list(tmp_path.glob(".call-paths-*.tmp"))


def test_exports_run_in_a_background_task(program, tmp_path):
    search(program)
    bn.queue_answers("get_choice_input", 1)
    bn.queue_answers("get_save_filename_input", str(tmp_path / "result.json"))
    run("Export Last Result...", program.view)
    task = bn.BackgroundTaskThread.started[-1]
    assert task._label == "Export Last Result" and task.can_cancel and task.finished
    assert (tmp_path / "result.json").is_file()


def test_results_are_kept_per_file(program, monkeypatch):
    monkeypatch.setattr(plugin, "MAX_LAST_RESULTS", 2)
    search(program)
    others = [bn.FakeBinaryView() for _ in range(3)]
    for view in others:
        view.add_function(0x1000, "a")
        run("Recursive Function Groups", view)
    assert plugin._last_report(program.view) is None
    assert plugin._last_report(others[-1]) is not None


# -------------------------------------------------------------- rebuild


def test_rebuild_call_graph(program):
    first = adapter.get_snapshot(program.view)
    run("Rebuild Call Graph", program.view)
    assert adapter.get_snapshot(program.view) is not first
    message = bn.message_boxes[-1]["text"]
    assert message.startswith("Call graph rebuilt: 13 functions, 6 imports, 19 call edges, 1 thunk merged.")
    assert "1 call site had no resolved target" in message
    assert "1 resolved call target lies outside every function and has no symbol" in message


def test_snapshot_notes_for_errors_and_truncation(program, monkeypatch):
    program.view.broken_call_sites.add(program["process"])
    original = adapter.build_snapshot

    def capped(bv, **kwargs):
        kwargs["max_nodes"] = 18
        return original(bv, **kwargs)

    monkeypatch.setattr(adapter, "build_snapshot", capped)
    run("Rebuild Call Graph", program.view)
    message = bn.message_boxes[-1]["text"]
    assert "1 function or call site could not be read." in message
    assert "The call graph reached its size limit and is incomplete." in message


def test_the_cache_setting_is_honoured(program):
    bn.Settings().set_bool(plugin.SETTING_CACHE_GRAPH, False)
    search(program)
    search(program)
    assert program.view.api_calls["get_callees"] == 46
    bn.Settings().set_bool(plugin.SETTING_CACHE_GRAPH, True)
    search(program)
    search(program)
    assert program.view.api_calls["get_callees"] == 69


def test_the_imports_setting_is_honoured(program):
    bn.Settings().set_bool(plugin.SETTING_INCLUDE_IMPORTS, False)
    bn.queue_answers("get_form_input", [0, "", False, 10, 12])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert [path[-1] for path in plugin._last_report(program.view).paths] == [program["strcpy"]]
    text = last_report()["plaintext"]
    assert "Imported functions are not in the call graph (Settings > Call Paths > Include Imported Functions is off)" in text
    assert "6 calls to imported functions are left out" in text


# ---------------------------------------------------- threads and errors


def test_graph_reports_when_enabled(program):
    bn.Settings().set_bool(plugin.SETTING_SHOW_GRAPH, True)
    search(program)
    assert [report["kind"] for report in bn.reports] == ["markdown", "graph"]
    graph = bn.reports[-1]["graph"]
    assert len(graph.nodes) == 5


def test_cancelled_tasks_report_nothing(program):
    bn.BackgroundTaskThread.cancel_immediately = True
    search(program)
    assert not bn.reports and not errors()
    assert any("was cancelled" in text for text in bn.logged("info"))


def test_progress_is_reported(program):
    search(program)
    (task,) = bn.BackgroundTaskThread.started
    assert task.can_cancel and task.finished
    assert "Call Paths: listing functions" in task.progress_history
    assert task.progress_history[-1] == "Call Paths: searching paths"


def test_worker_threads_use_the_main_thread_for_ui():
    view = duplicate_view()
    bn.set_main_thread(False)
    bn.queue_answers("get_form_input", ["dup", "target", plugin.MODE_SHORTEST, 1, 12])
    bn.queue_answers("get_choice_input", 0)
    run("Paths Between Functions...", view)
    assert bn.main_thread_calls.count("wait") == 2  # the choice and the report
    assert last_report()["title"] == "Call paths: dup to target"


def test_ui_errors_on_the_main_thread_reach_the_worker(program, monkeypatch):
    bn.set_main_thread(False)

    def broken_choice(prompt, title, choices):
        raise RuntimeError("dialog failed")

    monkeypatch.setattr(bn, "get_choice_input", broken_choice)
    bn.queue_answers("get_form_input", ["dup", "target", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", duplicate_view())
    assert any("failed unexpectedly: dialog failed" in text for text in errors())
    assert any("Traceback" in text for text in bn.logged("error"))


def test_without_ui_errors_are_only_logged(program):
    bn.set_ui_enabled(False)
    bn.queue_answers("get_form_input", ["walk", "main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert not bn.message_boxes
    assert any("no function matches 'walk'" in text for text in bn.logged("error"))


def test_unexpected_errors_in_tasks_are_reported(program, monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(plugin, "search_k_shortest", explode)
    search(program)
    assert any("finding paths failed unexpectedly: boom" in text for text in errors())


def test_unexpected_errors_in_commands_are_reported(program, monkeypatch):
    def explode(fields, title):
        raise RuntimeError("form exploded")

    monkeypatch.setattr(bn, "get_form_input", explode)
    run("Paths Between Functions...", program.view)
    assert errors() == ["Paths Between Functions failed unexpectedly: form exploded"]


def test_user_errors_inside_tasks_are_reported(program, monkeypatch):
    def unreadable(*args, **kwargs):
        raise OSError("view closed")

    monkeypatch.setattr(adapter, "fetch_snapshot", unreadable)
    run("Recursive Function Groups", program.view)
    assert errors() == ["finding recursion: view closed"]
    assert "Call Paths: finding recursion: view closed" in bn.logged("error")


def test_broken_function_arguments(program):
    class Broken:
        @property
        def start(self):
            raise RuntimeError("no start")

    run("Paths From This Function...", program.view, Broken())
    assert errors() == ["Paths From This Function failed unexpectedly: no start"]

    class Negative:
        start = -5

    run("Paths To This Function...", program.view, Negative())
    assert errors()[-1] == "Paths To This Function: the current function has an invalid address"


def test_resolving_nodes_missing_from_the_graph(program):
    snapshot = adapter.build_snapshot(program.view)
    with pytest.raises(plugin._UserError, match="is not in the call graph"):
        plugin._resolve(program.view, snapshot, 0x999999, "From")


def test_is_valid_callbacks(program):
    assert command("Paths Between Functions...")["is_valid"](program.view) is True
    assert command("Paths Between Functions...")["is_valid"](bn.FakeBinaryView()) is False
    assert command("Sinks Reachable From This Function...")["is_valid"](program.view, program.function("main"))
    assert command("Sinks Reachable From This Function...")["is_valid"](program.view, None) is False


def test_ui_state_failures_are_tolerated(program, monkeypatch):
    def broken():
        raise RuntimeError("no core")

    monkeypatch.setattr(bn, "core_ui_enabled", broken)
    assert plugin._ui_enabled() is False
    monkeypatch.undo()
    monkeypatch.setattr(bn, "is_main_thread", broken)
    assert plugin._interact(lambda: 42) == 42  # treated as the main thread


def test_small_helpers():
    assert plugin._as_text(None) == "" and plugin._as_text(b"x\xff") == "x\ufffd" and plugin._as_text(5) == "5"

    class Field:
        result = "two"

    assert plugin._field_choice(Field(), 3) == 0
    Field.result = 2
    assert plugin._field_choice(Field(), 3) == 2
    assert plugin._setting_bool("call_paths.unknown", True) is False  # unregistered keys read as false
    assert plugin._plural(1, "call") == "1 call" and plugin._plural(2, "call") == "2 calls"


def test_setting_bool_falls_back_when_settings_fail(monkeypatch):
    def broken(self, key, resource=None):
        raise RuntimeError("settings unavailable")

    monkeypatch.setattr(bn.Settings, "get_bool", broken)
    assert plugin._setting_bool(plugin.SETTING_SHOW_GRAPH, True) is True


def test_step_budget_exhaustion_is_reported():
    view = bn.FakeBinaryView()
    starts = [0x1000 + 0x100 * index for index in range(9)]
    for start in starts:
        view.add_function(start, f"f{start:x}")
    for caller in starts:
        for offset, callee in enumerate(starts):
            if callee != caller:
                view.add_call(caller, caller + offset + 1, callee)
    bn.Settings().set_integer(plugin.SETTING_STEP_LIMIT, 1000)
    bn.queue_answers("get_form_input", ["f1000", "f1800", plugin.MODE_K_SHORTEST, 1000, 12])
    run("Paths Between Functions...", view)
    assert (
        "used up its step budget (Settings > Call Paths > Search Step Limit, currently 1000); more paths may exist."
        in last_report()["plaintext"]
    )


def test_containing_function_lookups_may_fail(program, monkeypatch):
    def broken(address, plat=None):
        raise RuntimeError("view closed")

    monkeypatch.setattr(program.view, "get_functions_containing", broken)
    bn.queue_answers("get_form_input", ["0x401210", "main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "From: no function matches '0x401210'." in errors()[0]


def test_a_dismissed_match_form_does_nothing(program):
    bn.queue_answers("get_form_input", False)
    run("Sources To Sinks...", program.view)
    assert not bn.BackgroundTaskThread.started and not bn.message_boxes


def test_rebuild_on_a_clean_view():
    view = bn.FakeBinaryView()
    view.add_function(0x1000, "a")
    view.add_function(0x2000, "b")
    view.add_call(0x1000, 0x1004, 0x2000)
    run("Rebuild Call Graph", view)
    assert bn.message_boxes[-1]["text"] == "Call graph rebuilt: 2 functions, 0 imports, 1 call edge."


def test_long_names_are_shortened_in_dialogs_and_messages():
    view = bn.FakeBinaryView()
    long_name = "ns::" + "x" * 300
    for index in range(60):
        view.add_function(0x1000 + 0x100 * index, long_name)
    view.add_function(0x9000, "target")
    view.add_call(0x1000, 0x1004, 0x9000)
    bn.queue_answers("get_form_input", [long_name, "target", plugin.MODE_SHORTEST, 1, 12])
    bn.queue_answers("get_choice_input", 0)
    run("Paths Between Functions...", view)
    (_, (prompt, title, choices)) = [call for call in bn.interaction_calls if call[0] == "get_choice_input"][0]
    assert len(choices) == plugin.MAX_CHOICES and all(len(choice) <= plugin.MAX_CHOICE_LABEL for choice in choices)
    assert choices[0].endswith("...") and "(the first 50 are listed)" in prompt and len(prompt) < 200
    assert plugin._last_report(view).paths == ((0x1000, 0x9000),)
    bn.queue_answers("get_form_input", ["x" * 30, "target", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", view)
    assert len(errors()[-1]) < 600 and "Similar names: ns::xxx" in errors()[-1]


@pytest.mark.parametrize("value", [True, 2.5, float("inf")])
def test_integer_fields_reject_non_integers(program, value):
    bn.queue_answers("get_form_input", ["main", "system", 1, value, 12])
    run("Paths Between Functions...", program.view)
    assert errors() == ["Paths Between Functions: Number of paths must be a whole number."]
