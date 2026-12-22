"""New commands and options end to end: constraints, cycles, entry points, the address command,
presets by category, sink options, references, analysis waiting, cache status, gaps and graphs."""

from __future__ import annotations

import binaryninja as bn
import pytest

from call_paths import bn_adapter as adapter
from call_paths import plugin
from call_paths.core import matching

MENU = "Call Paths\\"
SINK_NONE = len(plugin._preset_choices("dangerous_sinks")) - 1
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


def infos() -> list[str]:
    return [box["text"] for box in bn.message_boxes if box["icon"] == bn.MessageBoxIcon.InformationIcon]


@pytest.fixture(autouse=True)
def _registered(registered):
    yield


def paths(program) -> tuple:
    return plugin._last_report(program.view).paths


# ------------------------------------------------------------ constraints


def test_avoiding_a_hub_changes_the_path(program):
    program.view.add_call(program["main"], 0x401060, program["process"])
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert paths(program) == ((program["main"], program["process"], program["run_cmd"], program["system"]),)
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 5, 12, "process"])
    run("Paths Between Functions...", program.view)
    assert paths(program) == ()
    text = last_report()["plaintext"]
    assert "Avoiding: process @ 0x401400" in text
    assert "No call path from main @ 0x401000 to system @ 0x500030 with at most 12 calls avoiding the listed" in text


def test_avoid_entries_may_be_patterns_and_ambiguous_names(program):
    bn.queue_answers("get_form_input", ["main", "walk_tree", plugin.MODE_ALL, 10, 12, "/parse_.*/, log_msg"])
    run("Paths Between Functions...", program.view)
    text = last_report()["plaintext"]
    assert "Avoiding: /parse_.*/ (2 functions); log_msg @ 0x401800" in text
    assert len(paths(program)) == 1
    view = bn.FakeBinaryView()
    for start, name in ((0x1000, "a"), (0x2000, "dup"), (0x3000, "dup"), (0x4000, "z")):
        view.add_function(start, name)
    view.add_call(0x1000, 0x1004, 0x2000)
    view.add_call(0x1000, 0x1008, 0x3000)
    view.add_call(0x2000, 0x2004, 0x4000)
    view.add_call(0x3000, 0x3004, 0x4000)
    bn.queue_answers("get_form_input", ["a", "z", plugin.MODE_ALL, 10, 12, "dup"])
    run("Paths Between Functions...", view)
    assert plugin._last_report(view).paths == ()
    assert "Avoiding: dup (2 functions)" in last_report()["plaintext"]


def test_avoiding_an_endpoint_is_explained(program):
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12, "main, 0x401910"])
    run("Paths Between Functions...", program.view)
    assert paths(program) == ((program["main"], program["cleanup"]),)
    assert "functions the search starts, ends or passes through are never avoided" in last_report()["plaintext"]


@pytest.mark.parametrize(
    "avoid, via, message",
    [
        ("nonexistent_fn", "", "Avoid: no function matches 'nonexistent_fn'."),
        ("/(a+)+/", "", "Avoid: /(a+)+/: a repeated element"),
        ("", "/proc.*/", "Pass through: name each function; patterns are only supported for Avoid."),
        ("", "process, process", "Pass through: process @ 0x401400 is listed twice."),
        ("", "main", "Pass through: main @ 0x401000 is the start or the end of the path."),
        ("", "nowhere", "Pass through: no function matches 'nowhere'."),
        ("", ",".join(["f"] * 300), "Pass through: more than 256 entries"),
    ],
)
def test_bad_constraints_are_reported(program, avoid, via, message):
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 5, 12, avoid, via])
    run("Paths Between Functions...", program.view)
    assert any(message in text for text in errors()), errors()
    assert not bn.reports


def test_too_many_waypoints(program, monkeypatch):
    monkeypatch.setattr(plugin, "MAX_WAYPOINTS", 1)
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 5, 12, "", "process, run_cmd"])
    run("Paths Between Functions...", program.view)
    assert "Pass through: at most 1 functions are supported." in errors()[0]


def test_passing_through_waypoints(program):
    program.view.add_call(program["main"], 0x401060, program["process"])
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 5, 12, "", "handle_client"])
    run("Paths Between Functions...", program.view)
    assert paths(program) == (
        (program["main"], program["handle_client"], program["process"], program["run_cmd"], program["system"]),
    )
    text = last_report()["plaintext"]
    assert "Pass through: handle_client @ 0x401200" in text and "Search: 5 shortest paths" in text
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_SHORTEST, 5, 12, "", "run_cmd; process"])
    run("Paths Between Functions...", program.view)
    assert paths(program) == ()
    assert "passing through process @ 0x401400, run_cmd @ 0x401b00 in that order" in last_report()["plaintext"]
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_ALL, 1, 12, "", "process"])
    run("Paths Between Functions...", program.view)
    assert len(paths(program)) == 1 and "the search stopped after the first 1 path" in last_report()["plaintext"]


def test_equally_short_paths_are_mentioned(program):
    program.view.add_call(program["main"], 0x401060, program["process"])
    program.view.add_call(program["parse_args"], 0x401110, program["process"])
    program.view.add_call(program["cleanup"], 0x401920, program["process"])
    bn.queue_answers("get_form_input", ["main", "run_cmd", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "Search: shortest path" in last_report()["plaintext"]
    assert "other" not in last_report()["plaintext"]
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_SHORTEST, 1, 12, "", ""])
    run("Paths Between Functions...", program.view)
    assert "Note:" in last_report()["plaintext"]
    program.view.add_function(0x402000, "alt")
    program.view.add_call(program["main"], 0x401070, 0x402000)
    program.view.add_call(0x402000, 0x402004, program["run_cmd"])
    bn.queue_answers("get_form_input", ["main", "run_cmd", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert ("1 other path is equally short; this is the one with the lowest addresses. Choose 'K shortest paths' "
            "to list them.") in last_report()["plaintext"]


def test_huge_numbers_of_equal_paths(program, monkeypatch):
    def counted(*args, **kwargs):
        return [program["main"], program["cleanup"]], plugin.PATH_COUNT_CAP

    monkeypatch.setattr(plugin, "shortest_path_with_count", counted)
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "more than 10**18 other paths are equally short" in last_report()["plaintext"]


# ------------------------------------------------------------------ cycles


def test_cycles_through_a_function(program):
    bn.queue_answers("get_form_input", ["walk_tree", "walk_tree", plugin.MODE_K_SHORTEST, 5, 12])
    run("Paths Between Functions...", program.view)
    report = plugin._last_report(program.view)
    assert report.title == "Call cycles through walk_tree" and report.label_by == "cycle"
    assert report.paths == (
        (program["walk_tree"], program["walk_tree"]),
        (program["walk_tree"], program["visit_node"], program["walk_tree"]),
    )
    text = last_report()["plaintext"]
    assert "Function: walk_tree @ 0x401700" in text and "Search: 5 shortest cycles" in text
    assert "Cycle 1 (1 call):" in text


def test_a_function_without_cycles(program):
    bn.queue_answers("get_form_input", ["main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths From This Function...", program.view, program.function("main"))  # From is main, To is "main"
    text = last_report()["plaintext"]
    assert "main @ 0x401000 is on no call cycle of at most 12 calls." in text
    assert "'Recursive Function Groups' lists every group" in text
    assert "Search: shortest cycle" in text
    bn.queue_answers("get_form_input", ["walk_tree", "walk_tree", plugin.MODE_ALL, 1, 12, "visit_node"])
    run("Paths Between Functions...", program.view)
    assert paths(program) == ((program["walk_tree"], program["walk_tree"]),)


# ------------------------------------------------------------- entry points


def entry_program(program):
    view = program.view
    view.entry_starts = [program["main"]]
    view.add_symbol(program["walk_tree"], "walk_tree", bn.SymbolType.FunctionSymbol,
                    binding=bn.SymbolBinding.GlobalBinding)
    return view


def elf_header(e_type: int) -> bytes:
    """A 64-bit little-endian ELF header of type ``e_type`` without program headers."""
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    header[16:18] = e_type.to_bytes(2, "little")
    return bytes(header)


def with_file(view, data: bytes):
    """Give ``view`` a parent (raw) view holding ``data`` as the file's bytes."""
    view.parent = bn.FakeBinaryView(data, start=0)
    return view


def test_paths_from_entry_points(program):
    view = entry_program(program)  # a file of unknown type: global symbols count as exports
    bn.queue_answers("get_form_input", True)
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    report = plugin._last_report(view)
    assert report.label_by == "start" and report.title == "Paths from entry points to visit_node"
    assert report.paths == (  # the entry point comes first although the export is closer
        (program["main"], program["handle_client"], program["process"], program["walk_tree"], program["visit_node"]),
        (program["walk_tree"], program["visit_node"]),
    )
    assert dict(report.roles) == {program["main"]: "entry point", program["walk_tree"]: "export"}
    text = last_report()["plaintext"]
    assert "Start from: entry points and exported functions: 2 functions (1 entry point, 1 export)" in text
    assert "File: file of unknown type" in text
    assert "Path 1 from entry point main (4 calls):" in text and "Path 2 from export walk_tree (1 call):" in text
    assert "every function symbol with global or weak binding counts as an export" in text
    assert "### Path 1 from entry point [main](binaryninja://?expr=0x401000) \xb7 4 calls" in last_report()["contents"]
    field = bn.interaction_calls[-1][1][0][0]
    assert field.prompt == "Start from (this file: file of unknown type)"
    assert field.choices[0] == "Entry points only" and field.result == plugin.START_ENTRY_POINTS


def test_executables_start_from_their_entry_points_only(program):
    """In an unstripped ELF executable every global function looks exported; they are not starting points."""
    view = with_file(entry_program(program), elf_header(2))
    view.add_symbol(program["process"], "process", bn.SymbolType.FunctionSymbol, binding=bn.SymbolBinding.GlobalBinding)
    bn.queue_answers("get_form_input", True)  # the default choice: entry points only
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    report = plugin._last_report(view)
    assert report.paths == (
        (program["main"], program["handle_client"], program["process"], program["walk_tree"], program["visit_node"]),
    )
    assert dict(report.roles) == {program["main"]: "entry point"}
    text = last_report()["plaintext"]
    assert "Start from: entry points: 1 function (1 entry point)" in text and "File: ELF executable" in text
    assert "Path 1 from entry point main (4 calls):" in text
    field = bn.interaction_calls[-1][1][0][0]
    assert field.prompt == "Start from (this file: ELF executable)" and field.result == plugin.START_ENTRY_ONLY
    # Asking for exports explicitly still does not turn the executable's global symbols into exports.
    bn.queue_answers("get_form_input", [plugin.START_ENTRY_POINTS, "", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert [path[0] for path in plugin._last_report(view).paths] == [program["main"]]
    assert ("In this file (ELF executable), function symbols with global binding are ordinary functions, not "
            "exports, so they are not used as starting points.") in last_report()["plaintext"]


def test_libraries_start_from_entry_points_and_exports(program):
    view = with_file(entry_program(program), elf_header(3))  # ET_DYN without an interpreter: a shared object
    bn.queue_answers("get_form_input", True)
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    report = plugin._last_report(view)
    assert [path[0] for path in report.paths] == [program["main"], program["walk_tree"]]
    text = last_report()["plaintext"]
    assert "File: ELF shared library" in text and "Path 2 from export walk_tree (1 call):" in text
    assert "counts as an export" not in text and "not used as starting points" not in text
    assert bn.interaction_calls[-1][1][0][0].result == plugin.START_ENTRY_POINTS
    bn.queue_answers("get_form_input", [plugin.START_ENTRY_ONLY, "", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert [path[0] for path in plugin._last_report(view).paths] == [program["main"]]


def test_a_malformed_header_is_a_file_of_unknown_type(program):
    view = with_file(entry_program(program), b"\x7fELF\x09\x01" + bytes(58))
    bn.queue_answers("get_form_input", True)
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert "File: file of unknown type" in last_report()["plaintext"]
    assert len(plugin._last_report(view).paths) == 2


def test_entry_paths_with_uncalled_functions_and_patterns(program):
    view = entry_program(program)
    program.view.add_call(program["orphan"], 0x401C10, program["copy_field"])
    bn.queue_answers("get_form_input", [plugin.START_WITH_UNCALLED, "", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("copy_field"))
    report = plugin._last_report(view)
    starts = [path[0] for path in report.paths]
    assert starts == [program["main"], program["orphan"]]  # the entry point before the closer uncalled function
    assert report.roles[program["orphan"]] == "uncalled function"
    text = last_report()["plaintext"]
    assert "(1 entry point, 1 export, 1 uncalled)" in text and "Path 2 from uncalled function orphan (1 call):" in text
    bn.queue_answers("get_form_input", [plugin.START_PATTERN, "HANDLE.*", True, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("copy_field"))
    report = plugin._last_report(view)
    assert [path[0] for path in report.paths] == [program["handle_client"]] and not report.roles
    text = last_report()["plaintext"]
    assert "functions matching /HANDLE.*/ (ignoring case): 1 function (1 matching)" in text
    assert "Path 1 from handle_client (2 calls):" in text


def test_entry_paths_notes(program):
    view = entry_program(program)
    bn.queue_answers("get_form_input", True)
    run("Paths From Entry Points To This Function...", view, program.function("main"))
    text = last_report()["plaintext"]
    assert "main @ 0x401000 is itself an entry point." in text
    assert "None of the 1 starting point reaches main @ 0x401000 within 12 calls." in text
    view.entry_starts = []
    view._symbols.clear()
    bn.queue_answers("get_form_input", True)
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert "No other starting point was found among the entry points and exported functions." in (
        last_report()["plaintext"]
    )
    bn.queue_answers("get_form_input", [plugin.START_PATTERN, "walk_tree", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("walk_tree"))
    assert "walk_tree @ 0x401700 is itself a match of the pattern." in last_report()["plaintext"]
    bn.queue_answers("get_form_input", [plugin.START_WITH_UNCALLED, "", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("orphan"))
    assert "orphan @ 0x401c00 is itself called by no function." in last_report()["plaintext"]
    view.add_symbol(program["cleanup"], "cleanup", bn.SymbolType.FunctionSymbol, binding=bn.SymbolBinding.GlobalBinding)
    bn.queue_answers("get_form_input", True)
    run("Paths From Entry Points To This Function...", view, program.function("cleanup"))
    assert "cleanup @ 0x401900 is itself exported." in last_report()["plaintext"]


def test_entry_paths_result_cap_and_avoid(program):
    view = entry_program(program)
    bn.queue_answers("get_form_input", [plugin.START_ENTRY_POINTS, "", False, 1, 12, "walk_tree"])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    report = plugin._last_report(view)
    assert report.paths == ()  # walk_tree is the only way in, and it is avoided
    assert "Avoiding: walk_tree @ 0x401700" in last_report()["plaintext"]
    view.add_symbol(program["process"], "process", bn.SymbolType.FunctionSymbol, binding=bn.SymbolBinding.GlobalBinding)
    bn.queue_answers("get_form_input", [plugin.START_ENTRY_POINTS, "", False, 1, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert [path[0] for path in plugin._last_report(view).paths] == [program["main"]]  # not the closer exports
    assert ("3 starting points reach it; only 1 path is listed: entry points first, then exports, each group "
            "closest first.") in last_report()["plaintext"]
    bn.queue_answers("get_form_input", [plugin.START_ENTRY_POINTS, "", False, 2, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert [path[0] for path in plugin._last_report(view).paths] == [program["main"], program["walk_tree"]]
    assert "only 2 paths are listed" in last_report()["plaintext"]
    assert "3 functions (1 entry point, 2 exports)" in last_report()["plaintext"]
    view.add_function(0x401D00, "spare")
    adapter.invalidate(view)
    bn.queue_answers("get_form_input", [plugin.START_WITH_UNCALLED, "", False, 2, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert "5 functions (1 entry point, 2 exports, 2 uncalled)" in last_report()["plaintext"]  # orphan, spare
    view.entry_starts = [program["main"], program["handle_client"]]
    bn.queue_answers("get_form_input", [plugin.START_ENTRY_ONLY, "", False, 1, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert [path[0] for path in plugin._last_report(view).paths] == [program["handle_client"]]
    assert "2 starting points reach it; these are the 1 closest." in last_report()["plaintext"]


@pytest.mark.parametrize(
    "answers, message",
    [
        ([plugin.START_PATTERN, "", False, 10, 12], "Start from: enter a pattern"),
        ([plugin.START_PATTERN, "(a+)+", False, 10, 12], "Pattern: a repeated element"),
        ([plugin.START_ENTRY_POINTS, "main", False, 10, 12], "Pattern: a pattern is only used with"),
        ([0, "", False, 0, 12], "Maximum number of results must be between 1 and 5000."),
    ],
)
def test_entry_dialog_errors(program, answers, message):
    bn.queue_answers("get_form_input", answers)
    run("Paths From Entry Points To This Function...", program.view, program.function("main"))
    assert any(message in text for text in errors()), errors()


def test_a_dismissed_entry_dialog_does_nothing(program):
    bn.queue_answers("get_form_input", False)
    run("Paths From Entry Points To This Function...", program.view, program.function("main"))
    assert not bn.BackgroundTaskThread.started and not bn.message_boxes


# -------------------------------------------------------- address command


def test_paths_to_the_function_referenced_here(program):
    entry = command("Paths To The Function Referenced Here...")
    assert entry["is_valid"](program.view, 0x401420) is True  # process calls copy_field here
    assert entry["is_valid"](program.view, 0x401404) is False  # no call there
    assert entry["is_valid"](program.view, None) is False
    bn.queue_answers("get_form_input", [None, plugin.MODE_SHORTEST, 1, 12])  # keep the default From
    run("Paths To The Function Referenced Here...", program.view, 0x401610)
    fields = bn.interaction_calls[0][1][0]
    assert fields[0].result == "copy_field"
    assert paths(program) == ((program["copy_field"], program["strcpy_extern"]),)  # the stub resolves to the import
    bn.queue_answers("get_form_input", ["main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths To The Function Referenced Here...", program.view, 0x401420)
    assert paths(program)[0][-1] == program["copy_field"]


def test_the_address_command_without_a_target(program, monkeypatch):
    run("Paths To The Function Referenced Here...", program.view, 0x401404)
    assert errors() == ["Paths To The Function Referenced Here: the instruction at 0x401404 calls or references "
                        "no function."]
    monkeypatch.setattr(adapter, "referenced_function", lambda bv, address, snapshot: None)
    bn.queue_answers("get_form_input", ["main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths To The Function Referenced Here...", program.view, 0x401420)
    assert "To: the instruction at 0x401420 calls or references no function of the call graph." in errors()[-1]


def test_the_address_command_outside_a_function(program, monkeypatch):
    monkeypatch.setattr(adapter, "referenced_addresses", lambda bv, address: [program["main"]])
    bn.queue_answers("get_form_input", ["0x401010", plugin.MODE_SHORTEST, 1, 12])
    run("Paths To The Function Referenced Here...", program.view, 0x123456)
    fields = bn.interaction_calls[0][1][0]
    assert fields[0].result == "0x401010"  # no default From outside a function


def test_the_address_command_with_a_vanished_function(program, monkeypatch):
    monkeypatch.setattr(program.view, "get_function_at", lambda address, plat=None: None)
    bn.queue_answers("get_form_input", [None, plugin.MODE_SHORTEST, 1, 12])
    run("Paths To The Function Referenced Here...", program.view, 0x401420)
    assert bn.interaction_calls[0][1][0][0].result == "0x401400"


# ------------------------------------------------------------ match dialogs


def test_preset_categories_and_an_added_pattern(program):
    labels = [label for label, _, _ in plugin._preset_choices("dangerous_sinks")]
    assert labels[0].startswith("All dangerous sinks (148 names)") and labels[-1].startswith("No preset")
    command_index = labels.index("Command execution (27 names)")
    bn.queue_answers("get_form_input", [command_index, "", False, 10, 12])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert [path[-1] for path in paths(program)] == [program["system"]]
    assert "Sinks: preset: command execution (27 names): 1 matching function" in last_report()["plaintext"]
    bn.queue_answers("get_form_input", [command_index, "log_.*", False, 10, 12])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert [path[-1] for path in paths(program)] == [program["log_msg"], program["system"]]
    assert "Sinks: preset: command execution (27 names) + /log_.*/: 2 matching functions" in last_report()["plaintext"]


def test_extra_names_from_settings_join_the_whole_preset(program):
    settings = bn.Settings()
    settings.set_string_list(plugin.SETTING_EXTRA_SINKS, ["parse_header", " ", "strcpy", "parse_header"])
    labels = [label for label, _, _ in plugin._preset_choices("dangerous_sinks")]
    assert labels[0] == "All dangerous sinks (148 names + 1 from settings)"
    bn.queue_answers("get_form_input", [0, "", False, 10, 12])
    run("Sinks Reachable From This Function...", program.view, program.function("process"))
    assert program["parse_header"] in [path[-1] for path in paths(program)]


def test_unreadable_list_settings_are_ignored(monkeypatch):
    def broken(self, key, resource=None):
        raise RuntimeError("no list")

    monkeypatch.setattr(bn.Settings, "get_string_list", broken)
    assert plugin._setting_names(plugin.SETTING_EXTRA_SINKS) == ()


def test_paths_per_sink_and_stopping_at_the_first_sink(program):
    program.view.add_call(program["main"], 0x401060, program["process"])
    bn.queue_answers("get_form_input", [SINK_NONE, "system|memcpy", False, 10, 12, 2])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    ends = [path[-1] for path in paths(program)]
    assert ends == [program["memcpy"], program["memcpy"], program["system"], program["system"]]
    assert "Search: 2 shortest paths to each sink" in last_report()["plaintext"]
    program.view.add_call(program["run_cmd"], 0x401B20, program["memcpy"])
    bn.queue_answers("get_form_input", [SINK_NONE, "system|run_cmd", False, 10, 12, 1, True])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert [path[-1] for path in paths(program)] == [program["run_cmd"]]  # system lies behind run_cmd
    assert "stopping at the first matching sink" in last_report()["plaintext"]
    bn.queue_answers("get_form_input", [SINK_NONE, "system|run_cmd", False, 10, 12, 3, True])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert all(program["system"] not in path for path in paths(program))


def test_paths_per_sink_respect_the_step_budget(program, monkeypatch):
    monkeypatch.setattr(plugin, "_step_limit", lambda: 1)
    bn.queue_answers("get_form_input", [SINK_NONE, "system|memcpy|free", False, 10, 12, 3])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert len(paths(program)) == 3  # one path each once the budget is gone
    assert "used up its step budget" in last_report()["plaintext"]


def fan_view():
    """``start`` reaches ``sink1`` and ``sink2`` through three middle functions each (three paths per sink)."""
    view = bn.FakeBinaryView()
    view.add_function(0x1000, "start")
    view.add_function(0x8000, "sink1")
    view.add_function(0x9000, "sink2")
    for index, middle in enumerate((0x2000, 0x3000, 0x4000)):
        view.add_function(middle, f"middle{index}")
        view.add_call(0x1000, 0x1010 + index * 8, middle)
        view.add_call(middle, middle + 0x10, 0x8000)
        view.add_call(middle, middle + 0x20, 0x9000)
    return view


def test_paths_per_sink_stay_within_the_report_cap(monkeypatch):
    monkeypatch.setattr(plugin, "MAX_REPORTED_PATHS", 4)
    view = fan_view()
    bn.queue_answers("get_form_input", [SINK_NONE, "sink1|sink2", False, 4, 12, 5])
    run("Sinks Reachable From This Function...", view, view.get_function_at(0x1000))
    report = plugin._last_report(view)
    assert len(report.paths) == 4  # 3 + 3 paths exist
    assert {path[-1] for path in report.paths} == {0x8000, 0x9000}  # every sink keeps a path
    assert "A report lists at most 4 paths, so some sinks show fewer than 5 paths." in report.notes
    bn.queue_answers("get_form_input", [SINK_NONE, "sink1|sink2", False, 4, 12, 2])
    run("Sinks Reachable From This Function...", view, view.get_function_at(0x1000))
    report = plugin._last_report(view)
    assert [path[-1] for path in report.paths] == [0x8000, 0x8000, 0x9000, 0x9000]  # within the cap: unchanged
    assert not any("A report lists at most" in note for note in report.notes)


@pytest.mark.parametrize("avoid", ["/x.*/", "LOG_MSG"])  # a pattern, and a name found only ignoring case
def test_cancelling_while_the_avoid_field_is_resolved_stops_the_search(program, monkeypatch, avoid):
    split = plugin._split

    def split_then_cancel(text, role):
        if role == "Avoid":
            bn.BackgroundTaskThread.started[-1].cancel()  # cancelled while the Avoid field is read
        return split(text, role)

    def search_must_not_run(*args, **kwargs):
        raise AssertionError("the search ran after the task was cancelled")

    monkeypatch.setattr(plugin, "_split", split_then_cancel)
    monkeypatch.setattr(plugin, "search_simple_paths", search_must_not_run)
    monkeypatch.setattr(matching, "_CHECK_INTERVAL", 1)
    bn.queue_answers("get_form_input", ["main", "walk_tree", plugin.MODE_ALL, 10, 12, avoid])
    run("Paths Between Functions...", program.view)
    assert not bn.reports and not errors()
    assert any("finding paths was cancelled" in text for text in bn.logged("info"))


def test_an_unknown_avoid_name_is_looked_up_once(program, monkeypatch):
    queries = []
    find = matching.find_candidates

    def counted(query, names, **kwargs):
        queries.append(query)
        return find(query, names, **kwargs)

    monkeypatch.setattr(matching, "find_candidates", counted)
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 5, 12, "nonexistent_fn"])
    run("Paths Between Functions...", program.view)
    assert any("Avoid: no function matches 'nonexistent_fn'." in text for text in errors()), errors()
    assert queries.count("nonexistent_fn") == 1
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12, "0x401910"])
    run("Paths Between Functions...", program.view)  # an address inside a function: still one look-up
    assert queries.count("0x401910") == 1
    assert "functions the search starts, ends or passes through are never avoided" in last_report()["plaintext"]


def test_sinks_with_avoid_and_import_notes(program):
    bn.queue_answers("get_form_input", [SINK_NONE, "system|memcpy", False, 10, 12, 1, False, "run_cmd"])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert [path[-1] for path in paths(program)] == [program["memcpy"]]
    assert "Avoiding: run_cmd @ 0x401b00" in last_report()["plaintext"]
    bn.queue_answers("get_form_input", [SINK_NONE, "system", False, 10, 12, 1, False, "system"])
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    assert "Every function matching the sink definition (1) is avoided." in last_report()["plaintext"]


def test_connections_name_their_source_when_grouped_by_source(program):
    bn.queue_answers("get_form_input", [0, "", False, 10, 12])
    run("Sources Reaching This Function...", program.view, program.function("copy_field"))
    report = plugin._last_report(program.view)
    assert report.label_by == "source"
    markdown = last_report()["contents"]
    assert "### 1. [WS2\\_32!recv](binaryninja://?expr=0x500010) *(import)* via [handle\\_client]" in markdown
    assert "(at [`0x401210`](binaryninja://?expr=0x401210))" in markdown


def test_connections_with_avoid_and_duplicate_sources(program):
    bn.queue_answers("get_form_input", [0, "", 0, "", False, 10, 12, 1, "process"])
    run("Sources To Sinks...", program.view)
    report = plugin._last_report(program.view)
    assert [c.sink for c in report.connections] == [program["sprintf"]]
    assert "Avoiding: process @ 0x401400" in last_report()["plaintext"]
    view = program.view
    view.add_function(0x401D00, "recv", symbol_type=bn.SymbolType.ImportedFunctionSymbol)  # an unmerged recv stub
    view.add_call(0x401D00, 0x401D04, program["recv"])
    view.calls[(program["read_packet"], 0x401310)] = [0x401D00]  # read_packet now calls recv through the stub
    bn.Settings().set_bool(plugin.SETTING_MERGE_THUNKS, False)
    bn.queue_answers("get_form_input", [SOURCE_NONE, "recv", False, 10, 12])
    run("Sources Reaching This Function...", program.view, program.function("copy_field"))
    report = plugin._last_report(program.view)
    assert [c.source for c in report.connections] == [0x401D00]
    assert "1 connection that only extended another one through a function of the same name" in (
        last_report()["plaintext"]
    )
    bn.queue_answers("get_form_input", [0, "", 0, "", False, 10, 12])
    run("Sources To Sinks...", program.view)
    assert "1 connection that only extended another one" in last_report()["plaintext"]  # strcpy behind its stub


def test_import_notes_when_imports_are_excluded(program):
    bn.Settings().set_bool(plugin.SETTING_INCLUDE_IMPORTS, False)
    bn.queue_answers("get_form_input", [0, "", 0, "", False, 10, 12])
    run("Sources To Sinks...", program.view)
    text = last_report()["plaintext"]
    assert "No function matches the source definition. Imported functions are not in the call graph" in text
    bn.queue_answers("get_form_input", ["recv", "main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "(Settings > Call Paths > Include Imported Functions is off)" in errors()[-1]


# ------------------------------------------------------------- references


def test_reference_edges_in_reports(program):
    view = program.view
    view.add_function(0x401E00, "worker")
    view.add_call(0x401E00, 0x401E04, program["strcpy"])
    view.add_code_ref(0x401E00, program["main"], 0x401038)  # main passes worker to a thread API
    bn.Settings().set_bool(plugin.SETTING_INCLUDE_REFERENCES, True)
    bn.queue_answers("get_form_input", ["main", "worker", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", view)
    report = plugin._last_report(view)
    assert report.paths == ((program["main"], 0x401E00),) and report.edge_kind(program["main"], 0x401E00) == "reference"
    text = last_report()["plaintext"]
    assert "  -> worker @ 0x401e00  [referenced at 0x401038]" in text
    assert "1 reference edge" in text


# ------------------------------------------------------ analysis and cache


def test_searches_wait_for_analysis(program, monkeypatch):
    monkeypatch.setattr(adapter, "_ANALYSIS_POLL_SECONDS", 0)
    program.view.analysis_script = [bn.AnalysisProgress(bn.AnalysisState.AnalyzeState, 1, 2),
                                    bn.AnalysisProgress(bn.AnalysisState.IdleState, 0, 0)]
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    (task,) = bn.BackgroundTaskThread.started
    assert "Call Paths: waiting for analysis to finish (Analyzing (1/2)); cancel to stop" in task.progress_history
    assert "analysis was not finished" not in last_report()["plaintext"]


def test_searches_without_waiting_say_the_graph_may_be_incomplete(program):
    bn.Settings().set_bool(plugin.SETTING_WAIT_FOR_ANALYSIS, False)
    program.view.analysis_script = [bn.AnalysisProgress(bn.AnalysisState.AnalyzeState, 1, 2)]
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert ("Binary Ninja's analysis was not finished (Analyzing (1/2)) when the call graph was read"
            in last_report()["plaintext"])


def test_reports_say_when_the_graph_was_reused(program):
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "reused" not in last_report()["plaintext"]
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "; reused from an earlier search (Binary Ninja reported no changes since)" in last_report()["plaintext"]
    adapter.clear_cache()
    program.view.broken_notifications = True
    for _ in range(2):
        bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
        run("Paths Between Functions...", program.view)
    assert "run Rebuild Call Graph if you changed calls or names" in last_report()["plaintext"]


def test_gaps_are_listed_for_the_result_and_its_reach(program):
    program.view.skipped_functions[program["process"]] = bn.AnalysisSkipReason.ExceedFunctionAnalysisTimeSkipReason
    bn.queue_answers("get_form_input", ["main", "handle_client", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    report = plugin._last_report(program.view)
    assert [(gap.function, gap.reason) for gap in report.gaps] == [(program["main"], "unresolved")]
    markdown = last_report()["contents"]
    assert "## Incomplete call information" in markdown
    assert "1 call without a resolved target at [`0x401040`](binaryninja://?expr=0x401040)" in markdown
    bn.queue_answers("get_form_input", ["handle_client", "visit_node", plugin.MODE_SHORTEST, 1, 1])
    run("Paths Between Functions...", program.view)
    report = plugin._last_report(program.view)
    assert report.paths == ()
    assert [(gap.function, gap.detail) for gap in report.gaps] == [(program["process"], "analysis time limit reached")]
    assert "Binary Ninja skipped the analysis of 1 function" in last_report()["plaintext"]


def test_many_gaps_are_capped(program, monkeypatch):
    monkeypatch.setattr(plugin, "MAX_GAPS_SHOWN", 1)
    program.view.add_call(program["handle_client"], 0x401240)
    bn.queue_answers("get_form_input", ["main", "handle_client", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert len(plugin._last_report(program.view).gaps) == 1
    assert ("2 records of incomplete calls concern functions near this result; the 1 listed are about the functions "
            "that come first in the result.") in last_report()["plaintext"]
    assert plugin._last_report(program.view).gaps[0].function == program["main"]  # the start of the path


def gap_view():
    """main reaches a gap one call away (high address) and, further away, gaps at low addresses; not target."""
    view = bn.FakeBinaryView()
    for start, name in ((0x1000, "far_a"), (0x1100, "far_b"), (0x8000, "hop"), (0x9000, "main"),
                        (0x9100, "near"), (0xA000, "target")):
        view.add_function(start, name)
    view.add_call(0x9000, 0x9004, 0x8000)
    view.add_call(0x9000, 0x9008, 0x9100)
    view.add_call(0x8000, 0x8004, 0x1000)
    view.add_call(0x1000, 0x1004, 0x1100)
    for function in (0x1000, 0x1100, 0x9100):
        view.add_call(function, function + 0x20)  # an unresolved call in each
    return view


def test_capped_gaps_keep_the_ones_closest_to_the_search(monkeypatch):
    view = gap_view()
    bn.queue_answers("get_form_input", ["main", "target", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", view)
    report = plugin._last_report(view)
    assert report.paths == () and [gap.function for gap in report.gaps] == [0x9100, 0x1000, 0x1100]  # by distance
    monkeypatch.setattr(plugin, "MAX_GAPS_SHOWN", 2)
    bn.queue_answers("get_form_input", ["main", "target", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", view)
    report = plugin._last_report(view)
    assert [gap.function for gap in report.gaps] == [0x9100, 0x1000]  # not the low-address far_b
    assert ("3 records of incomplete calls concern functions near this result; the 2 listed are about the functions "
            "the fewest calls away.") in last_report()["plaintext"]
    monkeypatch.setattr(plugin, "MAX_GAPS_SHOWN", 1)
    bn.queue_answers("get_form_input", [SINK_NONE, "target", False, 10, 12, 1, False])
    run("Sinks Reachable From This Function...", view, view.get_function_at(0x9000))
    assert [gap.function for gap in plugin._last_report(view).gaps] == [0x9100]
    view.entry_starts = [0x1100]
    bn.queue_answers("get_form_input", [plugin.START_ENTRY_ONLY, "", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, view.get_function_at(0x1000))
    report = plugin._last_report(view)
    assert report.paths == () and [gap.function for gap in report.gaps] == [0x1000]  # the target itself, then callers


def test_gap_order_puts_the_result_before_the_region(program, monkeypatch):
    snapshot = adapter.get_snapshot(program.view)
    snapshot.unresolved_sites.update({program["handle_client"]: (0x401240,), program["orphan"]: (0x401c40,)})

    def build():
        return plugin._build_report(
            program.view, snapshot, False, title="t", summary=(), notes=(),
            region={program["orphan"]: 1, program["main"]: 0}, paths=((program["handle_client"], program["process"]),),
        )

    report = build()
    assert [gap.function for gap in report.gaps] == [program["handle_client"], program["main"], program["orphan"]]
    monkeypatch.setattr(plugin, "MAX_GAPS_SHOWN", 1)
    report = build()
    assert [gap.function for gap in report.gaps] == [program["handle_client"]]
    assert ("the 1 listed are about the functions on the result first, then those the fewest calls away."
            in report.notes[-1])


@pytest.mark.parametrize("count", [0, -5, 999_999, "many", None])
def test_shortest_path_ignores_the_number_of_paths(program, count):
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, count, 12])
    run("Paths Between Functions...", program.view)
    assert not errors() and paths(program) == ((program["main"], program["cleanup"]),)
    bn.queue_answers("get_form_input", ["walk_tree", "walk_tree", plugin.MODE_SHORTEST, count, 12])
    run("Paths Between Functions...", program.view)  # a cycle search
    assert not errors() and paths(program) == ((program["walk_tree"], program["walk_tree"]),)


@pytest.mark.parametrize(
    "mode, count, message",
    [
        (plugin.MODE_K_SHORTEST, 0, f"Number of paths must be between 1 and {plugin.MAX_K}."),
        (plugin.MODE_K_SHORTEST, plugin.MAX_K + 1, f"Number of paths must be between 1 and {plugin.MAX_K}."),
        (plugin.MODE_ALL, 0, f"Number of paths must be between 1 and {plugin.MAX_REPORTED_PATHS}."),
        (plugin.MODE_ALL, "many", "Number of paths must be a whole number."),
    ],
)
def test_other_searches_still_check_the_number_of_paths(program, mode, count, message):
    bn.queue_answers("get_form_input", ["main", "cleanup", mode, count, 12])
    run("Paths Between Functions...", program.view)
    assert any(message in text for text in errors()), errors()
    assert not bn.reports
    shown = len(errors())
    bn.queue_answers("get_form_input", ["main", "cleanup", mode, plugin.MAX_K, 12])
    run("Paths Between Functions...", program.view)  # the boundary itself is accepted
    assert len(errors()) == shown and paths(program)


def test_tail_calls_are_labelled(program):
    program.view.tail_calls.add(0x401B10)
    bn.queue_answers("get_form_input", ["run_cmd", "system", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "  -> system @ 0x500030 (import)  [tail call at 0x401b10]" in last_report()["plaintext"]


def test_the_report_footer_points_to_the_graph_and_export(program):
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "*Plugins > Call Paths > Show Last Result as Graph* draws this result" in last_report()["contents"]


# ---------------------------------------------------------------- graph view


def test_show_last_result_as_graph(program):
    show = command("Show Last Result as Graph")
    assert show["is_valid"](program.view) is False
    run("Show Last Result as Graph", program.view)
    assert infos()[-1] == "Run a Call Paths search first; its result can then be shown as a graph."
    bn.queue_answers("get_form_input", ["orphan", "main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert show["is_valid"](program.view) is True
    run("Show Last Result as Graph", program.view)
    assert infos()[-1] == "“Call paths: orphan to main” found nothing, so there is no graph to show."
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    run("Show Last Result as Graph", program.view)
    graph = bn.reports[-1]
    assert graph["kind"] == "graph" and graph["title"] == "Call paths: main to cleanup" and len(graph["graph"]) == 2


def test_results_too_large_for_a_graph_point_to_the_dot_export(program, monkeypatch):
    monkeypatch.setattr(plugin, "MAX_GRAPH_NODES", 1)
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    run("Show Last Result as Graph", program.view)
    assert not [report for report in bn.reports if report["kind"] == "graph"]
    assert "2 functions, too many to draw as a graph (at most 1)" in infos()[-1]
    assert "Graphviz DOT" in infos()[-1]
    bn.Settings().set_bool(plugin.SETTING_SHOW_GRAPH, True)
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert [report["kind"] for report in bn.reports] == ["markdown", "markdown"]  # the report, no graph
    assert any("too many to draw as a graph" in text and "Graphviz DOT" in text for text in bn.logged("info"))
    monkeypatch.setattr(plugin, "MAX_GRAPH_NODES", 2)  # the boundary itself is drawn
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert bn.reports[-1]["kind"] == "graph"


def test_reports_are_rendered_off_the_ui_thread(program, monkeypatch):
    """Only showing the finished report runs on the UI thread; rendering it stays on the worker."""
    bn.set_ui_enabled(True)
    bn.set_main_thread(False)
    original_wait = bn.execute_on_main_thread_and_wait

    def on_the_main_thread(func):
        bn.set_main_thread(True)
        try:
            original_wait(func)
        finally:
            bn.set_main_thread(False)

    monkeypatch.setattr(bn, "execute_on_main_thread_and_wait", on_the_main_thread)
    calls = []
    for name in ("report_to_markdown", "report_to_text", "present_report"):
        def recorder(*args, _name=name, _original=getattr(adapter, name), **kwargs):
            calls.append((_name, bn.is_main_thread()))
            return _original(*args, **kwargs)

        monkeypatch.setattr(adapter, name, recorder)
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert sorted(calls) == [("present_report", True), ("report_to_markdown", False), ("report_to_text", False)]
    assert last_report()["title"] == "Call paths: main to cleanup" and not errors()


# ------------------------------------------------------------------- export


def test_default_export_names_are_portable(program):
    report = plugin.PathReport(title="Sinks: a/b\\c <d>")
    assert plugin._default_file_name(program.view, report, "dot") == "server-Sinks-a-b-c-d-.dot".replace("-.", ".")
    class NoFile:
        pass
    assert plugin._default_file_name(NoFile(), plugin.PathReport(title=""), "md") == "call-paths.md"
    assert plugin._default_file_name(NoFile(), plugin.PathReport(title="..."), "md") == "call-paths.md"


def test_dialog_labels_explain_their_fields(program):
    bn.queue_answers("get_form_input", False)
    run("Paths Between Functions...", program.view)
    prompts = [field.prompt for field in bn.interaction_calls[-1][1][0]]
    assert prompts[3] == plugin.COUNT_LABEL and "not used by 'Shortest path'" in prompts[3]
    assert prompts[5:] == [plugin.AVOID_LABEL, plugin.VIA_LABEL]
    bn.queue_answers("get_form_input", False)
    run("Sources To Sinks...", program.view)
    prompts = [field.prompt for field in bn.interaction_calls[-1][1][0]]
    assert prompts[1].startswith("Additional source pattern") and "added to the preset" in prompts[1]
    assert prompts[5:7] == ["Maximum number of results", "Maximum calls (both chains together)"]
    bn.queue_answers("get_form_input", False)
    run("Sinks Reachable From This Function...", program.view, program.function("main"))
    prompts = [field.prompt for field in bn.interaction_calls[-1][1][0]]
    assert prompts[3:5] == ["Maximum number of results", "Maximum calls per path"]


def test_the_address_of_a_merged_thunk_resolves_to_its_target(program):
    bn.queue_answers("get_form_input", ["copy_field", "0x401a00", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert paths(program) == ((program["copy_field"], program["strcpy_extern"]),)
    bn.queue_answers("get_form_input", ["0x401a04", "main", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)  # inside the merged stub: the stub stands for its import
    assert "From: strcpy @ 0x600000" in last_report()["plaintext"]


def test_long_lists_of_names_are_shortened(program):
    names = ", ".join(["process", "parse_header", "copy_field", "walk_tree", "visit_node", "run_cmd"])
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_SHORTEST, 1, 12, "", names])
    run("Paths Between Functions...", program.view)
    assert "visit_node @ 0x401750, run_cmd @ 0x401b00 in that order" in last_report()["plaintext"]
    snapshot = adapter.get_snapshot(program.view)
    assert plugin._names_list(snapshot, [program["main"], program["cleanup"]], 1) == "main @ 0x401000 and 1 more"


def test_a_waypoint_search_that_runs_out_of_steps(program, monkeypatch):
    monkeypatch.setattr(plugin, "_step_limit", lambda: 1)
    bn.queue_answers("get_form_input", ["main", "system", plugin.MODE_K_SHORTEST, 5, 12, "", "process"])
    run("Paths Between Functions...", program.view)
    report = plugin._last_report(program.view)
    assert report.paths == () and not report.gaps or all(gap.function in report.nodes() for gap in report.gaps)
    assert "used up its step budget" in last_report()["plaintext"]


def test_reports_after_a_lost_watcher_ask_for_a_rebuild(program):
    import weakref

    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    entry = adapter._CACHE[adapter.session_key(program.view)]
    program.view.notifications.clear()
    entry.view = weakref.ref(type("Wrapper", (), {})())
    bn.queue_answers("get_form_input", ["main", "cleanup", plugin.MODE_SHORTEST, 1, 12])
    run("Paths Between Functions...", program.view)
    assert "reused from an earlier search (run Rebuild Call Graph if you changed calls or names)" in (
        last_report()["plaintext"]
    )


def test_alternative_connections_use_other_connectors(program):
    program.view.add_call(program["main"], 0x401060, program["read_packet"])
    program.view.add_call(program["main"], 0x401064, program["run_cmd"])
    bn.queue_answers("get_form_input", [SOURCE_NONE, "recv", SINK_NONE, "system", False, 10, 12, 3])
    run("Sources To Sinks...", program.view)
    report = plugin._last_report(program.view)
    assert [(c.connector, c.cost) for c in report.connections] == [(program["main"], 4), (program["handle_client"], 5)]
    assert "up to 3 connections per sink, each further one through a different connector" in (
        last_report()["plaintext"]
    )
    bn.queue_answers("get_form_input", [SOURCE_NONE, "recv", False, 10, 12, 2])
    run("Sources Reaching This Function...", program.view, program.function("run_cmd"))
    report = plugin._last_report(program.view)
    assert [c.connector for c in report.connections] == [program["main"], program["handle_client"]]
    bn.queue_answers("get_form_input", [SOURCE_NONE, "recv", False, 10, 12, 11])
    run("Sources Reaching This Function...", program.view, program.function("run_cmd"))
    assert "Connections per source must be between 1 and 10." in errors()[-1]


MACHO_EXECUTE = (0xFEEDFACF).to_bytes(4, "little") + bytes(8) + (2).to_bytes(4, "little") + bytes(16)
PE_EXE = b"MZ" + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\x00\x00" + bytes(18) + (0x0102).to_bytes(2, "little")


def test_macho_executables_ignore_global_symbols_but_pe_executables_keep_their_exports(program):
    view = with_file(entry_program(program), MACHO_EXECUTE)
    bn.queue_answers("get_form_input", [plugin.START_WITH_UNCALLED, "", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    report = plugin._last_report(view)
    assert set(report.roles.values()) == {"entry point"}  # walk_tree is global, not exported
    assert "In this file (Mach-O executable), function symbols with global binding" in last_report()["plaintext"]
    view = with_file(entry_program(program), PE_EXE)  # a PE file's global symbols are its export directory
    bn.queue_answers("get_form_input", True)
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert [path[0] for path in plugin._last_report(view).paths] == [program["main"]]  # default: entry points only
    bn.queue_answers("get_form_input", [plugin.START_ENTRY_POINTS, "", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert [path[0] for path in plugin._last_report(view).paths] == [program["main"], program["walk_tree"]]
    assert "File: PE executable" in last_report()["plaintext"]


def test_an_invalid_start_choice_uses_the_default(program):
    view = with_file(entry_program(program), elf_header(2))
    bn.queue_answers("get_form_input", [99, "", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert "Start from: entry points: 1 function" in last_report()["plaintext"]
    view = with_file(entry_program(program), elf_header(3))
    bn.queue_answers("get_form_input", ["x", "", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, program.function("visit_node"))
    assert "Start from: entry points and exported functions: 2 functions" in last_report()["plaintext"]


def test_alternative_connections_stay_within_the_report_cap(program, monkeypatch):
    program.view.add_call(program["main"], 0x401060, program["read_packet"])
    program.view.add_call(program["main"], 0x401064, program["run_cmd"])
    monkeypatch.setattr(plugin, "MAX_REPORTED_PATHS", 1)
    bn.queue_answers("get_form_input", [SOURCE_NONE, "recv", SINK_NONE, "system", False, 1, 12, 3])
    run("Sources To Sinks...", program.view)
    report = plugin._last_report(program.view)
    assert [c.connector for c in report.connections] == [program["main"]]  # 2 exist; the cap is 1
    assert "A report lists at most 1 connections, so some sinks show fewer than 3 connections." in report.notes
    monkeypatch.setattr(plugin, "MAX_REPORTED_PATHS", 2)
    bn.queue_answers("get_form_input", [SOURCE_NONE, "recv", SINK_NONE, "system", False, 1, 12, 3])
    run("Sources To Sinks...", program.view)
    report = plugin._last_report(program.view)
    assert [c.connector for c in report.connections] == [program["main"], program["handle_client"]]
    assert "A report lists at most 2 connections, so some sinks show fewer than 3 connections." in report.notes


# ------------------------------------------------- names too long to match


def long_name_view():
    """``main`` calls a short and a very long ``parse_*`` function, then ``leaf``."""
    view = bn.FakeBinaryView()
    main = view.add_function(0x1000, "main")
    view.add_function(0x2000, "parse_a")
    view.add_function(0x3000, "parse_" + "x" * matching.MAX_CUBIC_MATCH_NAME_LENGTH)
    leaf = view.add_function(0x4000, "leaf")
    view.add_call(0x1000, 0x1004, 0x2000)
    view.add_call(0x1000, 0x1008, 0x3000)
    view.add_call(0x3000, 0x3004, 0x4000)
    return view, main, leaf


UNCHECKED = "At least 1 function with a name longer than 256 or 1024 characters"


def unchecked_warnings() -> list[str]:
    return [text for text in bn.logged("warn") if UNCHECKED in text]


def test_sinks_report_names_too_long_to_match():
    view, main, _ = long_name_view()
    bn.queue_answers("get_form_input", [SINK_NONE, ".*parse.*_.*", False, 10, 12])  # three repetitions: cubic cap
    run("Sinks Reachable From This Function...", view, main)
    assert [path[-1] for path in plugin._last_report(view).paths] == [0x2000]
    text = last_report()["plaintext"]
    assert f"{UNCHECKED} (the limit depends on the pattern) was not fully checked against the sink definition." in text
    assert unchecked_warnings() == [f"Call Paths: {UNCHECKED} (the limit depends on the pattern) was not fully "
                                    "checked against the sink definition."]


def test_short_patterns_check_every_name_and_add_no_note():
    view, main, _ = long_name_view()
    bn.queue_answers("get_form_input", [SINK_NONE, "parse_.*", False, 10, 12])  # the full 1024-character cap
    run("Sinks Reachable From This Function...", view, main)
    assert sorted(path[-1] for path in plugin._last_report(view).paths) == [0x2000, 0x3000]
    assert "not fully checked" not in last_report()["plaintext"] and not unchecked_warnings()


def test_connections_report_names_too_long_to_match():
    view, _, _ = long_name_view()
    bn.queue_answers("get_form_input", [SOURCE_NONE, ".*parse.*_.*", SINK_NONE, ".*parse.*_.*", False, 10, 12])
    run("Sources To Sinks...", view)
    text = last_report()["plaintext"]
    assert "was not fully checked against the source definition." in text
    assert "was not fully checked against the sink definition." in text
    assert len(unchecked_warnings()) == 2


def test_entry_pattern_and_avoid_pattern_report_names_too_long_to_match():
    view, _, leaf = long_name_view()
    bn.queue_answers("get_form_input", [plugin.START_PATTERN, ".*parse.*_.*", False, 10, 12])
    run("Paths From Entry Points To This Function...", view, leaf)
    assert "was not fully checked against the pattern." in last_report()["plaintext"]
    bn.queue_answers("get_form_input", ["main", "leaf", plugin.MODE_ALL, 10, 12, "/.*parse.*_.*/"])
    run("Paths Between Functions...", view)
    text = last_report()["plaintext"]
    assert "Avoiding: /.*parse.*_.*/ (1 function; At least 1 function with a name longer than" in text
    assert "was not fully checked against the Avoid pattern /.*parse.*_.*/)" in text
    assert len(plugin._last_report(view).paths) == 1  # the long-named function was not avoided
    assert len(unchecked_warnings()) == 2


def test_graph_limits_are_noted_in_reports(program, monkeypatch):
    original = adapter.build_snapshot

    def capped(bv, **kwargs):
        kwargs["max_nodes"] = 5
        return original(bv, **kwargs)

    monkeypatch.setattr(adapter, "build_snapshot", capped)
    run("Rebuild Call Graph", program.view)
    message = bn.message_boxes[-1]["text"]
    assert "The limit is 5 nodes and " in message and "The calls of at least " in message
    assert any("The call graph reached its size limit" in text for text in bn.logged("warn"))


def test_reference_caps_are_noted_in_reports(program, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_CODE_REFS", 1)
    bn.Settings().set_bool(plugin.SETTING_INCLUDE_REFERENCES, True)
    run("Rebuild Call Graph", program.view)
    message = bn.message_boxes[-1]["text"]
    assert "were read only partially (at most 1 code and 64 data references each)" in message
    assert any("were read only partially" in text for text in bn.logged("warn"))
