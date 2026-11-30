"""Compare the fake API, and every API name Call Paths uses, with the real Binary Ninja API.

The real ``binaryninja`` package is never imported (it needs the licensed native
core): its Python sources are parsed with ``ast``.  The module is skipped when
no installation is found; set ``BN_API_PATH`` to the directory that contains the
``binaryninja`` package to check a specific installation.
"""

from __future__ import annotations

import ast
import inspect
import os
from typing import Any

import binaryninja as fake
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _candidates():
    configured = os.environ.get("BN_API_PATH")
    if configured:
        yield configured
    local = os.environ.get("LOCALAPPDATA")
    if local:
        yield os.path.join(local, "Programs", "Vector35", "BinaryNinja", "python")
    yield os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Vector35", "BinaryNinja", "python")
    yield "/Applications/Binary Ninja.app/Contents/Resources/python"
    yield os.path.expanduser("~/binaryninja/python")
    yield "/opt/binaryninja/python"


def _find_api() -> str | None:
    for base in _candidates():
        package = os.path.join(base, "binaryninja")
        if os.path.isfile(os.path.join(package, "binaryview.py")) and os.path.isfile(os.path.join(package, "enums.py")):
            return package
    return None


API = _find_api()
pytestmark = pytest.mark.skipif(API is None, reason="Binary Ninja's Python API sources were not found")

_TREES: dict[str, ast.Module] = {}


def _module(name: str) -> ast.Module:
    if name not in _TREES:
        assert API is not None
        with open(os.path.join(API, name + ".py"), encoding="utf-8") as handle:
            _TREES[name] = ast.parse(handle.read())
    return _TREES[name]


def _definition(module: str, qualname: str) -> ast.AST:
    scope: list[ast.stmt] = _module(module).body
    node: ast.AST | None = None
    for part in qualname.split("."):
        matches = [n for n in scope if isinstance(n, (ast.ClassDef, ast.FunctionDef)) and n.name == part]
        assert matches, f"{module}.{qualname} does not exist in the real API"
        node = matches[0]
        scope = node.body  # type: ignore[attr-defined]
    assert node is not None
    return node


def _real_parameters(module: str, qualname: str) -> list[str]:
    func = _definition(module, qualname)
    assert isinstance(func, ast.FunctionDef)
    names = [arg.arg for arg in func.args.posonlyargs + func.args.args]
    if names and names[0] in ("self", "cls"):
        names = names[1:]
    return names + [arg.arg for arg in func.args.kwonlyargs]


def _fake_parameters(obj: Any) -> list[str]:
    parameters = list(inspect.signature(obj).parameters.values())
    if parameters and parameters[0].name in ("self", "cls"):
        parameters = parameters[1:]
    return [p.name for p in parameters if p.kind not in (p.VAR_POSITIONAL, p.VAR_KEYWORD)]


# (real module, qualified name, fake object): every function the plugin calls or the fake models.
FUNCTIONS: list[tuple[str, str, Any]] = [
    ("plugin", "PluginCommand.register", fake.PluginCommand.register),
    ("plugin", "PluginCommand.register_for_function", fake.PluginCommand.register_for_function),
    ("plugin", "PluginCommand.register_for_address", fake.PluginCommand.register_for_address),
    ("plugin", "BackgroundTask.__init__", fake.BackgroundTask.__init__),
    ("plugin", "BackgroundTaskThread.__init__", fake.BackgroundTaskThread.__init__),
    ("plugin", "BackgroundTaskThread.start", fake.BackgroundTaskThread.start),
    ("plugin", "BackgroundTaskThread.join", fake.BackgroundTaskThread.join),
    ("settings", "Settings.__init__", fake.Settings.__init__),
    ("settings", "Settings.register_group", fake.Settings.register_group),
    ("settings", "Settings.register_setting", fake.Settings.register_setting),
    ("settings", "Settings.contains", fake.Settings.contains),
    ("settings", "Settings.get_bool", fake.Settings.get_bool),
    ("settings", "Settings.get_integer", fake.Settings.get_integer),
    ("settings", "Settings.get_string", fake.Settings.get_string),
    ("settings", "Settings.get_string_list", fake.Settings.get_string_list),
    ("settings", "Settings.set_string_list", fake.Settings.set_string_list),
    ("settings", "Settings.set_bool", fake.Settings.set_bool),
    ("settings", "Settings.set_integer", fake.Settings.set_integer),
    ("settings", "Settings.set_string", fake.Settings.set_string),
    ("interaction", "get_form_input", fake.get_form_input),
    ("interaction", "get_choice_input", fake.get_choice_input),
    ("interaction", "get_text_line_input", fake.get_text_line_input),
    ("interaction", "get_int_input", fake.get_int_input),
    ("interaction", "get_open_filename_input", fake.get_open_filename_input),
    ("interaction", "get_save_filename_input", fake.get_save_filename_input),
    ("interaction", "show_message_box", fake.show_message_box),
    ("interaction", "show_markdown_report", fake.show_markdown_report),
    ("interaction", "show_plain_text_report", fake.show_plain_text_report),
    ("interaction", "show_graph_report", fake.show_graph_report),
    ("interaction", "TextLineField.__init__", fake.TextLineField.__init__),
    ("interaction", "IntegerField.__init__", fake.IntegerField.__init__),
    ("interaction", "ChoiceField.__init__", fake.ChoiceField.__init__),
    ("interaction", "CheckboxField.__init__", fake.CheckboxField.__init__),
    ("interaction", "LabelField.__init__", fake.LabelField.__init__),
    ("mainthread", "execute_on_main_thread", fake.execute_on_main_thread),
    ("mainthread", "execute_on_main_thread_and_wait", fake.execute_on_main_thread_and_wait),
    ("mainthread", "is_main_thread", fake.is_main_thread),
    ("__init__", "core_ui_enabled", fake.core_ui_enabled),
    ("log", "log_debug", fake.log_debug),
    ("log", "log_info", fake.log_info),
    ("log", "log_warn", fake.log_warn),
    ("log", "log_error", fake.log_error),
    ("log", "log_alert", fake.log_alert),
    ("binaryview", "BinaryView.get_function_at", fake.FakeBinaryView.get_function_at),
    ("binaryview", "BinaryView.get_functions_at", fake.FakeBinaryView.get_functions_at),
    ("binaryview", "BinaryView.get_functions_containing", fake.FakeBinaryView.get_functions_containing),
    ("binaryview", "BinaryView.get_callees", fake.FakeBinaryView.get_callees),
    ("binaryview", "BinaryView.get_callers", fake.FakeBinaryView.get_callers),
    ("binaryview", "BinaryView.get_symbol_at", fake.FakeBinaryView.get_symbol_at),
    ("binaryview", "BinaryView.get_symbols", fake.FakeBinaryView.get_symbols),
    ("binaryview", "BinaryView.get_symbols_by_name", fake.FakeBinaryView.get_symbols_by_name),
    ("binaryview", "BinaryView.get_symbols_of_type", fake.FakeBinaryView.get_symbols_of_type),
    ("binaryview", "BinaryView.get_code_refs", fake.FakeBinaryView.get_code_refs),
    ("binaryview", "BinaryView.get_code_refs_from", fake.FakeBinaryView.get_code_refs_from),
    ("binaryview", "BinaryView.get_data_refs", fake.FakeBinaryView.get_data_refs),
    ("binaryview", "BinaryView.get_data_var_at", fake.FakeBinaryView.get_data_var_at),
    ("binaryview", "BinaryView.register_notification", fake.FakeBinaryView.register_notification),
    ("binaryview", "BinaryView.unregister_notification", fake.FakeBinaryView.unregister_notification),
    ("binaryview", "BinaryDataNotification.__init__", fake.BinaryDataNotification.__init__),
    ("binaryview", "BinaryDataNotification.notification_barrier", fake.BinaryDataNotification.notification_barrier),
    ("binaryview", "BinaryDataNotification.function_added", fake.BinaryDataNotification.function_added),
    ("binaryview", "BinaryDataNotification.function_removed", fake.BinaryDataNotification.function_removed),
    ("binaryview", "BinaryDataNotification.function_updated", fake.BinaryDataNotification.function_updated),
    ("binaryview", "BinaryDataNotification.data_var_added", fake.BinaryDataNotification.data_var_added),
    ("binaryview", "BinaryDataNotification.data_var_removed", fake.BinaryDataNotification.data_var_removed),
    ("binaryview", "BinaryDataNotification.data_var_updated", fake.BinaryDataNotification.data_var_updated),
    ("binaryview", "BinaryDataNotification.symbol_added", fake.BinaryDataNotification.symbol_added),
    ("binaryview", "BinaryDataNotification.symbol_updated", fake.BinaryDataNotification.symbol_updated),
    ("binaryview", "BinaryDataNotification.symbol_removed", fake.BinaryDataNotification.symbol_removed),
    ("binaryview", "BinaryView.show_markdown_report", fake.FakeBinaryView.show_markdown_report),
    ("binaryview", "BinaryView.show_plain_text_report", fake.FakeBinaryView.show_plain_text_report),
    ("binaryview", "BinaryView.show_graph_report", fake.FakeBinaryView.show_graph_report),
    ("binaryview", "BinaryView.read", fake.FakeBinaryView.read),
    ("binaryview", "BinaryView.write", fake.FakeBinaryView.write),
    ("binaryview", "BinaryView.store_metadata", fake.FakeBinaryView.store_metadata),
    ("binaryview", "BinaryView.query_metadata", fake.FakeBinaryView.query_metadata),
    ("binaryview", "BinaryView.remove_metadata", fake.FakeBinaryView.remove_metadata),
    ("binaryview", "BinaryView.get_comment_at", fake.FakeBinaryView.get_comment_at),
    ("binaryview", "BinaryView.set_comment_at", fake.FakeBinaryView.set_comment_at),
    ("binaryview", "BinaryView.undoable_transaction", fake.FakeBinaryView.undoable_transaction),
    ("function", "Function.get_comment_at", fake.FakeFunction.get_comment_at),
    ("function", "Function.set_comment_at", fake.FakeFunction.set_comment_at),
    ("function", "Function.set_user_instr_highlight", fake.FakeFunction.set_user_instr_highlight),
    ("function", "Function.get_llil_at", fake.FakeFunction.get_llil_at),
    ("function", "DisassemblyTextLine.__init__", fake.DisassemblyTextLine.__init__),
    ("flowgraph", "FlowGraph.__init__", fake.FlowGraph.__init__),
    ("flowgraph", "FlowGraph.append", fake.FlowGraph.append),
    ("flowgraph", "FlowGraphNode.__init__", fake.FlowGraphNode.__init__),
    ("flowgraph", "FlowGraphNode.add_outgoing_edge", fake.FlowGraphNode.add_outgoing_edge),
    ("flowgraph", "EdgeStyle.__init__", fake.EdgeStyle.__init__),
    ("highlight", "HighlightColor.__init__", fake.HighlightColor.__init__),
]


@pytest.mark.parametrize("module, qualname, fake_object", FUNCTIONS, ids=[f"{m}.{q}" for m, q, _ in FUNCTIONS])
def test_fake_signatures_match_the_real_api(module, qualname, fake_object):
    real = [name for name in _real_parameters(module, qualname) if name != "handle"]
    names = [name for name in _fake_parameters(fake_object) if name != "handle"]
    assert names == real, f"fake {qualname}{names} differs from real {real}"


PROPERTIES = [
    ("binaryview", "BinaryView", [
        "functions", "has_functions", "file", "start", "end", "length", "arch", "platform", "analysis_progress",
        "entry_function", "entry_functions", "parent_view",
    ]),
    ("filemetadata", "FileMetadata", ["session_id", "filename", "original_filename", "raw"]),
    ("function", "Function", [
        "start", "name", "symbol", "arch", "platform", "call_sites", "callee_addresses", "callees", "callers",
        "caller_sites", "is_thunk", "lowest_address", "highest_address", "view", "analysis_skipped",
        "analysis_skip_reason", "get_llil_at",
    ]),
    ("types", "CoreSymbol", ["type", "binding", "name", "short_name", "full_name", "raw_name", "address", "auto"]),
    ("plugin", "BackgroundTask", ["progress", "cancelled", "can_cancel", "finished"]),
    ("flowgraph", "FlowGraph", ["nodes", "function", "view"]),
    ("flowgraph", "FlowGraphNode", ["lines", "highlight", "outgoing_edges"]),
    ("interaction", "TextLineField", ["result", "prompt"]),
    ("interaction", "IntegerField", ["result", "prompt"]),
    ("interaction", "ChoiceField", ["result", "prompt"]),
    ("interaction", "CheckboxField", ["result", "prompt"]),
]


def _members(module: str, cls: str) -> set[str]:
    node = _definition(module, cls)
    assert isinstance(node, ast.ClassDef)
    found = set()
    for item in node.body:
        if isinstance(item, ast.FunctionDef):
            found.add(item.name)
        elif isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
            found.add(item.target.id)
    return found


@pytest.mark.parametrize("module, cls, names", PROPERTIES, ids=[f"{m}.{c}" for m, c, _ in PROPERTIES])
def test_used_members_exist_in_the_real_api(module, cls, names):
    members = _members(module, cls)
    for name in names:
        assert name in members, f"{cls}.{name} is not in the real API"


def test_fake_classes_provide_the_same_members():
    pairs = [
        (fake.FakeFunction, "function", "Function", PROPERTIES[2][2]),
        (fake.FakeSymbol, "types", "CoreSymbol", PROPERTIES[3][2]),
        (fake.FlowGraphNode, "flowgraph", "FlowGraphNode", PROPERTIES[6][2]),
    ]
    pairs.append((fake.FakeBinaryView(), "binaryview", "BinaryView", PROPERTIES[0][2]))  # "file" is per instance
    for fake_class, module, cls, names in pairs:
        for name in names:
            assert hasattr(fake_class, name), f"fake {fake_class!r} lacks {name}"
        assert set(names) <= _members(module, cls)


def _dataclass_fields(module: str, cls: str) -> list[str]:
    node = _definition(module, cls)
    assert isinstance(node, ast.ClassDef)
    return [item.target.id for item in node.body if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name)]


def test_dataclass_layouts_match():
    import dataclasses

    assert [f.name for f in dataclasses.fields(fake.InstructionTextToken)] == _dataclass_fields(
        "architecture", "InstructionTextToken"
    )
    assert [f.name for f in dataclasses.fields(fake.ReferenceSource)] == _dataclass_fields("binaryview", "ReferenceSource")


def _real_enum(name: str, module: str = "enums") -> dict[str, int]:
    for node in _module(module).body:
        if isinstance(node, ast.ClassDef) and node.name == name:
            values = {}
            for item in node.body:
                if isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant):
                    values[item.targets[0].id] = item.value.value  # type: ignore[attr-defined]
                elif (isinstance(item, ast.Assign) and isinstance(item.value, ast.BinOp)
                      and isinstance(item.value.op, ast.LShift) and isinstance(item.value.left, ast.Constant)
                      and isinstance(item.value.right, ast.Constant)):
                    values[item.targets[0].id] = item.value.left.value << item.value.right.value  # type: ignore
            return values
    raise AssertionError(f"enum {name} not found")


def test_notification_type_flags_match():
    real = _real_enum("NotificationType", "binaryview")
    for member in fake.NotificationType:
        if member.name in real:
            assert real[member.name] == member.value, member.name
    for combined in ("FunctionUpdates", "SymbolUpdates", "DataVariableUpdates"):
        assert hasattr(fake.NotificationType, combined)
    source = open(os.path.join(API, "binaryview.py"), encoding="utf-8").read()  # type: ignore[arg-type]
    assert "FunctionUpdates = FunctionLifetime | FunctionUpdated" in source
    assert "SymbolUpdates = SymbolLifetime | SymbolUpdated" in source
    assert "DataVariableUpdates = DataVariableLifetime | DataVariableUpdated" in source


def test_analysis_progress_layout_matches():
    import dataclasses

    assert [f.name for f in dataclasses.fields(fake.AnalysisProgress)] == _dataclass_fields(
        "binaryview", "AnalysisProgress"
    )


ENUMS = [
    "SymbolType", "SymbolBinding", "HighlightStandardColor", "BranchType", "InstructionTextTokenType",
    "MessageBoxButtonSet", "MessageBoxIcon", "MessageBoxButtonResult", "SettingsScope", "LogLevel",
    "AnalysisState", "AnalysisSkipReason", "EdgePenStyle", "LowLevelILOperation",
]


@pytest.mark.parametrize("name", ENUMS)
def test_enum_values_match(name):
    real = _real_enum(name)
    for member in getattr(fake, name):
        assert real.get(member.name) == member.value, f"{name}.{member.name}"


def _real_public_names() -> set[str]:
    init = _module("__init__")
    names: set[str] = set()
    for node in init.body:
        if isinstance(node, ast.ImportFrom) and node.level == 1:
            if any(alias.name == "*" for alias in node.names):
                module = node.module or ""
                if os.path.isfile(os.path.join(API, module + ".py")):  # type: ignore[arg-type]
                    for item in _module(module).body:
                        if isinstance(item, (ast.ClassDef, ast.FunctionDef)):
                            names.add(item.name)
                        elif isinstance(item, ast.Assign):
                            names.update(t.id for t in item.targets if isinstance(t, ast.Name))
            else:
                names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.add(node.name)
    return {name for name in names if not name.startswith("_")}


def _plugin_api_names() -> set[str]:
    used: set[str] = set()
    for name in ("plugin.py", "bn_adapter.py"):
        with open(os.path.join(ROOT, "call_paths", name), encoding="utf-8") as handle:
            tree = ast.parse(handle.read())
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "bn":
                used.add(node.attr)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr":
                first, second = (node.args + [None, None])[:2]
                if isinstance(first, ast.Name) and first.id == "bn" and isinstance(second, ast.Constant):
                    used.add(second.value)
    return used


def test_every_api_name_the_plugin_uses_exists():
    real = _real_public_names()
    used = _plugin_api_names()
    assert {"FlowGraph", "get_form_input", "PluginCommand", "Settings", "BackgroundTaskThread"} <= used
    missing = sorted(name for name in used if name not in real)
    assert not missing, f"not in the real binaryninja package: {missing}"
    for name in used:
        assert hasattr(fake, name), f"the fake lacks {name}"
