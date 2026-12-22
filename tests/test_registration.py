"""The entry point must work under whatever folder name Binary Ninja installs it as."""

from __future__ import annotations

import importlib
import importlib.util
import os
import runpy
import sys
import uuid

import binaryninja as bn
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPECTED_COMMANDS = {
    "Call Paths\\Paths Between Functions...": "global",
    "Call Paths\\Paths From This Function...": "function",
    "Call Paths\\Paths To This Function...": "function",
    "Call Paths\\Paths From Entry Points To This Function...": "function",
    "Call Paths\\Paths To The Function Referenced Here...": "address",
    "Call Paths\\Paths To Functions Referencing Here...": "address",
    "Call Paths\\Sinks Reachable From This Function...": "function",
    "Call Paths\\Sources Reaching This Function...": "function",
    "Call Paths\\Sources To Sinks...": "global",
    "Call Paths\\Recursive Function Groups": "global",
    "Call Paths\\Show Last Result as Graph": "global",
    "Call Paths\\Export Last Result...": "global",
    "Call Paths\\Rebuild Call Graph": "global",
}


def _load_root(name: str):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, "__init__.py"), submodule_search_locations=[ROOT]
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def package_name():
    name = "installed_" + uuid.uuid4().hex[:12]
    yield name
    for key in [key for key in sys.modules if key == name or key.startswith(name + ".")]:
        del sys.modules[key]


def _plugin(package_name: str):
    return sys.modules[f"{package_name}.call_paths.plugin"]


def test_registers_under_a_random_package_name(package_name):
    _load_root(package_name)
    registered = {entry["name"]: entry["kind"] for entry in bn.PluginCommand.registered}
    assert registered == EXPECTED_COMMANDS
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)
    plugin = _plugin(package_name)
    assert plugin._REGISTERED is True
    assert bn.Settings.groups == {"call_paths": "Call Paths"}
    assert set(bn.Settings.schema) == {key for key, _ in plugin.SETTINGS}
    assert not bn.logged("warn")
    # The modules really live under the random name: nothing was hardcoded.
    for module in ("core.graph", "core.algorithms", "core.matching", "core.exporters", "bn_adapter"):
        assert f"{package_name}.call_paths.{module}" in sys.modules


def test_second_register_call_is_a_no_op(package_name):
    _load_root(package_name)
    plugin = _plugin(package_name)
    registered = list(bn.PluginCommand.registered)
    schema = dict(bn.Settings.schema)
    assert plugin.register() is False
    assert plugin.register() is False
    assert bn.PluginCommand.registered == registered
    assert bn.Settings.schema == schema


def test_two_installations_do_not_share_state(package_name):
    _load_root(package_name)
    other = package_name + "_copy"
    try:
        _load_root(other)
        assert len(bn.PluginCommand.registered) == 2 * len(EXPECTED_COMMANDS)
        assert _plugin(other) is not _plugin(package_name)
    finally:
        for key in [key for key in sys.modules if key == other or key.startswith(other + ".")]:
            del sys.modules[key]


def test_missing_binaryninja_is_tolerated(package_name, monkeypatch):
    monkeypatch.setitem(sys.modules, "binaryninja", None)
    _load_root(package_name)  # the ImportError is swallowed by the entry point
    assert bn.PluginCommand.registered == []


def test_entry_point_is_quiet_outside_a_package():
    """Run as a plain file (a tool importing it on its own), the failed relative import is swallowed."""
    namespace = runpy.run_path(os.path.join(ROOT, "__init__.py"))
    assert "_r" not in namespace
    assert bn.PluginCommand.registered == []


def test_entry_point_reraises_real_import_errors(monkeypatch):
    """Inside the package, an ImportError that is not about binaryninja reaches Binary Ninja's log."""
    parent, folder = os.path.split(ROOT)
    monkeypatch.syspath_prepend(parent)
    for name in [name for name in sys.modules if name == folder or name.startswith(folder + ".")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, f"{folder}.call_paths.plugin", None)
    try:
        with pytest.raises(ImportError):
            importlib.import_module(folder)
    finally:
        for name in [name for name in sys.modules if name == folder or name.startswith(folder + ".")]:
            sys.modules.pop(name, None)
    assert bn.PluginCommand.registered == []


def test_settings_failures_are_logged(package_name, monkeypatch):
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    _load_root(package_name)
    assert len(bn.logged("warn")) == len(_plugin(package_name).SETTINGS)
    assert len(bn.PluginCommand.registered) == len(EXPECTED_COMMANDS)


def test_registered_callbacks_are_guarded(package_name):
    _load_root(package_name)
    for entry in bn.PluginCommand.registered:
        assert hasattr(entry["action"], "__wrapped__"), entry["name"]
        assert hasattr(entry["is_valid"], "__wrapped__"), entry["name"]
        broken = object()  # has neither functions nor a start address
        arguments = (broken, broken) if entry["kind"] in ("function", "address") else (broken,)
        assert entry["is_valid"](*arguments) in (True, False)
        assert entry["is_valid"](*([None] * len(arguments))) is False


def test_settings_schema_is_well_formed(package_name):
    _load_root(package_name)
    for key, properties in bn.Settings.schema.items():
        assert key.startswith("call_paths.")
        assert properties["title"] and properties["description"]
        if properties["type"] == "number":
            assert properties["minValue"] <= properties["default"] <= properties["maxValue"]
