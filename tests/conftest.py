"""Test configuration: the fake ``binaryninja`` package must win over any real one."""

from __future__ import annotations

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
FAKE_DIR = os.path.join(TESTS_DIR, "fake_binaryninja")

# Order matters: this runs before any test module imports the plugin.
for _path in (REPO_ROOT, FAKE_DIR):
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)
for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    del sys.modules[_name]

from dataclasses import dataclass  # noqa: E402

import binaryninja  # noqa: E402  (the fake, by construction)
import pytest  # noqa: E402

assert getattr(binaryninja, "FAKE", False), "the real binaryninja module was imported"

from call_paths import bn_adapter, plugin  # noqa: E402

ST = binaryninja.SymbolType


@dataclass
class Program:
    """A small client/server-like program with imports, a PLT thunk and recursion."""

    view: binaryninja.FakeBinaryView
    addr: dict[str, int]

    def __getitem__(self, name: str) -> int:
        return self.addr[name]

    def function(self, name: str) -> binaryninja.FakeFunction:
        func = self.view.get_function_at(self.addr[name])
        assert func is not None
        return func


FUNCTIONS = {
    "main": 0x401000,
    "parse_args": 0x401100,
    "handle_client": 0x401200,
    "read_packet": 0x401300,
    "process": 0x401400,
    "parse_header": 0x401500,
    "copy_field": 0x401600,
    "walk_tree": 0x401700,
    "visit_node": 0x401750,
    "log_msg": 0x401800,
    "cleanup": 0x401900,
    "strcpy": 0x401A00,  # PLT thunk
    "run_cmd": 0x401B00,
    "orphan": 0x401C00,
}
IMPORTS = {
    "recv": (0x500010, "WS2_32!recv", ST.ImportAddressSymbol),
    "memcpy": (0x500018, "memcpy", ST.ImportedFunctionSymbol),
    "sprintf": (0x500020, "sprintf", ST.ImportAddressSymbol),
    "free": (0x500028, "free", ST.ImportAddressSymbol),
    "system": (0x500030, "system", ST.ExternalSymbol),
    "strcpy_extern": (0x600000, "strcpy", ST.ExternalSymbol),
}
CALLS = [
    ("main", 0x401010, "parse_args"),
    ("main", 0x401020, "handle_client"),
    ("main", 0x401030, "cleanup"),
    ("handle_client", 0x401210, "read_packet"),
    ("handle_client", 0x401220, "process"),
    ("handle_client", 0x401230, "log_msg"),
    ("handle_client", 0x401238, "log_msg"),
    ("read_packet", 0x401310, "recv"),
    ("process", 0x401410, "parse_header"),
    ("process", 0x401420, "copy_field"),
    ("process", 0x401430, "walk_tree"),
    ("process", 0x401438, "run_cmd"),
    ("parse_header", 0x401510, "memcpy"),
    ("copy_field", 0x401610, "strcpy"),
    ("strcpy", 0x401A04, "strcpy_extern"),
    ("walk_tree", 0x401710, "visit_node"),
    ("walk_tree", 0x401718, "walk_tree"),
    ("visit_node", 0x401760, "walk_tree"),
    ("log_msg", 0x401810, "sprintf"),
    ("cleanup", 0x401910, "free"),
    ("run_cmd", 0x401B10, "system"),
]


def build_program() -> Program:
    view = binaryninja.FakeBinaryView(bytes(0x400), filename="server.elf")
    addr: dict[str, int] = {}
    for name, start in FUNCTIONS.items():
        if name == "strcpy":
            view.add_function(start, "strcpy", size=0x10, symbol_type=ST.ImportedFunctionSymbol)
        elif name == "copy_field":
            view.add_function(start, "copy_field", raw_name="_Z10copy_fieldPcPKc", full_name="copy_field(char*, char const*)")
        else:
            view.add_function(start, name)
        addr[name] = start
    for key, (address, name, symbol_type) in IMPORTS.items():
        view.add_symbol(address, name, symbol_type)
        addr[key] = address
    for caller, site, callee in CALLS:
        view.add_call(addr[caller], site, addr[callee])
    view.add_call(addr["main"], 0x401040)  # an indirect call Binary Ninja could not resolve
    view.add_call(addr["log_msg"], 0x401820, 0x7FFF0000)  # a target with no symbol and no function
    return Program(view=view, addr=addr)


@pytest.fixture(autouse=True)
def _fresh_state():
    """Every test starts with an empty fake API, cache and result store."""
    binaryninja.reset()
    bn_adapter.clear_cache()
    with plugin._LAST_LOCK:
        plugin._LAST_RESULTS.clear()
    yield
    binaryninja.reset()
    bn_adapter.clear_cache()
    with plugin._LAST_LOCK:
        plugin._LAST_RESULTS.clear()


@pytest.fixture
def bn():
    return binaryninja


@pytest.fixture
def program() -> Program:
    return build_program()


@pytest.fixture
def registered():
    """Register the plugin's settings and commands (with the module-level flag reset)."""
    plugin._REGISTERED = False
    assert plugin.register() is True
    yield plugin
    plugin._REGISTERED = False
