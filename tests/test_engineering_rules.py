"""Static checks of the repository's engineering rules (no plugin code is executed)."""

from __future__ import annotations

import ast
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKAGE = os.path.join(ROOT, "call_paths")


def _python_files(base: str) -> list[str]:
    found = []
    for directory, subdirectories, files in os.walk(base):
        subdirectories[:] = [name for name in subdirectories if name != "__pycache__"]
        found.extend(os.path.join(directory, name) for name in files if name.endswith(".py"))
    return sorted(found)


PACKAGE_FILES = [os.path.join(ROOT, "__init__.py")] + _python_files(PACKAGE)
CORE_FILES = _python_files(os.path.join(PACKAGE, "core"))
TEST_FILES = _python_files(os.path.join(ROOT, "tests"))
BN_FILES = {os.path.join(PACKAGE, "bn_adapter.py"), os.path.join(PACKAGE, "plugin.py")}


def _rel(path: str) -> str:
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def _tree(path: str) -> ast.Module:
    with open(path, encoding="utf-8") as handle:
        return ast.parse(handle.read(), filename=path)


def _imports(tree: ast.AST) -> list[tuple[int, str, list[str]]]:
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            result.extend((0, alias.name, []) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            result.append((node.level, node.module or "", [alias.name for alias in node.names]))
    return result


def test_file_lists_are_complete():
    names = {_rel(path) for path in PACKAGE_FILES}
    assert {
        "__init__.py",
        "call_paths/__init__.py",
        "call_paths/bn_adapter.py",
        "call_paths/plugin.py",
        "call_paths/core/__init__.py",
        "call_paths/core/graph.py",
        "call_paths/core/algorithms.py",
        "call_paths/core/matching.py",
        "call_paths/core/exporters.py",
    } <= names
    assert CORE_FILES and TEST_FILES


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_imports_only_the_standard_library(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "binaryninja", f"{_rel(path)} imports binaryninja"
        assert top in sys.stdlib_module_names, f"{_rel(path)} imports non-stdlib {module}"


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_never_mentions_binaryninja(path):
    with open(path, encoding="utf-8") as handle:
        source = handle.read()
    assert "import binaryninja" not in source and "from binaryninja" not in source
    assert "__import__" not in source and "importlib" not in source


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_package_imports_are_relative(path):
    for level, module, _ in _imports(_tree(path)):
        if level:
            continue
        top = module.split(".")[0]
        assert top != "call_paths", f"{_rel(path)} uses an absolute import of the package"
        if top == "binaryninja":
            assert path in BN_FILES, f"{_rel(path)} must not import binaryninja"
        else:
            assert top in sys.stdlib_module_names, f"{_rel(path)} imports {module}"


def test_entry_point_matches_the_required_shape():
    tree = _tree(os.path.join(ROOT, "__init__.py"))
    (handler,) = [node for node in tree.body if isinstance(node, ast.Try)]
    first = handler.body[0]
    assert isinstance(first, ast.ImportFrom) and first.level == 1
    assert first.module == "call_paths.plugin"
    assert [(alias.name, alias.asname) for alias in first.names] == [("register", "_r")]
    call = handler.body[1]
    assert isinstance(call, ast.Expr) and isinstance(call.value, ast.Call) and call.value.func.id == "_r"
    # The newest shape: only a missing Binary Ninja (or a run outside a package) is silent;
    # every other ImportError inside the plugin is re-raised.
    (except_handler,) = handler.handlers
    assert isinstance(except_handler.type, ast.Name) and except_handler.type.id == "ImportError"
    assert except_handler.name == "_exc"
    (guard,) = except_handler.body
    assert isinstance(guard, ast.If)
    names = {node.id for node in ast.walk(guard.test) if isinstance(node, ast.Name)}
    attributes = {(node.value.id, node.attr) for node in ast.walk(guard.test)
                  if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)}
    assert "__package__" in names and ("_exc", "name") in attributes
    assert [type(node) for node in guard.body] == [ast.Raise] and guard.body[0].exc is None
    assert not guard.orelse


DANGEROUS_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}
DANGEROUS_MODULES = {
    "subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "telnetlib", "requests",
    "pickle", "marshal", "shelve", "ctypes", "multiprocessing", "webbrowser", "asyncio",
}
DANGEROUS_OS = {"system", "popen", "spawnl", "spawnv", "execv", "execl", "startfile", "fork",
                "remove", "unlink", "rmdir", "removedirs"}
DANGEROUS_OS_PREFIXES = ("spawn", "exec", "posix_spawn", "fork")


def _dangerous_os_name(name: str) -> bool:
    return name in DANGEROUS_OS or name.startswith(DANGEROUS_OS_PREFIXES)


@pytest.mark.parametrize("path", PACKAGE_FILES, ids=_rel)
def test_no_dynamic_code_processes_or_network(path):
    tree = _tree(path)
    for level, module, names in _imports(tree):
        assert level or module.split(".")[0] not in DANGEROUS_MODULES, f"{_rel(path)} imports {module}"
        if not level and module == "os":
            for name in names:
                assert not _dangerous_os_name(name), f"{_rel(path)} imports os.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                assert func.id not in DANGEROUS_CALLS, f"{_rel(path)}:{node.lineno} calls {func.id}"
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "os":
                assert not _dangerous_os_name(func.attr), f"{_rel(path)}:{node.lineno} calls os.{func.attr}"


DELETING_METHODS = {"unlink", "rmdir", "removedirs", "rmtree"}  # os.remove/os.unlink: see DANGEROUS_OS
DELETE_HELPER = ("call_paths/plugin.py", "_delete_own_temporary_file")


_DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def _deleting_calls(scope: ast.AST) -> list[str]:
    """Names of the deleting calls made directly in ``scope`` (nested definitions excluded)."""
    found, pending = [], list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        if isinstance(node, _DEFINITIONS):
            continue  # reported under its own name
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in DELETING_METHODS:
            found.append(node.func.attr)
        pending.extend(ast.iter_child_nodes(node))
    return found


def test_files_are_deleted_only_by_the_allowlist_helper():
    """Every call that can delete a file sits in the one commented allowlist helper."""
    found = []
    for path in PACKAGE_FILES:
        tree = _tree(path)
        for _, module, _ in _imports(tree):
            assert module.split(".")[0] != "shutil", f"{_rel(path)} imports shutil"
        scopes = [(tree, "<module>")] + [
            (node, getattr(node, "name", "<lambda>")) for node in ast.walk(tree) if isinstance(node, _DEFINITIONS)
        ]
        for scope, name in scopes:
            found.extend((_rel(path), name, call) for call in _deleting_calls(scope))
    assert found == [DELETE_HELPER + ("unlink",)], found
    with open(os.path.join(PACKAGE, "plugin.py"), encoding="utf-8") as handle:
        source = handle.read()
    assert "ONLY place where Call Paths deletes a file" in source  # the helper stays documented


def test_the_forbidden_call_check_catches_every_variant():
    for name in ("remove", "unlink", "rmdir", "removedirs", "spawnlp", "spawnvpe", "execvp", "execlpe",
                 "posix_spawn", "posix_spawnp", "fork", "forkpty", "system", "popen", "startfile"):
        assert _dangerous_os_name(name), name
    for name in ("replace", "fdopen", "path", "getpid", "walk"):
        assert not _dangerous_os_name(name), name


@pytest.mark.parametrize("path", CORE_FILES, ids=_rel)
def test_core_has_no_module_level_mutable_state(path):
    for node in _tree(path).body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if [getattr(target, "id", None) for target in targets] == ["__all__"]:
                continue  # the conventional export list
            value = node.value
            assert not isinstance(value, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)), (
                f"{_rel(path)}:{node.lineno} defines module-level mutable state"
            )
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
                assert value.func.id not in {"list", "dict", "set", "bytearray", "OrderedDict", "defaultdict"}, (
                    f"{_rel(path)}:{node.lineno} defines module-level mutable state"
                )
        assert not isinstance(node, ast.Global)
    for node in ast.walk(_tree(path)):
        assert not isinstance(node, ast.Global), f"{_rel(path)}:{node.lineno} uses global"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_sources_parse_with_python_310_grammar(path):
    with open(path, encoding="utf-8") as handle:
        ast.parse(handle.read(), filename=path, feature_version=(3, 10))


NEWER_NAMES = {
    ("typing", "Self"), ("typing", "override"), ("typing", "Never"), ("typing", "LiteralString"),
    ("typing", "assert_never"), ("typing", "reveal_type"), ("typing", "TypeVarTuple"), ("typing", "Unpack"),
    ("typing", "TypeAliasType"), ("datetime", "UTC"), ("itertools", "batched"), ("enum", "StrEnum"),
    ("contextlib", "chdir"), ("hashlib", "file_digest"), ("asyncio", "TaskGroup"), ("warnings", "deprecated"),
}


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_no_apis_newer_than_python_310(path):
    tree = _tree(path)
    for _, module, names in _imports(tree):
        assert module.split(".")[0] != "tomllib", f"{_rel(path)} imports tomllib"
        for name in names:
            assert (module, name) not in NEWER_NAMES, f"{_rel(path)} imports {module}.{name}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            assert (node.value.id, node.attr) not in NEWER_NAMES, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, ast.Name):
            assert node.id not in {"ExceptionGroup", "BaseExceptionGroup"}, f"{_rel(path)}:{node.lineno}"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            assert not getattr(node, "type_params", None), f"{_rel(path)}:{node.lineno} uses PEP 695"
        assert type(node).__name__ not in {"TypeAlias", "TryStar"}, f"{_rel(path)}:{node.lineno}"


@pytest.mark.parametrize("path", PACKAGE_FILES + TEST_FILES, ids=_rel)
def test_modules_with_code_use_postponed_annotations(path):
    tree = _tree(path)
    if not any(isinstance(node, (ast.FunctionDef, ast.ClassDef)) for node in tree.body):
        return
    assert any(
        isinstance(node, ast.ImportFrom)
        and node.module == "__future__"
        and any(alias.name == "annotations" for alias in node.names)
        for node in tree.body
    ), f"{_rel(path)} lacks 'from __future__ import annotations'"


CLOCKS = {
    "perf_counter", "perf_counter_ns", "monotonic", "monotonic_ns", "process_time", "process_time_ns", "time", "time_ns",
}
PERF_SWITCH = "CALL_PATHS_PERF"


def _reads_a_clock(node: ast.AST) -> bool:
    for item in ast.walk(node):
        if isinstance(item, ast.Call):
            func = item.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            if name in CLOCKS:
                return True
    return False


def _is_perf_switch(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and node.value == PERF_SWITCH


def _reads_perf_switch(node: ast.AST) -> bool:
    """``os.environ.get(PERF)``, ``os.getenv(PERF)``, ``os.environ[PERF]`` or ``PERF in os.environ``."""
    if isinstance(node, ast.Call):
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        return name in {"get", "getenv"} and bool(node.args) and _is_perf_switch(node.args[0])
    if isinstance(node, ast.Subscript):
        return _is_perf_switch(node.slice)
    if isinstance(node, ast.Compare):
        return len(node.ops) == 1 and isinstance(node.ops[0], ast.In) and _is_perf_switch(node.left)
    return False


def _perf_gate(test: ast.AST) -> str | None:
    """Which branch of an ``if test`` runs only when the perf switch is set: "body", "orelse" or None.

    Only a positive read of the switch (or an ``and`` with one) gates the body;
    ``not <read>`` and ``PERF not in os.environ`` gate the else branch; a read
    under ``or`` or any other expression gates nothing.
    """
    if _reads_perf_switch(test):
        return "body"
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And) and any(map(_reads_perf_switch, test.values)):
        return "body"
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and _reads_perf_switch(test.operand):
        return "orelse"
    if (
        isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn)
        and _is_perf_switch(test.left)
    ):
        return "orelse"
    return None


def _ungated_clock_asserts(tree: ast.AST) -> list[int]:
    """Lines of asserts that compare clock readings without sitting under an ``if ...CALL_PATHS_PERF...``.

    A name counts as a clock reading when it is assigned (anywhere in the
    same function or module body) from an expression that calls
    ``time.perf_counter``, ``time.monotonic`` or ``time.process_time``, or from
    one that uses such a name (``elapsed = time.perf_counter() - started``).
    """
    found: list[int] = []
    scopes = [tree] + [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for scope in scopes:
        timed: set[str] = set()
        assignments = [node for node in ast.walk(scope) if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign))]
        changed = True
        while changed:  # names derived from clock readings are clock readings too
            changed = False
            for node in assignments:
                value = node.value
                if value is None:
                    continue
                uses = {item.id for item in ast.walk(value) if isinstance(item, ast.Name)}
                if not (_reads_a_clock(value) or uses & timed):
                    continue
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    for item in ast.walk(target):
                        if isinstance(item, ast.Name) and item.id not in timed:
                            timed.add(item.id)
                            changed = True

        def visit(node: ast.AST, gated: bool) -> None:
            if isinstance(node, ast.Assert):
                test = node.test
                compares = [item for item in ast.walk(test) if isinstance(item, ast.Compare)]
                timed_compare = any(
                    _reads_a_clock(item) or {name.id for name in ast.walk(item) if isinstance(name, ast.Name)} & timed
                    for item in compares
                )
                if timed_compare and not gated:
                    found.append(node.lineno)
            for child in ast.iter_child_nodes(node):
                if child is not scope and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue  # checked as its own scope
                child_gated = gated
                if isinstance(node, ast.If):
                    gate = _perf_gate(node.test)
                    if (gate == "body" and child in node.body) or (gate == "orelse" and child in node.orelse):
                        child_gated = True
                visit(child, child_gated)

        visit(scope, False)
    return sorted(set(found))


@pytest.mark.parametrize("path", TEST_FILES, ids=_rel)
def test_clock_assertions_are_gated_behind_the_perf_switch(path):
    """No elapsed-time assertion runs by default: shared CI runners are several times slower than a dev box."""
    assert _ungated_clock_asserts(_tree(path)) == [], f"{_rel(path)}: ungated elapsed-time assertion"


def test_the_clock_assertion_check_catches_ungated_asserts():
    ungated = ast.parse(
        "import time\n"
        "def test_x():\n"
        "    started = time.perf_counter()\n"
        "    work()\n"
        "    elapsed = time.perf_counter() - started\n"
        "    assert elapsed < 5\n"
        "    assert time.monotonic() - started < 9\n"
        "    slowest = 0.0\n"
        "    slowest = max(slowest, elapsed)\n"
        "    assert slowest < 1\n"
        "    assert work() == 3\n"
    )
    assert _ungated_clock_asserts(ungated) == [6, 7, 10]
    gated = ast.parse(
        "import os, time\n"
        "def test_x():\n"
        "    started = time.monotonic()\n"
        "    elapsed = time.monotonic() - started\n"
        "    if os.environ.get('CALL_PATHS_PERF'):\n"
        "        assert elapsed < 5\n"
        "    else:\n"
        "        assert elapsed >= 0\n"
        "    assert result == 1\n"
    )
    assert _ungated_clock_asserts(gated) == [8]  # the else branch is not gated
    module_level = ast.parse("import time\nstart = time.process_time()\nassert time.process_time() - start < 1\n")
    assert _ungated_clock_asserts(module_level) == [3]


def test_the_clock_assertion_check_needs_a_positive_perf_gate():
    negated = ast.parse(
        "import os, time\n"
        "def test_x():\n"
        "    started = time.perf_counter()\n"
        "    elapsed = time.perf_counter() - started\n"
        "    if not os.environ.get('CALL_PATHS_PERF'):\n"
        "        assert elapsed < 5\n"
        "    else:\n"
        "        assert elapsed < 1\n"
        "    if os.environ.get('CALL_PATHS_PERF') or True:\n"
        "        assert elapsed < 2\n"
        "    if 'CALL_PATHS_PERF' not in os.environ:\n"
        "        assert elapsed < 3\n"
        "    if 'CALL_PATHS_PERF' in os.environ and elapsed:\n"
        "        assert elapsed < 4\n"
        "    if os.environ['CALL_PATHS_PERF']:\n"
        "        assert elapsed < 6\n"
        "    if os.getenv('CALL_PATHS_PERF'):\n"
        "        assert elapsed < 7\n"
        "    if print('CALL_PATHS_PERF'):\n"
        "        assert elapsed < 8\n"
    )
    # the not-branch, the or-gate, the not-in branch and an unrelated mention are flagged; the rest are gated
    assert _ungated_clock_asserts(negated) == [6, 10, 12, 20]
    wall_clock = ast.parse(
        "import time\n"
        "def test_x():\n"
        "    started = time.time()\n"
        "    assert time.time() - started < 5\n"
        "    begun = time.time_ns()\n"
        "    assert time.time_ns() - begun < 5\n"
    )
    assert _ungated_clock_asserts(wall_clock) == [4, 6]


def test_the_fake_api_is_the_one_under_test():
    import binaryninja

    assert getattr(binaryninja, "FAKE", False)
    assert os.path.abspath(binaryninja.__file__).startswith(os.path.join(ROOT, "tests", "fake_binaryninja"))
