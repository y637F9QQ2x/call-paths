"""A small, inspectable stand-in for the Binary Ninja Python API.

Only the parts Call Paths uses (plus a few generic view helpers) are modelled.
Signatures and enum values follow the real API; ``test_api_conformance.py``
compares them with an installed copy when one is available.  Everything records
what happened so tests can assert on it, and ``reset()`` forgets it all.
"""

from __future__ import annotations

import contextlib
import enum
import itertools
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Optional

FAKE = True

__all__ = [
    "AnalysisProgress",
    "AnalysisSkipReason",
    "AnalysisState",
    "BackgroundTask",
    "BackgroundTaskThread",
    "BinaryDataNotification",
    "BinaryView",
    "BranchType",
    "EdgePenStyle",
    "FakeDataVariable",
    "LowLevelILOperation",
    "NotificationType",
    "CheckboxField",
    "ChoiceField",
    "DisassemblyTextLine",
    "EdgeStyle",
    "FakeArchitecture",
    "FakeBinaryView",
    "FakeFileMetadata",
    "FakeFunction",
    "FakeSection",
    "FakeSegment",
    "FakeSymbol",
    "FileMetadata",
    "FlowGraph",
    "FlowGraphEdge",
    "FlowGraphNode",
    "Function",
    "HighlightColor",
    "HighlightStandardColor",
    "InstructionTextToken",
    "InstructionTextTokenType",
    "IntegerField",
    "LabelField",
    "LogLevel",
    "MessageBoxButtonResult",
    "MessageBoxButtonSet",
    "MessageBoxIcon",
    "PluginCommand",
    "ReferenceSource",
    "SeparatorField",
    "Settings",
    "SettingsScope",
    "Symbol",
    "SymbolBinding",
    "SymbolType",
    "TextLineField",
    "core_ui_enabled",
    "execute_on_main_thread",
    "execute_on_main_thread_and_wait",
    "get_choice_input",
    "get_form_input",
    "get_int_input",
    "get_open_filename_input",
    "get_save_filename_input",
    "get_text_line_input",
    "is_main_thread",
    "log_alert",
    "log_debug",
    "log_error",
    "log_info",
    "log_warn",
    "queue_answers",
    "reset",
    "set_main_thread",
    "set_ui_enabled",
    "show_graph_report",
    "show_markdown_report",
    "show_message_box",
    "show_plain_text_report",
]


# --------------------------------------------------------------------- enums


class LogLevel(enum.IntEnum):
    DebugLog = 0
    InfoLog = 1
    WarningLog = 2
    ErrorLog = 3
    AlertLog = 4


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class SymbolBinding(enum.IntEnum):
    NoBinding = 0
    LocalBinding = 1
    GlobalBinding = 2
    WeakBinding = 3


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class BranchType(enum.IntEnum):
    UnconditionalBranch = 0
    FalseBranch = 1
    TrueBranch = 2
    CallDestination = 3
    FunctionReturn = 4
    SystemCall = 5
    IndirectBranch = 6
    ExceptionBranch = 7
    UnresolvedBranch = 127
    UserDefinedBranch = 128


class InstructionTextTokenType(enum.IntEnum):
    TextToken = 0
    InstructionToken = 1
    OperandSeparatorToken = 2
    RegisterToken = 3
    IntegerToken = 4
    PossibleAddressToken = 5
    CodeSymbolToken = 64
    DataSymbolToken = 65
    AddressDisplayToken = 68


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class AnalysisState(enum.IntEnum):
    InitialState = 0
    HoldState = 1
    IdleState = 2
    DiscoveryState = 3
    DisassembleState = 4
    AnalyzeState = 5
    ExtendedAnalyzeState = 6


class AnalysisSkipReason(enum.IntEnum):
    NoSkipReason = 0
    AlwaysSkipReason = 1
    ExceedFunctionSizeSkipReason = 2
    ExceedFunctionAnalysisTimeSkipReason = 3
    ExceedFunctionUpdateCountSkipReason = 4
    NewAutoFunctionAnalysisSuppressedReason = 5
    BasicAnalysisSkipReason = 6
    IntermediateAnalysisSkipReason = 7
    AnalysisPipelineSuspendedReason = 8


class EdgePenStyle(enum.IntEnum):
    NoPen = 0
    SolidLine = 1
    DashLine = 2
    DotLine = 3
    DashDotLine = 4
    DashDotDotLine = 5


class LowLevelILOperation(enum.IntEnum):
    LLIL_JUMP = 54
    LLIL_CALL = 56
    LLIL_CALL_STACK_ADJUST = 57
    LLIL_TAILCALL = 58


class NotificationType(enum.IntFlag):
    NotificationBarrier = 1 << 0
    DataWritten = 1 << 1
    DataInserted = 1 << 2
    DataRemoved = 1 << 3
    FunctionAdded = 1 << 4
    FunctionRemoved = 1 << 5
    FunctionUpdated = 1 << 6
    FunctionUpdateRequested = 1 << 7
    DataVariableAdded = 1 << 8
    DataVariableRemoved = 1 << 9
    DataVariableUpdated = 1 << 10
    DataMetadataUpdated = 1 << 11
    TagTypeUpdated = 1 << 12
    TagAdded = 1 << 13
    TagRemoved = 1 << 14
    TagUpdated = 1 << 15
    SymbolAdded = 1 << 16
    SymbolRemoved = 1 << 17
    SymbolUpdated = 1 << 18
    FunctionLifetime = FunctionAdded | FunctionRemoved
    FunctionUpdates = FunctionLifetime | FunctionUpdated
    DataVariableLifetime = DataVariableAdded | DataVariableRemoved
    DataVariableUpdates = DataVariableLifetime | DataVariableUpdated
    SymbolLifetime = SymbolAdded | SymbolRemoved
    SymbolUpdates = SymbolLifetime | SymbolUpdated


@dataclass(frozen=True)
class AnalysisProgress:
    state: AnalysisState
    count: int
    total: int

    def __str__(self) -> str:
        if self.state == AnalysisState.InitialState:
            return "Initial"
        if self.state == AnalysisState.HoldState:
            return "Hold"
        if self.state == AnalysisState.IdleState:
            return "Idle"
        if self.state == AnalysisState.DiscoveryState:
            return "Discovery"
        if self.state == AnalysisState.DisassembleState:
            return "Disassembling (%d/%d)" % (self.count, self.total)
        if self.state == AnalysisState.AnalyzeState:
            return "Analyzing (%d/%d)" % (self.count, self.total)
        return "Extended Analysis"


class BinaryDataNotification:
    """Mirror of the real interface (only the callbacks Call Paths overrides are listed)."""

    def __init__(self, notifications: Optional[NotificationType] = None) -> None:
        self.notifications = notifications

    def notification_barrier(self, view: Any) -> int:
        return 0

    def function_added(self, view: Any, func: Any) -> None:
        pass

    def function_removed(self, view: Any, func: Any) -> None:
        pass

    def function_updated(self, view: Any, func: Any) -> None:
        pass

    def data_var_added(self, view: Any, var: Any) -> None:
        pass

    def data_var_removed(self, view: Any, var: Any) -> None:
        pass

    def data_var_updated(self, view: Any, var: Any) -> None:
        pass

    def symbol_added(self, view: Any, sym: Any) -> None:
        pass

    def symbol_updated(self, view: Any, sym: Any) -> None:
        pass

    def symbol_removed(self, view: Any, sym: Any) -> None:
        pass


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


# ------------------------------------------------------------------- logging

log_messages: list[tuple[str, str]] = []


def log_debug(text: Any, logger: str = "") -> None:
    log_messages.append(("debug", str(text)))


def log_info(text: Any, logger: str = "") -> None:
    log_messages.append(("info", str(text)))


def log_warn(text: Any, logger: str = "") -> None:
    log_messages.append(("warn", str(text)))


def log_error(text: Any, logger: str = "") -> None:
    log_messages.append(("error", str(text)))


def log_alert(text: Any, logger: str = "") -> None:
    log_messages.append(("alert", str(text)))


def logged(level: str) -> list[str]:
    return [text for kind, text in log_messages if kind == level]


# ------------------------------------------------------------------ UI state

_ui_enabled = True
_main_thread = True
main_thread_calls: list[str] = []


def core_ui_enabled() -> bool:
    return _ui_enabled


def set_ui_enabled(value: bool) -> None:
    global _ui_enabled
    _ui_enabled = bool(value)


def is_main_thread() -> bool:
    return _main_thread


def set_main_thread(value: bool) -> None:
    """Test hook: pretend the caller runs on (or off) the UI thread."""
    global _main_thread
    _main_thread = bool(value)


def execute_on_main_thread(func: Callable[[], Any]) -> None:
    main_thread_calls.append("async")
    func()


def execute_on_main_thread_and_wait(func: Callable[[], Any]) -> None:
    main_thread_calls.append("wait")
    func()


# ------------------------------------------------------------- PluginCommand


class PluginCommand:
    """Records registrations in ``PluginCommand.registered``."""

    registered: list[dict[str, Any]] = []

    @classmethod
    def _record(cls, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        if not isinstance(name, str) or not name:
            raise TypeError("name must be a non-empty str")
        if not isinstance(description, str):
            raise TypeError("description must be a str")
        if not callable(action):
            raise TypeError("action must be callable")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(
            {"kind": kind, "name": name, "description": description, "action": action, "is_valid": is_valid}
        )

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("global", name, description, action, is_valid)

    @classmethod
    def register_for_address(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("function", name, description, action, is_valid)

    @classmethod
    def names(cls) -> list[str]:
        return [entry["name"] for entry in cls.registered]

    @classmethod
    def find(cls, name: str) -> dict[str, Any]:
        for entry in cls.registered:
            if entry["name"] == name:
                return entry
        raise KeyError(name)

    @classmethod
    def reset(cls) -> None:
        cls.registered.clear()


# ------------------------------------------------------------------ Settings


class Settings:
    """Dict-backed settings shared by every instance (like the default schema)."""

    groups: dict[str, str] = {}
    schema: dict[str, dict[str, Any]] = {}
    values: dict[str, Any] = {}
    _types = {"array", "boolean", "number", "string", "object"}
    _scopes = {scope.name for scope in SettingsScope}

    def __init__(self, instance_id: Optional[str] = None, handle: Any = None) -> None:
        self.instance_id = instance_id or "default"

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not group or not isinstance(title, str):
            return False
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        if not isinstance(key, str) or "." not in key or key in Settings.schema:
            return False
        if key.split(".", 1)[0] not in Settings.groups:
            return False
        try:
            parsed = json.loads(properties)
        except (TypeError, ValueError):
            return False
        if not isinstance(parsed, dict):
            return False
        if not all(isinstance(parsed.get(name), str) for name in ("title", "type", "description")):
            return False
        kind = parsed["type"]
        if kind not in self._types:
            return False
        default = parsed.get("default")
        if kind == "boolean" and not isinstance(default, bool):
            return False
        if kind == "array" and (
            not isinstance(default, list) or parsed.get("elementType") != "string"
            or not all(isinstance(item, str) for item in default)
        ):
            return False
        if kind == "number":
            if isinstance(default, bool) or not isinstance(default, (int, float)):
                return False
            low, high = parsed.get("minValue"), parsed.get("maxValue")
            if low is not None and default < low or high is not None and default > high:
                return False
        if not all(scope in self._scopes for scope in parsed.get("ignore", [])):
            return False
        Settings.schema[key] = parsed
        return True

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str, fallback: Any) -> Any:
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default", fallback)
        return fallback

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, False))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, 0))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, ""))

    def get_string_list(self, key: str, resource: Any = None) -> list[str]:
        return [str(item) for item in self._get(key, [])]

    def _set(self, key: str, value: Any) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        return True

    def set_bool(
        self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        return self._set(key, bool(value))

    def set_integer(
        self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        return self._set(key, int(value))

    def set_string(
        self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        return self._set(key, str(value))

    def set_string_list(
        self, key: str, value: list[str], resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope
    ) -> bool:
        return self._set(key, [str(item) for item in value])

    @classmethod
    def reset(cls) -> None:
        cls.groups.clear()
        cls.schema.clear()
        cls.values.clear()


# ----------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False, handle: Any = None) -> None:
        self._progress_text = initial_progress_text
        self.progress_history = [initial_progress_text]
        self.can_cancel = can_cancel
        self._cancelled = False
        self.finished = False

    @property
    def progress(self) -> str:
        return self._progress_text

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress_text = str(value)
        self.progress_history.append(self._progress_text)
        limit = BackgroundTaskThread.cancel_after_updates
        if limit is not None and len(self.progress_history) - 1 >= limit:
            self._cancelled = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        if value:
            self._cancelled = True

    def cancel(self) -> None:
        self._cancelled = True

    def finish(self) -> None:
        self.finished = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests stay deterministic."""

    started: list[BackgroundTaskThread] = []
    cancel_after_updates: Optional[int] = None
    """Test hook: mark tasks cancelled after this many progress updates."""
    cancel_immediately = False
    """Test hook: every task starts out cancelled."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)
        if BackgroundTaskThread.cancel_immediately:
            self._cancelled = True

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass


# --------------------------------------------------------------- interaction

_answers: dict[str, list[Any]] = {}
interaction_calls: list[tuple[str, tuple[Any, ...]]] = []
reports: list[dict[str, Any]] = []
message_boxes: list[dict[str, Any]] = []


def queue_answers(function_name: str, *values: Any) -> None:
    """Script the next return values of an interaction function."""
    _answers.setdefault(function_name, []).extend(values)


def _answer(function_name: str, default: Any = None) -> Any:
    queue = _answers.get(function_name)
    if queue:
        return queue.pop(0)
    return default


class LabelField:
    def __init__(self, text: str) -> None:
        self.text = text


class SeparatorField:
    pass


class _InputField:
    def __init__(self, prompt: str, default: Any = None) -> None:
        if not isinstance(prompt, str):
            raise TypeError("prompt must be a str")
        self._prompt = prompt
        self._default = default
        self._result: Any = None

    @property
    def prompt(self) -> str:
        return self._prompt

    @property
    def result(self) -> Any:
        return self._result

    @result.setter
    def result(self, value: Any) -> None:
        self._result = value

    def _accept_default(self) -> None:
        self._result = self._default


class TextLineField(_InputField):
    def __init__(self, prompt: str, default: Optional[str] = None) -> None:
        if default is not None and not isinstance(default, str):
            raise TypeError("default must be a str")
        super().__init__(prompt, default)

    def _accept_default(self) -> None:
        self._result = self._default if self._default is not None else ""


class IntegerField(_InputField):
    def __init__(self, prompt: str, default: Optional[int] = None) -> None:
        if default is not None and (isinstance(default, bool) or not isinstance(default, int)):
            raise TypeError("default must be an int")
        super().__init__(prompt, default)


class ChoiceField(_InputField):
    def __init__(self, prompt: str, choices: list[str], default: Optional[int] = None) -> None:
        for choice in choices:
            choice.encode("charmap")  # the real field encodes choices this way
        if default is not None and not 0 <= default < len(choices):
            raise ValueError("default index out of range")
        super().__init__(prompt, default)
        self.choices = list(choices)

    def _accept_default(self) -> None:
        self._result = self._default if self._default is not None else 0


class CheckboxField(_InputField):
    def __init__(self, prompt: str, default: Optional[bool]) -> None:
        super().__init__(prompt, default)

    def _accept_default(self) -> None:
        self._result = bool(self._default)


def get_form_input(fields: list[Any], title: str) -> bool:
    """Queued answers: ``False`` cancels, ``True`` accepts the defaults, a list fills
    the input fields in order (``None`` keeps a default), a dict maps prompts to values."""
    interaction_calls.append(("get_form_input", (tuple(fields), title)))
    answer = _answer("get_form_input", False)
    if answer is False or answer is None:
        return False
    inputs = [item for item in fields if isinstance(item, _InputField)]
    for item in inputs:
        item._accept_default()
    if isinstance(answer, dict):
        for item in inputs:
            if item.prompt in answer:
                item.result = answer[item.prompt]
    elif isinstance(answer, (list, tuple)):
        for item, value in zip(inputs, answer):
            if value is not None:
                item.result = value
    return True


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    interaction_calls.append(("get_text_line_input", (prompt, title)))
    value = _answer("get_text_line_input")
    if isinstance(value, str):
        return value.encode("utf-8")  # the real API returns bytes
    return value


def get_int_input(prompt: str, title: str) -> Optional[int]:
    interaction_calls.append(("get_int_input", (prompt, title)))
    return _answer("get_int_input")


def get_choice_input(prompt: str, title: str, choices: list[str]) -> Optional[int]:
    for choice in choices:
        str(choice).encode("charmap")  # the real API does this and raises the same way
    interaction_calls.append(("get_choice_input", (prompt, title, list(choices))))
    return _answer("get_choice_input")


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    interaction_calls.append(("get_open_filename_input", (prompt, ext)))
    return _answer("get_open_filename_input")


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    interaction_calls.append(("get_save_filename_input", (prompt, ext, default_name)))
    return _answer("get_save_filename_input")


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    message_boxes.append({"title": title, "text": text, "buttons": buttons, "icon": icon})
    default = MessageBoxButtonResult.OKButton if buttons == MessageBoxButtonSet.OKButtonSet else MessageBoxButtonResult.NoButton
    return _answer("show_message_box", default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    reports.append({"kind": "markdown", "view": None, "title": title, "contents": contents, "plaintext": plaintext})


def show_plain_text_report(title: str, contents: str) -> None:
    reports.append({"kind": "text", "view": None, "title": title, "contents": contents, "plaintext": contents})


def show_graph_report(title: str, graph: FlowGraph) -> None:
    if not isinstance(graph, FlowGraph):
        raise TypeError("graph must be a FlowGraph")
    reports.append({"kind": "graph", "view": None, "title": title, "graph": graph})


# ---------------------------------------------------------------- flow graphs


class HighlightColor:
    def __init__(self, color: Any = None, mix_color: Any = None, mix: Any = None, red: Any = None,
                 green: Any = None, blue: Any = None, alpha: int = 255) -> None:
        self.color = color
        self.red, self.green, self.blue, self.alpha = red, green, blue, alpha


@dataclass
class InstructionTextToken:
    type: Any
    text: str
    value: int = 0
    size: int = 0
    operand: int = 0xFFFFFFFF
    context: int = 0
    address: int = 0
    confidence: int = 255
    typeNames: list = field(default_factory=list)
    width: int = 0
    il_expr_index: int = 0xFFFFFFFFFFFFFFFF

    def __post_init__(self) -> None:
        if not isinstance(self.text, str):
            raise TypeError("token text must be a str")

    def __str__(self) -> str:
        return self.text


class DisassemblyTextLine:
    def __init__(self, tokens: list, address: Optional[int] = None, il_instr: Any = None, color: Any = None,
                 tags: Any = None, type_info: Any = None) -> None:
        self.tokens = tokens
        self.address = address
        self.il_instruction = il_instr
        if color is not None and not isinstance(color, (HighlightStandardColor, HighlightColor)):
            raise ValueError("Specified color is not one of HighlightStandardColor, _highlight.HighlightColor")
        self.highlight = color if color is not None else HighlightColor()
        self.tags = tags or []
        self.type_info = type_info

    def __str__(self) -> str:
        return "".join(str(token) for token in self.tokens)


class EdgeStyle:
    def __init__(self, style: Any = None, width: Any = None, theme_color: Any = None) -> None:
        self.style, self.width, self.theme_color = style, width, theme_color


@dataclass
class FlowGraphEdge:
    type: Any
    source: Any
    target: Any
    points: list = field(default_factory=list)
    back_edge: bool = False
    style: Any = None


class FlowGraph:
    def __init__(self, handle: Any = None) -> None:
        self._nodes: list[FlowGraphNode] = []
        self._function: Any = None
        self._view: Any = None

    @property
    def nodes(self) -> list[FlowGraphNode]:
        return list(self._nodes)

    @property
    def function(self) -> Any:
        return self._function

    @function.setter
    def function(self, func: Any) -> None:
        self._function = func

    @property
    def view(self) -> Any:
        return self._view

    @view.setter
    def view(self, view: Any) -> None:
        self._view = view

    def append(self, node: FlowGraphNode) -> int:
        if not isinstance(node, FlowGraphNode) or node._graph is not self:
            raise ValueError("node belongs to another graph")
        if node not in self._nodes:
            self._nodes.append(node)
        return self._nodes.index(node)

    def __len__(self) -> int:
        return len(self._nodes)


class FlowGraphNode:
    def __init__(self, graph: Optional[FlowGraph] = None, handle: Any = None) -> None:
        if graph is None:
            raise ValueError("flow graph node must be associated with a graph")
        self._graph = graph
        self._lines: list[DisassemblyTextLine] = []
        self._highlight: Any = HighlightStandardColor.NoHighlightColor
        self._edges: list[FlowGraphEdge] = []

    @property
    def lines(self) -> list[DisassemblyTextLine]:
        return list(self._lines)

    @lines.setter
    def lines(self, lines: Any) -> None:
        if isinstance(lines, str):
            lines = lines.split("\n")
        converted = []
        for line in lines:
            if isinstance(line, str):
                line = DisassemblyTextLine([InstructionTextToken(InstructionTextTokenType.TextToken, line)])
            if not isinstance(line, DisassemblyTextLine):
                line = DisassemblyTextLine(line)
            for token in line.tokens:
                if not isinstance(token, InstructionTextToken):
                    raise TypeError("lines must contain InstructionTextToken objects")
            converted.append(line)
        self._lines = converted

    @property
    def highlight(self) -> Any:
        return self._highlight

    @highlight.setter
    def highlight(self, color: Any) -> None:
        if not isinstance(color, (HighlightStandardColor, HighlightColor)):
            raise ValueError("Specified color is not one of HighlightStandardColor, highlight.HighlightColor")
        self._highlight = color

    @property
    def outgoing_edges(self) -> list[FlowGraphEdge]:
        return list(self._edges)

    def add_outgoing_edge(self, edge_type: Any, target: FlowGraphNode, style: Any = None) -> None:
        if not isinstance(target, FlowGraphNode) or target not in self._graph._nodes:
            raise ValueError("Target of edge has not been added to the owning graph")
        if style is not None and not isinstance(style, EdgeStyle):
            raise AttributeError("style must be of type EdgeStyle")
        self._edges.append(FlowGraphEdge(BranchType(edge_type), self, target, [], False, style or EdgeStyle()))

    def text(self) -> str:
        return "\n".join(str(line) for line in self._lines)


# ------------------------------------------------------------- binary views


class FakeArchitecture:
    def __init__(self, name: str = "x86_64") -> None:
        self.name = name

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class FakeSymbol:
    """Mirror of ``CoreSymbol`` (``name`` is the raw name, like the real API)."""

    def __init__(
        self,
        sym_type: SymbolType,
        addr: int,
        short_name: str,
        full_name: Optional[str] = None,
        raw_name: Optional[str] = None,
        binding: SymbolBinding = SymbolBinding.NoBinding,
    ) -> None:
        self._type = SymbolType(sym_type)
        self._address = addr
        self._short_name = short_name
        self._full_name = short_name if full_name is None else full_name
        self._raw_name = self._full_name if raw_name is None else raw_name
        self._binding = binding

    @property
    def type(self) -> SymbolType:
        return self._type

    @property
    def binding(self) -> SymbolBinding:
        return self._binding

    @property
    def name(self) -> str:
        return self._raw_name

    @property
    def short_name(self) -> str:
        return self._short_name

    @property
    def full_name(self) -> str:
        return self._full_name

    @property
    def raw_name(self) -> str:
        return self._raw_name

    @property
    def address(self) -> int:
        return self._address

    @property
    def auto(self) -> bool:
        return True

    def __repr__(self) -> str:
        return f'<{self._type.name}: "{self._full_name}" @ {self._address:#x}>'


Symbol = FakeSymbol


@dataclass(frozen=True)
class ReferenceSource:
    function: Any
    arch: Any
    address: int


class FakeFunction:
    def __init__(self, view: FakeBinaryView, start: int, symbol: FakeSymbol, size: int, arch: FakeArchitecture) -> None:
        self._view = view
        self._start = start
        self._symbol = symbol
        self._size = size
        self._arch = arch
        self.comments: dict[int, str] = {}
        self.highlights: dict[int, Any] = {}

    def __repr__(self) -> str:
        return f"<func: {self._arch.name}@{self._start:#x}>"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, FakeFunction) and other._view is self._view and other._start == self._start

    def __hash__(self) -> int:
        return hash((id(self._view), self._start))

    @property
    def view(self) -> FakeBinaryView:
        return self._view

    @property
    def start(self) -> int:
        if self._start in self._view.broken_starts:
            raise RuntimeError("function start unavailable")
        return self._start

    @property
    def lowest_address(self) -> int:
        return self._start

    @property
    def highest_address(self) -> int:
        return self._start + self._size - 1

    @property
    def name(self) -> str:
        return self.symbol.name

    @property
    def symbol(self) -> FakeSymbol:
        if self._start in self._view.broken_symbols:
            raise RuntimeError("symbol unavailable")
        return self._symbol

    @property
    def arch(self) -> FakeArchitecture:
        return self._arch

    @property
    def platform(self) -> Any:
        return None

    @property
    def is_thunk(self) -> bool:
        if self._start in self._view.broken_thunk_checks:
            raise RuntimeError("no IL")
        return self._start in self._view.thunk_starts

    @property
    def analysis_skipped(self) -> bool:
        if self._start in self._view.broken_skip_checks:
            raise RuntimeError("analysis state unavailable")
        return self._start in self._view.skipped_functions

    @property
    def analysis_skip_reason(self) -> AnalysisSkipReason:
        return self._view.skipped_functions.get(self._start, AnalysisSkipReason.NoSkipReason)

    def get_llil_at(self, addr: int, arch: Any = None) -> Any:
        if addr in self._view.broken_il:
            raise RuntimeError("IL unavailable")
        if not any(start == self._start and site == addr for start, site in self._view.calls):
            return None
        operation = LowLevelILOperation.LLIL_TAILCALL if addr in self._view.tail_calls else LowLevelILOperation.LLIL_CALL
        return FakeILInstruction(operation, addr)

    @property
    def call_sites(self) -> list[ReferenceSource]:
        if self._start in self._view.broken_call_sites:
            raise RuntimeError("call sites unavailable")
        sites = sorted(site for (start, site) in self._view.calls if start == self._start)
        return [ReferenceSource(self, self._arch, site) for site in sites]

    @property
    def callee_addresses(self) -> list[int]:
        result = []
        for ref in self.call_sites:
            result.extend(self._view.get_callees(ref.address, ref.function, ref.arch))
        return result

    @property
    def callees(self) -> list[FakeFunction]:
        called = []
        for address in self.callee_addresses:
            func = self._view.get_function_at(address)
            if func is not None:
                called.append(func)
        return called

    @property
    def caller_sites(self) -> Iterator[ReferenceSource]:
        return self._view.get_callers(self._start)

    @property
    def callers(self) -> list[FakeFunction]:
        return [ref.function for ref in self.caller_sites if ref.function is not None]

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.comments[addr] = comment

    def set_user_instr_highlight(self, addr: int, color: Any, arch: Any = None) -> None:
        if not isinstance(color, (HighlightStandardColor, HighlightColor)):
            raise ValueError("Specified color is not one of HighlightStandardColor, highlight.HighlightColor")
        self.highlights[addr] = color


Function = FakeFunction


@dataclass(frozen=True)
class FakeILInstruction:
    operation: LowLevelILOperation
    address: int


class FakeDataVariable:
    def __init__(self, address: int, length: int) -> None:
        self.address = address
        self._length = length

    def __len__(self) -> int:
        return self._length


class FakeSegment:
    def __init__(self, start: int, length: int, *, readable: bool = True, writable: bool = False,
                 executable: bool = False) -> None:
        self.start = start
        self.length = length
        self.end = start + length
        self.readable, self.writable, self.executable = readable, writable, executable

    def __contains__(self, addr: int) -> bool:
        return self.start <= addr < self.end


class FakeSection:
    def __init__(self, name: str, start: int, length: int) -> None:
        self.name = name
        self.start = start
        self.length = length
        self.end = start + length


class FakeFileMetadata:
    _sessions = itertools.count(1)

    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self.original_filename = filename
        self.session_id = next(FakeFileMetadata._sessions)
        self.undo_log: list[str] = []
        self.raw: Optional["FakeBinaryView"] = None
        """The file's "Raw" view (``None``: the file has none)."""

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        self.undo_log.append("begin")
        try:
            yield
            self.undo_log.append("commit")
        except Exception:
            self.undo_log.append("revert")
            raise


FileMetadata = FakeFileMetadata


class FakeBinaryView:
    """Bytearray-backed view with functions, symbols and a call table.

    ``calls[(function_start, site)]`` lists the targets ``get_callees`` reports
    for a call site.  ``broken_*`` sets make individual API calls raise.
    """

    def __init__(self, data: bytes = b"", *, start: int = 0x400000, arch: str = "x86_64",
                 filename: str = "sample.bin") -> None:
        self.file = FakeFileMetadata(filename)
        self._data = bytearray(data)
        self._start = start
        self.arch = FakeArchitecture(arch)
        self.platform = None
        self.view_type = "ELF"
        self._functions: dict[int, FakeFunction] = {}
        self._symbols: dict[int, FakeSymbol] = {}
        self.calls: dict[tuple[int, int], list[int]] = {}
        self.segments = [FakeSegment(start, max(len(data), 0x100000), executable=True)]
        self.sections = {".text": FakeSection(".text", start, max(len(data), 0x100000))}
        self.metadata_store: dict[str, Any] = {}
        self.comments: dict[int, str] = {}
        self.broken_starts: set[int] = set()
        self.broken_symbols: set[int] = set()
        self.broken_call_sites: set[int] = set()
        self.broken_callees: set[int] = set()
        self.broken_symbol_lookups: set[int] = set()
        self.broken_thunk_checks: set[int] = set()
        self.broken_skip_checks: set[int] = set()
        self.broken_il: set[int] = set()
        self.broken_refs: set[int] = set()
        self.thunk_starts: set[int] = set()
        self.tail_calls: set[int] = set()
        self.skipped_functions: dict[int, AnalysisSkipReason] = {}
        self.code_refs: dict[int, list[tuple[int, int]]] = {}
        self.data_refs: dict[int, list[int]] = {}
        self.data_vars: dict[int, int] = {}
        self.entry_starts: list[int] = []
        self.parent: Optional[FakeBinaryView] = None
        """What ``parent_view`` returns: the view holding the file's bytes (``None`` for a raw view)."""
        self.analysis_script: list[AnalysisProgress] = []
        """Successive values of ``analysis_progress``; the last one repeats (default: idle)."""
        self.notifications: list[Any] = []
        self.notification_log: list[str] = []
        self.broken_notifications = False
        self.api_calls: dict[str, int] = {}

    def __repr__(self) -> str:
        return f"<FakeBinaryView {self.view_type} {self.start:#x}-{self.end:#x}>"

    def _count(self, name: str) -> None:
        self.api_calls[name] = self.api_calls.get(name, 0) + 1

    # -- building (test helpers) -------------------------------------------------

    def add_function(self, start: int, name: Optional[str] = None, *, size: int = 0x40,
                     full_name: Optional[str] = None, raw_name: Optional[str] = None,
                     symbol_type: SymbolType = SymbolType.FunctionSymbol) -> FakeFunction:
        symbol = FakeSymbol(symbol_type, start, name or f"sub_{start:x}", full_name, raw_name)
        func = FakeFunction(self, start, symbol, size, self.arch)
        self._functions[start] = func
        self._symbols[start] = symbol
        return func

    def add_symbol(self, address: int, name: str, symbol_type: SymbolType = SymbolType.ImportAddressSymbol, *,
                   full_name: Optional[str] = None, raw_name: Optional[str] = None,
                   binding: SymbolBinding = SymbolBinding.NoBinding) -> FakeSymbol:
        symbol = FakeSymbol(symbol_type, address, name, full_name, raw_name, binding)
        self._symbols[address] = symbol
        return symbol

    def rename(self, address: int, name: str) -> None:
        """Rename the symbol at ``address`` and notify like Binary Ninja does."""
        old = self._symbols[address]
        symbol = FakeSymbol(old.type, address, name, binding=old.binding)
        self._symbols[address] = symbol
        func = self._functions.get(address)
        if func is not None:
            func._symbol = symbol
        self.notify("symbol_updated", symbol)

    def add_code_ref(self, target: int, function_start: int, address: int) -> None:
        self.code_refs.setdefault(target, []).append((function_start, address))

    def notify(self, callback: str, *args: Any) -> None:
        """Deliver a notification to every registered ``BinaryDataNotification``."""
        self.notification_log.append(callback)
        for notification in list(self.notifications):
            getattr(notification, callback)(self, *args)

    def add_call(self, caller: int, site: int, *targets: int) -> None:
        self.calls.setdefault((caller, site), []).extend(targets)

    # -- geometry ----------------------------------------------------------------

    @property
    def start(self) -> int:
        return self._start

    @property
    def end(self) -> int:
        return self._start + len(self._data)

    @property
    def length(self) -> int:
        return len(self._data)

    # -- functions and symbols -----------------------------------------------------

    @property
    def functions(self) -> list[FakeFunction]:
        self._count("functions")
        return [self._functions[start] for start in sorted(self._functions)]

    @property
    def has_functions(self) -> bool:
        return bool(self._functions)

    @property
    def analysis_progress(self) -> AnalysisProgress:
        self._count("analysis_progress")
        if not self.analysis_script:
            return AnalysisProgress(AnalysisState.IdleState, 0, 0)
        if len(self.analysis_script) > 1:
            return self.analysis_script.pop(0)
        return self.analysis_script[0]

    @property
    def parent_view(self) -> Optional["FakeBinaryView"]:
        return self.parent

    @property
    def entry_function(self) -> Optional[FakeFunction]:
        return self._functions.get(self.entry_starts[0]) if self.entry_starts else None

    @property
    def entry_functions(self) -> list[FakeFunction]:
        return [self._functions[start] for start in self.entry_starts if start in self._functions]

    def register_notification(self, notify: Any) -> None:
        if self.broken_notifications:
            raise RuntimeError("notifications unavailable")
        if notify not in self.notifications:
            self.notifications.append(notify)

    def unregister_notification(self, notify: Any) -> None:
        if notify in self.notifications:
            self.notifications.remove(notify)

    def get_code_refs(self, addr: int, length: Optional[int] = None,
                      max_items: Optional[int] = None) -> Iterator[ReferenceSource]:
        self._count("get_code_refs")
        if addr in self.broken_refs:
            raise RuntimeError("references unavailable")
        # like Binary Ninja: with a length, the references to any byte in addr .. addr + length - 1
        span = range(addr, addr + (1 if length is None else length))
        found = [
            (start, site) for (start, site), targets in self.calls.items() if any(t in span for t in targets)
        ]
        for target, refs in self.code_refs.items():
            if target in span:
                found.extend(refs)
        for start, site in sorted(set(found))[:max_items]:
            yield ReferenceSource(self._functions.get(start), self.arch, site)

    def get_code_refs_from(self, addr: int, func: Optional[FakeFunction] = None, arch: Any = None,
                           length: Optional[int] = None) -> list[int]:
        self._count("get_code_refs_from")
        functions = self.get_functions_containing(addr) if func is None else [func]
        found: list[int] = []
        for source in functions:
            found.extend(self.calls.get((source._start, addr), []))
            for target, refs in self.code_refs.items():
                if (source._start, addr) in refs:
                    found.append(target)
        return [value for value in dict.fromkeys(found) if isinstance(value, int)]

    def get_data_refs(self, addr: int, length: Optional[int] = None, max_items: Optional[int] = None) -> Iterator[int]:
        self._count("get_data_refs")
        yield from sorted(self.data_refs.get(addr, []))[:max_items]

    def get_data_var_at(self, addr: int) -> Optional[FakeDataVariable]:
        for start, length in sorted(self.data_vars.items()):
            if start <= addr < start + length:
                return FakeDataVariable(start, length)
        return None

    def get_symbols_of_type(self, sym_type: SymbolType, start: Optional[int] = None, length: Optional[int] = None,
                            namespace: Any = None) -> list[FakeSymbol]:
        return [symbol for symbol in self.get_symbols(start, length) if symbol.type == sym_type]

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[FakeFunction]:
        return self._functions.get(addr)

    def get_functions_at(self, addr: int) -> list[FakeFunction]:
        func = self._functions.get(addr)
        return [func] if func is not None else []

    def get_functions_containing(self, addr: int, plat: Any = None) -> list[FakeFunction]:
        return [
            func for start, func in sorted(self._functions.items()) if start <= addr < start + func._size
        ]

    def get_callees(self, addr: int, func: Optional[FakeFunction] = None, arch: Any = None) -> list[int]:
        self._count("get_callees")
        if addr in self.broken_callees:
            raise RuntimeError("callees unavailable")
        functions = self.get_functions_containing(addr) if func is None else [func]
        result: list[int] = []
        for source in functions:
            result.extend(self.calls.get((source._start, addr), []))
        return result

    def get_callers(self, addr: int) -> Iterator[ReferenceSource]:
        for (start, site), targets in sorted(self.calls.items()):
            if addr in targets:
                yield ReferenceSource(self._functions.get(start), self.arch, site)

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[FakeSymbol]:
        self._count("get_symbol_at")
        if addr in self.broken_symbol_lookups:
            raise RuntimeError("symbol lookup failed")
        return self._symbols.get(addr)

    def get_symbols(self, start: Optional[int] = None, length: Optional[int] = None,
                    namespace: Any = None) -> list[FakeSymbol]:
        if start is None:
            return [self._symbols[key] for key in sorted(self._symbols)]
        stop = start + (1 if length is None else length)
        return [self._symbols[key] for key in sorted(self._symbols) if start <= key < stop]

    def get_symbols_by_name(self, name: str, namespace: Any = None, ordered_filter: Any = None) -> list[FakeSymbol]:
        return [symbol for _, symbol in sorted(self._symbols.items()) if name in (symbol.raw_name, symbol.full_name)]

    # -- data --------------------------------------------------------------------------

    def read(self, addr: int, length: int) -> bytes:
        if addr < 0 or length < 0:
            raise ValueError("length and address must both be positive")
        offset = addr - self._start
        if offset < 0:
            return b""
        return bytes(self._data[offset : offset + length])

    def write(self, addr: int, data: bytes, except_on_relocation: bool = True) -> int:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("Must be bytes or bytearray")
        offset = addr - self._start
        if offset < 0 or offset >= len(self._data):
            return 0
        count = min(len(data), len(self._data) - offset)
        self._data[offset : offset + count] = data[:count]
        return count

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:
        if not isinstance(key, str):
            raise TypeError("key must be a str")
        if not isinstance(md, (str, int, float, bool, bytes, list, dict)):
            raise TypeError(f"cannot store {type(md).__name__} as metadata")
        self.metadata_store[key] = md

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata_store:
            raise KeyError(key)
        return self.metadata_store[key]

    def remove_metadata(self, key: str) -> None:
        self.metadata_store.pop(key, None)

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.comments[addr] = comment

    def undoable_transaction(self) -> Any:
        return self.file.undoable_transaction()

    # -- reports ------------------------------------------------------------------------

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        reports.append({"kind": "markdown", "view": self, "title": title, "contents": contents, "plaintext": plaintext})

    def show_plain_text_report(self, title: str, contents: str) -> None:
        reports.append({"kind": "text", "view": self, "title": title, "contents": contents, "plaintext": contents})

    def show_graph_report(self, title: str, graph: FlowGraph) -> None:
        if not isinstance(graph, FlowGraph):
            raise TypeError("graph must be a FlowGraph")
        reports.append({"kind": "graph", "view": self, "title": title, "graph": graph})


BinaryView = FakeBinaryView


def reset() -> None:
    """Forget every registration, answer, report and log message."""
    PluginCommand.reset()
    Settings.reset()
    BackgroundTaskThread.started.clear()
    BackgroundTaskThread.cancel_after_updates = None
    BackgroundTaskThread.cancel_immediately = False
    _answers.clear()
    interaction_calls.clear()
    reports.clear()
    message_boxes.clear()
    log_messages.clear()
    main_thread_calls.clear()
    set_ui_enabled(True)
    set_main_thread(True)
