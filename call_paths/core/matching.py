"""Function-name matching: source/sink definitions and function look-up.

Patterns are Python regular expressions matched against the *whole* name
(``re.fullmatch``).  A name matches when the pattern matches the name as
displayed, any alias of it (raw/mangled or full name), or its *base name*: the
name with linker and import decorations removed (see :func:`base_name`).

User patterns run on names taken from the binary under analysis, so they are
checked before use: their size is capped and constructs that make Python's
backtracking engine take exponential time (nested or quantified repetition,
quantified alternation, long sequences of optional parts and alternatives,
back-references) are rejected with :class:`PatternError`.  Names longer than
:data:`MAX_MATCH_NAME_LENGTH` characters are never matched against a regular
expression, and a pattern with :data:`MAX_VARIABLE_REPEATS` variable
repetitions (whose worst case grows with the cube of the name length) skips
names longer than :data:`MAX_CUBIC_MATCH_NAME_LENGTH` characters.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from .errors import PatternError, ResolveError, SearchCancelled
from .graph import MAX_NODE_ID

__all__ = [
    "DANGEROUS_SINKS",
    "INPUT_APIS",
    "INPUT_CATEGORIES",
    "MAX_REFERENCES",
    "PRESET_CATEGORIES",
    "SINK_CATEGORIES",
    "CombinedMatcher",
    "earlier_same_name",
    "split_references",
    "MAX_CHOICE_WAYS",
    "MAX_CUBIC_MATCH_NAME_LENGTH",
    "MAX_GROUP_DEPTH",
    "MAX_MATCH_NAME_LENGTH",
    "MAX_PATTERN_LENGTH",
    "MAX_QUERY_LENGTH",
    "MAX_REPEAT_BOUND",
    "MAX_VARIABLE_REPEATS",
    "PRESETS",
    "NameMatcher",
    "base_name",
    "check_pattern",
    "compile_pattern",
    "find_candidates",
    "match_functions",
    "match_names",
    "parse_address",
    "resolve_function",
]

MAX_PATTERN_LENGTH = 1000
"""Longest accepted user pattern (characters)."""
MAX_MATCH_NAME_LENGTH = 1024
"""Names (and base names) longer than this are never matched against a regular expression."""
MAX_GROUP_DEPTH = 32
MAX_REPEAT_BOUND = 1000
"""Largest accepted ``{m,n}`` count."""
MAX_VARIABLE_REPEATS = 3
"""Most variable repetitions (``*``, ``+``, ``{m,n}``) one pattern may contain."""
MAX_CUBIC_MATCH_NAME_LENGTH = 256
"""Longest name matched by a pattern with :data:`MAX_VARIABLE_REPEATS` (three or more) variable repetitions.

Three overlapping repetitions (such as ``a*a*a*b``) backtrack in time cubic in
the name length, about a second per 1024-character name with the GIL held; this
cap bounds one match to a few milliseconds.  Base names are still tried.
"""
MAX_CHOICE_WAYS = 4096
"""Most ways a pattern's optional parts (``?``) and alternatives (``|``) may combine to match.

Each optional part doubles the count and each group of alternatives multiplies
it by its number of branches, so a sequence such as ``a?a?a?...aaa`` (which
makes the backtracking engine take time exponential in its length) is
rejected once the product exceeds this bound.
"""
MAX_QUERY_LENGTH = 4096
MAX_REFERENCES = 256
"""Most entries :func:`split_references` accepts in one list."""
_CHECK_INTERVAL = 4096
_POLL_SECONDS = 0.1
"""A long scan also asks whether to stop at least this often (slow regular expressions on long names)."""

# ------------------------------------------------------------------ presets
#
# Base names (see base_name): leading underscores, import prefixes, ELF symbol
# versions and stdcall suffixes are stripped before comparison, so "strcpy"
# also covers "_strcpy", "__imp_strcpy", "strcpy@GLIBC_2.2.5" and
# "KERNEL32!strcpy".  glibc's fortified and C99/C23 aliases (__strcpy_chk,
# __isoc99_scanf, ...) are listed by their base names.  A name may belong to
# more than one category (sscanf reads input and overflows buffers).

def _union(categories: Sequence[tuple[str, str, tuple[str, ...]]]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(name for _, _, names in categories for name in names))


INPUT_CATEGORIES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "files",
        "Files and standard input",
        (
            "read", "pread", "pread64", "readv", "preadv", "preadv2",
            "fread", "fread_unlocked", "fgets", "fgets_unlocked", "gets", "getline", "getdelim",
            "fgetc", "getc", "getc_unlocked", "getchar", "getchar_unlocked",
            "fgetws", "fgetwc", "getwc", "getwchar",
            "scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf", "wscanf", "fwscanf", "swscanf",
            "isoc99_scanf", "isoc99_fscanf", "isoc99_sscanf", "isoc99_vscanf", "isoc99_vfscanf", "isoc99_vsscanf",
            "isoc23_scanf", "isoc23_fscanf", "isoc23_sscanf", "isoc23_vscanf", "isoc23_vfscanf", "isoc23_vsscanf",
            "read_chk", "pread_chk", "pread64_chk", "fread_chk", "fgets_chk", "fgets_unlocked_chk", "fgetws_chk",
            "ReadFile", "ReadFileEx", "ReadFileScatter", "ReadConsoleA", "ReadConsoleW",
            "ReadConsoleInputA", "ReadConsoleInputW", "NtReadFile", "ZwReadFile", "MapViewOfFile", "MapViewOfFileEx",
            "GetPrivateProfileStringA", "GetPrivateProfileStringW", "GetPrivateProfileSectionA",
            "GetPrivateProfileSectionW",
        ),
    ),
    (
        "network",
        "Network",
        (
            "recv", "recvfrom", "recvmsg", "recvmmsg", "recv_chk", "recvfrom_chk", "accept", "accept4", "getsockopt",
            "SSL_read", "SSL_read_ex", "SSL_peek", "SSL_peek_ex", "BIO_read", "BIO_read_ex", "BIO_gets",
            "WSARecv", "WSARecvFrom", "WSARecvEx", "WSARecvMsg",
            "InternetReadFile", "InternetReadFileExA", "InternetReadFileExW",
            "WinHttpReadData", "WinHttpReceiveResponse", "WinHttpQueryHeaders",
            "HttpReceiveHttpRequest", "HttpReceiveRequestEntityBody", "HttpQueryInfoA", "HttpQueryInfoW",
            "URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA", "URLDownloadToCacheFileW",
        ),
    ),
    (
        "environment",
        "Environment, command line and registry",
        (
            "getenv", "secure_getenv",
            "GetCommandLineA", "GetCommandLineW", "CommandLineToArgvW",
            "GetEnvironmentVariableA", "GetEnvironmentVariableW",
            "RegQueryValueExA", "RegQueryValueExW", "RegGetValueA", "RegGetValueW",
            "NtQueryValueKey", "ZwQueryValueKey", "RtlQueryRegistryValues",
            "RegEnumValueA", "RegEnumValueW", "NtQueryMultipleValueKey", "ZwQueryMultipleValueKey",
        ),
    ),
    (
        "ipc",
        "IPC, user interface and other processes",
        (
            "msgrcv", "mq_receive", "mq_timedreceive",
            "GetDlgItemTextA", "GetDlgItemTextW", "GetWindowTextA", "GetWindowTextW", "GetClipboardData",
            "ReadProcessMemory", "PeekNamedPipe",
            "NtReadVirtualMemory", "ZwReadVirtualMemory",
            "DeviceIoControl", "NtDeviceIoControlFile", "ZwDeviceIoControlFile",
        ),
    ),
    (
        "kernel",
        "Kernel: data from user space",
        ("copy_from_user", "strncpy_from_user", "get_user", "memdup_user", "memdup_user_nul", "copy_from_iter"),
    ),
)
"""Input APIs by category: ``(key, label, base names)``."""

SINK_CATEGORIES: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    (
        "string_copy",
        "String copy and concatenation",
        (
            "strcpy", "strcat", "stpcpy", "wcscpy", "wcscat", "wcpcpy", "mbscpy", "mbscat", "tcscpy", "tcscat",
            "lstrcpy", "lstrcpyA", "lstrcpyW", "lstrcat", "lstrcatA", "lstrcatW",
            "StrCpyA", "StrCpyW", "StrCatA", "StrCatW", "StrCat", "StrCpy",
            "strncpy", "strncat", "stpncpy", "wcsncpy", "wcsncat", "lstrcpynA", "lstrcpynW",
            "strcpy_chk", "strcat_chk", "stpcpy_chk", "strncpy_chk", "strncat_chk", "stpncpy_chk",
            "wcscpy_chk", "wcscat_chk", "wcsncpy_chk", "wcsncat_chk",
        ),
    ),
    (
        "buffer_format",
        "Formatted output into buffers",
        (
            "sprintf", "vsprintf", "swprintf", "vswprintf", "wsprintfA", "wsprintfW", "wvsprintfA", "wvsprintfW",
            "snprintf", "vsnprintf", "snwprintf", "vsnwprintf",
            "sprintf_chk", "vsprintf_chk", "snprintf_chk", "vsnprintf_chk", "swprintf_chk", "vswprintf_chk",
        ),
    ),
    (
        "format_string",
        "Format strings (printf family)",
        (
            "printf", "fprintf", "vprintf", "vfprintf", "dprintf", "vdprintf",
            "wprintf", "fwprintf", "vwprintf", "vfwprintf",
            "syslog", "vsyslog", "err", "errx", "verr", "verrx", "warn", "warnx", "vwarn", "vwarnx",
            "printf_chk", "fprintf_chk", "vprintf_chk", "vfprintf_chk", "dprintf_chk", "vdprintf_chk",
            "syslog_chk", "vsyslog_chk", "fwprintf_chk", "wprintf_chk",
        ),
    ),
    (
        "unbounded_read",
        "Unbounded buffer writes (gets, scanf, realpath)",
        (
            "gets", "gets_chk", "scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf",
            "isoc99_scanf", "isoc99_fscanf", "isoc99_sscanf", "isoc23_scanf", "isoc23_fscanf", "isoc23_sscanf",
            "realpath", "getwd",
        ),
    ),
    (
        "memory_copy",
        "Memory copy",
        (
            "memcpy", "memmove", "wmemcpy", "wmemmove", "bcopy", "RtlCopyMemory", "RtlMoveMemory",
            "memcpy_chk", "memmove_chk", "wmemcpy_chk", "wmemmove_chk",
        ),
    ),
    ("stack_allocation", "Stack allocation of a caller-chosen size", ("alloca",)),
    (
        "command_execution",
        "Command execution",
        (
            "system", "wsystem", "popen", "wpopen", "exec",
            "execl", "execle", "execlp", "execv", "execve", "execvp", "execvpe", "execveat", "fexecve",
            "posix_spawn", "posix_spawnp",
            "WinExec", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW",
            "CreateProcessA", "CreateProcessW", "CreateProcessAsUserA", "CreateProcessAsUserW",
            "CreateProcessWithLogonW", "CreateProcessWithTokenW",
        ),
    ),
    (
        "code_loading",
        "Dynamic code loading",
        ("dlopen", "dlmopen", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"),
    ),
)
"""Dangerous sinks by category: ``(key, label, base names)``."""

INPUT_APIS: tuple[str, ...] = _union(INPUT_CATEGORIES)
"""Every input API of :data:`INPUT_CATEGORIES`."""

DANGEROUS_SINKS: tuple[str, ...] = _union(SINK_CATEGORIES)
"""Every dangerous sink of :data:`SINK_CATEGORIES`."""

PRESETS: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {"input_apis": INPUT_APIS, "dangerous_sinks": DANGEROUS_SINKS}
)

PRESET_CATEGORIES: Mapping[str, tuple[tuple[str, str, tuple[str, ...]], ...]] = MappingProxyType(
    {"input_apis": INPUT_CATEGORIES, "dangerous_sinks": SINK_CATEGORIES}
)
"""The categories of every preset, in display order."""

# ---------------------------------------------------------------- base names

_MODULE_PREFIX = re.compile(r"[A-Za-z0-9_.\-]+!")
_IMPORT_PREFIXES = ("__imp__", "__imp_", "_imp__", "_imp_")
_VERSION_SUFFIX = re.compile(r"@{1,2}[A-Za-z_][A-Za-z0-9_.]*\Z")
_STDCALL = re.compile(r"[_@]?([^@]+)@[0-9]+\Z")


def base_name(name: str) -> str:
    """Strip import and linker decorations from a symbol name.

    In this order, each step at most once: surrounding whitespace, a module
    qualifier (``KERNEL32!``), an import prefix (``__imp_``), an ELF version or
    PLT suffix (``@@GLIBC_2.2.5``, ``@plt``), a stdcall/fastcall suffix
    (``_Sleep@4``, ``@foo@8``) and leading underscores.  A step that would leave
    nothing is skipped; MSVC-mangled names (starting with ``?``) keep their
    suffixes.  Non-strings give ``""``.
    """
    if not isinstance(name, str):
        return ""
    text = name.strip()
    match = _MODULE_PREFIX.match(text)
    if match and match.end() < len(text) and not text.startswith("=", match.end()):
        text = text[match.end():]
    for prefix in _IMPORT_PREFIXES:
        if text.startswith(prefix) and len(text) > len(prefix):
            text = text[len(prefix):]
            break
    if text.startswith("?"):
        return text  # an MSVC-mangled C++ name: its '@' are part of the mangling
    version = _VERSION_SUFFIX.search(text)
    if version and version.start() > 0:
        text = text[: version.start()]
    stdcall = _STDCALL.fullmatch(text)
    if stdcall:
        text = stdcall.group(1)
    stripped = text.lstrip("_")
    return stripped if stripped else text


# ------------------------------------------------------------ pattern guard

_FLAG_LETTERS = frozenset("aiLmsux")


@dataclass
class _Frame:
    alternation: bool = False
    choice: bool = False  # contains a quantifier with a choice or a nested alternation
    ways: int = 1  # ways to match the current branch (product of its optional parts and groups)
    done: int = 0  # ways to match the branches before the current one (their sum)


def _choice_ways_error(index: int) -> PatternError:
    return PatternError(
        f"more than {MAX_CHOICE_WAYS} ways to match optional parts and alternatives in sequence", index
    )


def _quantifier_at(pattern: str, index: int) -> tuple[int, int, int] | None:
    """``(minimum, maximum, end)`` for a quantifier at ``index`` (``-1`` = unbounded)."""
    char = pattern[index]
    if char == "*":
        return 0, -1, index + 1
    if char == "+":
        return 1, -1, index + 1
    if char == "?":
        return 0, 1, index + 1
    if char != "{":
        return None
    # Mirrors Python's parser: "{m}", "{m,}", "{,n}", "{m,n}" and "{,}"; anything
    # else makes "{" a literal.
    position = index + 1
    end = len(pattern)
    low_start = position
    while position < end and pattern[position].isdigit() and pattern[position].isascii():
        position += 1
    low_text = pattern[low_start:position]
    high_text = low_text
    if position < end and pattern[position] == ",":
        position += 1
        high_start = position
        while position < end and pattern[position].isdigit() and pattern[position].isascii():
            position += 1
        high_text = pattern[high_start:position]
    if position >= end or pattern[position] != "}" or position == index + 1:
        return None
    for text in (low_text, high_text):
        if len(text) > 6 or (text and int(text) > MAX_REPEAT_BOUND):
            raise PatternError(f"repetition counts above {MAX_REPEAT_BOUND} are not allowed", index)
    minimum = int(low_text) if low_text else 0
    maximum = int(high_text) if high_text else -1
    return minimum, maximum, position + 1


def check_pattern(pattern: str) -> None:
    """Raise :class:`PatternError` for patterns that are unsafe to run.

    The check is conservative.  Rejected are: back-references and conditional
    groups; verbose mode; global flags (``(?i)``) anywhere but at the start; a
    repeated (``*``, ``+``, ``{m,n}`` with n > 1) element that itself contains
    a repetition, an optional part or an alternation; more than
    :data:`MAX_VARIABLE_REPEATS` variable repetitions; more than
    :data:`MAX_CHOICE_WAYS` ways to combine optional parts and alternatives;
    repetition counts above :data:`MAX_REPEAT_BOUND`; groups nested deeper than
    :data:`MAX_GROUP_DEPTH`.  Syntax errors are left to :func:`compile_pattern`.
    """
    _variable_repeats(pattern)


def _variable_repeats(pattern: str) -> int:
    """Check ``pattern`` as :func:`check_pattern` does and return its number of variable repetitions."""
    if not isinstance(pattern, str):
        raise PatternError("the pattern must be a string")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise PatternError(f"the pattern is longer than {MAX_PATTERN_LENGTH} characters")
    stack = [_Frame()]
    atom: Optional[bool] = None  # None: nothing to repeat; else: the atom has a choice point
    variable = 0
    index = 0
    end = len(pattern)
    flags_end = 0  # the pattern up to here holds only global flags and comments
    while index < end:
        char = pattern[index]
        if char == "\\":
            following = pattern[index + 1] if index + 1 < end else ""
            if following.isdigit() and following != "0":
                digits = pattern[index + 1 : index + 4]
                if not (len(digits) == 3 and all(c in "01234567" for c in digits)):
                    raise PatternError("back-references are not supported", index)
            atom = False
            index += 2
            continue
        if char == "[":
            position = index + 1
            if position < end and pattern[position] == "^":
                position += 1
            if position < end and pattern[position] == "]":
                position += 1
            while position < end and pattern[position] != "]":
                position += 2 if pattern[position] == "\\" else 1
            if position >= end:
                raise PatternError("unterminated character set", index)
            atom = False
            index = position + 1
            continue
        if char == "(":
            if pattern.startswith("(?", index):
                kind = pattern[index + 2 : index + 3]
                if kind == "#":
                    close = pattern.find(")", index)
                    if close < 0:
                        raise PatternError("unterminated comment", index)
                    if index == flags_end:
                        flags_end = close + 1
                    index = close + 1
                    continue  # comments are transparent: the previous atom stays repeatable
                if kind == "(":
                    raise PatternError("conditional groups are not supported", index)
                if kind == "P":
                    marker = pattern[index + 3 : index + 4]
                    if marker == "=":
                        raise PatternError("back-references are not supported", index)
                    if marker != "<":
                        raise PatternError("unsupported group", index)
                    close = pattern.find(">", index)
                    if close < 0:
                        raise PatternError("unterminated group name", index)
                    index = close + 1
                elif kind in ("=", "!", ":", ">"):
                    index += 3
                elif kind == "<":
                    if pattern[index + 3 : index + 4] not in ("=", "!"):
                        raise PatternError("unsupported group", index)
                    index += 4
                else:
                    position = index + 2
                    enabled = True
                    while position < end and (pattern[position] in _FLAG_LETTERS or pattern[position] == "-"):
                        if pattern[position] == "-":
                            enabled = False
                        elif pattern[position] == "x" and enabled:
                            raise PatternError("verbose mode is not supported", index)
                        position += 1
                    closer = pattern[position : position + 1]
                    if closer == ")":
                        # Python 3.11+ rejects global flags elsewhere; 3.10 only warns.
                        if len(stack) != 1 or index != flags_end:
                            raise PatternError("global flags must be at the start of the pattern", index)
                        atom = None
                        index = flags_end = position + 1
                        continue  # global flags
                    if closer != ":":
                        raise PatternError("unsupported group", index)
                    index = position + 1
            else:
                index += 1
            if len(stack) > MAX_GROUP_DEPTH:
                raise PatternError(f"groups are nested deeper than {MAX_GROUP_DEPTH} levels", index)
            stack.append(_Frame())
            atom = None
            continue
        if char == ")":
            if len(stack) < 2:
                raise PatternError("unbalanced parenthesis", index)
            frame = stack.pop()
            inner = frame.choice or frame.alternation
            if inner:
                stack[-1].choice = True
            group = frame.done + frame.ways
            stack[-1].ways *= group
            if group > MAX_CHOICE_WAYS or stack[-1].ways > MAX_CHOICE_WAYS:
                raise _choice_ways_error(index)
            atom = inner
            index += 1
            continue
        if char == "|":
            frame = stack[-1]
            frame.alternation = True
            frame.done += frame.ways
            frame.ways = 1
            atom = None
            index += 1
            continue
        quantifier = _quantifier_at(pattern, index)
        if quantifier is not None:
            minimum, maximum, index = quantifier
            if index < end and pattern[index] in "?+":
                index += 1  # lazy or possessive modifier
            if atom is None:
                raise PatternError("nothing to repeat", index)
            repeats = maximum == -1 or maximum > 1
            if repeats and atom:
                raise PatternError(
                    "a repeated element must not contain repetition, optional parts or alternation", index
                )
            if minimum != maximum:
                stack[-1].choice = True
                if repeats:
                    variable += 1
                    if variable > MAX_VARIABLE_REPEATS:
                        raise PatternError(
                            f"more than {MAX_VARIABLE_REPEATS} variable repetitions", index
                        )
                elif maximum in (0, 1):
                    stack[-1].ways *= 2  # an optional part: present or not (over-counts a k-way atom)
                    if stack[-1].ways > MAX_CHOICE_WAYS:
                        raise _choice_ways_error(index)
            atom = None
            continue
        atom = None if char in "^$" else False
        index += 1
    if len(stack) != 1:
        raise PatternError("unbalanced parenthesis", end)
    if stack[0].done + stack[0].ways > MAX_CHOICE_WAYS:
        raise _choice_ways_error(end)
    return variable


def _ambiguous_set(pattern: str) -> int | None:
    """Position of a possible nested set (``[[``) or set operation (``--``, ``&&``, ``~~``, ``||``).

    Python's regular-expression parser warns about these (FutureWarning: their
    meaning may change).  This walks character sets the way that parser does,
    so the answer does not depend on whether ``re`` has the pattern cached and
    skipped parsing it.  ``None`` when there is none, or when a set is
    unterminated (``re.compile`` reports that).
    """
    index = 0
    end = len(pattern)
    while index < end:
        char = pattern[index]
        if char == "\\":
            index += 2
            continue
        if pattern.startswith("(?#", index):  # a comment: its text is not parsed
            index += 3
            while index < end and pattern[index] != ")":
                index += 2 if pattern[index] == "\\" else 1
            index += 1
            continue
        if char != "[":
            index += 1
            continue
        index += 1
        if pattern.startswith("[", index):
            return index  # a possible nested set
        if pattern.startswith("^", index):
            index += 1
        items = 0  # set items read so far; a "]" before the first one is a literal
        while True:
            if index >= end:
                return None
            this = pattern[index]
            if this == "]" and items:
                index += 1
                break
            if this == "\\":
                index += 2
            else:
                if items and this in "-&~|" and pattern.startswith(this, index + 1):
                    return index  # a possible set operation
                index += 1
            if pattern.startswith("-", index):  # a range, or a literal "-" before "]"
                index += 1
                if index >= end:
                    return None
                that = pattern[index]
                if that == "]":
                    index += 1
                    break
                if that == "\\":
                    index += 2
                else:
                    if that == "-":
                        return index - 1  # a possible set difference
                    index += 1
            items += 1
    return None


def compile_pattern(pattern: str, *, ignore_case: bool = False) -> re.Pattern[str]:
    """Validate and compile a user pattern (see :func:`check_pattern`).

    Syntax errors, and syntax Python warns about as ambiguous (a possible nested
    set ``[[a]`` or set operation ``[a--b]``), raise :class:`PatternError`.
    """
    if not isinstance(pattern, str):
        raise PatternError("the pattern must be a string")
    if not pattern.strip():
        raise PatternError("the pattern is empty")
    if len(pattern) > MAX_PATTERN_LENGTH:
        raise PatternError(f"the pattern is longer than {MAX_PATTERN_LENGTH} characters")
    position = _ambiguous_set(pattern)
    if position is not None:
        raise PatternError(
            f"ambiguous regular expression: possible nested set or set operation at position {position}", position
        )
    flags = re.IGNORECASE if ignore_case else 0
    try:
        compiled = re.compile(pattern, flags)
    except re.error as exc:
        raise PatternError(f"invalid regular expression: {exc.msg}", exc.pos) from None
    except (OverflowError, RecursionError, ValueError, TypeError) as exc:
        raise PatternError(f"invalid regular expression: {exc}") from None
    check_pattern(pattern)
    if compiled.flags & re.VERBOSE:
        raise PatternError("verbose mode is not supported")
    return compiled


# ------------------------------------------------------------------ matching


def _name_forms(name: object, aliases: Sequence[str]) -> list[str]:
    forms: list[str] = []
    for candidate in (name, *aliases):
        if not isinstance(candidate, str) or not candidate:
            continue
        for form in (candidate, base_name(candidate)):
            if form and form not in forms:
                forms.append(form)
    return forms


class NameMatcher:
    """A compiled source/sink definition: a regular expression or a name list."""

    __slots__ = ("_regex", "_literals", "_ignore_case", "_max_length", "description")

    def __init__(
        self,
        *,
        regex: re.Pattern[str] | None = None,
        literals: Iterable[str] | None = None,
        ignore_case: bool = False,
        description: str = "",
    ) -> None:
        if (regex is None) == (literals is None):
            raise PatternError("a matcher needs exactly one of regex or literals")
        self._regex = regex
        self._ignore_case = bool(ignore_case)
        self._max_length = MAX_MATCH_NAME_LENGTH
        if regex is not None:
            try:
                cubic = _variable_repeats(regex.pattern) >= MAX_VARIABLE_REPEATS
            except PatternError:  # an unchecked compiled pattern: assume the worst
                cubic = True
            if cubic:
                self._max_length = MAX_CUBIC_MATCH_NAME_LENGTH
        if literals is not None:
            names = {item for item in literals if isinstance(item, str) and item}
            if self._ignore_case:
                names = {item.casefold() for item in names}
            self._literals: frozenset[str] | None = frozenset(names)
        else:
            self._literals = None
        self.description = description

    @classmethod
    def from_pattern(cls, pattern: str, *, ignore_case: bool = False) -> NameMatcher:
        return cls(regex=compile_pattern(pattern, ignore_case=ignore_case), ignore_case=ignore_case,
                   description=pattern)

    @classmethod
    def from_names(cls, names: Iterable[str], *, ignore_case: bool = False, description: str = "") -> NameMatcher:
        if isinstance(names, str):
            raise PatternError("names must be a collection of strings, not a string")
        return cls(literals=names, ignore_case=ignore_case, description=description)

    @classmethod
    def from_preset(cls, key: str, *, ignore_case: bool = False) -> NameMatcher:
        try:
            names = PRESETS[key]
        except (KeyError, TypeError):
            raise PatternError(f"unknown preset {key!r}") from None
        return cls.from_names(names, ignore_case=ignore_case, description=f"preset {key}")

    @property
    def is_regex(self) -> bool:
        return self._regex is not None

    def matches(self, name: str, aliases: Sequence[str] = ()) -> bool:
        """Whether ``name`` (or an alias, or a base name of either) matches."""
        forms = _name_forms(name, aliases)
        if self._literals is not None:
            if self._ignore_case:
                return any(form.casefold() in self._literals for form in forms)
            return any(form in self._literals for form in forms)
        assert self._regex is not None
        fullmatch = self._regex.fullmatch
        limit = self._max_length
        return any(len(form) <= limit and fullmatch(form) is not None for form in forms)

    @property
    def name_length_limit(self) -> int | None:
        """The longest name form a regular expression is run on, or ``None`` for a name list."""
        return self._max_length if self._regex is not None else None

    def skips(self, name: str, aliases: Sequence[str] = ()) -> bool:
        """Whether a form of ``name`` (or of an alias) is too long to be checked against the pattern."""
        if self._regex is None:
            return False
        limit = self._max_length
        return any(len(form) > limit for form in _name_forms(name, aliases))

    def match_all(
        self,
        names: Mapping[int, str],
        aliases: Mapping[int, Sequence[str]] | None = None,
        *,
        should_stop: Callable[[], bool] | None = None,
        skipped: set[int] | None = None,
    ) -> set[int]:
        """Every node of ``names`` whose name matches.

        ``should_stop`` is asked every :data:`_CHECK_INTERVAL` names and at
        least every :data:`_POLL_SECONDS` (a pattern can be slow on long names).
        When ``skipped`` is given, every node that did not match and has a
        name form longer than :attr:`name_length_limit` (so it was not fully
        checked) is added to it.
        """
        result: set[int] = set()
        alias_map = aliases or {}
        countdown = _CHECK_INTERVAL
        last_poll = time.monotonic() if should_stop is not None else 0.0
        for node, name in names.items():
            if should_stop is not None:
                countdown -= 1
                now = time.monotonic()
                if countdown <= 0 or now >= last_poll + _POLL_SECONDS:
                    countdown = _CHECK_INTERVAL
                    last_poll = now
                    if should_stop():
                        raise SearchCancelled("matching was cancelled")
            node_aliases = alias_map.get(node, ())
            if self.matches(name, node_aliases):
                result.add(node)
            elif skipped is not None and self.skips(name, node_aliases):
                skipped.add(node)
        return result


class CombinedMatcher:
    """Matches a name when any of its matchers does (a preset plus a custom pattern, say)."""

    __slots__ = ("_matchers", "description")

    def __init__(self, matchers: Iterable[NameMatcher | CombinedMatcher], *, description: str = "") -> None:
        items = tuple(matchers)
        if not items:
            raise PatternError("a combined matcher needs at least one matcher")
        if not all(isinstance(item, (NameMatcher, CombinedMatcher)) for item in items):
            raise PatternError("a combined matcher combines NameMatcher objects")
        self._matchers = items
        self.description = description

    @property
    def is_regex(self) -> bool:
        return any(item.is_regex for item in self._matchers)

    def matches(self, name: str, aliases: Sequence[str] = ()) -> bool:
        return any(item.matches(name, aliases) for item in self._matchers)

    def match_all(
        self,
        names: Mapping[int, str],
        aliases: Mapping[int, Sequence[str]] | None = None,
        *,
        should_stop: Callable[[], bool] | None = None,
        skipped: set[int] | None = None,
    ) -> set[int]:
        result: set[int] = set()
        unchecked: set[int] | None = set() if skipped is not None else None
        for item in self._matchers:
            result |= item.match_all(names, aliases, should_stop=should_stop, skipped=unchecked)
        if skipped is not None and unchecked:
            skipped.update(unchecked - result)
        return result


def split_references(text: str) -> list[str]:
    """Split a list of function references typed by a user.

    Entries are separated by commas or semicolons, except inside ``()``,
    ``<>``, ``[]`` and ``/.../`` (so ``f(int, char)`` and ``/a{1,2}/`` stay
    whole).  Surrounding whitespace and empty entries are dropped.  Raises
    :class:`PatternError` for more than :data:`MAX_REFERENCES` entries or text
    longer than :data:`MAX_QUERY_LENGTH`.
    """
    if not isinstance(text, str):
        raise PatternError("the list must be text")
    if len(text) > MAX_QUERY_LENGTH:
        raise PatternError(f"the list is longer than {MAX_QUERY_LENGTH} characters")
    items, balanced = _split(text, "(<[")
    if not balanced:
        # An unpaired "<" (operator<, a comparison in a name) must not swallow the rest.
        items, _ = _split(text, "([")
    result = [item.strip() for item in items if item.strip()]
    if len(result) > MAX_REFERENCES:
        raise PatternError(f"more than {MAX_REFERENCES} entries")
    return result


def _split(text: str, openers: str) -> tuple[list[str], bool]:
    """Split ``text`` at top-level commas and semicolons; also say whether the brackets balanced."""
    items: list[str] = []
    current: list[str] = []
    depth = 0
    in_pattern = escaped = False
    pairs = {opener: {"(": ")", "<": ">", "[": "]"}[opener] for opener in openers}
    closers = set(pairs.values())
    for char in text:
        if in_pattern:
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == "/":
                in_pattern = False
            continue
        if char == "/" and not "".join(current).strip():
            in_pattern = True
        elif char in pairs:
            depth += 1
        elif char in closers and depth:
            depth -= 1
        elif char in ",;" and depth == 0:
            items.append("".join(current))
            current = []
            continue
        current.append(char)
    items.append("".join(current))
    return items, depth == 0


def earlier_same_name(
    chain: Sequence[int],
    matched: Iterable[int],
    names: Mapping[int, str],
    aliases: Mapping[int, Sequence[str]] | None = None,
) -> int | None:
    """An earlier node of ``chain`` in ``matched`` that has a base name in common with the last node.

    Such a chain only extends a match by a wrapper or a thunk of the same API
    (``strcpy`` stub, then the ``strcpy`` import), so reports drop it.
    ``None`` when there is no such node.
    """
    if len(chain) < 2:
        return None
    alias_map = aliases or {}
    wanted = set(matched)

    def bases(node: int) -> set[str]:
        return {base_name(form) for form in _forms_of(node, names.get(node), alias_map)} - {""}

    end = bases(chain[-1])
    if not end:
        return None
    for node in chain[:-1]:
        if node in wanted and bases(node) & end:
            return node
    return None


def match_functions(
    pattern: str,
    names: Mapping[int, str],
    *,
    ignore_case: bool = False,
    aliases: Mapping[int, Sequence[str]] | None = None,
) -> set[int]:
    """Nodes whose name matches the regular expression ``pattern`` (whole-name match)."""
    return NameMatcher.from_pattern(pattern, ignore_case=ignore_case).match_all(names, aliases)


def match_names(
    candidates: Iterable[str],
    names: Mapping[int, str],
    *,
    ignore_case: bool = False,
    aliases: Mapping[int, Sequence[str]] | None = None,
) -> set[int]:
    """Nodes whose name (or base name) equals one of ``candidates``, e.g. a preset."""
    return NameMatcher.from_names(candidates, ignore_case=ignore_case).match_all(names, aliases)


# ------------------------------------------------------------------ resolving

_ADDRESS = re.compile(r"(0[xX])?([0-9a-fA-F]{1,16})")


def parse_address(text: str) -> int | None:
    """``0x401000`` / ``401000`` (hexadecimal, up to 64 bits) or ``None``.

    A single backtick, as in WinDbg's ``00007ff6`12345678``, is ignored.
    """
    if not isinstance(text, str):
        return None
    cleaned = text.strip()
    if cleaned.count("`") == 1:
        cleaned = cleaned.replace("`", "")
    match = _ADDRESS.fullmatch(cleaned)
    if match is None:
        return None
    value = int(match.group(2), 16)
    return value if value <= MAX_NODE_ID else None


def _forms_of(node: int, name: object, aliases: Mapping[int, Sequence[str]]) -> list[str]:
    return [form for form in (name, *aliases.get(node, ())) if isinstance(form, str) and form]


def _polled(items: Iterable[Any], should_stop: Callable[[], bool] | None) -> Iterable[Any]:
    """``items``, asking ``should_stop`` every :data:`_CHECK_INTERVAL` items (``items`` itself without one)."""
    if should_stop is None:
        return items
    return _polling(items, should_stop)


def _polling(items: Iterable[Any], should_stop: Callable[[], bool]) -> Iterable[Any]:
    for index, item in enumerate(items):
        if index and index % _CHECK_INTERVAL == 0 and should_stop():
            raise SearchCancelled("the function look-up was cancelled")
        yield item


def find_candidates(
    query: str,
    names: Mapping[int, str],
    *,
    aliases: Mapping[int, Sequence[str]] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> list[int]:
    """The best-matching nodes for a user's function reference, sorted by address.

    In order of preference: an address with an explicit ``0x`` prefix; the exact
    name (or alias); the address without prefix; the base name; the name and
    then the base name ignoring case.  The first non-empty tier wins; later
    tiers are only computed when the earlier ones are empty.  Every scan of
    ``names`` asks ``should_stop`` every :data:`_CHECK_INTERVAL` nodes and
    raises :class:`SearchCancelled` when it says so.
    """
    if not isinstance(query, str):
        return []
    text = query.strip()
    if not text or len(text) > MAX_QUERY_LENGTH:
        return []
    alias_map = aliases or {}
    address = parse_address(text)
    if address is not None and text[:2].lower() == "0x" and address in names:
        return [address]
    exact = [
        node for node, name in _polled(names.items(), should_stop) if text in _forms_of(node, name, alias_map)
    ]
    if exact:
        return sorted(exact)
    if address is not None and address in names:
        return [address]
    query_base = base_name(text)
    bases: dict[int, list[str]] = {
        node: [base_name(form) for form in _forms_of(node, name, alias_map)]
        for node, name in _polled(names.items(), should_stop)
    }
    based = [node for node, forms in _polled(bases.items(), should_stop) if query_base in forms]
    if based:
        return sorted(based)
    folded_query = text.casefold()
    folded = [
        node
        for node, name in _polled(names.items(), should_stop)
        if folded_query in (form.casefold() for form in _forms_of(node, name, alias_map))
    ]
    if folded:
        return sorted(folded)
    folded_base = query_base.casefold()
    return sorted(
        node
        for node, forms in _polled(bases.items(), should_stop)
        if folded_base in (form.casefold() for form in forms)
    )


def resolve_function(
    query: str,
    names: Mapping[int, str],
    *,
    aliases: Mapping[int, Sequence[str]] | None = None,
    should_stop: Callable[[], bool] | None = None,
) -> int:
    """Resolve a name or address typed by a user to exactly one node.

    Raises :class:`ResolveError`; for an ambiguous reference ``candidates``
    lists every equally good match, for an unknown one ``suggestions`` lists up
    to ten nodes whose name contains the query (ignoring case).  Raises
    :class:`SearchCancelled` when ``should_stop`` (asked every
    :data:`_CHECK_INTERVAL` nodes of each scan) says so.
    """
    if not isinstance(query, str) or not query.strip():
        raise ResolveError("no function was given", "" if not isinstance(query, str) else query)
    if len(query) > MAX_QUERY_LENGTH:
        raise ResolveError(f"the function reference is longer than {MAX_QUERY_LENGTH} characters", query[:64])
    text = query.strip()
    candidates = find_candidates(text, names, aliases=aliases, should_stop=should_stop)
    if len(candidates) == 1:
        return candidates[0]
    if candidates:
        raise ResolveError(f"{text!r} matches {len(candidates)} functions", text, tuple(candidates))
    needle = text.casefold()
    similar = sorted(
        (
            node
            for node, name in _polled(names.items(), should_stop)
            if isinstance(name, str) and needle in name.casefold()
        ),
        key=lambda node: (len(names[node]), names[node], node),
    )[:10]
    raise ResolveError(f"no function matches {text!r}", text, (), tuple(similar))
