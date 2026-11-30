"""Name matching: presets, base names, pattern safety checks and function look-up."""

from __future__ import annotations

import re
import time

import pytest

from call_paths.core import matching
from call_paths.core.errors import CallPathsError, PatternError, ResolveError, SearchCancelled
from call_paths.core.matching import (
    DANGEROUS_SINKS,
    INPUT_APIS,
    MAX_MATCH_NAME_LENGTH,
    MAX_PATTERN_LENGTH,
    PRESETS,
    NameMatcher,
    base_name,
    check_pattern,
    compile_pattern,
    find_candidates,
    match_functions,
    match_names,
    parse_address,
    resolve_function,
)

# ------------------------------------------------------------------ presets


def test_presets_contain_the_documented_examples():
    for name in ("recv", "read", "fgets", "scanf"):
        assert name in INPUT_APIS
    for name in ("strcpy", "sprintf", "system", "exec"):
        assert name in DANGEROUS_SINKS


@pytest.mark.parametrize("preset", [INPUT_APIS, DANGEROUS_SINKS])
def test_presets_are_immutable_unique_base_names(preset):
    assert isinstance(preset, tuple)
    assert len(preset) == len(set(preset))
    for name in preset:
        assert base_name(name) == name, name
        assert re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name), name


def test_preset_mapping_is_read_only():
    assert dict(PRESETS) == {"input_apis": INPUT_APIS, "dangerous_sinks": DANGEROUS_SINKS}
    with pytest.raises(TypeError):
        PRESETS["mine"] = ("x",)  # type: ignore[index]


# --------------------------------------------------------------- base names


@pytest.mark.parametrize(
    "name, expected",
    [
        ("strcpy", "strcpy"),
        ("_strcpy", "strcpy"),
        ("__strcpy_chk", "strcpy_chk"),
        ("__isoc99_scanf", "isoc99_scanf"),
        ("__imp_strcpy", "strcpy"),
        ("__imp__strcpy", "strcpy"),
        ("_imp__CreateFileW@28", "CreateFileW"),
        ("KERNEL32!CreateProcessW", "CreateProcessW"),
        ("kernel32.dll!ReadFile", "ReadFile"),
        ("strcpy@@GLIBC_2.2.5", "strcpy"),
        ("memcpy@GLIBC_2.14", "memcpy"),
        ("recv@plt", "recv"),
        ("_Sleep@4", "Sleep"),
        ("@fastcall_fn@8", "fastcall_fn"),
        ("CreateFileW@28", "CreateFileW"),
        ("  system  ", "system"),
        ("operator!=", "operator!="),
        ("Foo::operator!", "Foo::operator!"),
        ("___", "___"),
        ("__imp_", "imp_"),
        ("@", "@"),
        ("@@GLIBC", "@@GLIBC"),
        ("std::vector<int>::push_back", "std::vector<int>::push_back"),
        ("?func@@YAHH@Z", "?func@@YAHH@Z"),
        ("__imp_?func@@YAXXZ", "?func@@YAXXZ"),
        ("", ""),
    ],
)
def test_base_name_vectors(name, expected):
    assert base_name(name) == expected


def test_base_name_of_non_strings_is_empty():
    assert base_name(None) == "" and base_name(42) == ""  # type: ignore[arg-type]


# ---------------------------------------------------------------- patterns

SAFE_PATTERNS = [
    "strcpy",
    "str.*cpy",
    "(str|wcs)n?cpy",
    "(?:ab)+",
    "[a-z]+_init",
    "(?i)recv",
    "a{2,5}",
    r"\d+",
    r"\101BC",
    "(?=foo)foo.*",
    "(?<=_)x",
    "(?P<api>Create)Process[AW]",
    "a(?#comment)+",
    "Ssl.*Read",
    ".*::parse.*",
    "x{3}",
    "(?:a{3})+",
    "(?-i:abc)",
    "^main$",
    r"a\+b",
    "[(+*]+",
    "[]a]",
    "[^]a]x",
    "a{,3}",
    "a{}",
    "a{x}",
]


@pytest.mark.parametrize("pattern", SAFE_PATTERNS)
def test_safe_patterns_compile(pattern):
    compiled = compile_pattern(pattern)
    assert compiled.pattern == pattern


UNSAFE_PATTERNS = [
    ("(a+)+", "repeated element"),
    ("(a*)*b", "repeated element"),
    ("(a|aa)+", "repeated element"),
    ("(?:a|b)*", "repeated element"),
    ("(a?a)+", "repeated element"),
    ("(a+){2}", "repeated element"),
    ("((ab)*c)+", "repeated element"),
    ("(?=a+)+x", "repeated element"),
    ("(a)\\1", "back-references"),
    ("(?P<x>a)(?P=x)", "back-references"),
    ("(a)?(?(1)b|c)", "conditional"),
    ("(?x)a b", "verbose"),
    ("(?x:a)", "verbose"),
    ("a*b*c*d*", "variable repetitions"),
    ("a{1001}", "repetition counts"),
    ("a{2,99999999}", "repetition counts"),
    ("(" * 40 + "a" + ")" * 40, "nested deeper"),
]


@pytest.mark.parametrize("pattern, reason", UNSAFE_PATTERNS)
def test_unsafe_patterns_are_rejected(pattern, reason):
    with pytest.raises(PatternError, match=reason):
        compile_pattern(pattern)


@pytest.mark.parametrize("pattern", ["(", "a)", "[a", "*a", "a**", "(?P<1>x)", "\\", "(?<x)"])
def test_invalid_patterns_raise_pattern_error_with_a_position(pattern):
    with pytest.raises(PatternError) as info:
        compile_pattern(pattern)
    assert isinstance(info.value, CallPathsError)
    assert "invalid regular expression" in str(info.value)


def test_patterns_python_warns_about_are_rejected():
    for pattern in ("[[a]", "[a&&b]", "[a||b]", "[a~~b]"):
        with pytest.raises(PatternError, match="ambiguous regular expression"):
            compile_pattern(pattern)


@pytest.mark.parametrize("pattern", ["", "   ", None, 5, b"strcpy"])
def test_empty_or_non_string_patterns(pattern):
    with pytest.raises(PatternError):
        compile_pattern(pattern)  # type: ignore[arg-type]


def test_pattern_length_is_capped():
    compile_pattern("a" * MAX_PATTERN_LENGTH)
    with pytest.raises(PatternError, match="longer than"):
        compile_pattern("a" * (MAX_PATTERN_LENGTH + 1))
    with pytest.raises(PatternError, match="longer than"):
        check_pattern("a" * (MAX_PATTERN_LENGTH + 1))


def test_check_pattern_on_its_own():
    check_pattern("a+b")
    with pytest.raises(PatternError, match="nothing to repeat"):
        check_pattern("|*")
    with pytest.raises(PatternError, match="unbalanced"):
        check_pattern("(a")
    with pytest.raises(PatternError, match="unbalanced"):
        check_pattern("a)")
    with pytest.raises(PatternError, match="unterminated"):
        check_pattern("[abc")
    with pytest.raises(PatternError, match="unterminated"):
        check_pattern("(?#abc")
    with pytest.raises(PatternError, match="unsupported group"):
        check_pattern("(?Q)")
    with pytest.raises(PatternError, match="unsupported group"):
        check_pattern("(?P>x)")
    with pytest.raises(PatternError, match="unsupported group"):
        check_pattern("(?<y)")
    with pytest.raises(PatternError, match="unterminated group name"):
        check_pattern("(?P<abc")
    with pytest.raises(PatternError, match="must be a string"):
        check_pattern(None)  # type: ignore[arg-type]


def test_rejected_constructs_stop_classic_catastrophic_backtracking():
    # Each of these takes seconds or more in Python's re on the subject below.
    subject = "a" * 40 + "!"
    for pattern in ("(a+)+$", "(a|a)+$", "(a|aa)+$", "(.*a){12}", "(a?){30}a{30}"):
        with pytest.raises(PatternError):
            compile_pattern(pattern)
    started = time.perf_counter()
    assert match_functions("a+a+a+!", {1: subject}) == {1}
    # Loose bound: exponential backtracking would take far longer than this.
    assert time.perf_counter() - started < 10.0


# ----------------------------------------------------------------- matching

NAMES = {
    0x10: "strcpy",
    0x20: "__strcpy_chk",
    0x30: "KERNEL32!lstrcpyA",
    0x40: "memcpy@GLIBC_2.14",
    0x50: "main",
    0x60: "my_strcpy_wrapper",
    0x70: "SYSTEM",
    0x80: "_Z6systemv",
}


def test_match_functions_matches_whole_names_and_base_names():
    assert match_functions("strcpy", NAMES) == {0x10}
    assert match_functions("str.*cpy", NAMES) == {0x10}
    assert match_functions("strcpy(_chk)?", NAMES) == {0x10, 0x20}
    assert match_functions("l?strcpyA?", NAMES) == {0x10, 0x30}
    assert match_functions("memcpy", NAMES) == {0x40}
    assert match_functions(".*strcpy.*", NAMES) == {0x10, 0x20, 0x30, 0x60}
    assert match_functions("system", NAMES) == set()
    assert match_functions("system", NAMES, ignore_case=True) == {0x70}


def test_match_functions_uses_aliases():
    aliases = {0x80: ("system()", "_Z6systemv")}
    names = {0x80: "Z6systemv_display"}
    assert match_functions(r"system\(\)", names, aliases=aliases) == {0x80}
    assert match_functions("Z6systemv", names, aliases=aliases) == {0x80}  # base name of the raw name


def test_long_names_are_not_matched_by_regular_expressions():
    long_name = "x" * (MAX_MATCH_NAME_LENGTH + 1)
    assert match_functions("x+", {1: long_name, 2: "xx"}) == {2}
    assert match_names([long_name], {1: long_name}) == {1}  # exact lists have no length limit


def test_match_names_with_presets_and_case():
    names = {1: "_strcpy", 2: "KERNEL32!CreateProcessW", 3: "createprocessw", 4: "puts"}
    assert match_names(DANGEROUS_SINKS, names) == {1, 2}
    assert match_names(DANGEROUS_SINKS, names, ignore_case=True) == {1, 2, 3}
    assert match_names(["puts"], names) == {4}
    with pytest.raises(PatternError):
        match_names("puts", names)  # a string is not a list of names


def test_name_matcher_constructors():
    regex = NameMatcher.from_pattern("rec[v]")
    assert regex.is_regex and regex.description == "rec[v]"
    preset = NameMatcher.from_preset("input_apis")
    assert not preset.is_regex and preset.matches("__isoc99_scanf")
    assert preset.matches("anything", aliases=("recv@plt",))
    assert not preset.matches("", aliases=(None, 5))  # type: ignore[arg-type]
    with pytest.raises(PatternError, match="unknown preset"):
        NameMatcher.from_preset("nope")
    with pytest.raises(PatternError, match="unknown preset"):
        NameMatcher.from_preset(["input_apis"])  # type: ignore[arg-type]
    with pytest.raises(PatternError):
        NameMatcher()
    with pytest.raises(PatternError):
        NameMatcher(regex=re.compile("a"), literals=["a"])


def test_match_all_can_be_cancelled(monkeypatch):
    monkeypatch.setattr(matching, "_CHECK_INTERVAL", 3)
    names = {node: f"f{node}" for node in range(20)}
    matcher = NameMatcher.from_names(["f1"])
    assert matcher.match_all(names, should_stop=lambda: False) == {1}
    with pytest.raises(SearchCancelled):
        matcher.match_all(names, should_stop=lambda: True)


# ----------------------------------------------------------------- resolving


@pytest.mark.parametrize(
    "text, expected",
    [
        ("0x401000", 0x401000),
        ("0X401000", 0x401000),
        ("401000", 0x401000),
        ("  beef  ", 0xBEEF),
        ("00007ff6`12345678", 0x7FF612345678),
        ("0xffffffffffffffff", (1 << 64) - 1),
        ("0x1ffffffffffffffff", None),
        ("0x", None),
        ("main", None),
        ("12`34`56", None),
        ("", None),
        (None, None),
    ],
)
def test_parse_address(text, expected):
    assert parse_address(text) == expected  # type: ignore[arg-type]


RESOLVE_NAMES = {
    0x401000: "main",
    0x401100: "parse",
    0x401200: "Parse",
    0x401300: "strcpy",
    0x600000: "strcpy",
    0x401400: "_handler",
    0x401500: "add",
    0x0ADD: "sub_add",
    0x401600: "copy_field",
    0x401700: "KERNEL32!ReadFile",
}
RESOLVE_ALIASES = {0x401600: ("copy_field(char*, char const*)", "_Z10copy_fieldPcPKc")}


def resolve(text: str) -> int:
    return resolve_function(text, RESOLVE_NAMES, aliases=RESOLVE_ALIASES)


def test_resolve_exact_names_and_aliases():
    assert resolve("main") == 0x401000
    assert resolve("  main ") == 0x401000
    assert resolve("parse") == 0x401100
    assert resolve("Parse") == 0x401200
    assert resolve("_Z10copy_fieldPcPKc") == 0x401600
    assert resolve("copy_field(char*, char const*)") == 0x401600


def test_resolve_addresses_and_name_priority():
    assert resolve("0x401000") == 0x401000
    assert resolve("401000") == 0x401000
    assert resolve("add") == 0x401500  # a name wins over the bare hex reading 0xadd
    assert resolve("0xadd") == 0x0ADD  # the 0x prefix forces the address reading


def test_resolve_base_names_and_case():
    assert resolve("handler") == 0x401400
    assert resolve("ReadFile") == 0x401700
    assert resolve("MAIN") == 0x401000
    assert resolve("readfile") == 0x401700


def test_resolve_ambiguous_names_list_every_candidate():
    with pytest.raises(ResolveError) as info:
        resolve("strcpy")
    assert info.value.candidates == (0x401300, 0x600000)
    assert info.value.ambiguous and info.value.query == "strcpy"
    with pytest.raises(ResolveError) as info:
        resolve("PARSE")
    assert info.value.candidates == (0x401100, 0x401200)


def test_resolve_unknown_names_suggest_similar_ones():
    with pytest.raises(ResolveError) as info:
        resolve("pars")
    assert info.value.candidates == ()
    assert info.value.suggestions == (0x401200, 0x401100)  # by length, then name ("P" < "p")
    assert not info.value.ambiguous
    with pytest.raises(ResolveError):
        resolve("0x999999")


@pytest.mark.parametrize("query", ["", "   ", None, 7, "x" * 5000])
def test_resolve_rejects_empty_or_oversized_queries(query):
    with pytest.raises(ResolveError):
        resolve_function(query, RESOLVE_NAMES)  # type: ignore[arg-type]


def test_find_candidates_edge_cases():
    assert find_candidates(None, RESOLVE_NAMES) == []  # type: ignore[arg-type]
    assert find_candidates("", RESOLVE_NAMES) == []
    assert find_candidates("x" * 5000, RESOLVE_NAMES) == []
    assert find_candidates("strcpy", RESOLVE_NAMES) == [0x401300, 0x600000]
    assert find_candidates("main", {}) == []


def test_engine_level_failures_become_pattern_errors():
    with pytest.raises(PatternError, match="repetition number is too large"):
        compile_pattern("a{99999999999}")
    with pytest.raises(PatternError):
        compile_pattern("(" * 450 + "a" + ")" * 450)  # deep enough to exhaust the regex parser
