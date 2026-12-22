"""Name matching: presets, base names, pattern safety checks and function look-up."""

from __future__ import annotations

import os
import re
import time
import types
import warnings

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
    ("a?" * 13 + "a" * 13, "ways to match"),
    ("(a|a)" * 13, "ways to match"),
    ("a{0,1}" * 7 + "(?:b|c)?" * 3 + "x", "ways to match"),
    ("(" + "|".join(["a?" * 11] * 3) + ")", "ways to match"),
    ("|".join(["a?" * 11] * 3), "ways to match"),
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


@pytest.mark.parametrize("pattern", ["[[a]", "[[a]x", "[a&&b]", "[a||b]", "[a~~b]", "[a--b]", "x[]--a]", "a(?i)b",
                                     "(?:(?i)a)", "a|(?i)b"])
def test_rejections_do_not_depend_on_the_regex_cache(pattern):
    # re.compile caches compiled patterns and does not parse (or warn) a second time.
    for _ in range(2):
        with pytest.raises(PatternError):
            compile_pattern(pattern)
    with pytest.raises(PatternError):
        compile_pattern(pattern, ignore_case=True)


def test_compiling_leaves_the_warning_filters_alone():
    before = list(warnings.filters)
    for pattern in ("[[a]", "a+b", "[a-z_]", "(?i)recv"):
        try:
            compile_pattern(pattern)
        except PatternError:
            pass
    assert warnings.filters == before


@pytest.mark.parametrize("pattern", ["[a-z_]", "[^]x]", r"\[[a]", "[]a]", "[a-]", "[-a]", "[--a]", "[\\--a]",
                                     "[||]", "[a\\-\\-b]", "(?#[[)x", "(?i)(?m)abc", "(?#c)(?i)abc", "[(?#]x"])
def test_legitimate_sets_and_flags_still_compile(pattern):
    compiled = compile_pattern(pattern)
    assert compiled.pattern == pattern


def test_global_flags_must_come_first():
    with pytest.raises(PatternError, match="global flags must be at the start"):
        check_pattern("a(?i)b")
    with pytest.raises(PatternError, match="global flags must be at the start"):
        check_pattern("(a(?i))")
    check_pattern("(?i)(?#note)(?s)a")


def test_sequences_of_choices_are_bounded():
    compile_pattern("a?" * 12 + "a" * 12)  # exactly MAX_CHOICE_WAYS ways
    compile_pattern("(str|wcs|mbs)n?(cpy|cat)")
    compile_pattern("(" + "|".join(f"name{index}" for index in range(50)) + ")")
    compile_pattern("|".join(f"name{index}" for index in range(50)))
    assert matching.MAX_CHOICE_WAYS == 4096
    with pytest.raises(PatternError, match=f"more than {matching.MAX_CHOICE_WAYS} ways"):
        check_pattern("(a|b|c|d)" * 7)  # 4**7 ways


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
    elapsed = time.perf_counter() - started
    if os.environ.get("CALL_PATHS_PERF"):
        assert elapsed < 10.0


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


def test_match_all_also_asks_to_stop_after_a_while(monkeypatch):
    """A slow pattern on long names must not delay cancelling until thousands of names are done."""
    ticks = []

    def clock() -> float:
        ticks.append(None)
        return float(len(ticks))  # one second passes on every call

    monkeypatch.setattr(matching, "time", types.SimpleNamespace(monotonic=clock))
    names = {node: f"f{node}" for node in range(matching._CHECK_INTERVAL * 2)}
    asked = []

    def stop() -> bool:
        asked.append(len(ticks))
        return True

    with pytest.raises(SearchCancelled):
        NameMatcher.from_pattern("f.*").match_all(names, should_stop=stop)
    assert asked and len(ticks) < matching._CHECK_INTERVAL  # it stopped long before 4096 names
    assert NameMatcher.from_pattern("f1").match_all(names) == {1}  # no callback: no clock either
    assert NameMatcher.from_pattern("f1").match_all(names, should_stop=lambda: False) == {1}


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


@pytest.mark.parametrize("query", ["nomatch", "MAIN7", "handler_x", "f7"])
def test_function_look_ups_can_be_cancelled(query):
    names = {node: f"f{node}" for node in range(matching._CHECK_INTERVAL + 10)}
    names[1] = "main7"
    names[2] = "_handler_x"
    if query == "f7":
        assert resolve_function(query, names, should_stop=lambda: False) == 7
    with pytest.raises(SearchCancelled):
        resolve_function(query, names, should_stop=lambda: True)
    with pytest.raises(SearchCancelled):
        find_candidates(query, names, should_stop=lambda: True)


def test_function_look_ups_without_a_stop_callback_are_unchanged():
    names = {node: f"f{node}" for node in range(matching._CHECK_INTERVAL + 10)}
    names[1] = "main7"
    for should_stop in (None, lambda: False):
        assert resolve_function("MAIN7", names, should_stop=should_stop) == 1
        assert find_candidates("f4100", names, should_stop=should_stop) == [4100]
        with pytest.raises(ResolveError) as info:
            resolve_function("nomatch", names, should_stop=should_stop)
        assert info.value.candidates == () and info.value.suggestions == ()
    assert resolve(" main ") == 0x401000  # the keyword is optional: existing callers are unaffected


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


def test_three_variable_repetitions_skip_names_above_the_cubic_cap():
    # Three overlapping repetitions backtrack in cubic time: a 1024-character name held the GIL for about a second.
    cap = matching.MAX_CUBIC_MATCH_NAME_LENGTH
    assert cap < MAX_MATCH_NAME_LENGTH
    names = {1: "x" * cap, 2: "x" * (cap + 1), 3: "a" * MAX_MATCH_NAME_LENGTH}
    assert match_functions("x+y*z*", names) == {1}
    assert match_functions("x+y*", names) == {1, 2}  # two repetitions keep the full length cap
    assert match_functions("[a-z]+", names) == {1, 2, 3}
    started = time.monotonic()
    assert NameMatcher.from_pattern(r"\w*\w*\w*!").match_all({1: "a" * MAX_MATCH_NAME_LENGTH}) == set()
    elapsed = time.monotonic() - started
    if os.environ.get("CALL_PATHS_PERF"):
        assert elapsed < 30
    unchecked = NameMatcher(regex=re.compile(r"(\w*)*!"))  # not validated: assume the worst
    assert not unchecked.matches("a" * (cap + 1))
    assert unchecked.matches("a" * 10 + "!")


def test_match_all_reports_the_names_too_long_to_check():
    cubic = matching.MAX_CUBIC_MATCH_NAME_LENGTH
    long_name = "parse_" + "x" * cubic  # longer than the cubic cap
    names = {1: "parse_a", 2: long_name, 3: "zzz", 4: "parse_b", 5: "short"}
    aliases = {3: ("parse_" + "y" * cubic,), 4: ("parse_" + "z" * cubic,)}
    matcher = NameMatcher.from_pattern(".*parse.*_.*")  # three variable repetitions: the cubic cap
    assert matcher.name_length_limit == cubic
    skipped: set[int] = set()
    assert matcher.match_all(names, aliases, skipped=skipped) == {1, 4}
    # 2 and 3 have a form that was never tried; 4 matched through its short name, so it is not reported.
    assert skipped == {2, 3}
    assert matcher.match_all(names, aliases) == {1, 4}  # without the argument nothing changes
    assert matcher.skips(long_name) and not matcher.skips("parse_a")
    plain = NameMatcher.from_pattern("parse_.*")
    assert plain.name_length_limit == MAX_MATCH_NAME_LENGTH
    skipped = set()
    assert plain.match_all(names, aliases, skipped=skipped) == {1, 2, 3, 4}  # 3 through its alias
    assert skipped == set()  # the full length cap covers these names
    too_long = {1: "p" * (MAX_MATCH_NAME_LENGTH + 1)}
    skipped = set()
    assert plain.match_all(too_long, skipped=skipped) == set() and skipped == {1}


def test_name_lists_never_skip_long_names():
    long_name = "n" * (MAX_MATCH_NAME_LENGTH * 2)
    literal = NameMatcher.from_names([long_name])
    assert literal.name_length_limit is None and not literal.skips(long_name)
    skipped: set[int] = set()
    assert literal.match_all({1: long_name, 2: "m" * (MAX_MATCH_NAME_LENGTH * 2)}, skipped=skipped) == {1}
    assert skipped == set()


def test_combined_matchers_report_only_names_no_matcher_matched():
    cubic = matching.MAX_CUBIC_MATCH_NAME_LENGTH
    long_strcpy = "strcpy_" + "q" * cubic
    long_other = "other_" + "q" * cubic
    combined = matching.CombinedMatcher([
        NameMatcher.from_pattern(r"\w*_\w*_\w*"),  # cubic cap: both long names are skipped here
        NameMatcher.from_pattern("strcpy_.*"),  # full cap: matches the long strcpy name
    ])
    skipped: set[int] = set()
    assert combined.match_all({1: long_strcpy, 2: long_other, 3: "a_b_c"}, skipped=skipped) == {1, 3}
    assert skipped == {2}
    nested = matching.CombinedMatcher([combined])
    skipped = set()
    assert nested.match_all({2: long_other}, skipped=skipped) == set() and skipped == {2}
    assert combined.match_all({2: long_other}) == set()
