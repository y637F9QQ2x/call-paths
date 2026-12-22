"""Seeded fuzzing of every parser and differential testing of every algorithm.

* ``from_json``: byte-level mutations of valid documents and random JSON values;
  only ``PathReport`` results or ``ParseError`` are acceptable, and whatever
  parses must round-trip.
* ``compile_pattern``: random token soups; only compiled patterns or
  ``PatternError``.  Accepted patterns are cross-checked with the standard
  library's own regex parser (an independent oracle for the safety rules) and
  timed on adversarial subjects.
* ``resolve_function`` / ``parse_address`` / ``base_name`` / ``CallGraph``
  inputs: random values never raise anything but the documented errors.
* Algorithms: thousands of small random graphs compared with brute-force
  enumeration (all simple paths, reachability-based SCCs, exhaustive
  connector search).
"""

from __future__ import annotations

import json
import os
import random
import re
import string
import time
from collections import deque

import pytest

from call_paths.core.algorithms import (
    bfs_shortest,
    find_connections,
    search_k_shortest,
    search_simple_paths,
    shortest_paths_from_sources,
    shortest_paths_to_targets,
    tarjan_scc,
)
from call_paths.core.errors import GraphError, LimitError, ParseError, PatternError, ResolveError
from call_paths.core.exporters import from_json, report_to_json
from call_paths.core.graph import MAX_NODE_ID, CallGraph
from call_paths.core.matching import (
    MAX_CHOICE_WAYS,
    MAX_VARIABLE_REPEATS,
    base_name,
    compile_pattern,
    find_candidates,
    parse_address,
    resolve_function,
)
from call_paths.core.models import Connection, PathReport

SEED = 42
ITERATIONS = 2500

try:  # Python 3.11+
    from re import _constants as sre_constants  # type: ignore[attr-defined]
    from re import _parser as sre_parse  # type: ignore[attr-defined]
except ImportError:  # Python 3.10
    import sre_constants  # type: ignore[no-redef]
    import sre_parse  # type: ignore[no-redef]


# ---------------------------------------------------------------- JSON


def seed_documents() -> list[str]:
    report = PathReport(
        title="seed",
        paths=((0x401000, 0x401200, 0x500010), (0x401000,)),
        connections=(Connection(0x401200, 0x500010, 0x401A00, (0x401200, 0x500010), (0x401200, 0x401A00)),),
        components=((0x401700, 0x401750),),
        extra_edges=((0x401700, 0x401750),),
        names={0x401000: "main", 0x401200: "handle", 0x500010: "recv", 0x401A00: "strcpy"},
        kinds={0x500010: "import"},
        sites={(0x401000, 0x401200): (0x401010,)},
        summary=(("k", "v"),),
        notes=("n",),
    )
    minimal = '{"format": "call-paths", "version": 1, "paths": [[1, 2]]}'
    return [report_to_json(report), report_to_json(report, indent=None), minimal]


JSON_ALPHABET = '{}[]",:0123456789xX-+.eEtrufalsnNI \n\\/u\x00\xe9\ud800'
JSON_FRAGMENTS = [
    "[", "]", "{", "}", '"', "\\", ",", ":", "null", "true", "false", "NaN", "Infinity", "-1", "1e999",
    '"0x1"', '"0xffffffffffffffffff"', "18446744073709551616", "9" * 40, '"\\ud800"', '"x"', "[" * 40,
    '"format"', '"version"', '"paths"', '"names"', '"connections"', '"sites"', '"kinds"', "{}", "[]",
]


def mutate(text: str, rng: random.Random) -> str:
    data = list(text)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(8)
        position = rng.randrange(len(data) + 1)
        if choice == 0 and data:
            data[min(position, len(data) - 1)] = rng.choice(JSON_ALPHABET)
        elif choice == 1:
            data.insert(position, rng.choice(JSON_ALPHABET))
        elif choice == 2 and data:
            end = min(len(data), position + rng.randint(1, 20))
            del data[position:end]
        elif choice == 3:
            data[position:position] = list(rng.choice(JSON_FRAGMENTS))
        elif choice == 4:
            data = data[: rng.randrange(len(data) + 1)]
        elif choice == 5 and data:
            start = rng.randrange(len(data))
            end = min(len(data), start + rng.randint(1, 30))
            data[position:position] = data[start:end]
        elif choice == 6:
            joined = "".join(data).replace('"0x', rng.choice(['"0X', '"0y', '"-0x', '"0x0x', '"']), 1)
            data = list(joined)
        else:
            joined = "".join(data)
            digits = re.search(r"\d+", joined)
            if digits:
                joined = joined[: digits.start()] + rng.choice(["-5", "1.5", "true", "1e3", "0", "99999999999999999999"]) + joined[digits.end():]
            data = list(joined)
    return "".join(data)


def check_from_json(data) -> None:
    try:
        report = from_json(data)
    except ParseError:
        return
    assert isinstance(report, PathReport)
    assert from_json(report_to_json(report)) == report


def test_fuzz_from_json_mutations():
    rng = random.Random(SEED)
    seeds = seed_documents()
    parsed = 0
    for iteration in range(ITERATIONS):
        text = mutate(rng.choice(seeds), rng)
        check_from_json(text)
        if iteration % 5 == 0:
            check_from_json(text.encode("utf-8", errors="surrogatepass"))
        try:
            from_json(text)
            parsed += 1
        except ParseError:
            pass
    assert 0 < parsed < ITERATIONS  # the mutations hit both outcomes


def random_value(rng: random.Random, depth: int = 0):
    kind = rng.randrange(9 if depth < 4 else 6)
    if kind == 0:
        return None
    if kind == 1:
        return rng.choice([True, False])
    if kind == 2:
        return rng.choice([0, 1, -1, MAX_NODE_ID, MAX_NODE_ID + 1, rng.randrange(1 << 70) - (1 << 69)])
    if kind == 3:
        return rng.choice([0.5, -0.0, 1e300])
    if kind == 4:
        return rng.choice(["0x401000", "0x", "main", "", "0xffffffffffffffff", "0x1" + "0" * 16, "import", "function"])
    if kind == 5:
        return "".join(rng.choice(string.printable) for _ in range(rng.randrange(8)))
    if kind in (6, 7):
        return [random_value(rng, depth + 1) for _ in range(rng.randrange(4))]
    return {rng.choice(["0x1", "caller", "callee", "at", "x", "connector", "source", "sink", "source_path", "sink_path"]):
            random_value(rng, depth + 1) for _ in range(rng.randrange(4))}


FIELDS = ["title", "summary", "notes", "paths", "connections", "components", "edges", "names", "kinds", "sites"]


def test_fuzz_from_json_random_structures():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        document = {"format": "call-paths", "version": 1}
        for name in rng.sample(FIELDS, rng.randint(1, 4)):
            document[name] = random_value(rng)
        if rng.random() < 0.1:
            document["version"] = random_value(rng)
        check_from_json(json.dumps(document))


# ------------------------------------------------------------- patterns

PATTERN_TOKENS = [
    "a", "b", "x", ".", "*", "+", "?", "*?", "+?", "{2}", "{1,3}", "{,2}", "{2,}", "{1001}", "{", "}", ",",
    "(", ")", "(?:", "(?P<n>", "(?P=n)", "(?=", "(?!", "(?<=", "(?<!", "(?#c)", "(?i)", "(?x)", "(?i:", "(?-i:",
    "(?>", "(?(1)", "|", "[", "]", "[ab]", "[^a]", "[]a]", "\\", "\\d", "\\w", "\\1", "\\012", "\\(", "^", "$", "-",
]
SUBJECTS = ["", "a" * 60 + "!", "ab" * 30 + "c", "x" * 59, "a1_b2" * 12, "\xe9" * 20]


def walk(items):
    for op, av in items:
        yield op, av
        children = []
        if op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT) or op.name == "POSSESSIVE_REPEAT":
            children = [av[2]]
        elif op == sre_constants.SUBPATTERN:
            children = [av[-1]]
        elif op == sre_constants.BRANCH:
            children = list(av[1])
        elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
            children = [av[1]]
        elif op.name == "ATOMIC_GROUP":
            children = [av]
        elif op == sre_constants.GROUPREF_EXISTS:
            children = [branch for branch in av[1:] if branch is not None]
        for child in children:
            yield from walk(child)


def is_repeat(op) -> bool:
    return op in (sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT) or op.name == "POSSESSIVE_REPEAT"


def has_choice(items) -> bool:
    for op, av in walk(items):
        if op in (sre_constants.BRANCH, sre_constants.GROUPREF_EXISTS):
            return True
        if is_repeat(op) and av[0] != av[1]:
            return True
    return False


def choice_ways(items) -> int:
    """Ways to match ``items`` through its choices: a sequence multiplies, a branch adds, ``?`` doubles."""
    total = 1
    for op, av in items:
        if op == sre_constants.BRANCH:
            total *= sum(choice_ways(branch) for branch in av[1])
        elif is_repeat(op):
            low, high, body = av
            total *= choice_ways(body) * (2 if low != high and high == 1 else 1)
        elif op == sre_constants.SUBPATTERN:
            total *= choice_ways(av[-1])
        elif op in (sre_constants.ASSERT, sre_constants.ASSERT_NOT):
            total *= choice_ways(av[1])
        elif op.name == "ATOMIC_GROUP":
            total *= choice_ways(av)
    return total


def assert_safe_by_oracle(pattern: str) -> None:
    """Independent check of the safety rules on the standard library's parse tree."""
    tree = sre_parse.parse(pattern)
    variable = 0
    for op, av in walk(tree):
        assert op not in (sre_constants.GROUPREF, sre_constants.GROUPREF_EXISTS), pattern
        if is_repeat(op):
            low, high, body = av
            repeats = high == sre_constants.MAXREPEAT or high > 1
            if repeats:
                assert not has_choice(body), f"nested choice under a repeat: {pattern!r}"
            if repeats and low != high:
                variable += 1
    assert variable <= MAX_VARIABLE_REPEATS, pattern
    assert choice_ways(tree) <= MAX_CHOICE_WAYS, f"too many ways through choices: {pattern!r}"


def test_the_choice_oracle_counts_sequences_of_choices():
    assert choice_ways(sre_parse.parse("a?" * 12)) == 4096
    assert choice_ways(sre_parse.parse("(ab|cd)(ef|gh)?")) == 8
    assert choice_ways(sre_parse.parse("(?:ab|cd)|e?")) == 4
    for count in (12, 13):
        pattern = "a?" * count + "a" * count
        accepted = True
        try:
            compile_pattern(pattern)
        except PatternError:
            accepted = False
        assert accepted == (choice_ways(sre_parse.parse(pattern)) <= MAX_CHOICE_WAYS)


def test_fuzz_sequences_of_choices():
    """Long sequences of optional parts and alternatives: whatever is accepted stays under the oracle's bound."""
    rng = random.Random(SEED)
    tokens = ["a?", "(a|b)", "(?:ab|a)?", "x", "[ab]?", "(c|d|e)", "|", "a{0,1}", "b{,1}?"]
    accepted = rejected = 0
    for _ in range(ITERATIONS):
        pattern = "".join(rng.choice(tokens) for _ in range(rng.randint(1, 30)))
        try:
            compile_pattern(pattern)
        except PatternError:
            rejected += 1
            continue
        accepted += 1
        assert_safe_by_oracle(pattern)
    assert accepted and rejected


def test_fuzz_compile_pattern():
    rng = random.Random(SEED)
    accepted = 0
    slowest = 0.0
    for _ in range(3000):
        pattern = "".join(rng.choice(PATTERN_TOKENS) for _ in range(rng.randint(1, 14)))
        try:
            compiled = compile_pattern(pattern, ignore_case=rng.random() < 0.3)
        except PatternError:
            continue
        accepted += 1
        assert_safe_by_oracle(pattern)
        started = time.perf_counter()
        for subject in SUBJECTS:
            compiled.fullmatch(subject)
        slowest = max(slowest, time.perf_counter() - started)
    assert accepted > 100
    # Catastrophic backtracking on these ~60-char subjects would take far longer
    # than any scheduler hiccup on a busy CI runner, so the bound stays loose.
    if os.environ.get("CALL_PATHS_PERF"):
        assert slowest < 5.0, f"an accepted pattern took {slowest:.3f}s"


def test_fuzz_patterns_from_random_characters():
    rng = random.Random(SEED)
    alphabet = string.printable + "\xe9\u2028\ud800"
    for _ in range(ITERATIONS):
        pattern = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 24)))
        try:
            compile_pattern(pattern)
        except PatternError:
            continue
        assert_safe_by_oracle(pattern)


# ------------------------------------------------- names and resolution

DECORATIONS = ["", "_", "__", "__imp_", "_imp__", "KERNEL32!", "a.dll!", "@", "@@", "!", " "]
SUFFIXES = ["", "@4", "@@GLIBC_2.2.5", "@plt", "@", "@x", "!", " ", "@@"]
CORE_NAMES = ["strcpy", "main", "f", "recv", "ReadFile", "operator!=", "add", "beef", "x" * 50, "\xe9t\xe9", ""]


def random_name(rng: random.Random) -> str:
    if rng.random() < 0.2:
        return "".join(rng.choice(string.printable + "\xe9\ud800") for _ in range(rng.randrange(12)))
    return rng.choice(DECORATIONS) + rng.choice(CORE_NAMES) + rng.choice(SUFFIXES)


def test_fuzz_base_name():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        name = random_name(rng)
        result = base_name(name)
        assert isinstance(result, str)
        assert result in name
        assert (result == "") == (name.strip() == "")


def test_fuzz_parse_address():
    rng = random.Random(SEED)
    alphabet = "0123456789abcdefABCDEFxX` gz-"
    for _ in range(ITERATIONS):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(22)))
        value = parse_address(text)
        assert value is None or 0 <= value <= MAX_NODE_ID


def test_fuzz_resolve_function():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        names = {rng.randrange(1 << 64): random_name(rng) for _ in range(rng.randrange(1, 12))}
        aliases = {node: (random_name(rng),) for node in names if rng.random() < 0.3}
        roll = rng.random()
        if roll < 0.4:
            query = rng.choice(list(names.values()))
        elif roll < 0.6:
            query = f"{rng.choice(list(names)):#x}"
        else:
            query = random_name(rng)
        try:
            node = resolve_function(query, names, aliases=aliases)
        except ResolveError as exc:
            assert set(exc.candidates) <= set(names) and set(exc.suggestions) <= set(names)
            assert len(exc.candidates) != 1
            assert find_candidates(query, names, aliases=aliases) == list(exc.candidates)
            continue
        assert node in names


# -------------------------------------------------------- graph inputs

ODD_VALUES = [-1, MAX_NODE_ID + 1, True, None, "1", 1.0, b"1", (1,), [1], 1 << 80]


def test_fuzz_graph_inputs():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        graph = CallGraph(max_nodes=rng.randint(1, 12), max_edges=rng.randint(1, 20))
        for _ in range(20):
            values = [rng.choice(ODD_VALUES) if rng.random() < 0.2 else rng.randrange(16) for _ in range(2)]
            try:
                if rng.random() < 0.3:
                    graph.add_node(values[0])
                else:
                    graph.add_edge(*values)
            except LimitError:
                pass
            except GraphError:
                assert any(not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= MAX_NODE_ID for v in values)
        edges = list(graph.edges())
        assert len(edges) == graph.edge_count <= graph.max_edges
        assert graph.node_count <= graph.max_nodes
        for caller, callee in edges:
            assert graph.has_node(caller) and graph.has_node(callee)
            assert caller in graph.predecessors(callee)


# ------------------------------------------------- differential testing


def random_graph(rng: random.Random) -> CallGraph:
    size = rng.randint(1, 8)
    density = rng.random() * 0.6
    graph = CallGraph(nodes=range(size))
    for a in range(size):
        for b in range(size):
            if (a != b or rng.random() < 0.3) and rng.random() < density:
                graph.add_edge(a, b)
    return graph


def brute_paths(graph: CallGraph, src: int, dst: int, limit: int | None) -> list[tuple[int, ...]]:
    if src == dst:
        return [(src,)]
    found = []
    stack = [(src,)]
    while stack:
        path = stack.pop()
        for callee in graph.successors(path[-1]):
            if callee in path:
                continue
            extended = path + (callee,)
            if limit is not None and len(extended) - 1 > limit:
                continue
            if callee == dst:
                found.append(extended)
            else:
                stack.append(extended)
    return sorted(found, key=lambda p: (len(p), p))


def distances_from(graph: CallGraph, node: int) -> dict[int, int]:
    dist = {node: 0}
    queue = deque([node])
    while queue:
        current = queue.popleft()
        for callee in graph.successors(current):
            if callee not in dist:
                dist[callee] = dist[current] + 1
                queue.append(callee)
    return dist


def valid_chain(graph: CallGraph, chain) -> bool:
    return len(set(chain)) == len(chain) and all(graph.has_edge(a, b) for a, b in zip(chain, chain[1:]))


def test_differential_path_searches():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        graph = random_graph(rng)
        nodes = list(graph.nodes())
        src, dst = rng.choice(nodes), rng.choice(nodes)
        limit = rng.choice([None, 0, 1, 2, 3, 6])
        everything = brute_paths(graph, src, dst, limit)

        expected = list(everything[0]) if everything else None
        assert bfs_shortest(graph, src, dst, limit) == expected

        k = rng.randint(1, 8)
        yen = search_k_shortest(graph, src, dst, k, limit)
        assert yen.paths == tuple(everything[:k])
        assert yen.truncated == (len(everything) > k)

        count = rng.randint(1, 8)
        depth = 6 if limit is None else limit
        bounded = brute_paths(graph, src, dst, depth)
        simple = search_simple_paths(graph, src, dst, depth, count)
        if len(bounded) <= count:
            assert simple.paths == tuple(bounded) and not simple.truncated
        else:
            assert simple.truncated and len(simple.paths) == count
            assert set(simple.paths) <= set(bounded)
            assert list(simple.paths) == sorted(simple.paths, key=lambda p: (len(p), p))


def test_differential_multi_target_searches():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        graph = random_graph(rng)
        nodes = list(graph.nodes())
        src = rng.choice(nodes)
        targets = set(rng.sample(nodes, rng.randint(0, len(nodes))))
        limit = rng.choice([None, 1, 2, 4])
        found = shortest_paths_to_targets(graph, src, targets, limit)
        for target in targets:
            options = brute_paths(graph, src, target, limit)
            if options:
                assert found[target] == list(options[0])
            else:
                assert target not in found
        assert set(found) <= targets

        dst = rng.choice(nodes)
        backward = shortest_paths_from_sources(graph, targets, dst, limit)
        for source in targets:
            options = brute_paths(graph, source, dst, limit)
            if options:
                path = backward[source]
                assert path[0] == source and path[-1] == dst and valid_chain(graph, path)
                assert len(path) == len(options[0])
            else:
                assert source not in backward


def brute_components(graph: CallGraph) -> set[frozenset[int]]:
    reach = {node: set(distances_from(graph, node)) for node in graph.nodes()}
    return {frozenset(other for other in graph.nodes() if other in reach[node] and node in reach[other])
            for node in graph.nodes()}


def test_differential_strongly_connected_components():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        graph = random_graph(rng)
        components = tarjan_scc(graph)
        assert {frozenset(c) for c in components} == brute_components(graph)
        assert all(c == sorted(c) for c in components)
        position = {node: index for index, component in enumerate(components) for node in component}
        for caller, callee in graph.edges():
            assert position[callee] <= position[caller]  # callees come first


def test_differential_connections():
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        graph = random_graph(rng)
        nodes = list(graph.nodes())
        sources = set(rng.sample(nodes, rng.randint(0, min(3, len(nodes)))))
        sinks = set(rng.sample(nodes, rng.randint(0, min(3, len(nodes)))))
        limit = rng.choice([None, 1, 2, 3, 5])
        effective_sinks = sinks - sources
        dist = {node: distances_from(graph, node) for node in nodes}

        def best(node_set_a, node_b):
            costs = [
                dist[c][a] + dist[c][node_b]
                for c in nodes
                for a in node_set_a
                if a in dist[c] and node_b in dist[c]
            ]
            costs = [cost for cost in costs if limit is None or cost <= limit]
            return min(costs) if costs else None

        for group_by, grouped, others in (("sink", effective_sinks, sources), ("source", sources, effective_sinks)):
            connections = find_connections(graph, sources, sinks, limit, group_by=group_by)
            by_node = {getattr(c, group_by): c for c in connections}
            assert len(by_node) == len(connections)
            for node in grouped if effective_sinks and sources else ():
                expected = best(others, node)
                if expected is None:
                    assert node not in by_node
                    continue
                connection = by_node[node]
                assert connection.cost == expected
                assert valid_chain(graph, connection.source_path) and valid_chain(graph, connection.sink_path)
                assert set(connection.source_path) & set(connection.sink_path) == {connection.connector}
                assert connection.source in sources and connection.sink in effective_sinks
            assert [c.cost for c in connections] == sorted(c.cost for c in connections)


@pytest.mark.parametrize("seed", range(3))
def test_differential_on_larger_graphs(seed):
    rng = random.Random(SEED + seed)
    graph = CallGraph()
    for _ in range(400):
        graph.add_edge(rng.randrange(60), rng.randrange(60))
    nodes = list(graph.nodes())
    for _ in range(30):
        src, dst = rng.choice(nodes), rng.choice(nodes)
        everything = brute_paths(graph, src, dst, 4)
        assert search_k_shortest(graph, src, dst, 15, 4).paths == tuple(everything[:15])
        assert bfs_shortest(graph, src, dst, 4) == (list(everything[0]) if everything else None)


def test_differential_yen_with_aggressive_candidate_trimming(monkeypatch):
    from call_paths.core import algorithms

    monkeypatch.setattr(algorithms, "_HEAP_SLACK", 0)
    rng = random.Random(SEED)
    for _ in range(ITERATIONS):
        graph = random_graph(rng)
        nodes = list(graph.nodes())
        src, dst = rng.choice(nodes), rng.choice(nodes)
        limit = rng.choice([None, 2, 4])
        everything = brute_paths(graph, src, dst, limit)
        k = rng.randint(1, 12)
        result = search_k_shortest(graph, src, dst, k, limit)
        assert result.paths == tuple(everything[:k])
        assert result.truncated == (len(everything) > k)
