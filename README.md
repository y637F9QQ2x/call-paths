# Call Paths

Find call paths between functions in a Binary Ninja database: the shortest
path, the K shortest paths, or every simple path up to a length limit, with
functions to avoid or to pass through; call cycles through a function; how a
function is reached from the entry points; the dangerous calls reachable from
a function; and functions that link an input API to a dangerous sink. Every
search stops at a length limit and, where it enumerates, at a step budget
(*Search Step Limit*). It can be cancelled from the status bar, and it visits
callers and callees in ascending address order, so the same input gives the
same result.

## Installation

Install it from the Extension Manager (`Plugins > Manage Extensions`), or copy
(or clone) this repository into the Binary Ninja user plugin directory
(`Plugins > Open Plugin Folder...`) and restart Binary Ninja. It needs Binary
Ninja build 10601 or later with Python 3 and no other packages.

## Commands

All commands are in the `Plugins > Call Paths` menu. The commands that act on
"this function" need a current function (they are greyed out otherwise) and
are also in the right-click Plugins menu of a function; *Paths To The
Function Referenced Here* needs the cursor on an instruction that calls or
references a function, and *Paths To Functions Referencing Here* needs it on
data (outside every function) that the code of some function references.
*Show Last Result as Graph* and *Export Last Result* are enabled once a search
has run on the file.

| Command | What it does |
| --- | --- |
| Plugins > Call Paths > Paths Between Functions... | Asks for two functions (name or address) and a search mode, then lists the call paths from the first to the second. Giving the same function twice lists the call cycles through it. |
| Plugins > Call Paths > Paths From This Function... | The same, starting at the current function. |
| Plugins > Call Paths > Paths To This Function... | The same, ending at the current function. |
| Plugins > Call Paths > Paths From Entry Points To This Function... | The shortest call path from every entry point (optionally also every exported function, every function nobody calls, or functions matching a pattern) to the current function. See "Entry point searches". |
| Plugins > Call Paths > Paths To The Function Referenced Here... | The same as *Paths Between Functions*, ending at the function called or referenced by the instruction at the cursor; *From* starts out as the current function. |
| Plugins > Call Paths > Paths To Functions Referencing Here... | Asks for a starting function and lists the shortest call path from it to every function whose code references the data at the cursor (a string, a global, a table; references to any byte of the data item containing the cursor are counted, so a reference to a field or element counts too), closest first. At most 256 code references are read; the report says when there were more or when some could not be read. |
| Plugins > Call Paths > Sinks Reachable From This Function... | The shortest call path (or the K shortest) from the current function to every function matching a sink definition. With a custom pattern this finds paths to any set of functions. |
| Plugins > Call Paths > Sources Reaching This Function... | For every function matching a source definition, the shortest *connection* (see below) between it and the current function. |
| Plugins > Call Paths > Sources To Sinks... | For every function matching a sink definition, the shortest connection to any function matching a source definition. |
| Plugins > Call Paths > Recursive Function Groups | Groups of mutually recursive functions (strongly connected components of the call graph) and self-recursive functions. |
| Plugins > Call Paths > Show Last Result as Graph | Opens the last result of the current file as a flow graph (results with more than 2000 functions are not drawn; export them as Graphviz DOT instead). |
| Plugins > Call Paths > Export Last Result... | Saves the last result of the current file as Graphviz DOT, JSON or Markdown, in a background task. The dialog names the result; the suggested file name is made of the file and the result title. |
| Plugins > Call Paths > Rebuild Call Graph | Reads the call graph again (see "Caching"). |

Searches run in a background task that can be cancelled from the status bar.
Results open as a Markdown report in which every function and call site is a
`binaryninja://?expr=<address>` link, the form Binary Ninja documents for
navigating from reports. With the *Also Show Results as a Graph* setting, a
flow graph of every result opens as well.

### Search modes

* **Shortest path (one)** - breadth-first search. When several paths are
  equally short, the one with the lowest addresses (compared position by
  position) is returned, and the report says how many others are equally
  short. The *Number of paths* field is not used (and not checked).
* **K shortest paths** - Yen's algorithm on the unweighted call graph. The
  result is exactly the first K (up to 1000) simple paths ordered by length
  and then by addresses. The report says when more paths exist.
* **All simple paths** - depth-first enumeration, pruned so that only
  functions that can still reach the target within the remaining length are
  visited. It stops after the requested number of paths (up to 5000) and says
  so; the paths it keeps are the first ones found, so use K shortest paths to
  get the shortest.

Every mode takes a maximum number of calls per path (1 to 256). The
enumerating modes also stop after a work budget (setting *Search Step Limit*)
and report that they did.

### Avoided and required functions

*Avoid functions* takes a comma-separated list of names,
addresses and `/regular expressions/`; no path passes through them (an
ambiguous name avoids every function it matches; the start and the end of a
search are never avoided). Use it to route around hubs such as logging,
allocators or dispatchers. *Pass through* takes functions that every path must
visit in the given order (up to 16). Commas inside `()`, `<>` and `[]` do not
split, so C++ signatures can be typed as they are. The report lists the
constraints in its summary.

### Call cycles

When *From* and *To* are the same function, the result is the call
cycles through it (shortest, K shortest or all, as chosen); a function that
calls itself has a cycle of one call. Finding a shortest simple path through a
given function is NP-hard in a directed graph, so waypoint and cycle searches
use an exhaustive depth-first search that deepens the length one call at a
time, pruned by breadth-first distances; it returns paths in length order and
stops at the step budget.

### Connections between sources and sinks

Input APIs such as `recv` call nothing, so a path *from* `recv` to `strcpy`
does not exist in a call graph. What links them is a **connector**: a
function that reaches a source along one call chain and a sink along another,
for example `handle_client -> read_packet -> recv` and
`handle_client -> process -> copy_field -> strcpy`. The connector can be the
source itself (a source function that calls on to the sink) or the sink
itself. Call Paths reports, per sink (or per source for *Sources Reaching This
Function*), the connection with the fewest calls in both chains together; the
two chains share no function other than the connector. The maximum number of
calls applies to both chains together. A function matching both definitions
counts as a source only. Report headings name the sink (or the source) and the
connector, and every hop of a chain shows its first call site. *Connections
per sink* (or *per source*, up to 10) adds further connections for each result,
each the shortest one that avoids the connectors of the earlier ones, so every
alternative is a different route rather than a longer variation of the same
one.

### Entry point searches

*Start from* offers four sets of starting points: *Entry points only*
(`BinaryView.entry_functions`: the program entry, TLS callbacks, init arrays,
user-added entries), *Entry points and exported functions*, *Entry points,
exports and functions nobody calls*, and *Functions matching the pattern
below*. The file header decides what counts as an export and which choice
comes first:

* In an ELF or Mach-O executable (including position-independent ones)
  nearly every non-static function of an unstripped file has a global symbol;
  those are not exports and never count as such, and *Entry points only* is
  the default. The report says so when exports were asked for.
* In a shared library, DLL or object file, function symbols with global or
  weak binding are exports, and *Entry points and exported functions* is the
  default.
* A PE executable's global function symbols come from its export directory,
  so they count as exports when asked for; *Entry points only* is still the
  default.
* When the header is of an unknown format (a raw binary, a corrupt header),
  every global or weak function symbol counts as an export, and the report
  says that the file type could not be determined.

ELF shared objects and position-independent executables are both `ET_DYN`;
a file with the `DF_1_PIE` flag, or with an interpreter (`PT_INTERP`) and no
`DT_SONAME`, is an executable. The header is read through the parent (raw)
view, with every offset bounds-checked.

Paths are listed by the role of their starting point (entry points first,
then exports, then uncalled functions) and closest first within each group,
so the program's real entry chain is never pushed out by direct callers that
happen to be exported. Each heading names the role, for example *Path 1 from
entry point main* or *Path 2 from export walk_tree*, and the summary counts
the starting points of each role and names the file type.

### Sink searches

*Paths per sink* lists the K shortest paths to each reached sink instead of
one. *Stop at the first matching sink on a path* leaves out sinks that are only
reachable through another matching sink (for example `vsprintf` behind
`sprintf`). A sink reached only through a matching function with the same base
name (a wrapper or a thunk of the same API) is never listed twice; the report
says how many were left out. Each path's heading names the sink it reaches.

## Function names and patterns

### Typed function references

A function typed in a dialog is resolved in this order: an address with a
`0x` prefix; an exact name (display name, raw/mangled name or full name); a
bare hexadecimal address; the *base name*; the name ignoring case; the base
name ignoring case. When several functions match equally well, a list to
choose from appears, except that a thunk is dropped in favour of the function
it jumps to. An address inside a function resolves to that function; the
address of a merged thunk resolves to its target.

### Source and sink definitions

A source or sink definition combines a preset (or no preset) with an
optional Python regular expression that must match the whole name
(`re.fullmatch`); when both are given, a function matching either counts.
*Ignore case* applies to both. A function matches when the definition matches
its display name, one of its other names, or the base name of any of them.
Base names drop, in this order: a module qualifier (`KERNEL32!`), an import
prefix (`__imp_`, `_imp__`), an ELF version or PLT suffix (`@@GLIBC_2.2.5`,
`@plt`), a stdcall suffix (`_Sleep@4`) and leading underscores (MSVC-mangled
names, which start with `?`, keep their `@` parts). So `strcpy` also matches
`_strcpy`, `KERNEL32!strcpy` and `strcpy@@GLIBC_2.2.5`; `__strcpy_chk` has the
base name `strcpy_chk`.

The presets are curated lists of base names, not complete inventories. Each
can be used whole or by category; the settings *Additional Input APIs* and
*Additional Dangerous Sinks* add your own names to the whole preset.

* **Input APIs** (138 names): files and standard input (65: `read`,
  `fgets`, `scanf`, ... including glibc's `__isoc99_*`, `__isoc23_*` and
  `*_chk` variants, `ReadFile`, `MapViewOfFile`, `GetPrivateProfileStringW`);
  network (34: `recv`, `accept`, `getsockopt`, OpenSSL reads, `WSARecv`,
  `InternetReadFile`, `WinHttpReceiveResponse`, `URLDownloadToFileW`);
  environment, command line and registry (18: `getenv`, `GetCommandLineW`,
  `RegQueryValueExW`, `RegEnumValueW`, `ZwQueryValueKey`,
  `NtQueryMultipleValueKey`, `RtlQueryRegistryValues`); IPC, user interface
  and other processes (15: `ReadProcessMemory`, `NtReadVirtualMemory`,
  `DeviceIoControl` and `NtDeviceIoControlFile` output buffers, ...); kernel
  data from user space (6: `copy_from_user`, `get_user`, ...).
* **Dangerous sinks** (148 names): string copy and concatenation (39:
  `strcpy`, `strcat`, `lstrcpyA`, `strncpy`, `*_chk`, ...); formatted output
  into buffers (18: `sprintf`, `snprintf`, `vsnprintf`, `wsprintfW`, ...);
  format strings (30: `printf`, `fprintf`, `syslog`, `err`/`warn`,
  `__printf_chk`, ...); unbounded buffer writes (16: `gets`, the `scanf`
  family, `realpath`, `getwd`); memory copies (11); `alloca`; command
  execution (27: `system`, `popen`, the `exec*` family, `posix_spawn`,
  `WinExec`, `ShellExecute*`, `CreateProcess*`); dynamic code loading (6:
  `dlopen`, `LoadLibrary*`). A name may be in more than one category, and
  `gets` and the `scanf` family are in both presets.

### Regular expression checks

Patterns run against names that come from the binary under analysis, so they
are checked before use. Rejected are: patterns longer than 1000 characters;
back-references and conditional groups; verbose mode; global flags such as
`(?i)` anywhere but at the start; a repeated element (`*`, `+`, `{m,n}`) that
itself contains a repetition, an optional part or an alternation (for example
`(a+)+` or `(a|ab)*`); more than three variable repetitions; more than 4096
ways to combine optional parts and alternatives in sequence (each `?` doubles
the count and each group of alternatives multiplies it by its number of
branches, so `a?a?a?...aaa` with 13 or more `a?` is rejected); counts above
1000; groups nested deeper than 32 levels; syntax Python warns about as
ambiguous (a possible nested set such as `[[a]` or a set operation such as
`[a--b]`). Names longer than 1024 characters are never matched against a
regular expression (presets have no such limit), and a pattern with three
variable repetitions (for example `\w+_\w+_\w+`) skips names longer than 256
characters, since its matching time grows with the cube of the name length
(the base name of such a name is still tried). These rules reject the
pattern shapes that make Python's backtracking engine take exponential time;
a pattern with several unbounded wildcards can still be slow (polynomially)
on very long names, and a search that matches names stays cancellable while
it does.

## How the call graph is built

* Every function in the view is a node.
* For every call site Binary Ninja reports for a function
  (`Function.call_sites`), each target it resolves (`BinaryView.get_callees`,
  which includes tail calls) becomes an edge. Up to 16 call-site addresses are
  kept per edge; reports list the first three and count the rest.
* A target that is not the start of a function but carries an import symbol
  (an IAT slot, an `extern` symbol) becomes an *import* node; one carrying a
  function symbol becomes a function node. A target inside a function (a call
  into its middle) is an edge to that function. Imports can be left out with
  the *Include Imported Functions* setting; reports then say how many calls
  were dropped.
* Thunks are merged into their targets, so every API is one node and a
  thunk's names become names of its target. A thunk is a function that only
  jumps to another function or import, such as an ELF PLT stub or a PE `j_`
  stub (`Function.is_thunk`, or a function with an imported-function symbol
  and a single call target). The *Merge Thunks Into Their Targets* setting
  turns this off; stubs are then marked as imports.
* With *Include Address-Taken References* (off by default), a function whose
  address is taken without being called gets an edge from every function
  whose code takes it (`BinaryView.get_code_refs`), and from every function
  that refers to a data item pointing at it, such as a function table or
  vtable (`BinaryView.get_data_refs`, one hop; at most 256 code and 64 data
  references per function). Typical cases are a thread start routine passed
  to `CreateThread` or `pthread_create`, a window procedure, and a `qsort` or
  `atexit` callback. These *reference* edges are dashed in graphs and marked
  "referenced at" in reports, so `recv_handler -> CreateThread(worker) ->
  worker -> strcpy`-style paths become visible.
* What cannot be seen is reported, never dropped silently: call sites without
  a resolved target (for example unresolved indirect calls), functions whose
  analysis Binary Ninja skipped (too large, over the analysis time limit),
  resolved targets outside every function, and functions whose call sites
  could not be read. Every report counts them, and its *Incomplete call
  information* section lists the functions on the result (or, when nothing
  was found, the functions within reach of the search) that have unresolved
  calls or were not analysed, with links to the call sites. The list is
  ordered by relevance: functions on the result in the order the result
  mentions them, then the others by the number of calls between them and the
  search's start (or, for entry point searches, its end), so the records most
  likely to explain a missing path are kept when the list is capped.
* Searching while Binary Ninja is still analysing the file waits for the
  analysis to finish (cancellable; setting *Wait for Analysis to Finish*). When
  it does not wait, or analysis is paused, the report says that the graph may
  be incomplete, and that graph is never cached.

Reports draw tail calls as dotted (flow graph) or bold (DOT) edges and label
them "tail call"; whether an edge is a tail call is read from the
low-level IL of its call sites when the report is made, for at most 4096 call
sites per report. Edges beyond that budget are shown as plain calls, and the
report and the log say how many were not checked.

### Caching

The call graph of a file is kept in memory and reused until something that
can change calls or names happens: Binary Ninja reports an added, removed or
updated function, symbol or data variable (renames, reanalysis, type
libraries, PDB symbols, changed call targets), the list of functions changes,
or a setting that shapes the graph changes. At most two files are cached.
Binary Ninja delivers these notifications as long as the `BinaryView` object
they were registered with exists; when it is gone (a script or a command may
receive a new one), Call Paths compares the function names instead, so
renames are still caught, and the report asks for a rebuild if calls changed.
Reports always say when the graph was reused. *Rebuild Call Graph* reads it
again on demand; *Reuse the Call Graph Between Searches* turns the cache off.

## Export formats

* **Graphviz DOT** - a `digraph` of every function and call in the result.
  Path starts and sources are green, path ends and sinks red, connectors
  yellow, imports are ellipses, recursive groups are clusters. Edges are
  labelled with their first call site (and how many more there are); tail
  calls are bold and references dashed.
* **JSON** - `{"format": "call-paths", "version": 1, ...}` with the fields
  `title`, `summary`, `notes`, `paths`, `connections`, `components`, `edges`,
  `names`, `kinds`, `sites`, `edge_kinds` (edges that are tail calls or
  references), `gaps` (functions with incomplete calls), `label_by` (how
  headings name items) and `roles` (what a node is in the result, such as
  `"entry point"` or `"export"`, shown in headings and graphs). Addresses
  are strings such as `"0x401000"` so that tools using 53-bit numbers do not
  lose precision. The output is ASCII.
* **Markdown** - the report as shown, without the navigation links.

The JSON reader in `call_paths/core/exporters.py` (`from_json`) loads these
documents back; it rejects duplicate keys, `NaN`, wrong types, unknown
versions, nesting deeper than 16 levels and documents over 64 MiB. Documents
written before `edge_kinds`, `gaps`, `label_by` and `roles` existed still load.

## Settings

All settings are under `Settings > Call Paths`.

| Setting | Title | Default | Meaning |
| --- | --- | --- | --- |
| `call_paths.maxDepth` | Default Maximum Calls per Path | 12 | Default maximum calls per path in the dialogs (1-256). |
| `call_paths.maxPaths` | Default Number of Results | 10 | Default number of paths or results in the dialogs (1-1000). |
| `call_paths.includeImports` | Include Imported Functions | on | Add import call targets as nodes. |
| `call_paths.mergeThunks` | Merge Thunks Into Their Targets | on | Merge thunks (PLT and jump stubs) into their targets. |
| `call_paths.includeReferences` | Include Address-Taken References | off | Add reference edges for address-taken functions. |
| `call_paths.waitForAnalysis` | Wait for Analysis to Finish | on | Wait for Binary Ninja's analysis before searching. |
| `call_paths.showGraph` | Also Show Results as a Graph | off | Also open every result as a flow graph (up to 2000 functions). |
| `call_paths.cacheGraph` | Reuse the Call Graph Between Searches | on | Reuse the call graph between searches. |
| `call_paths.stepLimit` | Search Step Limit | 2000000 | Work budget of the K-shortest, all-paths, waypoint and cycle searches (1000-200000000). |
| `call_paths.extraSources` | Additional Input APIs | empty | Names added to the *All input APIs* preset. |
| `call_paths.extraSinks` | Additional Dangerous Sinks | empty | Names added to the *All dangerous sinks* preset. |

## Limits

* Call graph: at most 4,000,000 nodes and 40,000,000 edges; a larger graph is
  cut off and every report says that it is incomplete.
* Paths: at most 256 calls; at most 1000 paths for K shortest and 5000 paths
  or results for the other searches; at most 100 paths per sink and 5000 paths
  per report (when *Paths per sink* would exceed that, every sink keeps its
  shortest path, later sinks get fewer further paths, and the report says
  so); at most 16 functions to pass through.
* Recursion report: the 500 largest groups. Incomplete call information: the
  50 most relevant records (see above).
* Tail calls: looked up for at most 4096 call sites per report; further
  edges are shown as calls and the report says how many.
* References: at most 256 code and 64 data references per function for
  *Include Address-Taken References*, and 256 code references for *Paths To
  Functions Referencing Here*; reports say when a list was longer.
* Flow graphs: results with at most 2000 functions are drawn; a larger one is
  not drawn (the log or a message says so) and can be exported as Graphviz
  DOT instead.

## Prior art

Finding the call paths between functions is a long-established idea, and Call
Paths is indebted to the tools that made it familiar. Sincere thanks to their
authors:

* [IDA Pro](https://hex-rays.com/ida-pro) by Hex-Rays (commercial): its
  proximity browser has offered *Find path* between two nodes since IDA 6.2
  (2011), and its Pathfinder window (IDA 9.4) finds call paths through an
  ordered list of waypoints, with functions to exclude, a shortest-path-only
  option and a depth limit.
* [alleycat](https://github.com/devttys0/ida/tree/master/plugins/alleycat) by
  devttys0 (MIT), an IDA Pro plugin that finds call paths between functions and
  to code blocks and draws them as interactive graphs.
* [codepaths](https://github.com/epinna/codepaths) by epinna (GPL-3.0), a
  command-line tool built on radare2 that finds the code paths between two
  functions.
* [JARVIS](https://github.com/carlosgprado/jarvis) by carlosgprado (no license
  stated), whose IDA Pro plugin can list the connections between functions
  that accept input and functions that call dangerous APIs.
* [Mole](https://github.com/cyber-defence-campus/mole) by Damian Pfammatter and
  Sergio Paganoni of the Cyber-Defence Campus (Apache-2.0), a Binary Ninja
  plugin that follows data from source to sink functions with static backward
  slicing, a much deeper analysis than the call-graph search of Call Paths.
* [Binja-nxg](https://github.com/Heersin/Binja-nxg) by Heersin (MIT), a Binary
  Ninja plugin that builds NetworkX graphs and call chains and can find a path
  between two nodes.
* [Callgraph](https://github.com/psifertex/callgraph) by Josh Watson and Jordan
  Wiens (MIT), [Calltree](https://github.com/elbiazo/calltree) by Eric Biazo
  (MIT), [Ariadne](https://github.com/seeinglogic/ariadne) by Mark Griffin (MIT)
  and [BNCallGraph](https://github.com/borzacchiello/bncallgraph) by
  borzacchiello (no license stated), Binary Ninja plugins that show the call
  graph or call tree around a function.
* [NetworkX](https://github.com/networkx/networkx) by the NetworkX Developers
  (BSD-3-Clause), whose `all_simple_paths` and `shortest_simple_paths` answer
  the same questions for any graph in a script.

The searches follow published algorithms: breadth-first and depth-first
search, Jin Y. Yen's K shortest loopless paths ("Finding the K Shortest
Loopless Paths in a Network", *Management Science* 17(11), 1971) and Robert E.
Tarjan's strongly connected components ("Depth-First Search and Linear Graph
Algorithms", *SIAM Journal on Computing* 1(2), 1972).

Call Paths is a modest, independent helper that brings part of what these tools
do into Binary Ninja. No code from these projects is used; this implementation
follows the public descriptions of these algorithms and the public Binary
Ninja API documentation. Call Paths is not affiliated with or endorsed by
Hex-Rays, the Cyber-Defence Campus, the NetworkX Developers, Vector 35 or the
authors of these tools.

## Development

Layout: `call_paths/core/` is pure Python (standard library only) and holds the
graph (`graph.py`), the searches (`algorithms.py`), name matching
(`matching.py`), the exporters (`exporters.py`) and the file-header
classifier (`image.py`); `bn_adapter.py` converts
Binary Ninja objects; `plugin.py` registers settings and commands.

```
python -m pytest tests/
python -m coverage run -m pytest tests/ && python -m coverage report
```

Opt-in environment variables:

| Variable | Effect |
| --- | --- |
| `CALL_PATHS_PERF=1` | Also checks the wall-clock budgets of the scaling and fuzz tests (off by default, since shared CI runners are much slower; the tests still do their work and check their results). |

What the tests cover:

* Known answers on small graphs made up for the tests and worked out by hand
  (breadth-first distances and the number of shortest paths, strongly
  connected components and their order, simple paths of a complete graph and
  of a cycle), each checked again by a brute-force oracle, and closed-form
  path counts (ordered selections of inner nodes for complete graphs, central
  binomial coefficients for grids, d! for hypercubes). Every test input is
  generated by the tests; no third-party data is bundled.
* Differential tests against brute-force enumeration on thousands of seeded
  random graphs (shortest paths and their number, K shortest, all simple
  paths, paths with avoided functions and waypoints, cycles, multi-target
  searches, components, connections).
* Seeded fuzzing (2,000 or more iterations each) of the JSON reader, the
  pattern checker (cross-checked against the standard library's own regex
  parser), the file-header classifier (bit flips, truncation and inflated
  offsets and counts in ELF, PE, Mach-O and universal headers), function
  look-up, base names and graph inputs.
* A golden DOT test plus a DOT syntax check, JSON round trips, and a
  100,000-node random graph on which a full breadth-first search is checked
  for correctness and linear-time scaling.
* The adapter and every command, run against a stand-in for the Binary Ninja
  API (`tests/fake_binaryninja`). A conformance test compares the stand-in's
  signatures, enum and flag values and every API name the plugin uses with the
  Python sources of an installed Binary Ninja (skipped when none is found; set
  `BN_API_PATH` to point at one).

CI runs the suite on ubuntu-latest and windows-latest with Python 3.10 to
3.13 and fails when core line and branch coverage drops below 90%
(`fail_under = 90`); at 1.1.0 the core measured 99%. It also passes on
Python 3.14, run locally only. The suite does not drive a running Binary
Ninja: the commands were exercised through the stand-in only.

## License

Call Paths contains no third-party code or data.

MIT, see [LICENSE](LICENSE).
