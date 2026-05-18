# re-reuse

Firmware analysis tool for identifying and clustering functions across multiple firmware binaries using Ghidra's pyghidra interface.

## Requirements

- Python 3.14+
- [Ghidra](https://ghidra-sre.org/)
- Dependencies listed in `pyproject.toml`
- Getting JPype1 + Ghidra to work can be a bit finnicky depending on platform. Make sure you have the environment variable GHIDRA_INSTALL_DIR set and your CPPFLAGS include all necessary header files (the error output will tell you what is missing). You might need to have a Java SDK installed.

## Installation

```bash
pip install -e .
```

This registers the `re-reuse` command.

## Features

- **Template-driven analysis**: Define templates auto apply memory maps, types, as well as rule-based renamings.
- **Function feature extraction**: Extracts bytes, call sites with resolved arguments, memory reads/writes, jump tables, comparisons, return values, string references, decompiled source, and Ghidra BSim vectors for every function in a binary.
- **Cross-binary function clustering**: Computes a metric tensor of pairwise function similarity scores (BSim cosine similarity + template-defined custom metrics), then searches over randomized coefficient combinations to find the best k-medoids clustering. The clustering results can be used as a guide to find parameters for distance functions, which can be useful for finding similar functions.
- **Function feature querying**: Analysis results can be queried.

## Workflows (CLI Usage)

Most actions require a `--template` (or interactive selection) to configure language, compiler, memory layout, and analysis rules.

### `create` — Import and analyze a binary

```bash
re-reuse create <binary> <project> [--template <name>] [--project-dir ./ghidra_projects] [--analyses-dir ./analyses]
```

Creates a new Ghidra project from a raw binary file: imports it with the template's language/compiler settings, applies the memory map and C type definitions, sets up vector table thunks, runs Ghidra auto-analysis (with ARM-specific decompiler options), then executes the template analysis rules. Outputs YAML, pickle, and log files to the analyses directory.

To import multiple binaries into the same project in one invocation, use `--pattern` instead of the positional `<binary>`:

```bash
re-reuse create <project> --pattern "path/to/firmwares/**/*.bin" [--template <name>]
```

The pattern is expanded with Python's `Path.glob` (so `**` recurses), filtered to regular files, and sorted for determinism. Each match is imported and analyzed sequentially into the shared project; binary names within the project must be unique. Quote the pattern to prevent shell expansion, and do not escape spaces with `\` inside quotes — e.g. `"../case studies/*.bin"`, not `"../case\ studies/*.bin"`. `--pattern` is mutually exclusive with the positional binary argument.

### `summarize` — Re-analyze binaries in an existing project

```bash
re-reuse summarize [--template <name>] [--project-dir ./ghidra_projects] [--analyses-dir ./analyses] [--run-rename-rules]
```

Interactively select a Ghidra project and one or more binaries within it, then re-run the analysis pipeline. Use `--run-rename-rules` to apply function renames to the Ghidra project (default is read-only). Note that for evaluating purposes of evaluating rules correctly, the functions are internally renamed to their unrenamed state (`FUN_XXXXXXXX`).

### `cluster` — Cluster functions across binaries

```bash
re-reuse cluster [--template <name>] [--analyses-dir ./analyses] [--clustering-dir ./clustering] [--prune-functions] [--precomputed-distances] [--skip-done] [-j <jobs>] [--stop-after <n>]
```

Performs k-medoid clusterings based on randomly generated (from the config) distance metrics. Used to evaluate distance metrics. Results are saved as pickle and YAML files. Use `-j` for parallel processing and `--stop-after` to limit the number of configurations tried.

### `display` — Compare clustering results

```bash
re-reuse display [--clustering-dir ./clustering]
```

Displays a table comparing clustering evaluations. Best and worst values are highlighted.

### `query` — Interactive database-like REPL

```bash
re-reuse query [--analyses-dir ./analyses]
```

Drops into a Python REPL with access to the analyses files already loaded.

### `do-renames` — Apply renames to Ghidra projects

```bash
re-reuse do-renames <rename_file> [--project-dir ./ghidra_projects]
```

Reads a rename file (format: `path:::address -> signature` per line), groups entries by project and binary, opens each Ghidra project, and applies the function signatures. Saves the modified projects afterward.
This is to be used in conjunction with the `record_rename` function in `re-reuse query`; rather than opening projects and doing renames one at a time, it makes more sense to bundle them into one file.

## Writing Templates

A template is a directory under `templates/` that configures how a firmware family is imported, analyzed, and clustered. The directory must contain:

```
templates/<name>/
├── config.yaml
├── memory_map.yaml
├── types.h
├── analysis.py
├── README.md             # optional, first line used as description in interactive selection
└── passes/
    ├── 01/
    │   ├── rules/
    │   │   ├── <file_00>.yaml
    │   │   ├── <file_01>.yaml
    │   │   └── ...
    │   └── data.yaml     # optional
    ├── 02/
    │   └── rules/
    │       └── <file_00>.yaml
    └── ...
```

### `config.yaml`

Defines the Ghidra language/compiler, interrupt vector table entries, and the search space for clustering coefficients.

```yaml
language: ARM:LE:32:v7
compiler: default
vector table:
    0x100: Reset
    0x104: UndefinedInstruction
    0x108: SupervisorCall
epsilon: 5
coefficients:
    matching reads: [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
    matching writes: [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
    bsim similarity: [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
    # ... one entry per metric in analysis.py's metric_names
```

- **`language`** / **`compiler`**: Passed to pyghidra when importing binaries (e.g. `ARM:LE:32:v7`, `default`).
- **`vector table`**: Maps addresses to function names. These are created as thunk functions during import.
- **`epsilon`**: Added to the number of binaries to compute the pruning threshold for clustering (clusters with more members than `num_binaries + epsilon` are pruned).
- **`coefficients`**: Each key must match a metric name defined in `analysis.py`'s `metric_names`. The values are lists of floats that form the search space — the clustering workflow tries random combinations of these coefficients.

### `memory_map.yaml`

Defines the memory layout of the binary. The default `ram` block that Ghidra creates is removed and replaced with these blocks.

```yaml
.text:
    start: 0x00000100
    size: 59924
    file offset: 0x00000100
    read: true
    write: false
    execute: true
    volatile: false
    initialized: true
.bss:
    start: 0x00010540
    size: 19136
    read: true
    write: true
    execute: false
    volatile: false
    initialized: false
```

Each block has:

- **`start`**: Base address of the memory region. Can also be `next`.
- **`size`** or \*\*`end`: Size in bytes.
- **`file offset`**: Offset into the binary file to load data from. Required for `initialized: true` blocks, omitted for uninitialized blocks.
- **`read`** / **`write`** / **`execute`** / **`volatile`**: Memory flags.
- **`initialized`**: Whether to load bytes from the binary file (`true`) or create an uninitialized block (`false`).
- **`comment`**: Optional descriptive comment.

### `types.h`

A C header file containing type definitions (structs, enums, typedefs) that gets imported into the Ghidra project. These types can then be used in function signatures and data rules.

The easiest way to obtain this file is to export the data type archive from a Ghidra project where you have already defined the relevant types.

### `analysis.py`

Must export two module-level symbols:

- **`dcomp`**: An instance of a class that extends `DistanceComputationInterface`.
- **`additional_analysis`**: A callable `(Analyzer) -> None` for any custom post-analysis steps (e.g. annotating functions with domain-specific features). These can be written to the `FunctionRecord.additional` field (as this is simply a `dict[str, Any]`).

```python
from re_reuse.analyzer import Analyzer
from re_reuse.db.types import MaterializedDBFunction
from re_reuse.templates.dcomp import DistanceComputationInterface

class MyDistance(DistanceComputationInterface):
    metric_names: ClassVar[list[str]] = [
        "matching reads",
        "byte similarity",
        "bsim similarity",
        # ... must match keys in config.yaml coefficients
    ]
    K_f: ClassVar[int] = 3   # number of boolean flags
    K: ClassVar[int] = len(metric_names)

    @staticmethod
    def precompute_pair(
        a: MaterializedDBFunction,
        b: MaterializedDBFunction,
        bsim_similarity: float,
    ) -> tuple[NDArray, NDArray, NDArray]:
        """Return (scores, significances, flags) arrays of length K, K, K_f."""
        scores = np.zeros(MyDistance.K)
        significances = np.zeros(MyDistance.K)
        flags = np.zeros(MyDistance.K_f)
        # ... compute pairwise metrics ...
        return scores, significances, flags

    @staticmethod
    def func_distance(
        coeff_vec, scores, significances, flags, coefficients,
        fallthrough=False,
    ) -> float:
        """Combine pre-computed metrics into a single distance in [0, 1]."""
        # ... weighted combination ...
        return 1.0 - similarity

dcomp = MyDistance()

def additional_analysis(analyzer: Analyzer):
    """Called after rule passes. Annotate functions with custom features."""
    for func in analyzer.functions.values():
        func.additional["my_feature"] = ...
```

The `flags` array is for short-circuit conditions (e.g. identical bytes → distance 0, same binary → distance 1). The `significances` array weights metrics by how informative they are for a given pair (e.g. small functions have low byte-similarity significance).

### Function Rules

Function rules are YAML files in `passes/XX/rules/`. Each top-level key is a rule name, and its value describes how to identify and rename a function.

```yaml
smn map:
    signature: void * psp_smn_map(void *addr)
    rename call chain: both # optional: "up", "down", or "both"
    threshold: 1 # minimum should-score to apply (default: 1)
    must: # ALL must be true (hard filter)
        - type: is in area
          area: .text
        - type: num arguments
          value: 1
    should: # additive scoring (soft filter)
        - type: called
          with area: SMN
          threshold: 4 # this individual should-rule needs ≥4 matches
    must not: # ALL must be false (exclusion filter)
        - type: is not
          function: some_other_function
    should not: # penalizes candidates
        - type: called with strings
          substring: "%x"
    report: # logged but doesn't affect matching
        - type: calls
          function: map_x86_host_memory
```

**Matching logic**: For each function in the binary, the engine checks all `must` rules (all must pass), all `must_not` rules (none may pass), and scores `should` rules additively. Among candidates that pass the hard filters, the one(s) with the highest `should` score (above `threshold`) are selected. If `should_not` rules are present and multiple candidates exist, the candidate with the highest `should_not` score is excluded.

**`signature`**: The full C function signature to apply (e.g. `PSPSTATUS psp_smn_map(void *addr)`). When multiple candidates match equally, they receive numbered suffixes (`_0`, `_1`, ...).

**`rename call chain`**: After renaming the matched function, also rename functions in its call chain:

- `up`: Rename callers (with `_caller` suffix)
- `down`: Rename callees (with `_callee` suffix)
- `both`: Rename in both directions

**YAML anchors and includes**: Rules support standard YAML anchors (`&name` / `*name`) for reusing rule lists across entries. Files can also use `# include filename.yaml` (at the start of a line) to inline content from the `--include-dir` directory.

#### Function Rule Types

| Type                     | Parameters                                                                                  | Returns                                                                                      |
| ------------------------ | ------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `byte match`             | `bytes` (hex string), optional `max distance` (default 0)                                   | 1 if Levenshtein distance to function bytes ≤ max distance                                   |
| `called`                 | at least one of: `with value`, `with area`, `by`                                            | count of call sites matching all specified filters                                           |
| `reads`                  | one of: `address`, `symbol`, `value`, or combinations (`address`+`value`, `symbol`+`value`) | count of matching reads                                                                      |
| `writes`                 | `address` or `symbol`                                                                       | count of matching writes                                                                     |
| `calls`                  | `function` and/or `with value`                                                              | count of outgoing calls matching filters                                                     |
| `called after`           | `function`                                                                                  | count of call sites where the function is called after the named function in the same caller |
| `is in area`             | `area` (memory region name)                                                                 | 1 if function is in that region                                                              |
| `num parameters`         | `value`                                                                                     | 1 if parameter count equals value                                                            |
| `contains bytes`         | `bytes` (hex string)                                                                        | 1 if function bytes contain the subsequence                                                  |
| `length`                 | `min` and/or `max`                                                                          | 1 if function byte length is within bounds                                                   |
| `is leaf`                | —                                                                                           | 1 if the function makes no calls                                                             |
| `relative jumps`         | `jumps` (list)                                                                              | LCS similarity between expected and actual relative jumps                                    |
| `returns`                | `values` (list)                                                                             | count of matching return values                                                              |
| `has cases`              | `labels` (list of ints)                                                                     | LCS similarity between expected and actual jump table labels                                 |
| `has comparisons`        | `values` (list of ints)                                                                     | LCS similarity between expected and actual comparison values                                 |
| `called with strings`    | optional `substring`                                                                        | count of call sites passing string arguments (optionally containing substring)               |
| `called from case`       | `case label`, optional `by`                                                                 | count of call sites within the specified switch case block                                   |
| `called from comparison` | `with value` or `with symbol`, optional `by`, optional `else`                               | count of call sites within a comparison block matching the condition                         |
| `references string`      | `substring`                                                                                 | count of referenced strings containing substring                                             |
| `decompile contains`     | `substring`                                                                                 | 1 if decompiled source contains substring                                                    |
| `is not`                 | `function`                                                                                  | 1 if function name does not start with the given name                                        |

### Data Rules

Data rules are defined in `passes/XX/data.yaml`. They create labeled data at addresses, either at a fixed address or resolved dynamically from function behavior.

```yaml
psp mbox:
    at: 0x10000 # fixed address
    type: bool flag # C type and label name
mem map slots free:
    type: uint32_t mapping_slots
    must: # resolve address by intersecting rule results
        - type: read by
          function: map_slot
    must not:
        - type: in memory region
          region: MMIO
```

If `at` is specified, the data is created at that fixed address. Otherwise, the `must` rules are evaluated to find candidate addresses (by intersection), and `must_not` rules exclude addresses.

#### Data Rule Types

| Type                       | Parameters                                                                       | Returns                                                                       |
| -------------------------- | -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `read by`                  | `function`                                                                       | addresses read by the named function                                          |
| `compared`                 | `function`                                                                       | addresses appearing in comparisons within the named function                  |
| `read as value by`         | `function`                                                                       | values read by the named function, treated as addresses                       |
| `accessed with offsets`    | `offsets` (list of ints), optional `by`, optional `access type` (`read`/`write`) | addresses where all specified offsets are also accessed                       |
| `written in case or if eq` | `value`, optional `by`                                                           | addresses written inside a switch case or comparison block matching the value |
| `in memory region`         | `region`                                                                         | (filter only) keeps/excludes addresses in the named memory region             |
