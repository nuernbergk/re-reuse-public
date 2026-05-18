data_model = """
# Data Model

## Query namespace
db: DB — current database
databases: dict[str, DB] — all loaded databases
save_result(name, data) — persist for get_saved_result
saved: dict — saved results
Pre-imported: collections, re, itertools, statistics, dataclasses,
math, functools, operator  (imports are blocked; use these directly)

Types:
## DB
binaries: dict[Path, LoadedBinary]
name: str
all_functions: list[LoadedFunction]  (property)

Example: count functions across all binaries
result = {p.name: len(b.functions) for p, b in db.binaries.items()}

## LoadedBinary
path: Path
functions: dict[SerializableAddress, LoadedFunction]
data: dict[SerializableAddress, LoadedData]
template_name: str
templates_dir: Path
memory_map: MemoryMap | None (use .to_dict() to read)
mapped_bytes: int | None  (number of bytes that are in the actual binary file)

Subscript access: (where addr is an int or a SerializableAddress)
binary[addr]        → single FunctionRecord | DataRecord (KeyError if missing/ambiguous)
binary["name"]      → list of all functions/data with that name (original or renamed)
binary[addr1:addr2] → dict of all functions/data with addresses in [addr1, addr2] incl.

Example: find functions by name substring in a binary
b = list(db.binaries.values())[0]
result = [f.name for f in b.functions.values() if "init" in f.name.lower()]

## LoadedFunction
addr: SerializableAddress
name: str
name_history: list[str]  — starts as [name]; grows when ghidra renames are done
signature: str
signature_history: list[str]  — starts as [signature]
additional: dict[str, Any] (additional analysis outputs, template specific)
binary: LoadedBinary
thunked_addr: SerializableAddress | None
reads: list[SerializableAddress]  — data addresses read
writes: list[SerializableAddress]  — data addresses written
calls: list[LoadedCall]
called_from: list[LoadedCall]
comparisons: list[Comparison]
returns: list[ResolvedVarnode]
strings: dict[SerializableAddress, str]
read_values: dict[SerializableAddress, int]
jumps: list[SerializableAddress]
jumps_relative: list[int]
jump_tables: list[dict[int | "default", Block]]
decompile: str  — decompiled C source
disassembly: AssemblyFunction | None
pcode_cfg: CFG | None
bytes: bytes  (property, from disassembly)
is_thunk: bool  (property)
unrenamed: bool  (property)

trace_to_target(
    self,
    is_target: Callable[[LoadedCall, LoadedFunction], bool],
    direction: Literal["up", "down"],
    max_depth: int = 4,
) -> CallTree | None

where type CallTree = dict[LoadedFunction, CallTree]

Example: top-5 most-called functions
c = collections.Counter(call.callee_addr for f in db.all_functions for call in f.calls)
result = c.most_common(5)

Example: get decompiled source of a function
f = db.all_functions[0]
result = f.decompile

Example: group functions by binary
by_bin = collections.defaultdict(list)
for f in db.all_functions:
    by_bin[f.binary.path.name].append(f.name)
result = {k: len(v) for k, v in by_bin.items()}

## LoadedData
addr: SerializableAddress
name: str
name_history: list[str]
signature: str
signature_history: list[str]
additional: dict[str, Any]
binary: LoadedBinary
parent: SerializableAddress | None
offset_to_parent: int | None
value_type: "int" | "str" | "ptr" | "other"
value: int | str | SerializableAddress | None
read_by: list[LoadedReference]
written_by: list[LoadedReference]
additional: dict[str, Any] of additional analyses. This will have some analysis,
depending on the template used. You may also use this to write additional notes of
your own.

## LoadedCall (extends Call)
call_site: SerializableAddress
caller_addr: SerializableAddress
callee_addr: SerializableAddress
arguments: list[ResolvedVarnode]
binary: LoadedBinary
caller: LoadedFunction | None  (property)
callee: LoadedFunction | None  (property)
arg_values: list[int]  (property, non-None argument values)

## LoadedReference (extends ReferenceRecord)
from_addr: SerializableAddress (referenced at this addr in the code)
func_addr: SerializableAddress | None (referenced from within this function)
binary: LoadedBinary
from_func: LoadedFunction | None  (property) (binary[func_addr])

## SerializableAddress
Constructor: SerializableAddress(int_value, width=N), width is pointer size in bytes
Supports: ==, <=, <, >, >= with int/hex str/SerializableAddress
int(addr) → integer value

## ResolvedVarnode
size: int
value: int | None
addr: SerializableAddress | None
register: str | None
symbolic_name: str | None
trace: list[str]

## Comparison
type: str
lhs: ResolvedVarnode
rhs: ResolvedVarnode
block: Block | None
else_block: Block | None

## Block
min: SerializableAddress
max: SerializableAddress | None
Supports: addr in block

## AssemblyFunction
use __str__ for a compact representation

for more fine grained access:
  instructions: list[AssemblyInstruction]
  bytes: bytes  (property)


## AssemblyInstruction
use __str__ for a compact representation

more details:
  addr: SerializableAddress
  bytes: bytes
  str_repr: op and operands as str

## CFG (dataclass)
blocks: list[CFGBlock]
edges: list[CFGEdge]

## CFGBlock (dataclass)
start: SerializableAddress
ops: list[PcodeInstruction]

## CFGEdge (dataclass)
src: SerializableAddress
dst: SerializableAddress
flow_type: str

## PcodeInstruction (dataclass)
mnemonic: str
inputs: list[str]
output: str | None"""
