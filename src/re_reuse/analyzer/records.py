import warnings
from collections import deque
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from functools import total_ordering
from pathlib import Path
from types import NoneType
from typing import TYPE_CHECKING, Any, Literal, overload, override

if TYPE_CHECKING:
    from ghidra.program.model.address import (
        Address,
        AddressFactory,
    )
    from ghidra.program.model.listing import Program
    from ghidra.program.model.pcode import Varnode
    from ghidra.program.util import SymbolicPropogator

    from ..templates import MemoryMap


@dataclass
class PcodeInstruction:
    mnemonic: str
    inputs: list[str]
    output: str | None


@dataclass
class CFGEdge:
    src: SerializableAddress
    dst: SerializableAddress
    flow_type: str  # Ghidra FlowType name, e.g. "UNCONDITIONAL_JUMP", "FALL_THROUGH"


@dataclass
class CFGBlock:
    start: SerializableAddress
    ops: list[PcodeInstruction]


@dataclass
class CFG:
    blocks: list[CFGBlock]
    edges: list[CFGEdge]


@dataclass
class AssemblyInstruction:
    addr: SerializableAddress
    bytes: bytes
    str_repr: str

    @override
    def __str__(self) -> str:
        return f"{self.addr}: {self.bytes.hex()} {self.str_repr}"


@dataclass
class AssemblyFunction:
    instructions: list[AssemblyInstruction]

    @override
    def __str__(self) -> str:
        return "\n".join(str(instr) for instr in self.instructions)

    @property
    def bytes(self) -> bytes:
        return b"".join(instr.bytes for instr in self.instructions)


class Binary:
    def __init__(
        self,
        path: Path,
        functions: dict[SerializableAddress, FunctionRecord],
        data: dict[SerializableAddress, DataRecord],
        templates_dir: Path,
        template_name: str,
        include_dir: Path,
        memory_map: MemoryMap | None,
        addr_width: int,
    ):
        self.path: Path = path
        self.functions: dict[SerializableAddress, FunctionRecord] = functions
        self.data: dict[SerializableAddress, DataRecord] = data
        self.templates_dir: Path = templates_dir
        self.template_name: str = template_name
        self.include_dir: Path = include_dir
        self.memory_map: MemoryMap | None = memory_map
        self.addr_width: int | None = addr_width

    def __setstate__(self, state: dict[str, Any]):
        self.__dict__.update(state)
        if "memory_map" not in state:
            self.memory_map = None
        if "addr_width" not in state:
            self.addr_width = None

    @property
    def mapped_bytes(self) -> int | None:
        return self.memory_map.total_mapped_bytes if self.memory_map else None

    @overload
    def __getitem__(
        self, key: SerializableAddress | int
    ) -> FunctionRecord | DataRecord: ...
    @overload
    def __getitem__(self, key: str) -> list[FunctionRecord | DataRecord]: ...
    @overload
    def __getitem__(
        self, key: slice
    ) -> dict[SerializableAddress, FunctionRecord | DataRecord]: ...

    def __getitem__(
        self, key: SerializableAddress | int | str | slice
    ) -> (
        FunctionRecord
        | DataRecord
        | list[FunctionRecord | DataRecord]
        | dict[SerializableAddress, FunctionRecord | DataRecord]
    ):
        if type(key) is int:
            key = SerializableAddress(key, self.addr_width)

        if type(key) is SerializableAddress:
            if key in self.functions and key in self.data:
                raise KeyError(key, "function and data record both exist")
            if key in self.functions:
                return self.functions[key]
            if key in self.data:
                return self.data[key]
            raise KeyError(key)

        if type(key) is str:
            return [
                item
                for item in (*self.functions.values(), *self.data.values())
                if item.name == key or item.get_renamed_name() == key
            ]

        if type(key) is slice:
            if key.step is not None:
                raise ValueError("step is not supported for address slices")
            result: dict[SerializableAddress, FunctionRecord | DataRecord] = {}
            for addr, item in (*self.functions.items(), *self.data.items()):
                if (key.start is None or addr >= key.start) and (
                    key.stop is None or addr <= key.stop
                ):
                    result[addr] = item
            return result

        raise TypeError(f"unsupported key type: {type(key)}")

    def to_dict(self):
        return {
            "path": str(self.path),
            "functions": {
                addr: func.to_dict() for addr, func in self.functions.items()
            },
            "data": {addr: data.to_dict() for addr, data in self.data.items()},
            "templates_dir": str(self.templates_dir),
            "template_name": self.template_name,
            "include_dir": str(self.include_dir),
            "memory_map": self.memory_map.to_dict() if self.memory_map else None,
            "mapped_bytes": self.mapped_bytes,
        }


@total_ordering
class SerializableAddress:
    def __init__(self, addr: Address | int, width: int | None = None):
        if type(addr) is int:
            if not width:
                raise ValueError("width must be provided for int addresses")
            else:
                self.str: str = f"{addr:0{width * 2}x}"
        else:
            self.str = str(addr)

    def __le__(self, val: int | str | SerializableAddress) -> bool:
        if type(val) is int:
            return int(self.str, 16) <= val
        if type(val) is str:
            return int(self.str, 16) <= int(val, 16)
        if type(val) is SerializableAddress:
            return int(self.str, 16) <= int(val.str, 16)
        else:
            raise TypeError()

    @override
    def __eq__(self, val: int | str | SerializableAddress | None | list[Any]) -> bool:  # pyright: ignore[reportIncompatibleMethodOverride]
        if type(val) is int:
            return int(self.str, 16) == val
        if type(val) is str:
            return int(self.str, 16) == int(val, 16)
        if type(val) is SerializableAddress:
            return int(self.str, 16) == int(val.str, 16)
        if type(val) is NoneType or type(val) is list:
            return False
        else:
            raise TypeError()

    @override
    def __str__(self):
        return self.str

    @override
    def __getstate__(self) -> str:
        return self.str

    def __setstate__(self, val: str):
        self.str = val

    @override
    def __hash__(self):
        return hash(self.str)

    @override
    def __repr__(self):
        return self.str

    @warnings.deprecated("Use int() instead")
    def to_int(self):
        return int(self.str, 16)

    def __int__(self) -> int:
        return int(self.str, 16)

    def to_ghidra_addr(self, addr_factory: AddressFactory) -> Address:
        return addr_factory.getAddress(self.str)


class Comparison:
    def __init__(self, type: str, lhs: ResolvedVarnode, rhs: ResolvedVarnode):
        self.type: str = type
        self.lhs: ResolvedVarnode = lhs
        self.rhs: ResolvedVarnode = rhs
        self.block: Block | None = None
        self.else_block: Block | None = None

    def __setstate__(self, state: dict[str, Any]):
        # backward compatibility
        self.__dict__.update(state)
        if "else_block" not in state:
            self.else_block = None

    def to_dict(self):
        res = {
            "type": self.type,
            "lhs": self.lhs.to_dict(),
            "rhs": self.rhs.to_dict(),
        }
        if self.block:
            res["block"] = self.block.to_dict()
        if self.else_block:
            res["else_block"] = self.else_block.to_dict()
        return res


class Renamable:
    def __init__(self, name: str, signature: str):
        self.name: str = name
        self.name_history: list[str] = [name]
        self.signature: str = signature
        self.signature_history: list[str] = [signature]
        self.additional: dict[str, Any] = {}

    def get_renamed_name(self) -> str:
        """
        This is necessary to be able to run rules on files analyzed in
        immutable mode (name history is always written, unlike all other fields)
        """
        return self.name_history[-1]


@contextmanager
def preserve_renames[T: Renamable](
    registry: dict[SerializableAddress, T],
    addr: SerializableAddress,
    new_name: str | None = None,
    new_signature: str | None = None,
) -> Generator[None]:
    # Allows us to avoid checking if objects exist or not
    name_history = None
    signature_history = None
    additional = None

    try:
        if addr not in registry:
            yield
            return

        name_history = registry[addr].name_history
        if new_name is not None:
            name_history += [new_name]

        signature_history = registry[addr].signature_history
        if new_signature is not None:
            signature_history += [new_signature]

        additional = registry[addr].additional
        yield
    finally:
        if name_history and signature_history and additional:
            registry[addr].name_history = name_history
            registry[addr].signature_history = signature_history
            registry[addr].additional = additional


class FunctionRecord(Renamable):
    def __init__(
        self,
        name: str,
        addr: SerializableAddress,
        thunked_addr: SerializableAddress | None,
        signature: str,
        reads: list[SerializableAddress],
        writes: list[SerializableAddress],
        jump_tables: list[dict[int | Literal["default"], Block]],
        jumps: list[SerializableAddress],
        jumps_relative: list[int],
        read_values: dict[SerializableAddress, int],
        calls: list[Call],
        comparisons: list[Comparison],
        bsim_vector: str,
        decompile: str,
        disassembly: AssemblyFunction,
        strict: bool,
        returns: list[ResolvedVarnode] | None = None,
        pcode_cfg: CFG | None = None,
    ):
        super().__init__(name, signature)
        self.addr: SerializableAddress = addr
        self.thunked_addr: SerializableAddress | None = thunked_addr
        self.reads: list[SerializableAddress] = reads
        self.writes: list[SerializableAddress] = writes
        self.jump_tables: list[dict[int | Literal["default"], Block]] = jump_tables
        self.jumps: list[SerializableAddress] = jumps
        self.jumps_relative: list[int] = jumps_relative
        self.read_values: dict[SerializableAddress, int] = read_values
        self.comparisons: list[Comparison] = comparisons

        self.calls: list[Call] = calls
        self.called_from: list[Call] = []
        self.bsim_vector: str = bsim_vector
        self.returns: list[ResolvedVarnode] = returns or []
        self.decompile: str = decompile
        self.disassembly: AssemblyFunction | None = disassembly
        self.pcode_cfg: CFG | None = pcode_cfg

        self.strings: dict[SerializableAddress, str] = {}

        if strict:
            # If strict, append a default name based on the address
            # this is used to get truthful rule running result when
            # running on already renamed data
            self.name_history += [f"FUN_{self.addr}"]  # pyright: ignore[reportUnannotatedClassAttribute]

    @property
    def bytes(self) -> bytes:
        return self.disassembly.bytes if self.disassembly else b""

    @property
    def is_thunk(self) -> bool:
        return self.thunked_addr is not None

    @property
    def unrenamed(self) -> bool:
        return self.name == f"FUN_{self.addr}"

    def __setstate__(self, state: dict[str, Any]):
        # backward compatibility
        self.__dict__.update(state)
        if "disassembly" not in state:
            self.disassembly = None
        if "thunked_addr" not in state:
            self.thunked_addr = None
        if "pcode_cfg" not in state:
            self.pcode_cfg = None

    def to_dict(self):
        """Convert FunctionRecord to a dictionary for JSON serialization."""
        return {
            "name": self.name,
            "name_history": self.name_history,
            "addr": self.addr,
            "signature": self.signature,
            "thunked_addr": self.thunked_addr,
            "reads": self.reads,
            "writes": self.writes,
            "jump_tables": [
                {label: case.to_dict() for label, case in table.items()}
                for table in self.jump_tables
            ],
            "jumps": self.jumps,
            "jumps_relative": self.jumps_relative,
            "read_values": self.read_values,
            "strings": self.strings,
            "bytes": self.bytes.hex() or "",
            "comparisons": [comp.to_dict() for comp in self.comparisons],
            "calls": [call.to_dict() for call in self.calls],
            "called_from": [call.to_dict() for call in self.called_from],
            "returns": [r.to_dict() for r in self.returns],
            "additional": self.additional,
            "bsim_vector": self.bsim_vector,
            "decompile": self.decompile,
            "disassembly": str(self.disassembly),
            "pcode_cfg": asdict(self.pcode_cfg) if self.pcode_cfg else None,
        }

    @override
    def __str__(self):
        return str(self.to_dict())


class ReferenceRecord:
    def __init__(
        self, from_addr: SerializableAddress, func_addr: SerializableAddress | None
    ):
        self.from_addr: SerializableAddress = from_addr
        self.func_addr: SerializableAddress | None = func_addr

    def to_dict(self) -> dict[str, SerializableAddress]:
        return {k: v for k, v in vars(self).items() if v is not None}


class DataRecord(Renamable):
    def __init__(
        self,
        name: str,
        signature: str,
        addr: SerializableAddress,
        parent: SerializableAddress | None,
        offset_to_parent: int | None,
        value_type: Literal["int", "str", "ptr", "other"],
        read_by: list[ReferenceRecord],
        written_by: list[ReferenceRecord],
        value: int | str | SerializableAddress | None,
    ):
        super().__init__(name, signature)
        self.addr: SerializableAddress = addr
        self.parent: SerializableAddress | None = parent
        self.offset_to_parent: int | None = offset_to_parent
        self.read_by: list[ReferenceRecord] = read_by
        self.written_by: list[ReferenceRecord] = written_by
        self.value: int | str | SerializableAddress | None = value
        self.value_type: Literal["int", "str", "ptr", "other"] = value_type

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "name_history": self.name_history,
            "signature": self.signature,
            "signature_history": self.signature_history,
            "addr": self.addr,
            "parent": self.parent,
            "offset_to_parent": self.offset_to_parent,
            "read_by": [r.to_dict() for r in self.read_by],
            "written_by": [w.to_dict() for w in self.written_by],
            "value": self.value,
            "value_type": self.value_type,
        }


class ResolvedVarnode:
    def __init__(
        self,
        program: Program,
        varnode: Varnode,
        op_addr: Address | None = None,
        sym_eval: SymbolicPropogator | None = None,
    ):
        """Analyze a single varnode (argument or return value)"""
        lang = program.getLanguage()
        self.size: int = int(varnode.getSize())
        self.trace: list[str] = []
        self.addr: SerializableAddress | None = None
        self.value: int | None = None
        self.symbolic_name: str | None = None
        self.register: str | None = None

        # Try to get symbolic name from high-level variable
        high_var = varnode.getHigh()
        if high_var:
            name = high_var.getName()
            if name and name != "UNNAMED":
                self.symbolic_name = name

        # Determine argument type and value
        if varnode.isConstant():
            self.value = int(varnode.getOffset())
        elif varnode.isRegister():
            reg = lang.getRegister(varnode.getAddress(), varnode.getSize())
            if reg:
                self.register = reg.getName()
                # Try to get resolved value via symbolic propagator
                # Skip if this register is derived from a function parameter —
                # the propagator often defaults parameters to 0, which
                # produces bogus resolved values.
                if (
                    sym_eval
                    and op_addr
                    and not ResolvedVarnode.derives_from_param(varnode)
                ):
                    reg_value = sym_eval.getRegisterValue(op_addr, reg)
                    if reg_value:
                        self.value = int(reg_value.getValue())
        elif varnode.isAddress():
            addr = varnode.getAddress()
            self.addr = SerializableAddress(addr)
            # Check for symbol at this address
            symbol = program.getSymbolTable().getPrimarySymbol(addr)
            if symbol:
                self.symbolic_name = symbol.getName()

        # For non-register varnodes (unique/temp from high pcode), try to
        # resolve via sym_eval by finding the underlying register.
        if (
            self.value is None
            and sym_eval
            and op_addr
            and not varnode.isConstant()
            and not ResolvedVarnode.derives_from_param(varnode)
        ):
            high = varnode.getHigh()
            if high:
                rep = high.getRepresentative()
                if rep and rep.isRegister():
                    reg = lang.getRegister(rep.getAddress(), rep.getSize())
                    if reg:
                        reg_value = sym_eval.getRegisterValue(op_addr, reg)
                        if reg_value:
                            self.value = int(reg_value.getValue())

        # Fall back to SSA def-chain tracing for cases sym_eval can't handle
        # (e.g. PTRSUB pointer arithmetic on unique varnodes).
        if self.value is None and not ResolvedVarnode.derives_from_param(varnode):
            resolved = ResolvedVarnode.resolve_complex_node(varnode)
            if resolved:
                v, t = resolved
                self.value = v
                self.trace = t

    @staticmethod
    def derives_from_param(varnode: Varnode) -> bool:
        """Check if a varnode is derived from a function parameter by walking
        backwards through its def-chain (iterative BFS)."""

        from ghidra.program.model.pcode import HighParam

        MAX_VISITED = 200
        seen: set[int] = set()
        queue: deque[Varnode] = deque([varnode])

        while queue:
            vn = queue.popleft()
            vn_id = id(vn)
            if vn_id in seen:
                continue
            seen.add(vn_id)
            if len(seen) > MAX_VISITED:
                # Conservatively assume param-derived if graph is too large
                return True

            high = vn.getHigh()
            if isinstance(high, HighParam):
                return True
            def_op = vn.getDef()
            if not def_op:
                if vn.isRegister() and not high:
                    return True
                continue
            for i in range(def_op.getNumInputs()):
                queue.append(def_op.getInput(i))

        return False

    @staticmethod
    def resolve_complex_node(
        varnode: Varnode, depth: int = 0
    ) -> tuple[int, list[str]] | None:
        """Resolve complex arguments by tracing backward through simple operations"""
        from ghidra.program.model.pcode import PcodeOp

        MAX_DEPTH = 20
        if depth > MAX_DEPTH:
            return None

        if varnode.isConstant():
            return int(varnode.getOffset()), []

        def_op = varnode.getDef()
        if not def_op:
            return None

        opcode = def_op.getOpcode()
        op_name = str(def_op.getMnemonic())

        if opcode in [PcodeOp.COPY, PcodeOp.CAST]:
            # Follow through copies and casts
            result = ResolvedVarnode.resolve_complex_node(def_op.getInput(0), depth + 1)
            if result:
                value, trace = result
                trace += [op_name]
                return value, trace
        # TODO implement LOAD?
        elif opcode == PcodeOp.PTRSUB:
            # PTRSUB: output = input0 + input1
            input0 = def_op.getInput(0)
            input1 = def_op.getInput(1)

            r0 = ResolvedVarnode.resolve_complex_node(input0, depth + 1)
            r1 = ResolvedVarnode.resolve_complex_node(input1, depth + 1)

            if r0 and r1:
                v0, t0 = r0
                v1, t1 = r1
                trace = [op_name, *t0, *t1]
                return v0 + v1, trace
        elif opcode == PcodeOp.PTRADD:
            # PTRADD: output = input0 + input1 * input2
            input0 = def_op.getInput(0)
            input1 = def_op.getInput(1)
            input2 = def_op.getInput(2)

            r0 = ResolvedVarnode.resolve_complex_node(input0, depth + 1)
            r1 = ResolvedVarnode.resolve_complex_node(input1, depth + 1)
            r2 = ResolvedVarnode.resolve_complex_node(input2, depth + 1)

            if r0 and r1 and r2:
                v0, t0 = r0
                v1, t1 = r1
                v2, t2 = r2
                trace = [op_name, *t0, *t1, *t2]
                return v0 + v1 * v2, trace
            # This code block never resolves anything in practice.
            # This is likely because constant propagation would have
            # worked in this case. We leave it in for completeness.
        elif opcode in [PcodeOp.INT_ADD, PcodeOp.INT_SUB]:
            # Standard arithmetic
            input0 = def_op.getInput(0)
            input1 = def_op.getInput(1)

            r0 = ResolvedVarnode.resolve_complex_node(input0, depth + 1)
            r1 = ResolvedVarnode.resolve_complex_node(input1, depth + 1)

            if r0 and r1:
                v0, t0 = r0
                v1, t1 = r1
                result = v0 + v1 if opcode == PcodeOp.INT_ADD else v0 - v1
                trace = [op_name, *t0, *t1]
                return result, trace

        return None

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in vars(self).items() if v is not None and v != []}


class Block:
    def __init__(self, min: Address, max: Address | None):
        self.min: SerializableAddress = SerializableAddress(min)
        self.max: SerializableAddress | None = (
            SerializableAddress(max) if max is not None else None
        )

    def __contains__(self, address: SerializableAddress) -> bool:
        return self.min <= address and (self.max is None or address <= self.max)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in vars(self).items() if v is not None}


class Call:
    def __init__(
        self,
        call_site: Address,
        caller_addr: Address,
        callee_addr: Address,
        arguments: list[ResolvedVarnode],
    ):
        self.call_site: SerializableAddress = SerializableAddress(call_site)
        self.caller_addr: SerializableAddress = SerializableAddress(caller_addr)
        self.callee_addr: SerializableAddress = SerializableAddress(callee_addr)
        self.arguments: list[ResolvedVarnode] = arguments

    def to_dict(self):
        return {
            "caller_addr": self.caller_addr,
            "call_site": self.call_site,
            "callee_addr": self.callee_addr,
            "arguments": [arg.to_dict() for arg in self.arguments],
        }

    @property
    def arg_values(self) -> list[int]:
        return [arg.value for arg in self.arguments if arg.value is not None]
