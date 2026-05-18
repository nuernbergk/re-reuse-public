from collections.abc import Generator, Iterable
from contextlib import contextmanager
from typing import TYPE_CHECKING, Literal

from ..shared.ui import console

if TYPE_CHECKING:
    from ghidra.program.model.address import Address
    from ghidra.program.model.listing import (
        Function,
        Instruction,
    )
    from ghidra.program.model.pcode import (
        HighFunction,
        PcodeOpAST,
    )
    from ghidra.program.util import SymbolicPropogator

    from . import Analyzer


from .records import (
    CFG,
    AssemblyFunction,
    AssemblyInstruction,
    Block,
    Call,
    CFGBlock,
    CFGEdge,
    Comparison,
    FunctionRecord,
    PcodeInstruction,
    ResolvedVarnode,
    SerializableAddress,
)


@contextmanager
def get_high_func_and_sym_eval(
    analyzer: Analyzer, function: Function
) -> Generator[None | tuple[HighFunction, SymbolicPropogator, str]]:
    decompile_result = analyzer.decompiler.decompileFunction(
        function, 60, analyzer.monitor
    )
    if not decompile_result or not decompile_result.decompileCompleted():
        yield None
        return

    high_func = decompile_result.getHighFunction()

    if not high_func:
        yield None
        return

    clang_func = decompile_result.getDecompiledFunction().getC()

    if not clang_func:
        yield None
        return

    from ghidra.app.plugin.core.analysis import (
        ConstantPropagationContextEvaluator,
    )
    from ghidra.program.util import SymbolicPropogator

    # Start transaction for symbolic propagation
    transaction_id = analyzer.program.startTransaction("Analyze Call Arguments")

    # Set up symbolic propagator for constant value resolution
    sym_eval = SymbolicPropogator(analyzer.program)
    const_eval = ConstantPropagationContextEvaluator(analyzer.monitor, True)
    _ = sym_eval.flowConstants(
        function.getEntryPoint(),
        function.getBody(),
        const_eval,
        True,
        analyzer.monitor,
    )

    try:
        yield high_func, sym_eval, clang_func
    finally:
        # End transaction (don't commit changes, just read-only analysis)
        _ = analyzer.program.endTransaction(transaction_id, False)


def extract_return_values(
    analyzer: Analyzer, high_func: HighFunction, sym_eval: SymbolicPropogator
) -> list[ResolvedVarnode]:
    from ghidra.program.model.pcode import PcodeOp

    returns: list[ResolvedVarnode] = []

    for op in high_func.getPcodeOps():  # pyright: ignore[reportUnknownVariableType]
        if op.getOpcode() == PcodeOp.RETURN and op.getNumInputs() > 1:
            varnode = op.getInput(1)  # pyright: ignore[reportUnknownVariableType]
            returns.append(
                ResolvedVarnode(
                    program=analyzer.program,
                    varnode=varnode,  # pyright: ignore[reportUnknownArgumentType]
                    sym_eval=sym_eval,
                )
            )

    return returns


def extract_call_arguments(
    analyzer: Analyzer,
    high_func: HighFunction,
    sym_eval: SymbolicPropogator,
    op_addr: Address,
) -> list[ResolvedVarnode]:
    from ghidra.program.model.pcode import PcodeOp

    """Extract function call arguments with symbolic propagation"""
    arguments: list[ResolvedVarnode] = []

    # Get PcodeOps at the call site
    pcodeops: Iterable[PcodeOpAST] = high_func.getPcodeOps(op_addr)  # pyright: ignore[reportUnknownVariableType]

    for op in pcodeops:  # pyright: ignore[reportUnknownVariableType]
        if op.getOpcode() == PcodeOp.CALL:
            inputs = op.getInputs()  # pyright: ignore[reportUnknownVariableType]
            # First input is call target, rest are arguments
            args = inputs[1:]  # pyright: ignore[reportUnknownVariableType]

            for varnode in args:  # pyright: ignore[reportUnknownVariableType]
                arg = ResolvedVarnode(
                    program=analyzer.program,
                    varnode=varnode,  # pyright: ignore[reportUnknownArgumentType]
                    op_addr=op_addr,
                    sym_eval=sym_eval,
                )
                arguments.append(arg)
            break

    return arguments


def get_call_sites(
    analyzer: Analyzer,
    function: Function,
    high_func: HighFunction,
    sym_eval: SymbolicPropogator,
) -> list[Call]:
    ref_manager = analyzer.program.getReferenceManager()

    # Get where this function is called from and with what arguments
    calls: list[Call] = []
    caller_addr = function.getEntryPoint()

    for call_site in function.getBody().getAddresses(True):  # pyright: ignore[reportUnknownVariableType]
        refs_from_addr = ref_manager.getFlowReferencesFrom(call_site)  # pyright: ignore[reportUnknownArgumentType]
        for ref in refs_from_addr:
            if ref.getReferenceType().isCall():
                callee_addr = ref.getToAddress()

                calls.append(
                    Call(
                        call_site=call_site,  # pyright: ignore[reportUnknownArgumentType]
                        caller_addr=caller_addr,
                        callee_addr=callee_addr,
                        arguments=extract_call_arguments(
                            analyzer,
                            high_func=high_func,
                            sym_eval=sym_eval,
                            op_addr=call_site,  # pyright: ignore[reportUnknownArgumentType]
                        ),
                    )
                )
    return calls


def check_if_leads_to_unconditional_branch(
    analyzer: Analyzer, case: Address
) -> Block | None:
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.program.model.pcode import PcodeOp

    listing = analyzer.program.getListing()
    bbmodel = BasicBlockModel(analyzer.program)

    bb = bbmodel.getFirstCodeBlockContaining(case, analyzer.monitor)

    min_addr = None
    max_addr = None
    if bb:
        # Check PCode ops in the basic block for a single BRANCH
        instrs = listing.getInstructions(bb, True)
        instr = instrs.next()
        if not instr:
            return None
        pcode = instr.getPcode()
        for pc in pcode:
            if pc.getOpcode() == PcodeOp.BRANCH:
                target = pc.getInput(0).getAddress()
                target_bb = bbmodel.getFirstCodeBlockContaining(
                    target, analyzer.monitor
                )
                if target_bb:
                    min_addr = target_bb.getMinAddress()
                    max_addr = target_bb.getMaxAddress()
                break
    if min_addr is not None and max_addr is not None:
        return Block(min=min_addr, max=max_addr)
    else:
        return None


def extract_jump_tables(
    analyzer: Analyzer, high_func: HighFunction
) -> list[dict[int | Literal["default"], Block]]:
    """
    A tale of keeping things simple. This function used to work with Basic Blocks, but
    this easily failed when a case would contain any sort of branching.
    I tried many approaches, getting some sort of control flow from the decompile,
    following basic blocks manually, but it turns out, the most effective one is
    simply to let one case end where the next one starts.
    """
    function_body = high_func.getFunction().getBody()
    func_max = function_body.getMaxAddress()

    returns: list[dict[int | Literal["default"], Block]] = []
    tables = high_func.getJumpTables()

    # Collect all case entry addresses across all tables in this function,
    # so we can use the next case (even from another table) as the boundary.
    all_case_offsets = sorted(
        {int(c.getOffset()) for table in tables for c in table.getCases()}
    )

    for table in tables:
        cases = list(table.getCases())
        labels: list[int | Literal["default"]] = [
            int(v)  # pyright: ignore[reportUnknownArgumentType]
            for v in table.getLabelValues()  # pyright: ignore[reportUnknownVariableType]
        ]
        # getCases() may include an extra unlabeled default destination
        if len(cases) > len(labels):
            labels += ["default"] * (len(cases) - len(labels))  # pyright: ignore[reportAssignmentType]

        tab: dict[int | Literal["default"], Block] = {}
        for label, case in zip(labels, cases, strict=True):
            case_offset = int(case.getOffset())
            # Find the next case entry after this one
            idx = all_case_offsets.index(case_offset)
            if idx + 1 < len(all_case_offsets):
                next_offset = all_case_offsets[idx + 1]
                max_addr = case.getNewAddress(next_offset - 1)
            else:
                # can't really do any more analysis
                max_addr = func_max

            min_addr = case

            # sometimes a case just immediately jumps to the next block. detect this
            block = check_if_leads_to_unconditional_branch(analyzer, case)
            if block:
                tab[label] = block
            else:
                tab[label] = Block(min=min_addr, max=max_addr)
        returns.append(tab)

    return returns


def get_comparisons(
    analyzer: Analyzer, high_func: HighFunction, sym_eval: SymbolicPropogator
) -> list[Comparison]:
    from ghidra.program.model.block import BasicBlockModel
    from ghidra.program.model.pcode import PcodeOp

    bbmodel: BasicBlockModel = BasicBlockModel(analyzer.program)

    comparisons: dict[str, Comparison] = {}
    # Get PcodeOps at the call site
    pcodeops: Iterable[PcodeOpAST] = high_func.getPcodeOps()  # pyright: ignore[reportUnknownVariableType]

    for op in pcodeops:  # pyright: ignore[reportUnknownVariableType]
        opcode = op.getOpcode()  # pyright: ignore[reportUnknownVariableType]
        if opcode in [
            PcodeOp.INT_EQUAL,
            PcodeOp.INT_NOTEQUAL,
            PcodeOp.INT_LESS,
            PcodeOp.INT_LESSEQUAL,
            PcodeOp.INT_SLESSEQUAL,
        ]:
            op_addr = op.getSeqnum().getTarget()  # pyright: ignore[reportUnknownVariableType]
            lhs = ResolvedVarnode(
                program=analyzer.program,
                varnode=op.getInput(0),  # pyright: ignore[reportUnknownArgumentType]
                op_addr=op_addr,  # pyright: ignore[reportUnknownArgumentType]
                sym_eval=sym_eval,
            )
            rhs = ResolvedVarnode(
                program=analyzer.program,
                varnode=op.getInput(1),  # pyright: ignore[reportUnknownArgumentType]
                op_addr=op_addr,  # pyright: ignore[reportUnknownArgumentType]
                sym_eval=sym_eval,
            )

            # seqnum is basically a unique address for the pcode op
            comparisons[str(op.getSeqnum())] = Comparison(  # pyright: ignore[reportUnknownArgumentType]
                type=str(op.getMnemonic()),  # pyright: ignore[reportUnknownArgumentType]
                lhs=lhs,
                rhs=rhs,
            )
        elif opcode == PcodeOp.CBRANCH:
            cond_def = op.getInput(1).getDef()  # pyright: ignore[reportUnknownVariableType]
            if cond_def:
                cond_seqnum = str(cond_def.getSeqnum())  # pyright: ignore[reportUnknownArgumentType]
                if cond_seqnum in comparisons:
                    cond = comparisons[cond_seqnum]
                    # Use the PcodeBlock graph to get the true-branch target.
                    # The high PCode may invert comparison conditions during
                    # simplification (see ghidra#2736), but getTrueOut()
                    # always returns the block reached when the condition
                    # (as stated in the high PCode) is true.
                    parent_block = op.getParent()  # pyright: ignore[reportUnknownVariableType]
                    true_out = parent_block.getTrueOut() if parent_block else None  # pyright: ignore[reportUnknownVariableType]
                    if true_out:
                        target = true_out.getStart()  # pyright: ignore[reportUnknownVariableType]
                    else:
                        target = op.getInput(0).getAddress()  # pyright: ignore[reportUnknownVariableType]
                    bb = bbmodel.getFirstCodeBlockContaining(
                        target,  # pyright: ignore[reportUnknownArgumentType]
                        analyzer.monitor,
                    )
                    unconditional = check_if_leads_to_unconditional_branch(
                        analyzer,
                        target,  # pyright: ignore[reportUnknownArgumentType]
                    )
                    if unconditional:
                        cond.block = unconditional
                    elif bb:
                        cond.block = Block(
                            min=bb.getMinAddress(), max=bb.getMaxAddress()
                        )

                    # Capture the false-branch block as else_block
                    false_out = parent_block.getFalseOut() if parent_block else None  # pyright: ignore[reportUnknownVariableType]
                    if false_out:
                        false_target: Address = false_out.getStart()  # pyright: ignore[reportUnknownVariableType]
                        false_bb = bbmodel.getFirstCodeBlockContaining(
                            false_target,  # pyright: ignore[reportUnknownArgumentType]
                            analyzer.monitor,
                        )
                        false_unconditional = check_if_leads_to_unconditional_branch(
                            analyzer,
                            false_target,  # pyright: ignore[reportUnknownArgumentType]
                        )
                        if false_unconditional:
                            cond.else_block = false_unconditional
                        elif false_bb:
                            cond.else_block = Block(
                                min=false_bb.getMinAddress(),
                                max=false_bb.getMaxAddress(),
                            )

    return list(comparisons.values())


def build_pcode_cfg(analyzer: Analyzer, high_func: HighFunction) -> CFG:
    from ghidra.program.model.block import BasicBlockModel

    bbmodel = BasicBlockModel(analyzer.program)
    body = high_func.getFunction().getBody()

    cfg_blocks: list[CFGBlock] = []
    cfg_edges: list[CFGEdge] = []

    block_iter = bbmodel.getCodeBlocksContaining(body, analyzer.monitor)
    for bb in block_iter:
        start = SerializableAddress(bb.getMinAddress())

        # Collect pcode ops for this block
        ops: list[PcodeInstruction] = []
        listing = analyzer.program.getListing()
        instrs = listing.getInstructions(bb, True)
        for instr in instrs:  # pyright: ignore[reportUnknownVariableType]
            if TYPE_CHECKING:
                assert type(instr) is Instruction  # pyright: ignore[reportUnknownArgumentType]
            for pc in instr.getPcode():
                output = str(pc.getOutput()) if pc.getOutput() else None
                inputs = [str(pc.getInput(i)) for i in range(pc.getNumInputs())]
                ops.append(
                    PcodeInstruction(
                        mnemonic=str(pc.getMnemonic()),
                        inputs=inputs,
                        output=output,
                    )
                )

        cfg_blocks.append(CFGBlock(start=start, ops=ops))

        # Collect outgoing edges
        dests = bbmodel.getDestinations(bb, analyzer.monitor)
        while dests.hasNext():
            ref = dests.next()
            dst = SerializableAddress(ref.getDestinationAddress())
            flow_type = str(ref.getFlowType().getName())
            cfg_edges.append(CFGEdge(src=start, dst=dst, flow_type=flow_type))

    return CFG(blocks=cfg_blocks, edges=cfg_edges)


def get_function_features(
    analyzer: Analyzer, function: Function, strict: bool
) -> FunctionRecord:
    import java.io  # pyright: ignore[reportMissingImports]

    # Storage for results
    read_addresses: list[SerializableAddress] = []
    write_addresses: list[SerializableAddress] = []
    jump_addresses: list[SerializableAddress] = []
    read_values: dict[SerializableAddress, int] = {}

    # Get reference manager and memory
    ref_manager = analyzer.program.getReferenceManager()
    memory = analyzer.program.getMemory()

    # Iterate through all instructions in the function
    listing = analyzer.program.getListing()
    instructions = listing.getInstructions(function.getBody(), True)

    disasm_instrs: list[AssemblyInstruction] = []

    for instruction in instructions:  # pyright: ignore[reportUnknownVariableType]
        if TYPE_CHECKING:
            assert type(instruction) is Instruction  # pyright: ignore[reportUnknownArgumentType]
        # Get all references FROM this instruction. Use the explicit Java
        # getter rather than the .address / .bytes JPype Java-bean shortcuts:
        # those property bindings are registered lazily on first JVM access
        # from a given thread, so they can fail with AttributeError if this
        # is ever called from a worker thread before that initialization.
        instr_address = instruction.getAddress()
        refs = ref_manager.getReferencesFrom(instr_address)

        disasm_instrs.append(
            AssemblyInstruction(
                addr=SerializableAddress(instr_address),
                bytes=bytes(instruction.getBytes()),
                str_repr=str(instruction),
            )
        )

        for ref in refs:
            # Get the reference type
            ref_type = ref.getReferenceType()
            to_addr = ref.getToAddress()

            # Check if reference is to stack
            is_stack = ref.isStackReference()
            is_reg = ref.isRegisterReference()
            if is_stack or is_reg:
                continue

            addr = SerializableAddress(to_addr)

            # Check if it's a read, write, or both
            if ref_type.isRead() and not is_stack:
                read_addresses.append(addr)
                try:
                    value = int(memory.getInt(to_addr))
                    if addr in read_values:
                        assert value == read_values[addr]  # should never change

                    read_values[addr] = value
                except Exception:
                    pass
            if ref_type.isWrite() and not is_stack:
                write_addresses.append(addr)

            if ref_type.isCall() or ref_type.isJump():
                jump_addresses.append(addr)

    disassembly = AssemblyFunction(instructions=disasm_instrs)

    # Get function signature (exclude calling convention to keep it parseable)
    signature = function.getPrototypeString(False, False)

    jumps_relative: list[int] = []
    for jump in jump_addresses:
        jump_addr = analyzer.program.getAddressFactory().getAddress(str(jump))
        offset = int(jump_addr.subtract(function.getEntryPoint()))
        jumps_relative.append(offset)

    # Generate BSim feature hashes and build weighted LSHVector for this function.
    # The vector is serialized to XML so it can be restored at clustering time
    # for cosine similarity comparison via LSHVector.compare().
    sig_result = analyzer.decompiler.generateSignatures(
        function,
        True,  # keepcalllist
        60,  # timeout in s
        analyzer.monitor,
    )
    if sig_result and sig_result.features:
        vec = analyzer.vector_factory.buildVector(sig_result.features)
        writer = java.io.StringWriter()  # pyright: ignore[reportUnknownVariableType]
        vec.saveXml(writer)  # pyright: ignore[reportUnknownArgumentType]

        bsim_vector_xml = str(writer.toString())  # pyright: ignore[reportUnknownArgumentType]
    else:
        console.log(
            f"BSim: generateSignatures returned no result for {function.getName()}"
        )
        bsim_vector_xml = ""

    with get_high_func_and_sym_eval(analyzer, function) as c:
        if c is not None:
            high_func, sym_eval, decompile = c
            calls = get_call_sites(analyzer, function, high_func, sym_eval)
            returns = extract_return_values(analyzer, high_func, sym_eval)
            jump_tables = extract_jump_tables(analyzer, high_func)
            comparisons = get_comparisons(analyzer, high_func, sym_eval)
            pcode_cfg = build_pcode_cfg(analyzer, high_func)
        else:
            calls, returns, jump_tables, comparisons = [], [], [], []
            decompile = ""
            pcode_cfg = None

    addr = SerializableAddress(function.getEntryPoint())
    thunked_addr = (
        SerializableAddress(function.getThunkedFunction(False).getEntryPoint())
        if function.isThunk()
        else None
    )

    return FunctionRecord(
        name=function.getName(),
        addr=addr,
        thunked_addr=thunked_addr,
        signature=signature,
        reads=read_addresses,
        writes=write_addresses,
        jump_tables=jump_tables,
        jumps=jump_addresses,
        jumps_relative=jumps_relative,
        read_values=read_values,
        comparisons=comparisons,
        calls=calls,
        bsim_vector=bsim_vector_xml,
        decompile=str(decompile),
        disassembly=disassembly,
        returns=returns,
        strict=strict,
        pcode_cfg=pcode_cfg,
    )
