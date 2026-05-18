import re
from typing import TYPE_CHECKING

from .data_features import get_data_features

if TYPE_CHECKING:
    from generic.lsh.vector import WeightedLSHCosineVectorFactory
    from ghidra.program.model.listing import (
        Function,
        Program,
    )

from ..shared.ui import console
from .records import (
    DataRecord,
    FunctionRecord,
    SerializableAddress,
    preserve_renames,
)


def get_bsim_vector_factory(language: str) -> WeightedLSHCosineVectorFactory:
    import java.io  # pyright: ignore[reportMissingImports]
    from generic.lsh.vector import WeightedLSHCosineVectorFactory
    from ghidra.features.bsim.query import GenSignatures
    from ghidra.program.model.lang import LanguageID
    from ghidra.xml import NonThreadedXmlPullParserImpl

    lang_id = LanguageID(language)

    weights_file = GenSignatures.getWeightsFile(lang_id, lang_id)
    factory = WeightedLSHCosineVectorFactory()
    file_input = java.io.FileInputStream(weights_file.getFile(False))  # pyright: ignore[reportUnknownVariableType]
    parser = NonThreadedXmlPullParserImpl(file_input, "weights", None, False)  # pyright: ignore[reportUnknownArgumentType]
    factory.readWeights(parser)
    parser.dispose()
    file_input.close()

    return factory


class ProgramWrapper:
    def __init__(self, program: Program, mutable: bool):
        from ghidra.app.decompiler import (
            DecompileOptions,
            DecompInterface,
        )
        from ghidra.util.task import ConsoleTaskMonitor

        self.program: Program = program
        self.mutable: bool = mutable
        # Initialize decompiler interface (reuse across all calls)
        self.decompiler: DecompInterface = DecompInterface()
        self.addr_width: int = int(
            program.getAddressFactory().getDefaultAddressSpace().getPointerSize()
        )
        # oddly, this seems to be load-bearing
        _ = self.decompiler.setOptions(DecompileOptions())
        _ = self.decompiler.openProgram(self.program)

        # BSim signature settings: bits [1:0] are control bits (bit 0 = validity,
        # must be set). Bits [7:2] are right-shifted by 2 to form modifier flags
        # (see Ghidra signature.hh GraphSigManager::Mods and signature.cc).
        # 0x09 = validity bit + SIG_COLLAPSE_INDNOISE (collapse indirect copies),
        # but preserves varnode sizes and constant values in feature hashes.
        _ = self.decompiler.setSignatureSettings(0x09)
        self.monitor: ConsoleTaskMonitor = ConsoleTaskMonitor()

        # Initialize BSim vector factory for building LSHVectors from feature hashes
        self.vector_factory: WeightedLSHCosineVectorFactory = get_bsim_vector_factory(
            str(program.getLanguage().getLanguageID())
        )

    def get_ghidra_function_at(self, addr: SerializableAddress) -> Function:
        return self.program.getFunctionManager().getFunctionAt(
            self.program.getAddressFactory().getAddress(str(addr))
        )

    def apply_signature(
        self,
        addr: SerializableAddress,
        signature: str,
        functions: dict[SerializableAddress, FunctionRecord],
        suffix: str = "",
    ) -> str:
        """
        Rename function and apply signature (return type + parameters)
        from the representative.
        """

        from ghidra.app.util.parser import FunctionSignatureParser
        from ghidra.program.model.listing import Function, ParameterImpl
        from ghidra.program.model.symbol import SourceType

        transaction_id = self.program.startTransaction("Apply signature")
        # Parse and apply the full signature
        try:
            gfunc = self.get_ghidra_function_at(addr)
            dtm = self.program.getDataTypeManager()

            if not self.mutable:
                m = re.search(r"(\w+)\s*\(", signature)
                name = m.group(1) + suffix  # pyright: ignore[reportOptionalMemberAccess]
                with preserve_renames(functions, addr, name, signature):
                    _ = self.program.endTransaction(transaction_id, False)
                    return name

            parser = FunctionSignatureParser(dtm, None)  # pyright: ignore[reportArgumentType]
            sig = parser.parse(gfunc.getSignature(), signature)

            name = sig.getName() + suffix
            sig.setName(name)
            with preserve_renames(functions, addr, name, sig.getName()):
                # Apply name and return type
                if functions != {}:
                    functions[addr].name = name
                    functions[addr].signature = str(sig)

                gfunc.setName(name, SourceType.USER_DEFINED)  # pyright: ignore[reportUnknownArgumentType]
                gfunc.setReturnType(sig.getReturnType(), SourceType.USER_DEFINED)  # pyright: ignore[reportUnknownArgumentType]

            # Apply signature params, keeping any extra Ghidra-detected
            # trailing params. We need replaceParameters with DYNAMIC_STORAGE
            # so the calling convention re-lays out storage when sizes change
            # (e.g. two uint32_t slots replaced by one uint64_t).
            sig_params = sig.getArguments()
            if sig_params:
                old_params = list(gfunc.getParameters())

                # Build merged list: signature params first, then any old
                # params whose storage starts beyond the signature's footprint.
                merged = [
                    ParameterImpl(p.getName(), p.getDataType(), self.program)
                    for p in sig_params
                ]
                sig_size = sum(p.getDataType().getLength() for p in sig_params)
                consumed = 0
                for p in old_params:
                    consumed += p.getDataType().getLength()
                    if consumed > sig_size:
                        merged.append(
                            ParameterImpl(p.getName(), p.getDataType(), self.program)
                        )

                from java.util import (  # pyright: ignore[reportMissingImports]
                    ArrayList,  # pyright: ignore[reportUnknownVariableType]
                )

                param_list = ArrayList()  # pyright: ignore[reportUnknownVariableType]
                for p in merged:
                    param_list.add(p)

                gfunc.replaceParameters(
                    param_list,  # pyright: ignore[reportUnknownArgumentType]
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,  # pyright: ignore[reportUnknownArgumentType]
                    True,  # force
                    SourceType.USER_DEFINED,  # pyright: ignore[reportUnknownArgumentType]
                )

            if sig.hasVarArgs():
                gfunc.setVarArgs(True)

            _ = self.program.endTransaction(transaction_id, True)
            return name
        except Exception as e:
            _ = self.program.endTransaction(transaction_id, False)
            console.print(
                f"[red]Error: could not apply signature {signature} to {addr}: {
                    e
                }.[/red]"
            )
            raise

    def create_data_at(
        self,
        addr: SerializableAddress,
        decl: str,
        defined_data: dict[SerializableAddress, DataRecord],
    ):

        if not self.mutable:
            m = re.search(r"(\w+)\s*(?:\[.*\])?\s*$", decl)
            name = m.group(1)  # pyright: ignore[reportOptionalMemberAccess]
            with preserve_renames(defined_data, addr, name, decl):
                return

        from ghidra.app.util.cparser.C import CParser
        from ghidra.program.model.data import TypedefDataType
        from ghidra.program.model.symbol import SourceType

        dtm = self.program.getDataTypeManager()
        # storeDataType=False prevents CParser from adding types to the DTM,
        # and preserves TypedefDataType wrappers (addDef clones instead of
        # resolving through dtMgr.addDataType which can discard the typedef).
        parser = CParser(dtm, False, None)  # pyright: ignore[reportArgumentType]
        listing = self.program.getListing()

        transaction_id = self.program.startTransaction("Apply data label")
        try:
            # Parse as typedef to handle arrays/pointers properly.
            # The return value of parse() is not a TypedefDataType
            # so we retrieve the typedef from the parser's internal
            # types map instead.
            # We could also probably parse as a decl and try to get this
            # from the map, but this way has the benefit of being able to
            # call getName() instead of doing manual splitting.
            dt = parser.parse("typedef " + decl + ";")
            name = str(dt.getName())

            typedef = parser.getTypes().get(name)  # pyright: ignore[reportUnknownVariableType]
            if typedef is None or not isinstance(typedef, TypedefDataType):
                raise ValueError(
                    f"CParser did not produce typedef for '{name}': {type(typedef)}"  # pyright: ignore[reportUnknownArgumentType]
                )

            actual_type = typedef.getBaseDataType()

            ghidra_addr = addr.to_ghidra_addr(self.program.getAddressFactory())

            listing.clearCodeUnits(
                ghidra_addr, ghidra_addr.add(actual_type.getLength() - 1), False
            )

            data_def = listing.createData(ghidra_addr, actual_type)
            _ = self.program.getSymbolTable().createLabel(
                ghidra_addr,
                name,
                SourceType.USER_DEFINED,  # pyright: ignore[reportUnknownArgumentType]
            )

            _ = self.program.endTransaction(transaction_id, True)

            # the reason why this is after the transaction is simple:
            # we want to be able to access the Data object
            sig = str(data_def.getDataType().getDisplayName())

            with preserve_renames(defined_data, addr, name, sig):
                defined_data[addr] = get_data_features(self, data_def)
        except Exception as e:
            _ = self.program.endTransaction(transaction_id, False)
            console.print(f"[red]Error applying data: {e}[/red]")
