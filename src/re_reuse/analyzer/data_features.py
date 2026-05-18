# pyright: reportImportCycles=false

from typing import TYPE_CHECKING

from .records import DataRecord, ReferenceRecord, SerializableAddress

if TYPE_CHECKING:
    from ghidra.program.model.listing import Data

    from .program_wrapper import ProgramWrapper


def get_data_features(analyzer: ProgramWrapper, data: Data) -> DataRecord:
    from ghidra.program.model.scalar import Scalar
    from ghidra.program.model.symbol import Reference

    addr = SerializableAddress(data.getAddress())  # pyright: ignore[reportUnknownArgumentType, reportCallIssue]
    name = data.getLabel()
    type = data.getDataType().getDisplayName()

    value = data.getValue()  # pyright: ignore[reportUnknownVariableType]
    value_type = "other"
    if isinstance(value, Scalar):
        if value:
            value = int(value.getValue())
        value_type = "int"
    elif data.hasStringValue():
        value = str(value)  # pyright: ignore[reportUnknownArgumentType]
        value_type = "str"
    elif data.isPointer():
        if value:
            value = SerializableAddress(value)  # pyright: ignore[reportUnknownArgumentType]
        value_type = "ptr"
    else:
        value = str(value) if value else None  # pyright: ignore[reportUnknownArgumentType]

    parent: Data = data.getParent()
    parent_addr: SerializableAddress | None = None
    offset: int | None = None
    if parent:
        parent_addr = SerializableAddress(parent.getAddress())  # pyright: ignore[reportUnknownArgumentType, reportCallIssue]
        offset = int(data.getParentOffset())

    read_by: list[ReferenceRecord] = []
    written_by: list[ReferenceRecord] = []

    func_manager = analyzer.program.getFunctionManager()

    for ref in data.getReferenceIteratorTo():  # pyright: ignore[reportUnknownVariableType]
        assert isinstance(ref, Reference)
        from_addr = ref.getFromAddress()

        func_addr = None
        func = func_manager.getFunctionContaining(from_addr)

        from_serializable = SerializableAddress(from_addr)
        if func:
            func_addr = SerializableAddress(func.getEntryPoint())

        if ref.getReferenceType().isWrite():
            written_by.append(ReferenceRecord(from_serializable, func_addr))
        elif ref.getReferenceType().isRead() or ref.getReferenceType().isData():
            read_by.append(ReferenceRecord(from_serializable, func_addr))

    return DataRecord(
        addr=addr,
        name=name,
        signature=type,
        value_type=value_type,
        parent=parent_addr,
        offset_to_parent=offset,
        read_by=read_by,
        written_by=written_by,
        value=value,  # pyright: ignore[reportUnknownArgumentType]
    )
