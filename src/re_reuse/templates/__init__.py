"""
Template management.
Handles import/export of memory maps and data type definitions.
"""

import importlib.util
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import yaml
from dataclass_wizard import YAMLWizard, fromdict
from jpype import JArray, JByte

from ..analyzer.records import SerializableAddress
from ..shared.ui import console, prompt_select
from ..yaml import preprocess
from .dcomp import DistanceComputationInterface

if TYPE_CHECKING:
    from ghidra.program.flatapi import FlatProgramAPI
    from ghidra.program.model.listing import Program
    from ghidra.util.task import TaskMonitor

    from ..analyzer import Analyzer


Rule = dict[str, Any]


@dataclass
class FunctionRuleEntry(YAMLWizard):
    signature: str
    rename_call_chain: Literal["down", "up", "both"] | None = None
    threshold: int = 1
    must: list[Rule] = field(default_factory=list)
    should: list[Rule] = field(default_factory=list)
    must_not: list[Rule] = field(default_factory=list)
    should_not: list[Rule] = field(default_factory=list)
    report: list[Rule] = field(default_factory=list)


@dataclass
class DataRuleEntry(YAMLWizard):
    type: str
    at: int | None = None
    must: list[Rule] = field(default_factory=list)
    must_not: list[Rule] = field(default_factory=list)


@dataclass
class Config(YAMLWizard):
    language: str
    compiler: str
    vector_table: dict[int, str]
    epsilon: int
    coefficients: dict[str, list[float]]


@dataclass
class MemoryItem(YAMLWizard):
    start: int | Literal["next"]
    read: bool
    write: bool
    execute: bool
    volatile: bool
    initialized: bool
    size: int | None = None
    end: int | None = None
    file_offset: int | None = None  # if initialized memory
    comment: str | None = None


class MemoryMap(dict[str, MemoryItem]):
    def __init__(self, **kwargs: MemoryItem):
        super().__init__(**kwargs)
        self.total_mapped_bytes: int | None = None

    def to_dict(self) -> dict[str, dict[str, int | bool | None]]:
        return {name: asdict(region) for name, region in self.items()}

    def get_memory_region_name(self, address: SerializableAddress | int):
        for name, region in self.items():
            if type(region.size) is int:
                if (
                    type(region.start) is int
                    and region.start <= address < region.start + region.size
                ):
                    return name
            elif (
                type(region.end) is int
                and type(region.start) is int
                and region.start <= address < region.end
            ):
                return name
        return "unknown_memory_region"


class Pass:
    def __init__(
        self,
        function_rule_files: dict[str, dict[str, FunctionRuleEntry]],
        data_rules: dict[str, DataRuleEntry],
    ):
        self.function_rule_files: dict[str, dict[str, FunctionRuleEntry]] = (
            function_rule_files
        )
        self.data_rules: dict[str, DataRuleEntry] = data_rules


class Template:
    def __init__(
        self,
        name: str,
        memory_map: MemoryMap,
        data_types_path: Path,
        config: Config,
        dcomp: DistanceComputationInterface,
        additional_analysis: Callable[[Analyzer], None],
        passes: list[Pass],
        templates_dir: Path,
        template_name: str,
        include_dir: Path,
    ):
        self.name: str = name
        self.memory_map: MemoryMap = memory_map
        self.config: Config = config
        self.data_types_path: Path = data_types_path
        self.dcomp: DistanceComputationInterface = dcomp
        self.additional_analysis: Callable[[Analyzer], None] = additional_analysis
        self.passes: list[Pass] = passes
        self.templates_dir: Path = templates_dir
        self.template_name: str = template_name
        self.include_dir: Path = include_dir

    def apply_to_program(
        self, program: Program, task_monitor: TaskMonitor, flat_api: FlatProgramAPI
    ) -> MemoryMap:
        resolved = self.import_memory_map(program, task_monitor)
        import_data_types(self.data_types_path, program, task_monitor)
        apply_thunks(self.config.vector_table, flat_api)
        return resolved

    @staticmethod
    def select_template(
        templates_dir: Path, template_name: str, include_dir: Path
    ) -> Template:
        template_path = templates_dir / template_name

        with open(template_path / "memory_map.yaml") as f:
            raw: dict[str, Any] = yaml.safe_load(f)
            memory_map: MemoryMap = MemoryMap(
                **{name: fromdict(MemoryItem, item) for name, item in raw.items()}
            )
        with open(template_path / "config.yaml") as f:
            config = Config.from_yaml(f)
            assert type(config) is Config

        data_types_file = template_path / "types.h"

        passes: list[Pass] = []
        passes_dir = template_path / "passes"
        for folder in sorted(passes_dir.glob("*")):
            function_rules_dir = folder / "rules"
            data_rules_file = folder / "data.yaml"

            data_rules: dict[str, DataRuleEntry] = {}
            if data_rules_file.exists():
                with open(data_rules_file) as f:
                    raw = yaml.load(preprocess(f, include_dir), Loader=yaml.SafeLoader)
                    data_rules = {k: fromdict(DataRuleEntry, v) for k, v in raw.items()}

            function_rule_files: dict[str, dict[str, FunctionRuleEntry]] = {}
            for rule_file in sorted(function_rules_dir.glob("*.yaml")):
                with open(rule_file) as f:
                    raw = yaml.load(
                        preprocess(f, include_dir), Loader=yaml.SafeLoader
                    )  # note that this respects insertion order
                    function_rule_files[str(rule_file)] = {
                        k: fromdict(FunctionRuleEntry, v) for k, v in raw.items()
                    }

            passes.append(Pass(function_rule_files, data_rules))

        spec = importlib.util.spec_from_file_location(
            "analysis", template_path / "analysis.py"
        )
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules["analysis"] = mod
        spec.loader.exec_module(mod)
        dcomp: DistanceComputationInterface = mod.dcomp
        additional_analysis: Callable[[Analyzer], None] = mod.additional_analysis

        return Template(
            name=template_name,
            memory_map=memory_map,
            data_types_path=data_types_file,
            config=config,
            dcomp=dcomp,
            additional_analysis=additional_analysis,
            passes=passes,
            templates_dir=templates_dir,
            template_name=template_name,
            include_dir=include_dir,
        )

    @staticmethod
    def select_template_interactive(templates_dir: Path, include_dir: Path) -> Template:
        """
        Interactively select a template from available templates using arrow keys.

        Args:
            templates_dir: Path to templates directory

        Returns:
            Selected template name or None if skipped
        """

        if not templates_dir.exists():
            raise ValueError(f"Templates directory not found: {templates_dir}")

        # List available templates
        available_templates = sorted(
            [d.name for d in templates_dir.iterdir() if d.is_dir()]
        )

        if not available_templates:
            raise ValueError(f"No templates found in directory: {templates_dir}")

        # Build template choices with descriptions
        template_choices: list[tuple[str, str]] = []
        for template in available_templates:
            template_path = templates_dir / template
            readme = template_path / "README.md"

            # Try to read first line of README for description
            description = ""
            if readme.exists():
                with open(readme) as f:
                    description = next(f).strip()

            template_choices.append((template, f"{template} - {description}"))

        # Use prompt_select for arrow key navigation
        display_choices = [choice[1] for choice in template_choices]

        result_idx = prompt_select(
            "Select a template",  # (or choose 'Skip' to analyze without template)",
            display_choices,
            # allow_skip=True,
        )

        if result_idx is not None:
            selected_template = template_choices[result_idx][0]
            return Template.select_template(
                templates_dir, selected_template, include_dir
            )

        raise ValueError("No template selected")

    def import_memory_map(
        self, program: Program, task_monitor: TaskMonitor
    ) -> MemoryMap:
        target_memory = program.getMemory()

        mapped_bytes = 0

        # counterintuitively, we have to remove the default block
        ram = target_memory.getBlock("ram")
        target_memory.removeBlock(ram, task_monitor)

        binary_path = program.getExecutablePath()

        binary_data = None
        if binary_path:
            with open(binary_path, "rb") as f:
                binary_data = f.read()

        resolved_memory_map = MemoryMap()

        next_block = 0x0

        for block_name, block_data in self.memory_map.items():
            # Parse address from string
            start = next_block if block_data.start == "next" else block_data.start

            block_start = (
                program.getAddressFactory().getDefaultAddressSpace().getAddress(start)
            )

            if not block_data.size and block_data.initialized:
                assert binary_data
                assert type(block_data.file_offset) is int
                size = len(binary_data) - block_data.file_offset
            elif not block_data.size and block_data.end:
                size = block_data.end - start + 1
            else:
                assert type(block_data.size) is int
                size = block_data.size

            # Create new memory block
            if block_data.initialized:
                if binary_data is None:
                    raise ValueError(
                        "Binary data not available. This should never happen"
                    )

                assert block_data.file_offset is not None

                if block_data.file_offset + size <= len(binary_data):
                    block_bytes = binary_data[
                        block_data.file_offset : block_data.file_offset + size
                    ]
                    # Convert Python bytes to Java byte array for pyghidra
                else:
                    console.log(
                        f"    Warning: Binary file too small for block '{
                            block_name
                        }' (needs {block_data.file_offset + size} bytes, have {
                            len(binary_data)
                        })"
                    )
                    block_bytes = binary_data[block_data.file_offset :]

                java_bytes: JArray[JByte] = JArray(JByte)(block_bytes)  # pyright: ignore[reportCallIssue, reportUnknownVariableType]

                # Create initialized block
                # First create with zeros, then load from binary.
                # somehow necessary because createInitializedBlock doesn't
                # seem to load the binary data correctly directly from bytes
                new_block = target_memory.createInitializedBlock(
                    block_name,
                    block_start,
                    size,
                    0,  # fill byte (will be overwritten if binary data available)
                    task_monitor,
                    False,  # overlay
                )

                _ = new_block.putBytes(block_start, java_bytes)  # pyright: ignore[reportUnknownArgumentType]
                mapped_bytes += size
            else:
                assert type(size) is int
                # Create uninitialized block
                new_block = target_memory.createUninitializedBlock(
                    block_name,
                    block_start,
                    size,
                    False,  # overlay
                )

            # Set block properties
            new_block.setRead(block_data.read)
            new_block.setWrite(block_data.write)
            new_block.setExecute(block_data.execute)
            new_block.setVolatile(block_data.volatile)
            if block_data.comment:
                new_block.setComment(block_data.comment)

            next_block = start + size

            resolved_memory_map[block_name] = MemoryItem(
                start=start,
                size=size,
                end=start + size,
                file_offset=block_data.file_offset,
                read=block_data.read,
                write=block_data.write,
                execute=block_data.execute,
                volatile=block_data.volatile,
                initialized=block_data.initialized,
                comment=block_data.comment,
            )

        if binary_data and len(binary_data) > mapped_bytes:
            console.log(
                f"Warning: ({
                    len(binary_data) - mapped_bytes
                } bytes not written to memory)"
            )

        resolved_memory_map.total_mapped_bytes = mapped_bytes

        return resolved_memory_map

    def get_memory_region_name(
        self,
        address: SerializableAddress | int,
        resolved_memory_map: MemoryMap | None = None,
    ):
        # note: only works correctly with "next" or underspecified sizes
        # if using re-reuse create. summarize doesn't have a resolved map
        # at hand, so we fall back to the template's static declarations.
        return (
            resolved_memory_map.get_memory_region_name(address)
            if resolved_memory_map
            else self.memory_map.get_memory_region_name(address)
        )


def import_data_types(c_header_path: Path, program: Program, task_monitor: TaskMonitor):
    """
    Args:
        c_header: C Header as String
        target_program: Ghidra program object to import into
    """
    from ghidra.app.util.cparser.C import CParserUtils

    dtm = program.getDataTypeManager()

    CParserUtils.parseHeaderFiles(  # pyright: ignore[reportCallIssue]
        [],  # pyright: ignore[reportArgumentType] -- Array of open DataTypeManagers
        [str(c_header_path)],  # pyright: ignore[reportArgumentType] Array of header file paths
        [],  # pyright: ignore[reportArgumentType] Array of include directory paths
        [],  # pyright: ignore[reportArgumentType] Array of parse options
        dtm,  # Target DataTypeManager (program's DTM)
        task_monitor,  # TaskMonitor for progress
    )


def apply_thunks(vector_table: dict[int, str], flat_api: FlatProgramAPI):
    from ghidra.program.model.symbol import SourceType

    addr_factory = flat_api.getAddressFactory()

    for addr_int, name in vector_table.items():
        entry_addr = addr_factory.getDefaultAddressSpace().getAddress(addr_int)

        # Create the thunk function at the target
        func = flat_api.createFunction(entry_addr, name)
        if func:
            func.setSignatureSource(SourceType.IMPORTED)  # pyright: ignore[reportUnknownArgumentType]
