# pyright: reportImportCycles=false
import pickle
from pathlib import Path
from typing import TYPE_CHECKING, Literal

from ..yaml import dump
from .data_features import get_data_features
from .function_features import get_function_features
from .reporter import Reporter

if TYPE_CHECKING:
    from ghidra.program.model.listing import (
        Data,
        Function,
        Program,
    )


from ..shared.ui import console, task

if TYPE_CHECKING:
    from ..templates import DataRuleEntry, FunctionRuleEntry, MemoryMap, Pass, Template

from .data_rules import resolve_entry
from .function_rules import process_one_rule_file
from .program_wrapper import ProgramWrapper
from .records import (
    Binary,
    DataRecord,
    FunctionRecord,
    SerializableAddress,
    preserve_renames,
)


class Analyzer(ProgramWrapper):
    def __init__(
        self,
        program: Program,
        template: Template,
        project_name: str,
        binary_name: str,
        analyses_dir: Path,
        mutable: bool = False,
        memory_map: MemoryMap | None = None,
    ):
        super().__init__(
            program,
            mutable,
        )
        self.template: Template = template
        self.project_name: str = project_name
        self.binary_name: str = binary_name
        self.analyses_dir: Path = analyses_dir
        self.memory_map: MemoryMap | None = memory_map
        self.reporter: Reporter = (
            Reporter(report_same_names=True) if not self.mutable else Reporter()
        )

        self.functions: dict[SerializableAddress, FunctionRecord] = {}
        self.data: dict[SerializableAddress, DataRecord] = {}
        self.ran_once: bool = False

    def get_memory_region_name(self, address: SerializableAddress | int) -> str:
        return self.template.get_memory_region_name(address, self.memory_map)

    def run_one_pass(self, pass_rules: Pass | None):
        func_manager = self.program.getFunctionManager()
        functions: list[Function] = list(func_manager.getFunctions(True))

        defined_data: list[Data] = list(self.program.getListing().getDefinedData(True))

        if self.mutable or not self.ran_once:
            # only rerun proper ghidra analysis if it hasn't been run
            # or we're working with a mutable program
            with task("Analyzing data...", total=len(defined_data), indent=4) as (
                advance,
                _,
            ):
                for data in defined_data:
                    addr = SerializableAddress(data.getAddress())  # pyright: ignore[reportUnknownArgumentType, reportCallIssue]

                    with preserve_renames(self.data, addr):
                        self.data[addr] = get_data_features(self, data)

                    advance()

            with task("Analyzing functions...", total=len(functions), indent=4) as (
                advance,
                _,
            ):
                for function in functions:
                    addr = SerializableAddress(function.getEntryPoint())
                    with preserve_renames(self.functions, addr):
                        self.functions[addr] = get_function_features(
                            self, function, not self.mutable
                        )
                    advance()

            self.set_string_references()
            self.propagate_calls()

            self.ran_once = True

        if pass_rules:
            self.run_rules(pass_rules.function_rule_files)
            self.run_data(pass_rules.data_rules)

        self.template.additional_analysis(self)

    def analyze(self):
        with task(
            "Running passes...", total=len(self.template.passes) + 1, indent=2
        ) as (
            advance,
            _,
        ):
            for i, pass_rules in enumerate(self.template.passes):
                self.reporter.log_heading(f"Pass {i}", 12, line="#")
                self.reporter.log("", 0)
                self.run_one_pass(pass_rules)
                advance()
            # run one final analysis after all passes to get types etc right
            self.run_one_pass(None)

        output_dir = Path(self.analyses_dir) / self.project_name

        binary = Binary(
            Path(self.project_name) / self.binary_name,
            self.functions,
            self.data,
            templates_dir=self.template.templates_dir,
            template_name=self.template.template_name,
            include_dir=self.template.include_dir,
            memory_map=self.memory_map,
            addr_width=self.addr_width,
        )

        with task("Saving...", total=1, indent=2, indefinite=True) as (advance, _):
            # Save YAML file
            yaml_path = output_dir / (self.binary_name + "_analysis.yaml")
            yaml_path.parent.mkdir(parents=True, exist_ok=True)

            with yaml_path.open("w") as f:
                dump(
                    binary.to_dict(),
                    f,
                )

            # Save pickle file
            pickle_path = output_dir / (self.binary_name + "_analysis.pickle")
            with pickle_path.open("wb") as f:
                pickle.dump(binary, f)

            log_path = output_dir / (self.binary_name + "_analysis.log")
            with log_path.open("w") as f:
                _ = f.write(self.reporter.dump(self.functions))

            console.log(
                f"[green]✓[/green] Analysis written to: [bold]{output_dir}[/bold]"
            )

            if self.mutable:
                self.program.save("Apply rule-based names", self.monitor)

            advance()

    def propagate_calls(self):
        """
        Propagate func.calls to func.called_from
        """
        for func_record in self.functions.values():
            for call in func_record.calls:
                if call.callee_addr in self.functions:
                    self.functions[call.callee_addr].called_from.append(call)
                else:
                    console.log(
                        f"[yellow]Warning: {
                            call.callee_addr
                        } not found during call propagation[/yellow]"
                    )

    def set_string_references(self):
        # Get all strings in the program and find which functions reference them
        for data in self.data.values():
            if data.value_type == "str":
                for ref in data.read_by + data.written_by:
                    func_addr = ref.func_addr
                    if func_addr is not None and func_addr in self.functions:
                        assert type(data.value) is str
                        self.functions[func_addr].strings[data.addr] = data.value

    def rename_call_chain(
        self,
        func: FunctionRecord,
        signature: str,
        direction: Literal["up", "down", "both"],
        suffix: str = "",
        seen: set[SerializableAddress] | None = None,
    ) -> set[SerializableAddress]:
        """Rename all functions in the call chain of the given address."""
        if seen is None:
            seen = set()

        addr = func.addr

        if addr not in seen:
            seen.add(addr)

        if direction in ("up", "both"):
            # check for functions that only call this one function
            called_from_addrs = {
                self.functions[cf.caller_addr].addr
                for cf in self.functions[addr].called_from
                if cf.caller_addr not in seen  # prevent infinite recursion
                and [c.callee_addr for c in self.functions[cf.caller_addr].calls]
                == [addr]  # only accept when it only calls this function once
            }

            seen.update(called_from_addrs)

            for i, cf_addr in enumerate(called_from_addrs):
                s = suffix + f"_w{i}"
                _ = self.apply_signature(cf_addr, signature, self.functions, s)
                # recurse
                _ = self.rename_call_chain(
                    self.functions[cf_addr], signature, direction, s, seen
                )

        if direction in ("down", "both"):
            # check if this function only calls one function
            called_addrs = [
                c.callee_addr
                for c in self.functions[addr].calls
                if c.callee_addr not in seen  # prevent infinite recursion
            ]

            if len(called_addrs) == 1:
                seen.update(called_addrs)

                s = suffix + "_i"
                called_addr = called_addrs.pop()
                _ = self.apply_signature(called_addr, signature, self.functions, s)
                _ = self.rename_call_chain(
                    self.functions[called_addr], signature, direction, s, seen
                )

        return seen

    def run_rules(self, function_rule_files: dict[str, dict[str, FunctionRuleEntry]]):
        with task("Running rules...", total=len(function_rule_files), indent=4) as (
            advance,
            _,
        ):
            for file, rules in function_rule_files.items():
                self.reporter.log_heading(f"File {Path(file).name}:", 4, line="=")
                process_one_rule_file(self, rules)
                self.reporter.log("", 0)
                advance()

    def run_data(self, data_rules: dict[str, DataRuleEntry]):
        if len(data_rules) > 0:
            self.reporter.log_heading("Data rules", 4, line="=")

        with task("Running data rules...", total=len(data_rules), indent=4) as (
            advance,
            _,
        ):
            for key, entry in data_rules.items():
                resolved = resolve_entry(self, entry)
                for addr in resolve_entry(self, entry):
                    self.create_data_at(addr, entry.type, self.data)
                    self.reporter.log(f"{key}: Found {entry.type} at {addr}", 2)
                if resolved == []:
                    self.reporter.warn(key, 2, data=True)
                advance()
        self.reporter.log("", 0)
