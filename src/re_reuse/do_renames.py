import pickle
import re
from dataclasses import dataclass
from itertools import groupby
from pathlib import Path
from typing import TYPE_CHECKING, Literal, cast

from .analyzer.records import Binary, SerializableAddress
from .shared.ui import console


def parse_line(line: str) -> Rename:
    split: list[str] = line.split(":::")
    type = split[0]
    if type not in ["d", "f"]:
        raise ValueError(f"Invalid rename type: {type}")
    type = cast(Literal["d", "f"], type)

    full_name = split[1]
    split = split[2].split("->")
    addr = int(split[0].strip(), 16)
    sig = split[1].strip()

    project_name, binary_name = get_project_path(full_name)
    return Rename(
        type=type,
        project_name=project_name,
        binary_name=binary_name,
        addr=addr,
        signature=sig,
    )


def get_project_path(binary_name: str) -> tuple[str, str]:
    exp = re.compile(r"/[a-zA-Z0-9_+.]+:/")
    # project folder is what comes before this
    match = exp.search(binary_name)
    if match:
        project_folder = binary_name[: match.start()]
        return (project_folder), binary_name[match.end() - 1 :]
    else:
        raise ValueError(
            f"Could not parse project path from binary name: {binary_name}"
        )


@dataclass
class Rename:
    type: Literal["d", "f"]
    project_name: str
    binary_name: str
    addr: int
    signature: str


def do_renames(
    project_dir: str, rename_file: str = "renames.txt", analyses_dir: str | None = None
):
    import pyghidra

    from .analyzer.program_wrapper import ProgramWrapper
    from .shared import get_all_program_files

    _ = pyghidra.start()

    from ghidra.program.model.listing import Program

    renames: list[Rename] = []
    with Path(rename_file).open() as f:
        for line in f:
            renames.append(parse_line(line))

    grouped_by_proj = groupby(renames, key=lambda r: r.project_name)
    for group_name, group in grouped_by_proj:
        # open group_name ghidra proj

        project = pyghidra.open_project(Path(project_dir) / group_name, group_name)

        grouped_by_binary = groupby(group, key=lambda r: r.binary_name)
        domain_files = get_all_program_files(project.getProjectData().getRootFolder())
        analyses_base = Path(analyses_dir) / group_name if analyses_dir else None
        for binary_name, binary_group in grouped_by_binary:
            domain_file = next(
                (f for f in domain_files if f.getPathname() == binary_name), None
            )
            if not domain_file:
                raise FileNotFoundError(f"File {binary_name} not found in project!")

            program = domain_file.getDomainObject(project, True, False, None)  # pyright: ignore[reportArgumentType]
            if TYPE_CHECKING:
                program = cast(Program, program)

            program_wrapper = ProgramWrapper(
                program=program,
                mutable=True,
            )

            # Load analysis pickle if analyses_dir is provided
            binary: Binary | None = None
            pickle_path: Path | None = None
            if analyses_base:
                pickle_path = (
                    analyses_base
                    / (group_name + ":" + binary_name + "_analysis.pickle")
                )
                if pickle_path.exists():
                    with pickle_path.open("rb") as pf:
                        binary = pickle.load(pf)
                else:
                    console.log(
                        f"[yellow]Warning: no analysis pickle at {pickle_path}[/yellow]"
                    )

            for rename in binary_group:
                target = SerializableAddress(
                    rename.addr, width=program_wrapper.addr_width
                )

                functions = binary.functions if binary else {}
                data = binary.data if binary else {}

                try:
                    if rename.type == "d":
                        _ = program_wrapper.create_data_at(
                            target,
                            rename.signature,
                            data,
                        )
                    else:
                        _ = program_wrapper.apply_signature(
                            target,
                            rename.signature,
                            functions,
                        )
                    console.log(f"Applied rename: {rename.signature} at {target}")
                except Exception as e:
                    console.log(
                        f"[yellow]Skipping {rename.signature} at {target}: {e}[/yellow]"
                    )

            if binary and pickle_path:
                with pickle_path.open("wb") as pf:
                    pickle.dump(binary, pf)
                console.log(f"Saved updated analysis to {pickle_path}")

            program.save("Apply renamings", None)  # pyright: ignore[reportArgumentType]

        project.close()
