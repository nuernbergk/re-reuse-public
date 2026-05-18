from pathlib import Path
from typing import TYPE_CHECKING

import pyghidra

from .analyzer import Analyzer
from .shared.ui import console, task
from .templates import Template

if TYPE_CHECKING:
    from ghidra.framework.model import Project


def open_or_create_project(project_dir: str, project_name: str) -> Project:
    project_path = Path(project_dir)
    (project_path / project_name).mkdir(parents=True, exist_ok=True)

    _ = pyghidra.start()
    return pyghidra.open_project(
        str((project_path / project_name).absolute()),
        project_name,
        create=True,
    )


def import_and_analyze_binary(
    project: Project,
    binary_path: Path,
    project_name: str,
    template: Template,
    analyses_dir: str,
):
    if not binary_path.exists():
        raise FileNotFoundError(f"Binary file '{binary_path}' does not exist")

    with task(f"Processing {binary_path.name}...", total=4, indent=2) as (advance, _):
        with task(
            f"Importing {binary_path.name}...", total=1, indefinite=True, indent=4
        ):
            # Import with "Apply Processor Defined Labels" disabled so Ghidra
            # doesn't place the vector table at 0x0 (our binaries have it at
            # a different offset, preceded by a header).
            loader = (
                pyghidra.program_loader()
                .project(project)
                .source(str(binary_path.absolute()))
                .language(template.config.language)
                .compiler(template.config.compiler)
                .addLoaderArg("-loader-applyLabels", "false")
            )
            with loader.load() as load_results:  # pyright: ignore[reportUnknownVariableType]
                load_results.save(pyghidra.task_monitor())

        advance()

        domain_file = project.getProjectData().getRootFolder().getFile(binary_path.name)
        program = domain_file.getDomainObject(project, True, False, None)  # pyright: ignore[reportArgumentType]

        try:
            from ghidra.program.flatapi import FlatProgramAPI
            from ghidra.util.task import ConsoleTaskMonitor

            task_monitor = ConsoleTaskMonitor()
            flat_api = FlatProgramAPI(program)

            with pyghidra.transaction(program, "Apply template and analyze"):
                with task(
                    f"Applying template ({binary_path.name})...",
                    total=1,
                    indefinite=True,
                    indent=4,
                ):
                    memory_map = template.apply_to_program(
                        program, task_monitor, flat_api
                    )

                advance()

                from ghidra.program.model.listing import (  # type: ignore
                    Program as GhidraProgram,
                )
                from ghidra.program.util import GhidraProgramUtilities  # type: ignore

                with task(
                    f"Running Ghidra Auto-Analysis ({binary_path.name})...",
                    total=1,
                    indefinite=True,
                    indent=4,
                ):
                    analysis_options = program.getOptions(
                        GhidraProgram.ANALYSIS_PROPERTIES
                    )
                    analysis_options.setBoolean("Decompiler Parameter ID", True)
                    analysis_options.setBoolean(
                        "Shared Return Calls.Assume Contiguous Functions Only",
                        True,  # super important to get useful decompile on ARM,
                        # otherwise weird thunk-like behavior
                    )
                    analysis_options.setBoolean(
                        "Shared Return Calls.Allow Conditional Jumps", True
                    )
                    flat_api.analyzeAll(program)

                    GhidraProgramUtilities.markProgramAnalyzed(program)

                advance()

            program.save("Import and analyze", None)  # pyright: ignore[reportArgumentType]

            analyzer = Analyzer(
                program,
                template,
                project_name,
                str(domain_file),
                Path(analyses_dir),
                mutable=True,
                memory_map=memory_map,
            )

            analyzer.analyze()

            advance()
        finally:
            program.release(project)


def create_project_from_binaries(
    binary_paths: list[Path],
    project_name: str,
    project_dir: str,
    template: Template,
    analyses_dir: str,
):
    if not binary_paths:
        console.log("[yellow]No binaries to process[/yellow]")
        return

    seen_names: set[str] = set()
    for p in binary_paths:
        if p.name in seen_names:
            raise ValueError(
                f"Duplicate binary name '{
                    p.name
                }' in input — Ghidra requires unique DomainFile names within a project"
            )
        seen_names.add(p.name)

    project = open_or_create_project(project_dir, project_name)

    try:
        with task(
            f"Creating project '{project_name}' ({len(binary_paths)} binaries)...",
            total=len(binary_paths),
        ) as (advance, _):
            for binary_path in binary_paths:
                import_and_analyze_binary(
                    project,
                    binary_path,
                    project_name,
                    template,
                    analyses_dir,
                )
                advance()
    finally:
        project.close()


def create_project_from_binary(
    binary_name: str,
    project_name: str,
    project_dir: str,
    template: Template,
    analyses_dir: str,
):
    create_project_from_binaries(
        [Path(binary_name)],
        project_name,
        project_dir,
        template,
        analyses_dir,
    )
