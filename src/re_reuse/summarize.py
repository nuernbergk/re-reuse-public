from pathlib import Path

import pyghidra

from .analyzer import Analyzer
from .shared import get_all_program_files
from .shared.ui import console, prompt_multi_select, prompt_select, task
from .templates import Template


def select_and_open_project(project_dir: str):
    """List Ghidra projects, let user pick one, open it via pyghidra.

    Returns (project, files, project_name) or None if cancelled / nothing found.
    """
    project_path: Path = Path(project_dir)
    projects = [
        p.name
        for p in project_path.iterdir()
        if p.is_dir() and (p / f"{p.name}.gpr").exists()
    ]
    if not projects:
        console.print(f"[red]No Ghidra projects found in {project_path}[/red]")
        return None

    project_idx = prompt_select("Select Ghidra project:", projects)
    if project_idx is None:
        return None
    project_name = projects[project_idx]

    _ = pyghidra.start()
    project = pyghidra.open_project(
        str(project_path.absolute() / project_name), project_name
    )

    files = get_all_program_files(project.getProjectData().getRootFolder())
    if not files:
        console.print(f"[red]No binaries found in project {project_name}[/red]")
        project.close()
        return None

    return project, sorted(files, key=lambda f: f.name), project_name  # pyright: ignore[reportUnknownLambdaType]


def summarize(
    project_dir: str,
    analyses_dir: str,
    template: Template,
    run_rename_rules: bool,
):
    result = select_and_open_project(project_dir)
    if result is None:
        return
    project, files, project_name = result

    binary_idces = prompt_multi_select("Select binary:", list(map(str, files)))
    if binary_idces is None:
        return

    try:
        with task("Analyzing binaries...", total=len(binary_idces)) as (advance, _):
            for idx in binary_idces:
                console.log(f"Selected: {project_name} / {files[idx]}")

                selected_file = files[idx]
                program = selected_file.getDomainObject(project, True, False, None)  # pyright: ignore[reportArgumentType]

                try:
                    console.log(
                        f"[green]✓[/green] Program opened: [bold]{
                            program.getName()
                        }[/bold]"
                    )

                    analyzer = Analyzer(
                        program,
                        template,
                        project_name,
                        str(selected_file),
                        Path(analyses_dir),
                        mutable=run_rename_rules,
                        memory_map=None,
                    )
                    analyzer.analyze()
                finally:
                    program.release(project)

                advance()
    finally:
        project.close()
