"""
Shared UI utilities and constants for re-reuse.

This module provides common UI components used across different modules:
- Rich console instance
- InquirerPy prompts
- Shared UI utilities
"""

import sys
import threading
from collections.abc import Callable, Generator
from contextlib import contextmanager
from typing import Any

from InquirerPy import inquirer
from InquirerPy.separator import Separator
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    TaskID,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)

# Global Rich console instance
# Shared across all modules for consistent output
console = Console()


progress: Progress | None = None
task_count: int = 0
completed_tasks: list[TaskID] = []
progress_lock: threading.Lock = threading.Lock()
MAX_VISIBLE_TASKS: int = 20


@contextmanager
def task(
    msg: str, total: int | None = None, indent: int = 0, indefinite: bool = False
) -> Generator[tuple[Callable[..., Any], Callable[[int], None]], Any]:
    global progress
    global task_count

    with progress_lock:
        if progress is None:
            progress = Progress(
                TextColumn("[bold blue]{task.description}"),
                BarColumn(),
                TaskProgressColumn(),
                MofNCompleteColumn(),
                TimeElapsedColumn(),
                TimeRemainingColumn(),
                console=console,
                refresh_per_second=8,
            )
            _ = progress.__enter__()

        # Remove oldest completed tasks if we have too many bars
        while len(completed_tasks) > 0 and len(progress.tasks) >= MAX_VISIBLE_TASKS:
            progress.remove_task(completed_tasks.pop(0))

        task_id = progress.add_task(
            " " * indent + msg, total=None if indefinite else total
        )
        task_count += 1

    def advance[T](val: T = None, /) -> T:  # type: ignore[assignment]
        assert progress
        progress.update(task_id, advance=1)
        return val

    def set_total(new_total: int):
        nonlocal total
        total = new_total
        assert progress
        progress.update(task_id, total=new_total)

    try:
        yield advance, set_total
    finally:
        if total is None:
            total = 1
        progress.update(task_id, completed=total, total=total)

        with progress_lock:
            completed_tasks.append(task_id)
            task_count -= 1
            if task_count == 0:
                progress.__exit__(*sys.exc_info())
                progress = None
                completed_tasks.clear()


def prompt_select(
    message: str, choices: list[str], allow_skip: bool = False
) -> int | None:
    """
    Prompt user to select a single choice using arrow keys.

    Returns:
        Index of selected choice or None if skipped/cancelled
    """
    display_choices: list[str | Separator] = list(choices)

    if allow_skip:
        display_choices.append(Separator())
        display_choices.append("Skip")

    try:
        result = inquirer.select(  # pyright: ignore[reportPrivateImportUsage]
            message=message,
            choices=display_choices,
            default=choices[0] if choices else None,
        ).execute()

        if result == "Skip":
            return None

        return choices.index(result)

    except KeyboardInterrupt:
        return None


def prompt_multi_select(message: str, choices: list[str]) -> list[int] | None:
    """
    Prompt user to select multiple choices using arrow keys and space bar.

    Returns:
        List of indices of selected choices or None if cancelled
    """
    try:
        results = inquirer.checkbox(  # pyright: ignore[reportPrivateImportUsage]
            message=message,
            choices=choices,
        ).execute()

        if not results:
            return None

        return [choices.index(r) for r in results]

    except KeyboardInterrupt:
        return None
