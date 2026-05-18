import multiprocessing
from collections.abc import Callable
from typing import Any


def run_in_subprocess(
    target: Callable[..., Any],
    args: tuple[Any, ...],
):
    """Run a function in a subprocess.
    Ensures the child process is cleaned up on exceptions."""
    process = multiprocessing.Process(target=target, args=args)
    process.start()
    try:
        while process.is_alive():
            process.join(timeout=0.1)
        if process.exitcode != 0:
            raise RuntimeError(f"Subprocess exited with code {process.exitcode}")
    except BaseException:
        if process.is_alive():
            process.terminate()
            process.join(timeout=0.1)
            if process.is_alive():
                process.kill()
        raise
