"""
MCP server exposing access to re-reuse analysis databases.
Writes are possible, but not persisted to disk.
"""

import functools
import inspect
import io
import json
import logging
import signal
import sys
import time
import traceback
from collections.abc import Callable
from contextlib import redirect_stdout
from datetime import datetime
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from .analyzer.records import AssemblyFunction, AssemblyInstruction, SerializableAddress
from .data_model import data_model
from .db import (
    DB,
    LoadedBinary,
    LoadedCall,
    LoadedData,
    LoadedFunction,
    LoadedReference,
)
from .db import (
    get_template as _get_template,
)
from .db import (
    record_rename as _record_rename,
)
from .shared.ui import console
from .templates.dcomp import DistanceComputationInterface

# Session logging — one file per server start.
log_dir = Path(".re-reuse-logs/")
log_dir.mkdir(parents=True, exist_ok=True)
log_file = log_dir / f"mcp_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
logger = logging.getLogger("re-reuse-mcp")
logger.setLevel(logging.INFO)
logger.addHandler(logging.FileHandler(log_file))


def logged_tool(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator that logs tool name and arguments before execution."""
    sig = inspect.signature(fn)

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any):
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
        logger.info(
            f"{fn.__name__}({', '.join(f'{k}={v!r}' for k, v in bound.arguments.items())})"
        )
        return fn(*args, **kwargs)

    return wrapper


mcp = FastMCP(
    "re-reuse",
    instructions="Binary analysis database. Call load_database first, "
    + "then use run_query/eval_expr to query. "
    + "Call get_data_model to see all available fields and types.",
)

databases: dict[str, DB] = {}
current_db: DB | None = None

# Persistent namespace for run_query/eval_expr — survives across calls.
query_namespace: dict[str, Any] = {}

# Stored last large result for pagination.
last_result: str | None = None

# Whether the audit hook has been installed.
_audit_hook_installed = False

# Flag to distinguish internal opens from query-initiated opens.
in_query = False

# Session-level rename file path (set once via set_rename_file).
rename_file: str | None = None


def audit_hook(event: str, args: tuple[Any, ...]) -> None:
    if not in_query:
        return

    BLOCKED_AUDIT_EVENTS = []

    if event in BLOCKED_AUDIT_EVENTS:
        raise PermissionError(f"Operation blocked in query: {event}")

    if event == "open" and len(args) >= 2:
        mode = args[1]
        if isinstance(mode, str) and not set(mode) <= {"r", "b", "t"}:
            raise PermissionError(
                f"File writes are not allowed in queries (mode={mode!r})"
            )


def serialize(obj: Any) -> Any:
    if isinstance(obj, (SerializableAddress, Path)):
        return str(obj)
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, set):
        return [serialize(v) for v in obj]  # pyright: ignore[reportUnknownVariableType]
    if isinstance(obj, dict):
        return {serialize(k): serialize(v) for k, v in obj.items()}  # pyright: ignore[reportUnknownVariableType]
    if isinstance(obj, (list, tuple)):
        return [serialize(v) for v in obj]  # pyright: ignore[reportUnknownVariableType]
    return obj


def paginate(full: str, limit: int, offset: int) -> str:
    """Return a page of a JSON string, storing the full result for later."""
    global last_result
    last_result = full
    end = offset + limit
    page = full[offset:end]
    truncated = end < len(full)
    if truncated:
        return (
            page
            + f"\n... (truncated at {end}/{
                len(full)
            } chars — use get_result_page to continue)"
        )
    return page


def _blocked_import(*_args: Any, **_kwargs: Any) -> None:
    raise PermissionError(
        "Imports are not allowed in queries. "
        + "The following modules are pre-imported in the namespace: "
        + "collections, re, itertools, statistics, dataclasses, math, functools, operator."
    )


SAFE_BUILTINS = {
    k: v
    for k, v in __builtins__.items()  # type: ignore[union-attr]
    if k != "__import__"
}
SAFE_BUILTINS["__import__"] = _blocked_import


def refresh_namespace() -> None:
    import collections
    import dataclasses
    import difflib
    import functools
    import itertools
    import math
    import operator
    import re
    import statistics

    import rapidfuzz

    query_namespace.update(
        {
            "__builtins__": SAFE_BUILTINS,
            "db": current_db,
            "databases": databases,
            "Path": Path,
            "SerializableAddress": SerializableAddress,
            "LoadedFunction": LoadedFunction,
            "LoadedBinary": LoadedBinary,
            "LoadedData": LoadedData,
            "LoadedCall": LoadedCall,
            "LoadedReference": LoadedReference,
            "AssemblyFunction": AssemblyFunction,
            "AssemblyInstruction": AssemblyInstruction,
            # Pre-imported safe modules (imports are blocked, so these
            # must be provided here)
            "collections": collections,
            "re": re,
            "itertools": itertools,
            "statistics": statistics,
            "dataclasses": dataclasses,
            "math": math,
            "functools": functools,
            "operator": operator,
            "rapidfuzz": rapidfuzz,
            "difflib": difflib,
            "compute_one_pair": _compute_one_pair,
        }
    )


# ── Tools ────────────────────────────────────────────────────────────────────


@mcp.tool()
@logged_tool
def load_database(analyses_dir: str, name: str) -> str:
    """Load all analyzed binaries from a directory containing .pickle files.

    Multiple databases can be loaded by calling this multiple times with
    different name values. The most recently loaded database is available
    as `db` in queries; all databases are in `databases[name]`.

    Tip: to load only a subset of binaries, point analyses_dir at a
    subdirectory (e.g. "analyses/fw73_proj" instead of "analyses/").
    """
    global current_db
    t0 = time.monotonic()
    new_db = DB(analyses_dir)
    load_time = time.monotonic() - t0
    db_name = name
    databases[db_name] = new_db
    current_db = new_db
    return json.dumps(
        {
            "status": "loaded",
            "db_name": db_name,
            "binary_count": len(new_db.binaries),
            "total_functions": len(new_db.all_functions),
            "load_time_s": round(load_time, 2),
            "all_databases": list(databases.keys()),
        }
    )


@mcp.tool()
@logged_tool
def list_binaries(db_name: str | None = None) -> str:
    """List all loaded binaries with function/data counts.

    If db_name is given, list only binaries from that database.
    Otherwise list binaries from all loaded databases.
    """
    if not databases:
        raise ValueError("No database loaded. Call load_database first.")

    dbs = (
        {db_name: databases[db_name]} if db_name and db_name in databases else databases
    )

    lines: list[str] = []
    for dn, db in dbs.items():
        lines.append(
            f"=== {dn} ({len(db.binaries)} binaries, {len(db.all_functions)} functions) ==="
        )
        for path, binary in db.binaries.items():
            lines.append(
                f"  {path.name}  funcs={len(binary.functions)}  data={len(binary.data)}"
            )
    return "\n".join(lines)


@mcp.tool()
@logged_tool
def get_data_model() -> str:
    """Return documentation of all available classes, fields, and types.

    Read this before writing queries with run_query or eval_expr.
    """
    return data_model


@mcp.tool()
@logged_tool
def run_query(
    code: str, result_limit: int = 100000, offset: int = 0, timeout: int = 0
) -> str:
    """Execute a Python snippet against the loaded database.

    Available variables:
      db: DB — the most recently loaded database
      databases: dict[str, DB] — all loaded databases keyed by name
      Path, SerializableAddress, LoadedFunction, LoadedBinary, LoadedData,
      LoadedCall, LoadedReference — utility types
      compute_one_pair(a, b, coefficients) — compute distance between two
        LoadedFunctions using the active dcomp (call set_dcomp tool first).
        coefficients is a dict[str, float] mapping metric names to weights.
        Returns a float in [0, 1].
        This can be slow and should not be done with many functions at once.
        Work in batches.
      record_rename: same as the record_rename tool, but available here to make it
        easier to work with in bulk.


    Pre-imported modules (imports are blocked; use these directly):
    collections, re, itertools, statistics, dataclasses, math, functools, operator,
    rapidfuzz, difflib.
    Imports of submodules are also blocked, use them directly.

    Named state persists across calls — define helper functions, accumulate
    results in variables, etc.

    Assign your result to `result`, or use print() — both are captured.
    If `result` is set, it is returned as JSON (with automatic serialization
    of Path, SerializableAddress, bytes). Otherwise, printed output is returned.

    Large results are truncated at result_limit chars (typical: ~93k functions
    produce ~500k chars for name-only listings). Use get_result_page
    to retrieve subsequent pages without re-running the query.

    File writes, subprocess calls, and network access are blocked. Use external tools
    if you want to do any of these.

    timeout: maximum execution time in seconds (0 = no limit).
    """
    global in_query

    if current_db is None:
        raise ValueError("No database loaded. Call load_database first.")

    refresh_namespace()

    global _audit_hook_installed
    if not _audit_hook_installed:
        sys.addaudithook(audit_hook)
        _audit_hook_installed = True

    query_namespace.pop("result", None)

    stdout_capture = io.StringIO()
    t0 = time.monotonic()

    def _timeout_handler(_signum, _frame):
        raise TimeoutError(f"Query exceeded {timeout}s timeout")

    old_handler = None
    old_alarm = 0
    if timeout > 0:
        old_handler = signal.signal(signal.SIGALRM, _timeout_handler)
        old_alarm = signal.alarm(timeout)

    try:
        in_query = True
        with redirect_stdout(stdout_capture):
            exec(code, query_namespace)
    except Exception:
        elapsed = time.monotonic() - t0
        return f"Error ({elapsed:.2f}s):\n{traceback.format_exc()}"
    finally:
        in_query = False
        if timeout > 0:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old_handler or signal.SIG_DFL)
            if old_alarm > 0:
                signal.alarm(old_alarm)

    elapsed = time.monotonic() - t0
    suffix = f"\n({elapsed:.2f}s)"

    if result := query_namespace.get("result"):
        full = json.dumps(serialize(result))
        return paginate(full, result_limit, offset) + suffix

    captured = stdout_capture.getvalue()
    if captured:
        return paginate(captured, result_limit, offset) + suffix

    return f"(no output — assign to `result` or use print()) ({elapsed:.2f}s)"


@mcp.tool()
@logged_tool
def get_result_page(offset: int, limit: int = 100000) -> str:
    """Retrieve a page from the last truncated run_query result.

    Use this after run_query indicates truncation to get subsequent chunks
    without re-running the query.
    """
    if last_result is None:
        raise ValueError("No stored result. Run a query first.")
    return paginate(last_result, limit, offset)


@mcp.tool()
@logged_tool
def set_rename_file(path: str) -> str:
    """Set the file path for recording renames. Must be called before record_rename.

    Can only be set once per session. The file will be created or appended to.
    """
    global rename_file
    if rename_file is not None:
        raise ValueError(
            f"Rename file already set to '{rename_file}'. Cannot change once set."
        )
    rename_file = path
    return json.dumps({"status": "ok", "rename_file": path})


@mcp.tool()
@logged_tool
def record_rename(
    binary_path: str, address: int, item_type: str, signature: str
) -> str:
    """Record a rename to be applied later via do-renames.
    Also sets the name in the DB.

    Requires set_rename_file to have been called first.


    Args:
        binary_path: Path or name of the binary containing the item.
        address: Address of the function or data item.
        item_type: Either "function" or "data".
        signature: The new signature to apply (e.g. "int foo(int a, int b)" for
            functions, or "uint32_t my_var" for data).
            Note that you can also rename and re-type parameters.
    """
    if rename_file is None:
        raise ValueError("No rename file set. Call set_rename_file first.")

    if item_type not in ("function", "data"):
        raise ValueError(f"item_type must be 'function' or 'data', got '{item_type}'")

    binary = find_binary_any_db(binary_path)

    if item_type == "function":
        item: LoadedFunction | LoadedData | None = next(
            (f for f in binary.functions.values() if f.addr == address), None
        )
    else:
        item = next((d for d in binary.data.values() if d.addr == address), None)

    if item is None:
        raise ValueError(
            f"{item_type} at address {address} not found in binary '{binary_path}'."
        )

    _record_rename(item, signature, filename=rename_file)

    item.signature = signature
    item.signature_history.append(signature)
    item.name = signature
    item.name_history.append(signature)

    return json.dumps(
        {
            "status": "recorded",
            "type": item_type,
            "signature": signature,
            "file": rename_file,
        }
    )


# Active dcomp and language (set via set_dcomp).
_active_dcomp: DistanceComputationInterface | None = None
_active_language: str | None = None
_active_template_name: str | None = None


@mcp.tool()
@logged_tool
def set_dcomp(binary_path: str) -> str:
    """Load the distance computation interface from a binary's template.

    This must be called before compute_one_pair. The dcomp and language
    are derived from the template associated with the given binary.

    Args:
        binary_path: Path or name of a loaded binary whose template to use.
    """
    global _active_dcomp, _active_language, _active_template_name

    binary = find_binary_any_db(binary_path)
    template = _get_template(binary)
    _active_dcomp = template.dcomp
    _active_language = template.config.language
    _active_template_name = binary.template_name

    return json.dumps(
        {
            "status": "ok",
            "template": _active_template_name,
            "language": _active_language,
        }
    )


@mcp.tool()
@logged_tool
def get_metric_names() -> str:
    """Return the metric names, K, and K_f from the active dcomp.

    Requires set_dcomp to have been called first. All metrics need to be set in order
    for distance computation to work.
    """
    if _active_dcomp is None:
        raise ValueError("No dcomp set. Call set_dcomp first.")

    return json.dumps(
        {
            "template": _active_template_name,
            "metric_names": _active_dcomp.metric_names,
        }
    )


def _compute_one_pair(
    a: LoadedFunction,
    b: LoadedFunction,
    coefficients: dict[str, float],
) -> float:
    if _active_dcomp is None or _active_language is None:
        raise ValueError("No dcomp set. Call set_dcomp tool first.")

    return _active_dcomp.compute_one_pair(
        coefficients, _active_language, a, b, fallthrough=True
    )


def find_binary_any_db(binary_path: str) -> LoadedBinary:
    """Find a binary across all loaded databases."""
    for db in databases.values():
        for path, binary in db.binaries.items():
            if str(path) == binary_path or path.name == binary_path:
                return binary
    raise ValueError(
        f"Binary '{binary_path}' not found in any loaded database. "
        + "Use list_binaries() to see available binaries."
    )


def run_mcp_server():
    console.file = sys.stderr
    mcp.run(transport="stdio")
