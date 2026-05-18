# pyright: reportImportCycles=false
import hashlib
import pickle
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import mean
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from ..db import LoadedFunction
from ..shared import auto_name_pattern
from ..shared.ui import console, task
from ..templates import Template
from ..templates.dcomp import DistanceComputationInterface
from .internal import (
    Clustering,
    MetricTensor,
    SavedClustering,
    compute_metric_tensor,
)
from .search import RandomCoefficientSearch


def prune(f: LoadedFunction) -> bool:
    return bool(auto_name_pattern.match(f.name_history[-1])) and bool(
        auto_name_pattern.match(f.name)
    )


def process_config(
    idx: int | str,
    coefficients: dict[str, float],
    advance: Callable[[], None],
    *,
    name_prefix: str,
    clustering_path: Path,
    all_functions: list[LoadedFunction],
    skip_done: bool,
    redo_evaluation: bool,
    use_precomputed: bool,
    pruning_threshold: int,
    dcomp: DistanceComputationInterface,
    metric_tensor: MetricTensor,
    min_num_clusters: int,
    max_num_clusters: int,
):
    name = (
        f"{name_prefix}+c+{idx}" if isinstance(idx, str) else f"{name_prefix}+{idx:x}"
    )

    pickle_path = clustering_path / name / "clusters.pickle"
    if skip_done and pickle_path.exists():
        if redo_evaluation:
            with open(pickle_path, "rb") as f:
                try:
                    saved: SavedClustering = pickle.load(f)
                except Exception as _:
                    console.log(f"failed on {name}")
                    return
            saved.evaluate(all_functions)
            saved.save(
                clustering_path / name / "clusters",
            )
        advance()
        return

    with task(f"Clustering {name}...", indent=2, indefinite=True) as (
        _,
        set_total,
    ):
        clustering = Clustering(
            name=name,
            clustering_path=clustering_path,
            functions=all_functions,
            coefficients=coefficients,
            use_precomputed=use_precomputed,
            pruning_threshold=pruning_threshold,
            dcomp=dcomp,
            metric_tensor=metric_tensor,
        )

        clustering.perform(min_k=min_num_clusters, max_k=max_num_clusters, max_iter=100)
        clustering.prune_clusters()
        saved = SavedClustering(clustering)
        saved.evaluate(all_functions)
        saved.save(
            clustering_path / name / "clusters",
        )
        set_total(len(clustering.clusters))

    advance()


def clustering_workflow(
    analyses_dir: str,
    clustering_dir: str,
    template: Template,
    prune_functions: bool = False,
    use_precomputed: bool = False,
    skip_done: bool = False,
    redo_evaluation: bool = False,
    jobs: int = 1,
    stop_after: int = 1000,
    config_file: Path | None = None,
    m: float = 1.5,
):
    """
    Recursively scan analyses_dir for .pickle files and collect all function records.
    Calculate or load distance matrix between all functions.

    Args:
        analyses_dir: Directory containing analysis pickle files
        clustering_dir: Directory to save clustering output
        template: Template containing configuration
        prune_functions: If True, skip auto-named functions (FUN_xxxxxxxx)
        precomputed_distances: If True, load distance matrix from clustering_dir
    """
    from ..db import DB

    db = DB(analyses_dir)

    clustering_path = Path(clustering_dir)
    all_functions: list[LoadedFunction] = [
        f for f in db.all_functions if not prune_functions or not prune(f)
    ]
    functions_per_binary: dict[str, int] = {}

    for binary in db.binaries.values():
        functions_per_binary[str(binary.path)] = len(
            [
                f
                for f in binary.functions.values()
                if not prune_functions or not prune(f)
            ]
        )

    name_prefix = f"{db.name}+{'p' if prune_functions else 'f'}"
    # Pre-compute all pairwise metrics once (shared across all configs)
    metric_tensor_path = clustering_path / f"{name_prefix}+metric_tensor.npz"
    metric_tensor_path.parent.mkdir(parents=True, exist_ok=True)

    # Put clusterings in a subfolder for this M value
    clustering_path = clustering_path / f"M={m}"

    dcomp = template.dcomp

    if use_precomputed and metric_tensor_path.exists():
        console.log("Using precomputed metric tensor.")
        metric_tensor = MetricTensor.load(metric_tensor_path)
    else:
        n = len(all_functions)
        total = n * (n + 1) // 2
        with task("Computing metric tensor (BSim + all metrics)...", total=total) as (
            advance,
            _,
        ):
            metric_tensor = compute_metric_tensor(
                all_functions, dcomp, template.config.language, advance
            )
        metric_tensor.save(metric_tensor_path)
        console.log("Metric tensor saved.")

    rcs = RandomCoefficientSearch(template.config.coefficients)

    if config_file is not None:
        with open(config_file) as cf:
            coefficients: dict[str, float] = yaml.safe_load(cf)
        config_hash = hashlib.blake2b(
            yaml.safe_dump(coefficients, sort_keys=True).encode(), digest_size=8
        ).hexdigest()[:8]
        configs = [(config_hash, coefficients)]
        console.log(f"Using config from {config_file} (hash {config_hash})")
    else:
        configs = []
        for i, config in enumerate(rcs):
            if i >= stop_after:
                break
            configs.append(config)
        console.log(
            f"Trying {stop_after} similarity functions ({rcs.total} available)."
        )

    epsilon = template.config.epsilon
    pruning_threshold = len(functions_per_binary) + epsilon
    console.log(f"Pruning threshold: {pruning_threshold}")

    min_num_clusters = min(functions_per_binary.values())
    max_num_clusters = max(
        min_num_clusters, int(m * mean(functions_per_binary.values()))
    )
    console.log(
        f"Min num clusters: {min_num_clusters}, max num clusters: {
            max_num_clusters
        } (M={m})"
    )

    shared_kwargs = {
        "name_prefix": name_prefix,
        "clustering_path": clustering_path,
        "all_functions": all_functions,
        "skip_done": skip_done,
        "redo_evaluation": redo_evaluation,
        "use_precomputed": use_precomputed,
        "pruning_threshold": pruning_threshold,
        "dcomp": dcomp,
        "metric_tensor": metric_tensor,
        "min_num_clusters": min_num_clusters,
        "max_num_clusters": max_num_clusters,
    }

    try:
        with task("Processing configurations", total=len(configs)) as (advance, _):
            if jobs > 1:
                with ThreadPoolExecutor(max_workers=jobs) as executor:
                    for _ in executor.map(
                        lambda c: process_config(c[0], c[1], advance, **shared_kwargs),  # pyright: ignore[reportArgumentType, reportUnknownLambdaType, reportUnknownArgumentType]
                        configs,
                        buffersize=jobs,
                    ):
                        pass

            else:
                for idx, coefficients in configs:
                    process_config(idx, coefficients, advance, **shared_kwargs)  # pyright: ignore[reportArgumentType]
    except KeyboardInterrupt:
        console.log("\n[yellow]Interrupted.[/yellow]")
        raise
