# pyright: reportImportCycles=false

import multiprocessing
import pickle
import re
import signal
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import kmedoids
import numpy as np
import numpy.typing as npt
from rapidfuzz.distance import Levenshtein

from ..analyzer.program_wrapper import get_bsim_vector_factory
from ..shared import auto_name_pattern
from ..shared.ui import console
from ..templates.dcomp import DistanceComputationInterface
from ..yaml import dump_scores
from .process import run_in_subprocess

if TYPE_CHECKING:
    from generic.lsh.vector import LSHVector

    from ..db import LoadedFunction


class MetricTensor:
    """Packed upper-triangular metric tensor: scores (T,K), significances (T,K),
    flags (T,K_f), and scalar n, where T = n*(n+1)/2."""

    def __init__(
        self,
        scores: npt.NDArray[np.float32],
        significances: npt.NDArray[np.float32],
        flags: npt.NDArray[np.bool_],
        n: int,
    ):
        self.scores: npt.NDArray[np.float32] = scores
        self.significances: npt.NDArray[np.float32] = significances
        self.flags: npt.NDArray[np.bool_] = flags
        self.n: int = n

    def save(self, path: Path):
        np.savez(
            path,
            scores=self.scores,
            significances=self.significances,
            flags=self.flags,
            n=np.array(self.n),
        )

    @staticmethod
    def load(path: Path) -> MetricTensor:
        data = np.load(path, mmap_mode="r")
        return MetricTensor(
            scores=data["scores"],
            significances=data["significances"],
            flags=data["flags"],
            n=int(data["n"]),
        )


def compute_metric_tensor(
    functions: list[LoadedFunction],
    dcomp: DistanceComputationInterface,
    language: str,
    advance: Callable[[], None],
) -> MetricTensor:
    """Compute all pairwise metric scores/significances/flags.

    Requires JVM (pyghidra) to be started for BSim vector deserialization.
    """
    import pyghidra

    _ = pyghidra.start()

    n = len(functions)

    # Deserialize all BSim vectors up front
    vector_factory = get_bsim_vector_factory(language)
    vectors: list[LSHVector | None] = []
    for func in functions:
        vectors.append(dcomp.get_bsim_vector(vector_factory, func.bsim_vector))

    T = n * (n + 1) // 2
    scores_packed = np.zeros((T, dcomp.K), dtype=np.float32)
    sig_packed = np.zeros((T, dcomp.K), dtype=np.float32)
    flags_packed = np.zeros((T, dcomp.K_f), dtype=np.bool_)

    i_indices, j_indices = np.triu_indices(n)

    for idx in range(len(i_indices)):
        i, j = int(i_indices[idx]), int(j_indices[idx])

        # BSim similarity
        vec_a, vec_b = vectors[i], vectors[j]
        if vec_a is None or vec_b is None:
            bsim_sim, bsim_conf = 0.0, 0.0
        else:
            bsim_sim, bsim_conf = dcomp.bsim_cosine_similarity(
                vec_a, vec_b, vector_factory
            )

        sc, si, fl = dcomp.precompute_pair(
            functions[i],
            functions[j],
            bsim_similarity=bsim_sim,
            bsim_confidence=bsim_conf,
        )
        scores_packed[idx] = sc
        sig_packed[idx] = si
        flags_packed[idx] = fl

        advance()

    return MetricTensor(scores_packed, sig_packed, flags_packed, n)


def subprocess_kmedoids(
    npy_path: Path,
    min_k: int,
    max_k: int,
    max_iter: int,
    result_queue: multiprocessing.Queue[kmedoids.DynkResult],
):
    """Subprocess target: run kmedoids clustering."""
    # Ignore SIGINT in child — parent handles cleanup
    _ = signal.signal(signal.SIGINT, signal.SIG_IGN)

    distance_matrix = np.load(npy_path, mmap_mode="r")

    result = kmedoids.dynmsc(
        diss=distance_matrix,
        medoids=max_k,
        minimum_k=min_k,
        max_iter=max_iter,
    )
    result_queue.put(result)


class SavedClustering:
    # Class that only contains information relevant for saving/loading clusterings
    # to avoid issues with pickling the full Clustering class
    # (which contains unpicklable function references and large distance matrices).
    def __init__(self, clustering: Clustering):
        self.name: str = clustering.name
        assert clustering.result is not None
        self.result: kmedoids.DynkResult = clustering.result
        self.scores: dict[str, Any] = clustering.scores
        self.pruning_threshold: int = clustering.pruning_threshold
        self.coefficients: dict[str, float] = clustering.coefficients
        self.clusters: dict[int, list[LoadedFunction]] = clustering.clusters
        self.pruned_clusters: dict[int, list[LoadedFunction]] = (
            clustering.pruned_clusters
        )

    def evaluate(self, functions: list[LoadedFunction]):
        """
        Evaluate clustering quality to enable grid search over distance functions.
        """
        cluster_scores: dict[int, ClusterScore] = {}
        clusters = list(self.clusters.items())

        for cluster_id, items in clusters:
            if len(items) == 1:
                func = items[0]
                cluster_scores[cluster_id] = ClusterScore(
                    functions=[
                        f"{func.name} ({func.name_history[-1]}) -- {func.binary.path}"
                    ],
                    num_functions=1,
                )
                continue

            # 1. Number of functions with the same name (modulo renamings)
            trails = re.compile(r"((?:(?:_i)|(?:_w\d))*)$")
            names: list[str] = []
            for func in items:
                # if the function was auto-named during analysis
                # and not later renamed, use the original name
                if auto_name_pattern.match(func.name_history[-1]):
                    names.append(trails.sub("", func.name))
                else:
                    names.append(trails.sub("", func.name_history[-1]))

            n_names = len(names)
            n_unique_names = len(set(names))
            name_score = 1.0 - (n_unique_names / n_names)
            if n_unique_names == 1 and n_names > 1:
                name_score = 1.0

            # 2. Average bytestring similarities
            bytestrings = [f.bytes for f in items]
            avg_dists: list[np.floating] = []
            for i, bs in enumerate(bytestrings):
                others = bytestrings[:i] + bytestrings[i + 1 :]
                avg_dists.append(
                    np.mean(
                        [
                            Levenshtein.distance(bs, other) / max(len(bs), len(other))
                            for other in others
                        ]
                    )
                )
            bytestring_score = float(1.0 - np.mean(avg_dists))

            # 2b. Average decompile similarities
            decompiles = [f.decompile for f in items]
            avg_decomp_dists: list[np.floating] = []
            for i, dc in enumerate(decompiles):
                others = decompiles[:i] + decompiles[i + 1 :]
                avg_decomp_dists.append(
                    np.mean(
                        [
                            Levenshtein.distance(dc, other)
                            / max(len(dc), len(other), 1)
                            for other in others
                        ]
                    )
                )
            decompile_score = float(1.0 - np.mean(avg_decomp_dists))

            # 3. Number of sets of strings that are the same
            string_sets = [str(sorted(f.strings)) for f in items]
            n_string_sets = len(string_sets)
            n_unique_string_sets = len(set(string_sets))
            string_set_score: float | None = (
                1.0 - (n_unique_string_sets / n_string_sets) + (1.0 / n_string_sets)
            )
            if n_unique_string_sets == 1 and string_sets[0] == "[]":
                string_set_score = None

            # 4. Number of functions that are from the same binary (less is better)
            binaries = [f.binary.path for f in items]
            binary_score = len(set(binaries)) / len(binaries)

            avg_byte_length = float(np.mean([len(f.bytes) for f in items]))
            avg_decompile_length = float(np.mean([len(f.decompile) for f in items]))

            cluster_scores[cluster_id] = ClusterScore(
                functions=[
                    f"{func.name} ({func.name_history[-1]}) -- {func.binary.path}"
                    for func in items
                ],
                num_functions=len(items),
                name_score=name_score,
                bytestring_score=bytestring_score,
                decompile_score=decompile_score,
                avg_byte_length=avg_byte_length,
                avg_decompile_length=avg_decompile_length,
                binary_score=binary_score,
                string_sets_score=string_set_score,
            )

        name_scores = [
            cluster.name_score
            for cluster in cluster_scores.values()
            if cluster.name_score is not None
        ]
        avg_name_score = np.mean(name_scores) if name_scores else 0.0
        bytestring_scores: list[float] = [
            cluster.bytestring_score
            for cluster in cluster_scores.values()
            if cluster.bytestring_score is not None
        ]
        bytestring_weights: list[float] = [
            cluster.avg_byte_length
            for cluster in cluster_scores.values()
            if cluster.bytestring_score is not None
            and cluster.avg_byte_length is not None
        ]
        avg_bytestring_score = (
            np.average(bytestring_scores, weights=bytestring_weights)
            if bytestring_scores
            else 0.0
        )

        decompile_scores: list[float] = [
            cluster.decompile_score
            for cluster in cluster_scores.values()
            if cluster.decompile_score is not None
        ]
        decompile_weights: list[float] = [
            cluster.avg_decompile_length
            for cluster in cluster_scores.values()
            if cluster.decompile_score is not None
            and cluster.avg_decompile_length is not None
        ]
        avg_decompile_score = (
            np.average(decompile_scores, weights=decompile_weights)
            if decompile_scores
            else 0.0
        )

        string_set_scores = [
            cluster.string_sets_score
            for cluster in cluster_scores.values()
            if cluster.string_sets_score is not None
        ]
        avg_string_sets_score = np.mean(string_set_scores) if string_set_scores else 0.0

        binary_scores = [
            cluster.binary_score
            for cluster in cluster_scores.values()
            if cluster.binary_score is not None
        ]
        avg_binary_score = np.mean(binary_scores) if binary_scores else 0.0

        n_singletons = len(
            [
                cluster
                for cluster in cluster_scores.values()
                if cluster.num_functions == 1
            ]
        )

        assert self.result

        total = float(
            (
                avg_name_score
                + avg_bytestring_score
                + avg_decompile_score
                + avg_string_sets_score
                + avg_binary_score
                + self.result.loss
            )
            / 6
        )
        # number of functions in (non-singleton, non-pruned clusters)
        # / num total functions
        penalty_term = len([f for _, c in clusters for f in c if len(c) > 1]) / len(
            functions
        )

        self.scores = {
            "medoid silhouette score": self.result.loss,
            "number of singletons": n_singletons,
            "number of clusters": len(self.clusters),
            "number of pruned clusters": len(self.pruned_clusters),
            "average name score": float(avg_name_score),
            "average bytestring score": float(avg_bytestring_score),
            "average decompile score": float(avg_decompile_score),
            "average string sets score": float(avg_string_sets_score),
            "average binary score": float(avg_binary_score),
            "total score": total,
            "total penalized": total * penalty_term,
            "coefficients": self.coefficients,
            "cluster results": cluster_scores,
        }

    def save(self, path: Path):
        if not self.result or not self.scores:
            console.log(
                f"[red]Error:[/red] No clustering results to save for {self.name}."
            )
            return

        # Save to YAML file
        with Path(f"{path}.yaml").open("w") as f:
            dump_scores(self.scores, f)

        with Path(f"{path}.pickle").open("wb") as f:
            pickle.dump(self, f)

        with Path(f"{path}_sc.pickle").open("wb") as f:
            # save scores only
            pickle.dump(self.scores, f)


@dataclass
class ClusterScore:
    num_functions: int
    functions: list[str]
    name_score: float | None = None
    bytestring_score: float | None = None
    decompile_score: float | None = None
    avg_byte_length: float | None = None
    avg_decompile_length: float | None = None
    binary_score: float | None = None
    string_sets_score: float | None = None


class Clustering:
    def __init__(
        self,
        name: str,
        clustering_path: Path,
        functions: list[LoadedFunction],
        coefficients: dict[str, float],
        use_precomputed: bool,
        pruning_threshold: int,
        dcomp: DistanceComputationInterface,
        metric_tensor: MetricTensor,
    ):
        self.name: str = name
        self.functions: list[LoadedFunction] = functions
        self.coefficients: dict[str, float] = coefficients
        self.clustering_path: Path = clustering_path
        self.result: kmedoids.DynkResult | None = None
        self.scores: dict[str, Any] = {}
        self.pruning_threshold: int = pruning_threshold
        self.dcomp: DistanceComputationInterface = dcomp
        self.clusters: dict[int, list[LoadedFunction]] = {}
        self.pruned_clusters: dict[int, list[LoadedFunction]] = {}

        self.npy_path: Path = clustering_path / name / "distance_matrix.npy"

        if use_precomputed and self.npy_path.exists():
            console.log("Using precomputed distance matrix.")
        else:
            self.npy_path.parent.mkdir(parents=True, exist_ok=True)
            self.compute_distance_matrix(metric_tensor)

    def compute_distance_matrix(self, metric_tensor: MetricTensor):
        """
        Compute pairwise distance matrix from pre-computed metric tensor.
        """
        coeff_vec = self.dcomp.get_coefficient_vector(self.coefficients)

        distances = self.dcomp.func_distance(
            coeff_vec,
            metric_tensor.scores,
            metric_tensor.significances,
            metric_tensor.flags,
            self.coefficients,
        )

        n = metric_tensor.n
        i_indices, j_indices = np.triu_indices(n)
        distance_matrix = np.zeros((n, n), dtype=np.float32)
        distance_matrix[i_indices, j_indices] = distances
        distance_matrix[j_indices, i_indices] = distances

        np.save(self.npy_path, distance_matrix)

    def perform(self, min_k: int, max_k: int, max_iter: int):
        # Run in subprocess so GIL-holding C code doesn't block progress bar updates
        result_queue: multiprocessing.Queue[kmedoids.DynkResult] = (
            multiprocessing.Queue()
        )
        _ = run_in_subprocess(
            subprocess_kmedoids,
            (
                self.npy_path,
                min_k,
                max_k,
                max_iter,
                result_queue,
            ),
        )
        self.result = result_queue.get()

        for idx, label in enumerate(self.result.labels):  # pyright: ignore[reportUnknownArgumentType, reportUnknownVariableType]
            if int(label) not in self.clusters:  # pyright: ignore[reportUnknownArgumentType]
                self.clusters[int(label)] = []  # pyright: ignore[reportUnknownArgumentType]

            self.clusters[label].append(self.functions[idx])

    def prune_clusters(self):
        for k, cluster in list(
            self.clusters.items()  # must materialize as list since we're deleting
        ):
            if len(cluster) >= self.pruning_threshold:
                self.pruned_clusters[k] = cluster
                del self.clusters[k]
