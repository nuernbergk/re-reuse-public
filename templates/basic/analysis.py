import math
from collections.abc import Iterable
from enum import IntEnum
from typing import Any, ClassVar, override

import numpy as np
import numpy.typing as npt
from rapidfuzz.distance import Levenshtein
from re_reuse.analyzer import (
    Analyzer,
)
from re_reuse.analyzer.records import FunctionRecord, SerializableAddress
from re_reuse.templates.dcomp import (
    DistanceComputationInterface,
)


class M(IntEnum):
    # Similarity metrics
    matching_reads = 0
    matching_writes = 1
    matching_relative_jumps = 2
    matching_read_values = 3
    matching_comparisons = 4
    matching_returns = 5
    matching_jump_table_labels = 6
    matching_strings = 7
    called_with = 8
    byte_similarity = 9
    bsim_similarity = 10
    unweighted_bsim_similarity = 11
    decomp_similarity = 12
    function_size_ratio = 13
    fan_in_similarity = 14
    fan_out_similarity = 15
    comparison_types = 16
    jump_table_structure = 17
    calls_with = 18


class F(IntEnum):
    same_bytes = 0
    bsim_perfect = 1


class OffChipBLDistance(DistanceComputationInterface):
    metric_names: ClassVar[list[str]] = [m.name.replace("_", " ") for m in M]
    # Number of flags (not weighted, but can short-circuit to distance 0)
    K_f: ClassVar[int] = len(F)
    K: ClassVar[int] = len(M)

    @staticmethod
    @override
    def precompute_pair(
        a: FunctionRecord,
        b: FunctionRecord,
        bsim_similarity: float,
        bsim_confidence: float,
    ) -> tuple[npt.NDArray[np.float32], npt.NDArray[np.float32], npt.NDArray[np.bool_]]:
        """Compute all K metric scores and significances for one pair.

        Returns (scores, significances, flags) as numpy arrays.
        """
        sc = np.zeros(OffChipBLDistance.K, dtype=np.float32)
        si = np.zeros(OffChipBLDistance.K, dtype=np.float32)
        flags = np.zeros(OffChipBLDistance.K_f, dtype=np.bool_)

        # Flags
        if a.bytes == b.bytes:
            flags[F.same_bytes] = True

        if bsim_similarity >= 1.0:
            flags[F.bsim_perfect] = True

        # Similarities
        sc[M.matching_reads], si[M.matching_reads] = jaccard_sim(a.reads, b.reads)
        sc[M.matching_writes], si[M.matching_writes] = jaccard_sim(a.writes, b.writes)
        sc[M.matching_relative_jumps], si[M.matching_relative_jumps] = jaccard_sim(
            a.jumps_relative, b.jumps_relative
        )
        sc[M.matching_read_values], si[M.matching_read_values] = jaccard_sim(
            a.read_values.values(), b.read_values.values()
        )
        sc[M.matching_strings], si[M.matching_strings] = jaccard_sim(
            a.strings.values(), b.strings.values(), sparse=True
        )
        sc[M.matching_comparisons], si[M.matching_comparisons] = jaccard_sim(
            [
                v
                for cmp in a.comparisons
                for v in (cmp.lhs.value, cmp.rhs.value, cmp.lhs.addr, cmp.rhs.addr)
                if v is not None
            ],
            [
                v
                for cmp in b.comparisons
                for v in (cmp.lhs.value, cmp.rhs.value, cmp.lhs.addr, cmp.rhs.addr)
                if v is not None
            ],
        )
        sc[M.called_with], si[M.called_with] = jaccard_sim(
            [v for c in a.called_from for v in c.arg_values],
            [v for c in b.called_from for v in c.arg_values],
        )
        sc[M.matching_returns], si[M.matching_returns] = jaccard_sim(
            [arg.value for arg in a.returns if arg.value is not None],
            [arg.value for arg in b.returns if arg.value is not None],
        )
        sc[M.matching_jump_table_labels], si[M.matching_jump_table_labels] = (
            jaccard_sim(
                [label for jt in a.jump_tables for label in jt],
                [label for jt in b.jump_tables for label in jt],
            )
        )

        # Levenshtein similarities
        sc[M.byte_similarity], si[M.byte_similarity] = levenshtein_sim(a.bytes, b.bytes)
        sc[M.decomp_similarity], si[M.decomp_similarity] = levenshtein_sim(
            a.decompile, b.decompile
        )

        # BSim
        sc[M.bsim_similarity] = bsim_similarity
        si[M.bsim_similarity] = significance(
            max(bsim_confidence, 0)  # needs clamping as this might be negative
        )

        sc[M.unweighted_bsim_similarity] = bsim_similarity
        si[M.unweighted_bsim_similarity] = 1

        # Ratio similarities
        sc[M.function_size_ratio], si[M.function_size_ratio] = ratio_sim(
            len(a.bytes), len(b.bytes)
        )
        sc[M.fan_in_similarity], si[M.fan_in_similarity] = ratio_sim(
            len(a.called_from), len(b.called_from)
        )
        sc[M.fan_out_similarity], si[M.fan_out_similarity] = ratio_sim(
            len(a.calls), len(b.calls)
        )


        # Comparison types (multiset of opcodes)
        sc[M.comparison_types], si[M.comparison_types] = jaccard_sim(
            [cmp.type for cmp in a.comparisons],
            [cmp.type for cmp in b.comparisons],
        )

        # Jump table structure (number of cases per table)
        sc[M.jump_table_structure], si[M.jump_table_structure] = ratio_sim(
            sum(len(jt) for jt in a.jump_tables),
            sum(len(jt) for jt in b.jump_tables),
        )

        # Call argument values passed to callees
        sc[M.calls_with], si[M.calls_with] = jaccard_sim(
            [v for c in a.calls for v in c.arg_values],
            [v for c in b.calls for v in c.arg_values],
        )

        return sc, si, flags

    @staticmethod
    @override
    def func_distance(
        coeff_vec: npt.NDArray[np.float32],
        scores: npt.NDArray[np.float32],
        significances: npt.NDArray[np.float32],
        flags: npt.NDArray[np.bool_],
        coefficients: dict[str, float],
        fallthrough: bool = False,
    ) -> npt.NDArray[np.float32]:
        """Compute distances from pre-computed metric arrays.

        Args:
            scores: (..., K), significances: (..., K), flags: (..., K_f)
        Returns:
            (...) array of distances in [0, 1].
        """

        weighted_sig = coeff_vec * significances
        denominators = weighted_sig.sum(axis=-1)
        numerators = (coeff_vec * scores * significances).sum(axis=-1)

        safe_denom = np.where(denominators == 0, 1.0, denominators)
        distances = np.where(
            denominators == 0, 1.0, 1.0 - numerators / safe_denom
        ).astype(np.float32)

        if fallthrough:
            any_flag = flags.any(axis=-1)
            distances = np.where(any_flag, np.float32(0.0), distances)

        return distances


def significance(n: float, sparse: bool = False) -> float:
    """Significance from a data size: 0 when n=0, approaches 1 slowly via log."""
    if n == 0:
        return 0.0
    if sparse:
        return 1 - (1 / (n + 1))  # linear
    return 1 - (1 / (1 + math.log1p(n)))


def levenshtein_sim(
    a: bytes | str, b: bytes | str, sparse: bool = False
) -> tuple[float, float]:
    """Normalized Levenshtein similarity and significance."""
    distance = Levenshtein.distance(a, b)
    max_len = max(len(a), len(b), 1)
    sc = 1 - distance / max_len
    si = significance(min(len(a), len(b)), sparse=sparse)
    return sc, si


def ratio_sim(a: int, b: int, sparse: bool = False) -> tuple[float, float]:
    """Similarity of two non-negative counts as min/max ratio, plus significance."""
    if max(a, b) == 0:
        return 1.0, 0.0
    sc = min(a, b) / max(a, b)
    si = significance(min(a, b), sparse=sparse)
    return sc, si


def jaccard_sim(
    a: Iterable[Any], b: Iterable[Any], sparse: bool = False
) -> tuple[float, float]:
    set_a, set_b = set(a), set(b)
    union = set_a | set_b

    sc = len(set_a & set_b) / len(union) if union else 0.0
    si = significance(len(union), sparse=sparse)
    return sc, si


dcomp = OffChipBLDistance()
additional_analysis = lambda _: ...
