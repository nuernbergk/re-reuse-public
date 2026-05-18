from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, ClassVar

import numpy as np
import numpy.typing as npt

from ..analyzer.program_wrapper import get_bsim_vector_factory
from ..analyzer.records import FunctionRecord

if TYPE_CHECKING:
    from generic.lsh.vector import LSHVector, WeightedLSHCosineVectorFactory


class DistanceComputationInterface(ABC):
    vector_factory: WeightedLSHCosineVectorFactory | None

    metric_names: ClassVar[list[str]]

    K_f: ClassVar[int]  # number of flags
    K: ClassVar[int]  # = len(metric_names)

    @classmethod
    def get_coefficient_vector(
        cls,
        coefficients: dict[str, float],
    ) -> npt.NDArray[np.float32]:
        return np.array(
            [coefficients[name] for name in cls.metric_names],
            dtype=np.float32,
        )

    @staticmethod
    @abstractmethod
    def precompute_pair(
        a: FunctionRecord,
        b: FunctionRecord,
        bsim_sim: float,
        bsim_conf: float,
    ) -> tuple[
        npt.NDArray[np.float32], npt.NDArray[np.float32], npt.NDArray[np.bool_]
    ]: ...

    @staticmethod
    def bsim_cosine_similarity(
        vec_a: LSHVector,
        vec_b: LSHVector,
        vector_factory: WeightedLSHCosineVectorFactory,
    ) -> tuple[float, float]:
        """Compute BSim cosine similarity between two serialized LSHVectors.

        Returns (similarity, confidence) as floats. Similarity is in [0, 1],
        confidence is unbounded.
        """
        from generic.lsh.vector import VectorCompare  # type: ignore

        cmp = VectorCompare()
        similarity = vec_a.compare(vec_b, cmp)
        confidence = vector_factory.calculateSignificance(cmp)  # type: ignore
        return float(similarity), float(confidence)

    @staticmethod
    def get_bsim_vector(
        vector_factory: WeightedLSHCosineVectorFactory, xml: str
    ) -> LSHVector | None:
        """Restore an LSHVector from its XML serialization."""
        if xml == "":
            return None

        import java.io  # pyright: ignore[reportMissingImports]
        from ghidra.xml import NonThreadedXmlPullParserImpl

        parser = NonThreadedXmlPullParserImpl(
            java.io.ByteArrayInputStream(java.lang.String(xml).getBytes()),  # pyright: ignore[reportUnknownArgumentType]
            "vector",
            None,
            False,
        )

        vec = vector_factory.restoreVectorFromXml(parser)  # type: ignore
        parser.dispose()
        return vec

    @staticmethod
    @abstractmethod
    def func_distance(
        coeff_vec: npt.NDArray[np.float32],
        scores: npt.NDArray[np.float32],
        significances: npt.NDArray[np.float32],
        flags: npt.NDArray[np.bool_],
        fallthrough: bool = False,
    ) -> npt.NDArray[np.float32]:
        """Compute distances from pre-computed metric arrays.

        Args:
            coeff_vec: (K,) coefficient vector
            scores: (T, K) score arrays
            significances: (T, K) significance arrays
            flags: (T, K_f) flag arrays
            coefficients: dict of coefficient names to values
            fallthrough: if True, short-circuit to 0 when flags indicate a perfect match

        Returns:
            (T,) array of distances in [0, 1]
        """
        ...

    started: bool = False
    bsim_vec_cache: dict[str, LSHVector | None] | None = None

    def cache_bsim_vec(self, xml: str) -> LSHVector | None:
        if self.bsim_vec_cache is None:
            self.bsim_vec_cache = {}
        if xml not in self.bsim_vec_cache:
            self.bsim_vec_cache[xml] = self.get_bsim_vector(self.factory, xml)
        return self.bsim_vec_cache[xml]

    def compute_one_pair(
        self,
        coefficients: dict[str, float],
        language: str,
        a: FunctionRecord,
        b: FunctionRecord,
        fallthrough: bool = False,
    ) -> float:
        if not self.started:
            import pyghidra

            _ = pyghidra.start()

            self.factory: WeightedLSHCosineVectorFactory = get_bsim_vector_factory(
                language
            )
            self.started = True

        coeff_vec = self.get_coefficient_vector(coefficients)

        vec_a = self.cache_bsim_vec(a.bsim_vector)
        vec_b = self.cache_bsim_vec(b.bsim_vector)

        if vec_a is None or vec_b is None:
            bsim_sim, bsim_conf = 0.0, 0.0
        else:
            bsim_sim, bsim_conf = self.bsim_cosine_similarity(
                vec_a, vec_b, self.factory
            )

        scores, significances, flags = self.precompute_pair(a, b, bsim_sim, bsim_conf)

        return float(
            self.func_distance(
                coeff_vec,
                scores[np.newaxis],
                significances[np.newaxis],
                flags[np.newaxis],
                fallthrough,
            )[0]
        )
