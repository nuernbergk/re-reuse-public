# pyright: reportUnknownArgumentType=false, reportUnknownVariableType=false
import code
import hashlib
import itertools
import pickle
import struct
import zlib
from collections.abc import Callable, Generator
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import numpy as np
import numpy.typing as npt

from ..analyzer.records import (
    Binary,
    Call,
    DataRecord,
    FunctionRecord,
    ReferenceRecord,
    SerializableAddress,
)
from ..clustering.search import MixedRadixRepresentation, RandomCoefficientSearch
from ..display import (
    display_clusterings,  # pyright: ignore[reportUnusedImport]  # noqa: F401
)
from ..do_renames import do_renames  # pyright: ignore[reportUnusedImport]  # noqa: F401
from ..shared.ui import task
from ..templates import Template
from ..templates.dcomp import DistanceComputationInterface

if TYPE_CHECKING:
    from generic.lsh.vector import LSHVector


class LoadedBinary(Binary):
    def __init__(self, binary: Binary):  # pyright: ignore[reportMissingSuperCall]
        self.__dict__.update(
            {k: v for k, v in binary.__dict__.items() if k not in ["functions", "data"]}
        )
        self.functions: dict[SerializableAddress, LoadedFunction] = {  # pyright: ignore[reportIncompatibleVariableOverride]
            addr: LoadedFunction(f, self) for addr, f in binary.functions.items()
        }
        self.data: dict[SerializableAddress, LoadedData] = {  # pyright: ignore[reportIncompatibleVariableOverride]
            addr: LoadedData(d, self) for addr, d in binary.data.items()
        }


type CallTree = dict[LoadedFunction, CallTree]


class LoadedReference(ReferenceRecord):
    def __init__(self, reference: ReferenceRecord, binary: LoadedBinary):  # pyright: ignore[reportMissingSuperCall]
        self.__dict__.update(reference.__dict__)
        self.binary: LoadedBinary = binary

    @property
    def from_func(self) -> LoadedFunction | None:
        return (
            self.binary.functions[addr]
            if (addr := self.func_addr) is not None
            else None
        )


class LoadedData(DataRecord):
    def __init__(self, data: DataRecord, binary: LoadedBinary):  # pyright: ignore[reportMissingSuperCall]
        self.__dict__.update(data.__dict__)
        self.binary: LoadedBinary = binary
        self.read_by: list[LoadedReference] = [  # pyright: ignore[reportIncompatibleVariableOverride]
            LoadedReference(r, binary) for r in data.read_by
        ]
        self.written_by: list[LoadedReference] = [  # pyright: ignore[reportIncompatibleVariableOverride]
            LoadedReference(r, binary) for r in data.written_by
        ]


class LoadedFunction(FunctionRecord):
    # Fields that are stored compressed and decompressed on first access.
    LAZY_FIELDS: frozenset[str] = frozenset({"decompile", "disassembly", "pcode_cfg"})

    def __init__(self, func_record: FunctionRecord, binary: LoadedBinary):  # pyright: ignore[reportMissingSuperCall]
        self.__dict__.update(func_record.__dict__)
        self.calls: list[LoadedCall] = [  # pyright: ignore[reportIncompatibleVariableOverride]
            LoadedCall(c, binary) for c in func_record.calls
        ]
        self.called_from: list[LoadedCall] = [  # pyright: ignore[reportIncompatibleVariableOverride]
            LoadedCall(c, binary) for c in func_record.called_from
        ]

        self.binary: LoadedBinary = binary

        # Compress heavy fields and remove them from __dict__
        self._compressed: dict[str, bytes] = {}
        for field in self.LAZY_FIELDS:
            value = self.__dict__.pop(field, None)
            if value is not None:
                self._compressed[field] = zlib.compress(
                    pickle.dumps(value, protocol=pickle.HIGHEST_PROTOCOL), level=1
                )

    def __getattr__(self, name: str) -> Any:
        if name in LoadedFunction.LAZY_FIELDS:
            blob = self._compressed.get(name)
            if blob is not None:
                return pickle.loads(zlib.decompress(blob))
            return None
        raise AttributeError(f"{type(self).__name__!r} has no attribute {name!r}")

    def trace_to_target(
        self,
        is_target: Callable[[LoadedCall, LoadedFunction], bool],
        direction: Literal["up", "down"],
        max_depth: int = 4,
    ) -> CallTree | None:
        if max_depth == 0:
            return None

        children: dict[LoadedFunction, CallTree] = {}

        for c in self.called_from if direction == "up" else self.calls:
            next_f = c.caller if direction == "up" else c.callee

            if not next_f or next_f in children:
                continue

            if is_target(c, next_f):
                children[next_f] = {}
            else:
                subtree = next_f.trace_to_target(is_target, direction, max_depth - 1)
                if subtree is not None:
                    children |= subtree

        return {self: children} if children else None


class LoadedCall(Call):
    def __init__(self, call: Call, binary: LoadedBinary):  # pyright: ignore[reportMissingSuperCall]
        self.__dict__.update(call.__dict__)
        self.binary: LoadedBinary = binary

    @property
    def caller(self) -> LoadedFunction | None:
        return self.binary.functions.get(self.caller_addr)

    @property
    def callee(self) -> LoadedFunction | None:
        return self.binary.functions.get(self.callee_addr)


def gen_db_name(pickle_files: list[Path]):
    h = hashlib.blake2b(digest_size=2)  # tiny digest size is fine here
    for pf in sorted(pickle_files):
        h.update(str(pf.resolve()).encode())
        h.update(struct.pack("d", pf.stat().st_mtime))
    return h.hexdigest()


class DB:
    def __init__(self, analyses_dir: str):
        analyses_path = Path(analyses_dir)

        self.binaries: dict[Path, LoadedBinary] = {}

        # Recursively find all .pickle files
        pickle_files = sorted(analyses_path.rglob("*.pickle"))

        self.name: str = gen_db_name(pickle_files)

        with task("Opening analyses....", total=len(pickle_files)) as (advance, _):
            for pickle_file in pickle_files:
                with pickle_file.open("rb") as f:
                    binary: Binary = pickle.load(f)
                    self.binaries[binary.path] = LoadedBinary(binary)
                advance()

    dcomp: DistanceComputationInterface | None = None
    lang: str | None = None
    mrr: MixedRadixRepresentation | None = None
    current_template: str | None = None

    # BSim vector cache, keyed by id(func). Cleared on template change.
    bsim_vec_cache: dict[int, LSHVector | None] | None = None

    # Cached precomputed metric tensors, coefficient-independent.
    # Each matrix has shape (n_as, n_bs, K) or (n_as, n_bs, K_f) for flags.
    cached_func_as_ids: tuple[int, ...] | None = None
    cached_func_bs: list[FunctionRecord] | None = None
    cached_func_bs_ids: tuple[int, ...] | None = None
    cached_scores: npt.NDArray[np.float32] | None = None
    cached_sigs: npt.NDArray[np.float32] | None = None
    cached_flags: npt.NDArray[np.bool_] | None = None

    def cache_bsim_vec(self, func: FunctionRecord) -> LSHVector | None:
        key = id(func)

        if TYPE_CHECKING:
            assert self.bsim_vec_cache

        if key not in self.bsim_vec_cache:
            assert self.dcomp
            self.bsim_vec_cache[key] = self.dcomp.get_bsim_vector(
                self.dcomp.factory, func.bsim_vector
            )
        return self.bsim_vec_cache[key]

    def build_tensor_cache(
        self,
        func_as: list[LoadedFunction],
        func_bs: list[LoadedFunction],
    ):
        """Precompute (scores, significances, flags) for all (a, b) pairs."""
        assert self.dcomp and self.lang

        if not self.dcomp.started:
            with task("Starting Ghidra", indefinite=True, total=1) as (
                advance,
                _,
            ):
                import pyghidra

                _ = pyghidra.start()
                from ..analyzer.program_wrapper import get_bsim_vector_factory

                self.dcomp.factory = get_bsim_vector_factory(self.lang)
                self.dcomp.started = True

        n_as = len(func_as)
        n_bs = len(func_bs)
        # Only show progress for functions not already cached
        uncached = [
            f
            for f in [*func_as, *func_bs]
            if not self.bsim_vec_cache or id(f) not in self.bsim_vec_cache
        ]
        if uncached:
            with task("Loading BSim vectors", total=len(uncached)) as (advance, _):
                for f in uncached:
                    advance(self.cache_bsim_vec(f))

        vecs_a = [self.cache_bsim_vec(fa) for fa in func_as]
        vecs_b = [self.cache_bsim_vec(fb) for fb in func_bs]

        all_scores = np.zeros((n_as, n_bs, self.dcomp.K), dtype=np.float32)
        all_sigs = np.zeros((n_as, n_bs, self.dcomp.K), dtype=np.float32)
        all_flags = np.zeros((n_as, n_bs, self.dcomp.K_f), dtype=np.bool_)

        for a_idx, (vec_a, func_a) in enumerate(zip(vecs_a, func_as, strict=True)):
            for b_idx, (vec_b, func_b) in enumerate(zip(vecs_b, func_bs, strict=True)):
                if vec_a is None or vec_b is None:
                    bsim_sim, bsim_conf = 0.0, 0.0
                else:
                    bsim_sim, bsim_conf = self.dcomp.bsim_cosine_similarity(
                        vec_a, vec_b, self.dcomp.factory
                    )

                sc, si, fl = self.dcomp.precompute_pair(
                    func_a, func_b, bsim_sim, bsim_conf
                )
                all_scores[a_idx, b_idx] = sc
                all_sigs[a_idx, b_idx] = si
                all_flags[a_idx, b_idx] = fl

        self.cached_func_as_ids = tuple(id(f) for f in func_as)
        self.cached_func_bs_ids = tuple(id(f) for f in func_bs)
        self.cached_scores = all_scores
        self.cached_sigs = all_sigs
        self.cached_flags = all_flags

    def get_all_under_threshold(
        self,
        func_as: list[LoadedFunction],
        threshold: float,
        coefficients: int | dict[str, float],
        filter_func: Callable[[LoadedFunction], bool] | None = None,
    ) -> Generator[tuple[LoadedFunction, float]]:
        assert func_as != []
        assert (  # there is only one template used here
            len({self.binaries[f.binary.path].template_name for f in func_as}) == 1
        )
        assert func_as[0].binary.path
        binary = self.binaries[func_as[0].binary.path]
        template_name = binary.template_name

        if (
            not self.dcomp
            or not self.lang
            or not self.mrr
            or self.current_template != template_name  # new template, reinitialize
        ):
            template = get_template(binary)

            self.dcomp, self.lang = template.dcomp, template.config.language
            self.mrr = MixedRadixRepresentation(template.config.coefficients)
            self.current_template = template_name
            self.bsim_vec_cache = {}

        if isinstance(coefficients, dict):
            coeff = coefficients
        else:
            coeff = self.mrr.combo_at(coefficients)

        func_bs = [
            f
            for f in self.all_functions
            if (not TYPE_CHECKING or f.binary.path in self.binaries)
            and self.binaries[f.binary.path].template_name == template_name
            and (filter_func is None or filter_func(f))
        ]

        # Rebuild tensor cache if func_as or func_bs changed
        func_as_ids = tuple(id(f) for f in func_as)
        func_bs_ids = tuple(id(f) for f in func_bs)
        if (
            self.cached_scores is None
            or self.cached_func_as_ids != func_as_ids
            or self.cached_func_bs_ids != func_bs_ids
        ):
            self.build_tensor_cache(func_as, func_bs)

        assert (
            self.cached_scores is not None
            and self.cached_sigs is not None
            and self.cached_flags is not None
        )

        coeff_vec = self.dcomp.get_coefficient_vector(coeff)

        # We have three matrices (n_as, n_bs, K), (n_as, n_bs, K), (n_as, n_bs, K_f).
        # These are reduced to a matrix (n_as, n_bs), where the entry M[i][j]
        # represents the distance of func_as[i] to func_bs[j].
        # This in then reduced by minimum on the n_as axis,
        # leaving us with a vector of size n_bs, where the entry V[j]
        # is the minimum of all M[i][j], i.e. the minimum distance of all func_as
        # to this particular function func_b.
        min_distances = self.dcomp.func_distance(
            coeff_vec,
            self.cached_scores,
            self.cached_sigs,
            self.cached_flags,
            fallthrough=True,
        ).min(axis=0)

        mask = min_distances <= threshold
        for idx in np.where(mask)[0]:
            yield func_bs[idx], float(min_distances[idx])

    def get_top_k(
        self,
        func_as: list[LoadedFunction],
        coefficient_idx: int | dict[str, float],
        k: int,
        filter_func: Callable[[LoadedFunction], bool] | None = None,
    ) -> list[tuple[LoadedFunction, float]]:
        results = list(
            self.get_all_under_threshold(
                func_as,
                1.0,
                coefficient_idx,
                filter_func,
            )
        )
        results.sort(key=lambda x: x[1])
        return results[:k]

    def get_top_k_per_binary(
        self,
        func_as: list[LoadedFunction],
        coefficient_idx: int | dict[str, float],
        k: int,
        filter_func: Callable[[LoadedFunction], bool] | None = None,
    ) -> dict[Path, list[tuple[LoadedFunction, float]]]:
        res_list = list(
            self.get_all_under_threshold(
                func_as,
                1.0,
                coefficient_idx,
                filter_func,
            )
        )
        results_by_binary: dict[Path, list[tuple[LoadedFunction, float]]] = {}

        for bin in self.binaries:
            results_by_binary[bin] = [r for r in res_list if r[0].binary.path == bin]
            results_by_binary[bin].sort(key=lambda x: x[1])
            results_by_binary[bin] = results_by_binary[bin][:k]
            if results_by_binary[bin] == []:
                del results_by_binary[bin]

        return results_by_binary

    def find_metrics_by_mutual_discoverability(
        self,
        known_list: list[LoadedFunction],
        k: int,
        n_samples: int,
        inverse: bool = False,
        restrict_to_known_binaries: bool = False,
        semantics: Literal["all", "any"] = "all",
    ) -> list[tuple[int, int]]:
        """Find distance functions under which known_set is mutually discoverable.

        For each sampled coefficient config, checks whether every function in
        known_set finds all others in its top-k. Returns the passing dfunc
        indices, their average coefficient config (or None if none pass),
        the min k that would have sufficed for any passing dfunc, and
        the max k that was needed across all passing dfuncs.

        semantics="all": a dfunc passes only if it works for every query function.
        semantics="any": a dfunc passes if it works for at least one query function.
        """
        assert known_list != []
        min_k = 1 if inverse else len(known_list) - 1
        assert k >= min_k, (
            f"k={k} is too small: need at least {min_k} to find "
            f"{
                'the excluded function' if inverse else 'the other functions in the set'
            }"
        )
        binary = self.binaries[known_list[0].binary.path]
        template = get_template(binary)
        rcs = RandomCoefficientSearch(template.config.coefficients)

        known_set = set(known_list)
        known_binaries = {f.binary.path for f in known_list}
        use_all = semantics == "all"

        # Collect all dfunc indices upfront
        dfuncs = [dfunc for dfunc, _ in itertools.islice(rcs, n_samples)]

        # "all": start undecided, fail fast on first miss → decided as failed
        # "any": start undecided, pass fast on first hit → decided as passed
        decided = [False] * len(dfuncs)
        passed = [False] * len(dfuncs)
        dfunc_max_k = [0] * len(dfuncs)

        for j, query_func in enumerate(known_list):
            n_undecided = sum(1 for d in decided if not d)
            query_set = {query_func} if not inverse else known_set - {query_func}
            expected = known_set - {query_func} if not inverse else {query_func}

            with task(
                f"Query {j + 1}/{len(known_list)}: {query_func.name} ({
                    Path(query_func.binary.path).name
                }) ({n_undecided} candidates)",
                total=n_undecided,
            ) as (advance, _):
                for idx, dfunc in enumerate(dfuncs):
                    if decided[idx]:
                        continue

                    results = self.get_top_k(
                        list(query_set),
                        dfunc,
                        k,
                        lambda f, qs=query_set: (
                            f not in qs
                            and (
                                not restrict_to_known_binaries
                                or f.binary.path in known_binaries
                            )
                        ),
                    )
                    result_funcs = {f for f, _ in results}

                    if expected <= result_funcs:
                        for rank, (f, _) in enumerate(results, 1):
                            if f in expected:
                                dfunc_max_k[idx] = max(dfunc_max_k[idx], rank)
                        if not use_all:  # "any": one success is enough
                            decided[idx] = True
                            passed[idx] = True
                    else:
                        if use_all:  # "all": one failure is enough
                            decided[idx] = True

                    advance()

        # For "all" semantics, undecided dfuncs survived all queries → passed
        if use_all:
            for idx in range(len(dfuncs)):
                if not decided[idx]:
                    passed[idx] = True

        # Collect passing dfuncs
        passing_dfuncs: list[tuple[int, int]] = []

        for idx, dfunc in enumerate(dfuncs):
            if not passed[idx]:
                continue
            passing_dfuncs.append((dfunc, dfunc_max_k[idx]))

        return passing_dfuncs

    @property
    def all_functions(self) -> list[LoadedFunction]:
        return [
            func
            for binary in self.binaries.values()
            for func in binary.functions.values()
        ]


def query_interactive(analyses_dir: str):
    db = DB(analyses_dir)
    code.interact(
        local={**globals(), "db": db},
        banner="Entering interactive query shell. Use 'exit()' to quit.",
        exitmsg="Exiting query shell.",
    )


def get_template(binary: Binary) -> Template:
    return Template.select_template(
        Path(binary.templates_dir),
        binary.template_name,
        Path(binary.include_dir),
    )


def record_rename(
    item: LoadedFunction | LoadedData,
    signature: str,
    filename: str = "renames.txt",
):
    """
    For use with do-renames.
    """
    rename = f"{'d' if type(item) is LoadedData else 'f'}:::{item.binary.path}:::{
        item.addr
    } -> {signature}"

    with open(filename, "a") as f:
        _ = f.write(rename + "\n")
