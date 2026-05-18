from collections.abc import Generator
from random import Random


class MixedRadixRepresentation:
    def __init__(self, coefficients_template: dict[str, list[float]]):
        self.keys: list[str] = list(coefficients_template.keys())
        self.choices: list[list[float]] = [coefficients_template[k] for k in self.keys]
        self.sizes: list[int] = [len(c) for c in self.choices]
        self.total: int = 1
        for s in self.sizes:
            self.total *= s

    def combo_at(self, flat_index: int) -> dict[str, float]:
        """Decompose a flat index into a specific combination."""
        combo: dict[str, float] = {}
        remaining = flat_index
        for key, choices, size in zip(self.keys, self.choices, self.sizes, strict=True):
            remaining, idx = divmod(remaining, size)
            combo[key] = choices[idx]
        return combo

    def get_index_from_config(self, config: dict[str, float]) -> int:
        """Compute the flat index for a given coefficient configuration."""
        flat_index = 0
        multiplier = 1
        for key, choices, size in zip(self.keys, self.choices, self.sizes, strict=True):
            value = config[key]
            idx = choices.index(value)
            flat_index += idx * multiplier
            multiplier *= size
        assert self.combo_at(flat_index) == config
        return flat_index


class RandomCoefficientSearch(MixedRadixRepresentation):
    """Yields coefficient combinations in random order, without duplicates.

    Computes len() as the product of per-key choice counts (no materialisation).
    Iteration picks random flat indices, converts each to a combination via
    mixed-radix decomposition, and skips already-seen indices.
    """

    def __init__(
        self,
        coefficients_template: dict[str, list[float]],
        seed: int = 42,  # having a fixed seed allows reproducibility
    ):
        super().__init__(coefficients_template)
        self.rng: Random = Random(seed)

    def __iter__(self) -> Generator[tuple[int, dict[str, float]]]:
        # Lazy Fisher-Yates: O(1) per yield, O(k) memory for k items yielded.
        # Only stores performed swaps, not the full index range.
        swaps: dict[int, int] = {}
        for i in range(self.total):
            j = self.rng.randrange(i, self.total)
            val = swaps.pop(j, j)
            if j != i:
                swaps[j] = swaps.get(i, i)
            yield val, self.combo_at(val)
