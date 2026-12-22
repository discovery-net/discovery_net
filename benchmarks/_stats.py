"""Timing statistics shared by the benchmark suites.

Pass raw trial times to `quartiles` in any order. Results use the same units
as the samples. Each suite chooses how to round them for its report.
"""

import statistics
from collections.abc import Sequence
from typing import NamedTuple


class Quartiles(NamedTuple):
    """The 25th, 50th and 75th percentiles of a timing sample."""

    p25: float
    median: float
    p75: float


def quartiles(samples: Sequence[float]) -> Quartiles:
    """Returns inclusive quartiles, repeating the sample for a single trial.

    Raises:
        ValueError: If there are no samples.
    """
    if not samples:
        raise ValueError("sorted_values must not be empty")
    if len(samples) == 1:
        return Quartiles(samples[0], samples[0], samples[0])
    return Quartiles(*statistics.quantiles(samples, n=4, method="inclusive"))
