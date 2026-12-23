"""
timing.py - a tiny stopwatch that measures how long each stage of a request takes.

Usage:
    timer = Timer()
    with timer.stage("checks"):
        ...do the firewall checks...
    with timer.stage("llm"):
        ...call the LLM...
    timings = timer.finish()   # -> Timings(checks_ms, llm_ms, total_ms)
"""

from contextlib import contextmanager
from time import perf_counter

from backend.schemas import Timings


class Timer:
    def __init__(self) -> None:
        self._start = perf_counter()
        self._stages = {"checks": 0.0, "llm": 0.0}

    @contextmanager
    def stage(self, name: str):
        """Measure the code inside the `with` block. Calling it again with the same name adds up."""
        began = perf_counter()
        try:
            yield
        finally:
            self._stages[name] += (perf_counter() - began) * 1000

    def finish(self) -> Timings:
        return Timings(
            checks_ms=round(self._stages["checks"], 2),
            llm_ms=round(self._stages["llm"], 2),
            total_ms=round((perf_counter() - self._start) * 1000, 2),
        )
