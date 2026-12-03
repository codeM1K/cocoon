"""Time source. Components take a clock so tests can control time."""

from __future__ import annotations

import time
from collections.abc import Callable

Clock = Callable[[], int]


def system_clock() -> int:
    """Current time in integer Unix seconds."""
    return int(time.time())


class ManualClock:
    """A clock that only moves when told to (tests, simulations)."""

    def __init__(self, start: int = 1_796_000_000) -> None:
        self.t = start

    def __call__(self) -> int:
        return self.t

    def advance(self, seconds: int) -> None:
        self.t += seconds


DAY = 86_400
