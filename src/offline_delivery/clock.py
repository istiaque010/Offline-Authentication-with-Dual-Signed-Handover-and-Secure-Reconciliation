"""Virtual clocks. All times are integer UTC seconds since the scenario epoch."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class VirtualClock:
    """Ground-truth simulation clock owned by the orchestrator."""

    now: int = 0

    def advance(self, seconds: int) -> int:
        if seconds < 0:
            raise ValueError("virtual time cannot move backwards")
        self.now += int(seconds)
        return self.now

    def set(self, t: int) -> None:
        self.now = int(t)


@dataclass
class LocalClockReading:
    """What an actor's device believes the time is.

    ``trusted`` models whether the device has a sufficiently trustworthy time source
    (e.g. monotonic counter anchored at last authenticated sync). ``uncertainty_s`` is the
    declared bound on skew. Actors never see the true time, only this reading.
    """

    value: int | None
    trusted: bool = True
    uncertainty_s: int = 0

    @classmethod
    def from_truth(cls, true_now: int, skew_s: int = 0, trusted: bool = True, uncertainty_s: int = 0):
        return cls(value=true_now + skew_s if trusted else None, trusted=trusted, uncertainty_s=uncertainty_s)
