"""Immutable parking readings, independent of Home Assistant."""
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Parking:
    """One active parking area returned by the API."""

    occupied: int
    total: int
    parking_id: str | None = None
    name: str | None = None

    @property
    def free(self) -> int:
        return max(0, self.total - self.occupied)

    @property
    def utilization(self) -> float | None:
        return round(100 * self.occupied / self.total, 1) if self.total else None


@dataclass(frozen=True, slots=True)
class ParkingSnapshot:
    """Snapshot of all accessible active parking areas."""

    parkings: tuple[Parking, ...]

    @property
    def occupied(self) -> int:
        return sum(row.occupied for row in self.parkings)

    @property
    def total(self) -> int:
        return sum(row.total for row in self.parkings)

    @property
    def free(self) -> int:
        return sum(row.free for row in self.parkings)

    @property
    def utilization(self) -> float | None:
        return round(100 * self.occupied / self.total, 1) if self.total else None

    def get(self, parking_id: str) -> Parking | None:
        return next((row for row in self.parkings if row.parking_id == parking_id), None)
