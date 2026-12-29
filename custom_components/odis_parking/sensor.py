"""Parking occupancy, free spaces, capacity and utilization sensors."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib

from homeassistant.components.sensor import SensorEntity, SensorEntityDescription, SensorStateClass
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import PERCENTAGE
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN, NAME
from .coordinator import ParkingCoordinator


@dataclass(frozen=True, kw_only=True)
class ParkingDescription(SensorEntityDescription):
    """Key is also the immutable reading attribute."""


SENSORS = (
    ParkingDescription(key="free", translation_key="free", icon="mdi:parking",
                       native_unit_of_measurement="spaces", state_class=SensorStateClass.MEASUREMENT),
    ParkingDescription(key="occupied", translation_key="occupied", icon="mdi:car-multiple",
                       native_unit_of_measurement="spaces", state_class=SensorStateClass.MEASUREMENT),
    ParkingDescription(key="total", translation_key="total", icon="mdi:counter",
                       native_unit_of_measurement="spaces", state_class=SensorStateClass.MEASUREMENT),
    ParkingDescription(key="utilization", translation_key="utilization", icon="mdi:chart-donut",
                       native_unit_of_measurement=PERCENTAGE, state_class=SensorStateClass.MEASUREMENT,
                       suggested_display_precision=1),
)
PARALLEL_UPDATES = 0


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry,
                            async_add_entities: AddEntitiesCallback) -> None:
    """Create aggregate sensors plus individual sensors only with stable API IDs."""
    coordinator, _ = entry.runtime_data
    async_add_entities([ParkingSensor(coordinator, entry.entry_id, d) for d in SENSORS])
    seen: set[str] = set()

    @callback
    def _add_new_parkings() -> None:
        # Never use the row index as an identity: if IDs are not supplied, only
        # publish aggregates. Newly discovered IDs get entities without a reload.
        if not coordinator.last_update_success or not coordinator.data:
            return
        new = []
        for parking in coordinator.data.parkings:
            if parking.parking_id is None or parking.parking_id in seen:
                continue
            seen.add(parking.parking_id)
            new.extend(ParkingSensor(coordinator, entry.entry_id, d,
                                     parking.parking_id, parking.name) for d in SENSORS)
        if new:
            async_add_entities(new)

    _add_new_parkings()
    entry.async_on_unload(coordinator.async_add_listener(_add_new_parkings))


class ParkingSensor(CoordinatorEntity[ParkingCoordinator], SensorEntity):
    """A measurement derived from the one immutable coordinator snapshot."""

    _attr_has_entity_name = True

    def __init__(self, coordinator: ParkingCoordinator, entry_id: str,
                 description: ParkingDescription, parking_id: str | None = None,
                 parking_name: str | None = None) -> None:
        super().__init__(coordinator)
        self.entity_description = description
        self._parking_id = parking_id
        # Do not expose portal origin, account name or raw parking ID in entity IDs.
        suffix = hashlib.sha256(parking_id.encode()).hexdigest()[:32] if parking_id is not None else "all"
        self._attr_unique_id = f"{entry_id}_{suffix}_{description.key}"
        name = NAME if parking_id is None else parking_name or f"Parking {suffix[:6]}"
        self._attr_device_info = DeviceInfo(identifiers={(DOMAIN, f"{entry_id}_{suffix}")},
                                            name=name, manufacturer="ODIS", entry_type=DeviceEntryType.SERVICE)

    @property
    def _reading(self):
        data = self.coordinator.data
        if data is None or self._parking_id is None:
            return data
        return data.get(self._parking_id)

    @property
    def available(self) -> bool:
        return super().available and self._reading is not None

    @property
    def native_value(self) -> int | float | None:
        reading = self._reading
        return getattr(reading, self.entity_description.key) if reading is not None else None
