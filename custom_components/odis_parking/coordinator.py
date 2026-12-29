"""One read-only data coordinator per configuration entry."""
from datetime import timedelta
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import InvalidAuth, OdisClient, OdisError
from .const import CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL, DOMAIN
from .models import ParkingSnapshot

_LOGGER = logging.getLogger(__name__)


class ParkingCoordinator(DataUpdateCoordinator[ParkingSnapshot]):
    """Share one polling session and one coherent snapshot among all sensors."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, client: OdisClient) -> None:
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=DOMAIN,
            update_interval=timedelta(seconds=entry.options.get(
                CONF_SCAN_INTERVAL, entry.data.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL))),
            always_update=False,
        )
        self.client = client

    async def _async_update_data(self) -> ParkingSnapshot:
        try:
            return await self.client.async_get_parking()
        except InvalidAuth:
            raise ConfigEntryAuthFailed("Portal rejected the login credentials") from None
        except OdisError as err:
            # OdisError messages are explicitly sanitized in the API client.
            raise UpdateFailed(str(err)) from None
