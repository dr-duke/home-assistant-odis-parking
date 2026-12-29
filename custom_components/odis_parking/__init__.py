"""ODIS Parking custom integration for Home Assistant."""
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry
    from homeassistant.core import HomeAssistant


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Create an isolated HA-managed HTTP session and perform the initial refresh."""
    from aiohttp import CookieJar
    from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME, Platform
    from homeassistant.helpers.aiohttp_client import async_create_clientsession

    from .api import OdisClient
    from .coordinator import ParkingCoordinator

    session = async_create_clientsession(hass, cookie_jar=CookieJar())
    try:
        client = OdisClient(entry.data[CONF_URL], entry.data[CONF_USERNAME], entry.data[CONF_PASSWORD], session)
        coordinator = ParkingCoordinator(hass, entry, client)
        await coordinator.async_config_entry_first_refresh()
        entry.runtime_data = (coordinator, session)
        await hass.config_entries.async_forward_entry_setups(entry, [Platform.SENSOR])
    except BaseException:
        await session.close()
        raise
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Remove entities and close the HTTP session only after successful unload."""
    from homeassistant.const import Platform

    if not await hass.config_entries.async_unload_platforms(entry, [Platform.SENSOR]):
        return False
    _, session = entry.runtime_data
    await session.close()
    return True
