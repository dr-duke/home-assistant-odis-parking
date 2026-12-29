"""UI setup, reauthentication and polling options."""
from __future__ import annotations

import hashlib
from typing import Any

from aiohttp import CookieJar
import voluptuous as vol

from homeassistant import config_entries
from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME
from homeassistant.core import callback
from homeassistant.helpers import selector
from homeassistant.helpers.aiohttp_client import async_create_clientsession

from .api import InvalidAuth, InvalidPortalUrl, OdisClient, OdisError, normalize_origin
from .const import CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL, DOMAIN, MAX_SCAN_INTERVAL, MIN_SCAN_INTERVAL, NAME

PASSWORD_SELECTOR = selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD))
INTERVAL_VALIDATOR = vol.All(vol.Coerce(int), vol.Range(min=MIN_SCAN_INTERVAL, max=MAX_SCAN_INTERVAL))


class OdisConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Create one configuration entry per portal/account, without putting either in its title."""

    VERSION = 1

    async def _async_validate(self, data: dict[str, Any]) -> None:
        """Validate the credentials AND the parking endpoint with a private temporary session."""
        session = async_create_clientsession(self.hass, auto_cleanup=False, cookie_jar=CookieJar())
        try:
            client = OdisClient(data[CONF_URL], data[CONF_USERNAME], data[CONF_PASSWORD], session)
            await client.async_get_parking()
        finally:
            await session.close()

    async def async_step_user(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        if user_input is not None:
            data = dict(user_input)
            try:
                data[CONF_URL] = normalize_origin(data[CONF_URL])
                if not data[CONF_USERNAME].strip() or not data[CONF_PASSWORD]:
                    raise InvalidAuth("Empty credentials")
                data[CONF_USERNAME] = data[CONF_USERNAME].strip()
                unique_id = hashlib.sha256((data[CONF_URL] + "\0" + data[CONF_USERNAME]).encode()).hexdigest()
                await self.async_set_unique_id(unique_id)
                self._abort_if_unique_id_configured()
                await self._async_validate(data)
            except InvalidPortalUrl:
                errors[CONF_URL] = "invalid_url"
            except InvalidAuth:
                errors["base"] = "invalid_auth"
            except OdisError:
                errors["base"] = "cannot_connect"
            else:
                return self.async_create_entry(title=NAME, data=data)

        schema = vol.Schema({
            vol.Required(CONF_URL, description={"suggested_value": (user_input or {}).get(CONF_URL, "")}): str,
            vol.Required(CONF_USERNAME, description={"suggested_value": (user_input or {}).get(CONF_USERNAME, "")}): str,
            vol.Required(CONF_PASSWORD): PASSWORD_SELECTOR,
            vol.Optional(CONF_SCAN_INTERVAL, default=(user_input or {}).get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)):
                INTERVAL_VALIDATOR,
        })
        return self.async_show_form(step_id="user", data_schema=schema, errors=errors)

    async def async_step_reauth(self, entry_data: dict[str, Any]):
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(self, user_input: dict[str, Any] | None = None):
        entry = self._get_reauth_entry()
        errors: dict[str, str] = {}
        if user_input is not None:
            data = {**entry.data, CONF_PASSWORD: user_input[CONF_PASSWORD]}
            try:
                if not data[CONF_PASSWORD]:
                    raise InvalidAuth("Empty password")
                await self._async_validate(data)
            except InvalidAuth:
                errors["base"] = "invalid_auth"
            except OdisError:
                errors["base"] = "cannot_connect"
            else:
                return self.async_update_reload_and_abort(entry, data_updates={CONF_PASSWORD: data[CONF_PASSWORD]})
        return self.async_show_form(step_id="reauth_confirm", errors=errors,
                                    data_schema=vol.Schema({vol.Required(CONF_PASSWORD): PASSWORD_SELECTOR}))

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return OdisOptionsFlow()


_OptionsFlowBase = getattr(config_entries, "OptionsFlowWithReload", config_entries.OptionsFlow)


class OdisOptionsFlow(_OptionsFlowBase):
    """Adjust the polling interval without altering credentials."""

    automatic_reload = True

    async def async_step_init(self, user_input=None):
        if user_input is not None:
            return self.async_create_entry(title="", data=user_input)
        current = self.config_entry.options.get(CONF_SCAN_INTERVAL,
                  self.config_entry.data.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL))
        return self.async_show_form(step_id="init", data_schema=vol.Schema({
            vol.Required(CONF_SCAN_INTERVAL, default=current): INTERVAL_VALIDATOR,
        }))
