# ODIS Parking for Home Assistant

Experimental, read-only custom integration. It reads active parking occupancy from an ODIS portal using the same login protocol as its web client. No browser, add-on, external API key, MQTT broker or third-party bridge is needed. It uses Home Assistant's existing `aiohttp` and `yarl` dependencies.

## Installation

Target: Home Assistant Core 2025.12 or newer. This is an initial release: the asynchronous API client was tested against a synthetic HTTPS portal; the synchronous prototype was verified against a real portal; a complete Home Assistant installation test is still needed.

1. Copy `custom_components/odis_parking/` into the `custom_components/` directory of the Home Assistant configuration. Create the directory if needed. The resulting location is `/config/custom_components/odis_parking/manifest.json` on HA OS.
2. Restart Home Assistant.
3. Go to **Settings → Devices & services → Add integration** and search for **ODIS Parking** (or **Парковка ОДИС**).
4. Enter your own portal HTTPS origin (without a path or query), username and password. The integration validates login and reads parking data before creating the entry.
5. Set the polling interval (20–3600 seconds, default 60). It can be changed later via the integration's options.

The repository follows the custom integration/HACS directory layout. Manual installation is supported as the first deployment path. Marketplace/HACS catalog publication and its manifest validation are not yet completed: documentation and issue tracker links and the actual maintainers can be added after a remote repository is available. The project deliberately contains no deployment URLs or personal details.

## Entities

There is one service device with aggregate sensors for the active parking areas visible to the configured account:

| Sensor | Value | Unit |
| --- | --- | --- |
| Free spaces | Sum of available places | spaces |
| Occupied spaces | Sum of occupied places | spaces |
| Total spaces | Sum of maximum capacity | spaces |
| Utilization | Occupied / capacity × 100 | % |

Additional devices and four sensors per area are created **only when the API returns stable IDs**. An area that disappears becomes unavailable rather than showing zero. If expanded metadata fields are unsupported, the client uses the verified count-only query and exposes aggregate sensors. Names and actual entity IDs are assigned by Home Assistant and may depend on the language and existing entities.

Counts are recorded as measurements for history and long-term statistics; unavailable data is not substituted with zero. Free space is clamped at zero per area, so over-capacity counts can show utilization over 100%. Utilization is unknown when declared capacity is zero.

## Session behavior

- One isolated session and one `DataUpdateCoordinator` per configuration entry.
- Login: initial form key, three-step SRP challenge-response, verification of the server proof, and a session cookie. Cookies stay in the dedicated HTTP session in memory. An expired form key is retried once.
- Reuse the session for polling. Upon a session denial, try one new login and one new request. Persistent denial fails the update; rejected credentials trigger HA's reauthentication UI.
- Temporary failures trigger exponential backoff; HTTP 429 honors `Retry-After`. No aggressive polling or infinite login loops. Errors mark sensor updates unavailable.
- Only login and read-only parking list operations are used. No gate/relay control, vehicle or access-list changes.
- HTTPS certificate verification is always enabled; redirects are not followed. No configured origin, credentials, response bodies, session proofs or cookies are written to the integration's logs.
- Home Assistant stores entered configuration (including credentials) in its own local config entries. Protect the HA configuration and backups, and never upload `.storage`, HAR files, or credentials to a repository. The repository has no actual account details, instance address or captured session data.

## Development and tests

Python 3.12+; the client tests require `aiohttp` and an `openssl` executable for the synthetic, certificate-validated local HTTPS server.

```sh
python -m pip install -r requirements-test.txt
python -m unittest discover -s tests -v
python -m compileall -q custom_components
```

Tests cover the SRP/device-fingerprint reference vectors, all three login stages, cookie reuse, session renewal, wrong credentials and invalid server proof, expired form-key retry, optional metadata fallback, pagination, rate limiting, TLS verification, malformed data and aggregation. The fixture data and credentials are synthetic. CI also contains an import smoke test with real Home Assistant dependencies; it has not yet been executed remotely.

## Status

- Version 0.1.0, beta.
- Live synchronous probe confirmed login and numeric parking endpoint; asynchronous client tested end to end using a local TLS mock server. Real HA UI and long-running deployment still require a smoke test.
- Expanded parking metadata and exact real-world session-expiry responses may vary by portal deployment. Aggregate count-only polling is the compatibility fallback.
- This project is independent of the portal vendor and is not an official integration. The private web API may change.

## Установка (RU)

Скопируй каталог `custom_components/odis_parking` в конфигурацию Home Assistant, перезапусти HA и добавь интеграцию «ODIS Parking» через UI. Укажи адрес своего портала и учётные данные. По умолчанию опрос каждые 60 секунд. Пароли и cookies никогда не нужно добавлять в файлы проекта.
