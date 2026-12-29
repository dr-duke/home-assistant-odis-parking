"""Asynchronous read-only portal client. No Home Assistant imports or disk writes."""
from __future__ import annotations

import asyncio
import hmac
import json
import re
import secrets
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from urllib.parse import urlsplit

import aiohttp
from yarl import URL

from .models import Parking, ParkingSnapshot
from .srp import USER_AGENT, SrpError, client_proof, device_id, password_x, public_a

LOGIN_PATH = "/api/u3/user/login.json"
PARKING_PATH = "/api/u3/parking/list.json"
SESSION_COOKIE = "users_id2"
PAGE_SIZE = 100
MAX_PAGES = 100
MAX_BODY = 2_000_000
REQUEST_TIMEOUT = aiohttp.ClientTimeout(total=15)


class OdisError(Exception):
    """Sanitized client failure (no response body, origin or credentials)."""


class InvalidPortalUrl(OdisError):
    """The configured origin is invalid."""


class InvalidAuth(OdisError):
    """Credentials were rejected by the login exchange."""


class SessionExpired(OdisError):
    """The authenticated request returned a login challenge or denial."""

    def __init__(self, message: str, *, ambiguous: bool = False):
        super().__init__(message)
        self.ambiguous = ambiguous


class ApiRejected(OdisError):
    """The API rejected a well-formed read request."""


class ProtocolError(OdisError):
    """Unexpected or invalid server response."""


class TemporaryError(OdisError):
    """Transport or rate-limit failure."""

    def __init__(self, message: str, retry_after: float = 0):
        super().__init__(message)
        self.retry_after = retry_after


class LoginPageParser(HTMLParser):
    """Only extract the short-lived form key, never execute page scripts."""

    def __init__(self) -> None:
        super().__init__()
        self.key: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag.lower() == "input" and attributes.get("id") == "key":
            self.key = attributes.get("value")


def normalize_origin(value: str) -> str:
    """Require a bare HTTPS portal origin; no credentials, path or query."""
    if not isinstance(value, str):
        raise InvalidPortalUrl("Enter a valid HTTPS portal origin")
    value = value.strip()
    if any(ord(c) < 33 or ord(c) == 127 for c in value) or "\\" in value:
        raise InvalidPortalUrl("Enter a valid HTTPS portal origin")
    try:
        parts = urlsplit(value)
        if (parts.scheme.lower() != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.path not in ("", "/")
                or parts.query or parts.fragment or "?" in value or "#" in value):
            raise ValueError
        _ = parts.port
        origin = URL(value).origin()
        if not origin.host or origin.user is not None or origin.password is not None:
            raise ValueError
        return str(origin)
    except (ValueError, UnicodeError, TypeError):
        raise InvalidPortalUrl("Enter a valid HTTPS portal origin") from None


def _form_key(html: str) -> str | None:
    parser = LoginPageParser()
    parser.feed(html)
    return parser.key


def _retry_after(value: str | None) -> float:
    if not value:
        return 0
    try:
        if value.isdecimal():
            return max(0, float(value))
        date = parsedate_to_datetime(value)
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
        return max(0, (date - datetime.now(timezone.utc)).total_seconds())
    except (ValueError, TypeError, OverflowError):
        return 0


def _count(value: object) -> int:
    """Accept non-negative JSON integers and decimal integer strings."""
    if isinstance(value, bool):
        raise ProtocolError("Invalid count in parking response")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,18}", value):
        result = int(value)
    else:
        raise ProtocolError("Invalid count in parking response")
    if not 0 <= result <= 10**12:
        raise ProtocolError("Invalid count in parking response")
    return result


def _parking(row: object) -> Parking:
    if not isinstance(row, dict):
        raise ProtocolError("Malformed parking row")
    raw_id = row.get("id")
    parking_id = (str(raw_id).strip() if isinstance(raw_id, (str, int))
                  and not isinstance(raw_id, bool) else None)
    if not parking_id or len(parking_id) > 256:
        parking_id = None
    name = row.get("name")
    name = name.strip()[:120] if isinstance(name, str) and name.strip() else None
    return Parking(_count(row.get("used_total")), _count(row.get("max_input")), parking_id, name)


def _session_code(result: dict) -> bool:
    """Recognize common explicit session error codes; unknown errors are probed."""
    fields = result.get("f")
    if not isinstance(fields, dict):
        return False
    code = fields.get("code")
    return isinstance(code, str) and code.lower() in {
        "auth_required", "login_required", "unauthorized", "not_authenticated",
        "session_expired", "invalid_session", "auth_expired",
    }


class OdisClient:
    """Portal client; caller owns a dedicated cookie-aware aiohttp session."""

    def __init__(self, origin: str, username: str, password: str,
                 session: aiohttp.ClientSession) -> None:
        self.origin = normalize_origin(origin)
        self._base = URL(self.origin)
        self._username = username
        self._password = password
        self._session = session
        self._lock = asyncio.Lock()
        self._metadata = True
        self._failures = 0
        self._retry_at = 0.0

    def _has_session(self) -> bool:
        return SESSION_COOKIE in self._session.cookie_jar.filter_cookies(self._base)

    async def _request(self, path: str, payload: dict | None = None, *,
                       authenticated: bool = False) -> str:
        headers = {"Accept": "application/json" if payload is not None else "text/html",
                   "User-Agent": USER_AGENT, "Referer": self.origin + "/",
                   "Cache-Control": "no-cache"}
        if payload is not None:
            headers["Origin"] = self.origin
        try:
            async with self._session.request(
                "GET" if payload is None else "POST", self._base.with_path(path),
                json=payload, headers=headers, allow_redirects=False, timeout=REQUEST_TIMEOUT,
            ) as response:
                status = response.status
                if status == 429:
                    raise TemporaryError("Portal rate limit", _retry_after(response.headers.get("Retry-After")))
                if authenticated and status in (401, 403):
                    raise SessionExpired("Authenticated request denied", ambiguous=status == 403)
                if authenticated and 300 <= status < 400:
                    # No redirects or credentials to a different origin, even on failure.
                    raise SessionExpired("Authenticated request redirected")
                if status >= 500:
                    raise TemporaryError(f"Portal returned HTTP {status}")
                if status != 200:
                    raise ApiRejected(f"Portal returned HTTP {status}")
                data = bytearray()
                async for chunk in response.content.iter_chunked(65536):
                    data.extend(chunk)
                    if len(data) > MAX_BODY:
                        raise ProtocolError("Portal response exceeds size limit")
                try:
                    return data.decode("utf-8")
                except UnicodeError:
                    raise ProtocolError("Invalid portal response encoding") from None
        except (aiohttp.ClientError, TimeoutError, OSError):
            # aiohttp exception strings can contain the configured origin: never propagate them.
            raise TemporaryError("Portal connection failed or timed out") from None

    async def _post(self, path: str, payload: dict, *, authenticated: bool = False) -> dict:
        text = await self._request(path, payload, authenticated=authenticated)
        try:
            result = json.loads(text)
        except (ValueError, UnicodeError):
            if authenticated and _form_key(text):
                raise SessionExpired("Portal returned the login form") from None
            raise ProtocolError("Portal returned invalid JSON") from None
        if not isinstance(result, dict):
            raise ProtocolError("Unexpected JSON response")
        if authenticated and _session_code(result):
            raise SessionExpired("Portal reports an expired session")
        return result

    async def _fresh_key(self) -> str:
        key = _form_key(await self._request("/"))
        if not key:
            raise ProtocolError("Login form key missing")
        return key

    async def _login(self) -> None:
        """Do one complete SRP exchange, verifying the server proof before login."""
        self._session.cookie_jar.clear()
        form_key = await self._fresh_key()
        private = secrets.randbits(1020) or 1
        A = public_a(private)
        payload = {"fields": {"a": self._username, "b": A}, "key": form_key}
        response = await self._post(LOGIN_PATH, payload)
        fields = response.get("f")
        if (response.get("r") != 1 and isinstance(fields, dict)
                and fields.get("code") == "auth_key_expired"):
            # Match the browser's single form-key refresh.
            payload["key"] = fields.get("n") or await self._fresh_key()
            response = await self._post(LOGIN_PATH, payload)
            fields = response.get("f")
        if response.get("r") != 1:
            if isinstance(fields, dict) and fields.get("code") == "auth_key_expired":
                raise ProtocolError("Portal form key expired repeatedly")
            raise InvalidAuth("Portal rejected the login")
        if not isinstance(fields, dict) or any(not isinstance(fields.get(k), str)
                                               for k in ("b", "s", "l", "k", "x")):
            raise ProtocolError("Incomplete login challenge")
        try:
            # Bound challenge sizes before big integer operations.
            for k in ("b", "s"):
                if not re.fullmatch(r"[0-9a-fA-F]{1,1024}", fields[k]):
                    raise ValueError
            x = password_x(fields["s"], fields["l"], self._password)
            M1, expected_M2, shared_key = client_proof(A, fields["b"], private, x)
        except (ValueError, SrpError):
            raise ProtocolError("Invalid SRP challenge") from None
        response = await self._post(LOGIN_PATH, {"fields": {"a": M1, "k": fields["k"]},
                                                "key": fields["x"]})
        if response.get("r") != 1:
            raise InvalidAuth("Portal rejected the password proof")
        fields = response.get("f")
        if (not isinstance(fields, dict) or not isinstance(fields.get("a"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", fields["a"])
                or not hmac.compare_digest(fields["a"], expected_M2)):
            raise ProtocolError("Server SRP proof verification failed")
        if not isinstance(fields.get("k"), str) or not isinstance(fields.get("x"), str):
            raise ProtocolError("Incomplete final login challenge")
        response = await self._post(LOGIN_PATH, {"fields": {"k": fields["k"], "a": shared_key,
                                     "r": 0, "h": device_id()}, "key": fields["x"]})
        if response.get("r") != 1 or not self._has_session():
            raise ProtocolError("Portal did not issue a session cookie")
        # Browser also requests the home page to obtain its secondary cookie.
        html = await self._request("/", authenticated=True)
        if _form_key(html) or not self._has_session():
            raise SessionExpired("Login did not establish an authenticated session")

    async def _parking_page(self, offset: int, select: list[str]) -> list:
        result = await self._post(PARKING_PATH, {"select": select, "filter": {"act": 1},
                                  "from": offset, "to": PAGE_SIZE}, authenticated=True)
        if result.get("r") != 1:
            # The exact expired-session JSON is not documented. A root GET is a safe,
            # read-only way to distinguish a login page from an ordinary API rejection.
            html = await self._request("/", authenticated=True)
            if _form_key(html) or not self._has_session():
                raise SessionExpired("Portal session expired")
            raise ApiRejected("Portal rejected parking list request")
        if not isinstance(result.get("f"), list):
            raise ProtocolError("Parking response is not a list")
        return result["f"]

    async def _fetch_parking(self, fields: list[str]) -> ParkingSnapshot:
        rows: list[Parking] = []
        offset = 0
        for _ in range(MAX_PAGES):
            page = await self._parking_page(offset, fields)
            if len(page) > PAGE_SIZE:
                raise ProtocolError("Unexpected parking page size")
            rows.extend(_parking(row) for row in page)
            if len(page) < PAGE_SIZE:
                break
            offset += len(page)
        else:
            raise ProtocolError("Parking pagination limit exceeded")
        ids = [row.parking_id for row in rows if row.parking_id is not None]
        if len(set(ids)) != len(ids):
            raise ProtocolError("Duplicate parking identifiers")
        if not rows:
            raise ProtocolError("No accessible active parking areas")
        # Stable ordering makes the snapshot useful with always_update=False.
        if len(ids) == len(rows):
            rows.sort(key=lambda row: row.parking_id or "")
        return ParkingSnapshot(tuple(rows))

    async def _read_parking(self) -> ParkingSnapshot:
        # Numeric fields are verified against the actual API. Metadata is optional;
        # fall back to the exact verified request if the expanded query fails.
        base_fields = ["used_total", "max_input"]
        if not self._metadata:
            return await self._fetch_parking(base_fields)
        try:
            snapshot = await self._fetch_parking(["id", "name", *base_fields])
        except SessionExpired as exc:
            # A 403 can be field-level access denial rather than a lost session.
            if not exc.ambiguous:
                raise
        except (ApiRejected, ProtocolError):
            pass
        else:
            if not any(row.parking_id is not None for row in snapshot.parkings):
                self._metadata = False
            return snapshot
        snapshot = await self._fetch_parking(base_fields)
        self._metadata = False
        return snapshot

    async def async_get_parking(self) -> ParkingSnapshot:
        """Poll once, transparently re-login once, and back off after failures."""
        async with self._lock:
            if time.monotonic() < self._retry_at:
                raise TemporaryError("Waiting for retry backoff")
            try:
                if not self._has_session():
                    await self._login()
                try:
                    data = await self._read_parking()
                except SessionExpired:
                    await self._login()
                    try:
                        data = await self._read_parking()
                    except SessionExpired:
                        raise ProtocolError("Parking access still denied after renewed session") from None
            except InvalidAuth:
                self._session.cookie_jar.clear()
                raise
            except OdisError as err:
                self._failures += 1
                delay = min(900, 30 * (2 ** min(self._failures - 1, 5)))
                if isinstance(err, TemporaryError):
                    delay = max(delay, err.retry_after)
                self._retry_at = time.monotonic() + delay
                raise
            self._failures = 0
            self._retry_at = 0
            return data
