"""Integration tests with an isolated TLS-enabled synthetic portal (not a real account)."""
from __future__ import annotations

import asyncio
import shutil
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path

import aiohttp
from aiohttp import web
from yarl import URL

from custom_components.odis_parking.api import (
    InvalidAuth, InvalidPortalUrl, OdisClient, ProtocolError, TemporaryError, normalize_origin,
)
from custom_components.odis_parking.models import Parking, ParkingSnapshot
from custom_components.odis_parking.srp import G, H, K_MULTIPLIER, N, password_x


class ModelTests(unittest.TestCase):
    def test_counts(self):
        data = ParkingSnapshot((Parking(12, 10, "fixture-A"), Parking(2, 20, "fixture-B")))
        self.assertEqual((data.occupied, data.total, data.free), (14, 30, 18))
        self.assertEqual(data.utilization, 46.7)
        self.assertEqual(data.get("fixture-A").utilization, 120.0)
        self.assertIsNone(data.get("fixture-C"))
        self.assertIsNone(Parking(0, 0).utilization)

    def test_origin_requires_https(self):
        base = URL.build(scheme="https", host="example.invalid", port=444)
        self.assertEqual(normalize_origin(str(base.with_path("/"))), str(base))
        variants = [base.with_scheme("http"), base.with_path("/path"), base.with_user("test"),
                    base.with_query({"foo": "bar"}), base.with_fragment("test")]
        for variant in variants:
            with self.subTest(variant=variant):
                with self.assertRaises(InvalidPortalUrl):
                    normalize_origin(str(variant))
        with self.assertRaises(InvalidPortalUrl):
            normalize_origin("not an origin")


class SyntheticPortal:
    """The server's arithmetic is independent of the client's proof implementation."""

    def __init__(self):
        self.form_key = "synthetic-form-key"
        self.auth_key = "synthetic-exchange-id"
        self.cookie = None
        self.login_count = 0
        self.auth_posts = 0
        self.parking_posts = 0
        self.metadata_supported = True
        self.metadata_forbidden = False
        self.reject_proof = False
        self.bad_m2 = False
        self.expire_key_once = False
        self.rate_limit_once = False
        self.expire_as_html = False
        self.reject_after_expiry = False
        self.invalid_data = False
        self.rows = [{"id": "fixture-A", "name": "Area A", "used_total": "3", "max_input": "10"},
                     {"id": "fixture-B", "name": "Area B", "used_total": 4, "max_input": 20}]

    def is_logged_in(self, request):
        return self.cookie is not None and request.cookies.get("users_id2") == self.cookie

    async def root(self, request):
        if self.is_logged_in(request):
            result = web.Response(text="<html>Authenticated</html>", content_type="text/html")
            result.set_cookie("ws_token", "synthetic-secondary", secure=True, path="/")
            return result
        return web.Response(text=f'<html><input id="key" value="{self.form_key}"></html>', content_type="text/html")

    async def login(self, request):
        self.auth_posts += 1
        data = await request.json()
        fields = data["fields"]
        if "b" in fields:
            if self.expire_key_once:
                self.expire_key_once = False
                self.form_key = "synthetic-renewed-key"
                return web.json_response({"r": -1, "f": {"code": "auth_key_expired", "n": self.form_key}})
            if data["key"] != self.form_key or fields["a"] != "sample-account":
                return web.json_response({"r": -1, "f": {}})
            self.A = fields["b"]
            salt, private_b = "010203040506", 0x102030405060
            x = password_x(salt, "sample-account", "synthetic-password")
            verifier = pow(G, x, N)
            self.B = format(K_MULTIPLIER * verifier + pow(G, private_b, N), "x")
            u = int(H(self.A + self.B), 16)
            self.S = format(pow(int(self.A, 16) * pow(verifier, u, N), private_b, N), "x")
            return web.json_response({"r": 1, "f": {"b": self.B, "s": salt, "l": "sample-account",
                                                      "k": self.auth_key, "x": "proof-step"}})
        if data["key"] == "proof-step":
            M1 = H(self.A + self.B + self.S)
            if fields["a"] != M1 or self.reject_proof:
                return web.json_response({"r": 0, "f": {}})
            M2 = "0" * 64 if self.bad_m2 else H(self.A + M1 + self.S)
            return web.json_response({"r": 1, "f": {"a": M2, "k": self.auth_key, "x": "final-step"}})
        if data["key"] == "final-step" and fields["a"] == H(self.S) and fields["r"] == 0 and len(fields["h"]) == 16:
            self.login_count += 1
            self.cookie = f"synthetic-session-{self.login_count}"
            response = web.json_response({"r": 1, "f": {"k": "complete"}})
            response.set_cookie("users_id2", self.cookie, secure=True, httponly=True, path="/")
            return response
        return web.json_response({"r": 0, "f": {}})

    async def parking(self, request):
        self.parking_posts += 1
        if self.rate_limit_once:
            self.rate_limit_once = False
            return web.Response(status=429, headers={"Retry-After": "120"})
        if self.reject_after_expiry or not self.is_logged_in(request):
            if self.expire_as_html:
                return web.Response(text=f'<html><input id="key" value="{self.form_key}"></html>', content_type="text/html")
            return web.Response(status=401)
        data = await request.json()
        if "id" in data["select"] and self.metadata_forbidden:
            return web.Response(status=403)
        if "id" in data["select"] and not self.metadata_supported:
            return web.json_response({"r": -1, "f": {"code": "unknown_field"}})
        if self.invalid_data:
            return web.json_response({"r": 1, "f": [{"used_total": -2, "max_input": 5}]})
        assert data["filter"] == {"act": 1}
        offset, limit = data["from"], data["to"]
        rows = [{k: row[k] for k in data["select"] if k in row} for row in self.rows[offset:offset+limit]]
        return web.json_response({"r": 1, "f": rows})


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for the local TLS fixture")
class PortalTests(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        cls.workdir = tempfile.TemporaryDirectory()
        p = Path(cls.workdir.name)
        cls.cert, cls.key = p / "cert.pem", p / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", str(cls.key), "-out", str(cls.cert)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    @classmethod
    def tearDownClass(cls):
        cls.workdir.cleanup()

    async def asyncSetUp(self):
        self.portal = SyntheticPortal()
        app = web.Application()
        app.router.add_get("/", self.portal.root)
        app.router.add_post("/api/u3/user/login.json", self.portal.login)
        app.router.add_post("/api/u3/parking/list.json", self.portal.parking)
        server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_tls.load_cert_chain(self.cert, self.key)
        self.runner = web.AppRunner(app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, "127.0.0.1", 0, ssl_context=server_tls)
        await self.site.start()
        port = self.runner.addresses[0][1]
        self.origin = str(URL.build(scheme="https", host="localhost", port=port))
        client_tls = ssl.create_default_context(cafile=str(self.cert))
        self.session = aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=client_tls), cookie_jar=aiohttp.CookieJar())
        self.client = OdisClient(self.origin, "sample-account", "synthetic-password", self.session)

    async def asyncTearDown(self):
        await self.session.close()
        await self.runner.cleanup()

    async def test_login_and_reuse(self):
        snapshot = await self.client.async_get_parking()
        self.assertEqual((snapshot.free, snapshot.occupied, snapshot.total), (23, 7, 30))
        self.assertEqual(snapshot.get("fixture-B").free, 16)
        self.assertEqual(self.portal.auth_posts, 3)
        self.assertEqual(self.portal.login_count, 1)
        await self.client.async_get_parking()
        self.assertEqual((self.portal.login_count, self.portal.parking_posts), (1, 2))

    async def test_renew_session(self):
        await self.client.async_get_parking()
        self.portal.cookie = None
        snapshot = await self.client.async_get_parking()
        self.assertEqual(snapshot.free, 23)
        self.assertEqual(self.portal.login_count, 2)
        self.assertEqual(self.portal.parking_posts, 3)

    async def test_renew_session_from_html(self):
        await self.client.async_get_parking()
        self.portal.cookie = None
        self.portal.expire_as_html = True
        self.assertEqual((await self.client.async_get_parking()).free, 23)
        self.assertEqual(self.portal.login_count, 2)

    async def test_persistent_session_denial_does_not_loop(self):
        await self.client.async_get_parking()
        self.portal.reject_after_expiry = True
        with self.assertRaises(ProtocolError):
            await self.client.async_get_parking()
        self.assertEqual(self.portal.login_count, 2)
        with self.assertRaises(TemporaryError):
            await self.client.async_get_parking()
        self.assertEqual(self.portal.login_count, 2)

    async def test_expired_form_key(self):
        self.portal.expire_key_once = True
        await self.client.async_get_parking()
        self.assertEqual(self.portal.auth_posts, 4)

    async def test_password_rejected(self):
        bad = OdisClient(self.origin, "sample-account", "bad-password", self.session)
        with self.assertRaises(InvalidAuth):
            await bad.async_get_parking()
        self.assertEqual(self.portal.login_count, 0)
        self.assertEqual(self.portal.auth_posts, 2)

    async def test_invalid_server_proof(self):
        self.portal.bad_m2 = True
        with self.assertRaises(ProtocolError):
            await self.client.async_get_parking()
        self.assertEqual(self.portal.auth_posts, 2)
        self.assertEqual(self.portal.login_count, 0)

    async def test_optional_metadata_fallback(self):
        self.portal.metadata_supported = False
        snapshot = await self.client.async_get_parking()
        self.assertEqual(snapshot.free, 23)
        self.assertTrue(all(row.parking_id is None for row in snapshot.parkings))
        self.assertEqual(self.portal.parking_posts, 2)
        await self.client.async_get_parking()
        self.assertEqual(self.portal.parking_posts, 3)

    async def test_optional_metadata_forbidden_fallback(self):
        self.portal.metadata_forbidden = True
        snapshot = await self.client.async_get_parking()
        self.assertEqual(snapshot.free, 23)
        self.assertEqual(self.portal.login_count, 1)
        self.assertEqual(self.portal.parking_posts, 2)

    async def test_untrusted_certificate_is_rejected(self):
        # The local mock server can report a ConnectionResetError when the client
        # correctly aborts an untrusted TLS handshake. Do not mask other errors.
        loop = asyncio.get_running_loop()
        original = loop.get_exception_handler()

        def expected_reset(event_loop, context):
            if (isinstance(context.get("exception"), ConnectionResetError)
                    and context.get("message", "").startswith("Error on transport creation")):
                return
            if original is not None:
                original(event_loop, context)
            else:
                event_loop.default_exception_handler(context)

        loop.set_exception_handler(expected_reset)
        try:
            async with aiohttp.ClientSession() as session:
                client = OdisClient(self.origin, "sample-account", "synthetic-password", session)
                with self.assertRaises(TemporaryError) as err:
                    await client.async_get_parking()
                self.assertNotIn(self.origin, str(err.exception))
            self.assertEqual(self.portal.auth_posts, 0)
            await asyncio.sleep(0.01)
        finally:
            loop.set_exception_handler(original)

    async def test_pagination(self):
        self.portal.rows = [{"id": f"fixture-{i}", "name": "Area", "used_total": 1, "max_input": 2} for i in range(101)]
        snapshot = await self.client.async_get_parking()
        self.assertEqual(len(snapshot.parkings), 101)
        self.assertEqual(snapshot.free, 101)
        self.assertEqual(self.portal.parking_posts, 2)

    async def test_rate_limit_backoff(self):
        self.portal.rate_limit_once = True
        with self.assertRaises(TemporaryError) as err:
            await self.client.async_get_parking()
        self.assertEqual(err.exception.retry_after, 120)
        with self.assertRaises(TemporaryError):
            await self.client.async_get_parking()
        self.assertEqual(self.portal.parking_posts, 1)
        self.assertEqual(self.portal.login_count, 1)

    async def test_invalid_count_is_never_zero(self):
        self.portal.invalid_data = True
        with self.assertRaises(ProtocolError):
            await self.client.async_get_parking()
