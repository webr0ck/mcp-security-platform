import ssl
import unittest
from unittest.mock import patch

import httpx

from app.services.pinned_transport import PinnedIPTransport


class PinnedTransportSNITests(unittest.IsolatedAsyncioTestCase):
    async def test_pin_preserves_hostname_as_text_and_other_extensions(self) -> None:
        request = httpx.Request(
            "POST",
            "https://backend.example:8075/mcp",
            headers={"Host": "untrusted.example"},
            extensions={"sni_hostname": "untrusted.example", "timeout": {"read": 30}},
        )
        captured = []

        async def send(_transport: object, pinned: httpx.Request) -> httpx.Response:
            captured.append(pinned)
            return httpx.Response(200, content=b"{}")

        async with PinnedIPTransport("192.0.2.10", "backend.example") as transport:
            with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", send):
                await transport.handle_async_request(request)
        pinned = captured[0]
        self.assertEqual(pinned.url.host, "192.0.2.10")
        self.assertEqual(pinned.url.port, 8075)
        self.assertEqual(pinned.headers["host"], "backend.example")
        self.assertIsInstance(pinned.extensions["sni_hostname"], str)
        self.assertEqual(pinned.extensions["sni_hostname"], "backend.example")
        self.assertEqual(pinned.extensions["timeout"], {"read": 30})
        self.assertEqual(request.url.host, "backend.example")
        self.assertEqual(request.extensions["sni_hostname"], "untrusted.example")

    async def test_default_transport_still_verifies_certificates_and_hostname(self) -> None:
        async with PinnedIPTransport("192.0.2.10", "backend.example") as transport:
            context = transport._pool._ssl_context
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(context.check_hostname)
