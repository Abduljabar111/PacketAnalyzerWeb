import unittest
from app.local_security import LocalSecurityMiddleware


class LocalSecurityTests(unittest.IsolatedAsyncioTestCase):

    async def check(
        self,
        host=b"127.0.0.1:9083",
        origin=None,
        client="127.0.0.1",
        kind="http",
    ):
        messages = []
        reached = []

        async def app(scope, receive, send):
            reached.append(True)

        async def send(message):
            messages.append(message)

        async def receive():
            return {"type": "http.request", "body": b""}

        headers = [(b"host", host)]

        if origin is not None:
            headers.append((b"origin", origin))

        scope = {
            "type": kind,
            "server": ("127.0.0.1", 9083),
            "client": (client, 50000),
            "headers": headers,
            "method": "GET",
            "path": "/health",
        }

        await LocalSecurityMiddleware(app)(
            scope, receive, send
        )

        return bool(reached), messages

    async def test_local_cli_allowed(self):
        allowed, _ = await self.check()
        self.assertTrue(allowed)

    async def test_local_browser_allowed(self):
        allowed, _ = await self.check(
            origin=b"http://127.0.0.1:9083"
        )
        self.assertTrue(allowed)

    async def test_external_origin_rejected(self):
        allowed, messages = await self.check(
            origin=b"https://example.com"
        )
        self.assertFalse(allowed)
        self.assertEqual(messages[0]["status"], 403)

    async def test_external_host_rejected(self):
        allowed, _ = await self.check(
            host=b"example.com:9083"
        )
        self.assertFalse(allowed)

    async def test_remote_client_rejected(self):
        allowed, _ = await self.check(
            client="192.168.1.50"
        )
        self.assertFalse(allowed)

    async def test_external_websocket_rejected(self):
        allowed, messages = await self.check(
            origin=b"https://example.com",
            kind="websocket",
        )
        self.assertFalse(allowed)
        self.assertEqual(messages[0]["code"], 1008)

    async def test_local_websocket_allowed(self):
        allowed, _ = await self.check(
            origin=b"http://127.0.0.1:9083",
            kind="websocket",
        )
        self.assertTrue(allowed)

    async def test_wrong_port_rejected(self):
        allowed, _ = await self.check(
            host=b"127.0.0.1:8000"
        )
        self.assertFalse(allowed)
