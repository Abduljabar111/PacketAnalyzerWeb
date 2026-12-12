import asyncio
import unittest
from unittest.mock import patch

from app.packet_sniffer import PacketSniffer
from app.websocket_manager import WebSocketManager


class FakeWebSocket:

    def __init__(self, fail=False, blocked=False):
        self.fail = fail
        self.blocked = blocked
        self.accepted = False
        self.closed = False
        self.messages = []
        self.close_code = None
        self.sending = asyncio.Event()
        self.release = asyncio.Event()

    async def accept(self):
        self.accepted = True

    async def send_json(self, message):
        self.sending.set()

        if self.fail:
            raise OSError("Simulated send failure")

        if self.blocked:
            await self.release.wait()

        self.messages.append(message)

    async def close(self, code=1000):
        self.closed = True
        self.close_code = code


class WebSocketLifecycleTests(
    unittest.IsolatedAsyncioTestCase
):

    async def asyncSetUp(self):
        self.manager = WebSocketManager(PacketSniffer())

        self.capture_patch = patch.object(
            self.manager, "_start_capture"
        )
        self.stats_patch = patch.object(
            self.manager, "_start_stats_broadcaster"
        )

        self.capture_patch.start()
        self.stats_patch.start()

        self.addCleanup(self.capture_patch.stop)
        self.addCleanup(self.stats_patch.stop)

        self.sockets = []
        self.tasks = []

    async def asyncTearDown(self):
        for websocket in self.sockets:
            await self.manager.disconnect(websocket)

        for task in self.tasks:
            if not task.done():
                task.cancel()

        if self.tasks:
            await asyncio.gather(
                *self.tasks,
                return_exceptions=True,
            )

    async def connect(self, **kwargs):
        websocket = FakeWebSocket(**kwargs)
        self.sockets.append(websocket)

        await self.manager.connect(websocket)

        self.tasks.append(
            self.manager.sender_tasks[websocket]
        )

        return websocket

    async def test_connect_registers_client(self):
        websocket = await self.connect()

        self.assertTrue(websocket.accepted)
        self.assertIn(websocket, self.manager.clients)
        self.assertIn(
            websocket, self.manager.sender_tasks
        )

    async def test_disconnect_removes_client(self):
        websocket = await self.connect()

        task = self.manager.sender_tasks[websocket]

        await self.manager.disconnect(websocket)

        self.assertNotIn(
            websocket, self.manager.clients
        )
        self.assertNotIn(
            websocket, self.manager.sender_tasks
        )
        self.assertTrue(task.done())

    async def test_repeated_disconnect(self):
        websocket = await self.connect()

        await self.manager.disconnect(websocket)
        await self.manager.disconnect(websocket)

        self.assertEqual(len(self.manager.clients), 0)
        self.assertEqual(
            len(self.manager.sender_tasks), 0
        )

    async def test_send_failure_cleanup(self):
        websocket = await self.connect(fail=True)

        task = self.manager.sender_tasks[websocket]

        await asyncio.wait_for(task, timeout=3)

        self.assertNotIn(
            websocket, self.manager.clients
        )
        self.assertNotIn(
            websocket, self.manager.sender_tasks
        )
        self.assertTrue(websocket.closed)
        self.assertEqual(websocket.close_code, 1011)

    async def test_sender_cancellation(self):
        websocket = await self.connect(blocked=True)

        await asyncio.wait_for(
            websocket.sending.wait(), timeout=2
        )

        task = self.manager.sender_tasks[websocket]

        task.cancel()

        await asyncio.gather(
            task, return_exceptions=True
        )

        self.assertTrue(task.cancelled())
        self.assertNotIn(
            websocket, self.manager.clients
        )
        self.assertNotIn(
            websocket, self.manager.sender_tasks
        )

    async def test_disconnect_during_send(self):
        websocket = await self.connect(blocked=True)

        await asyncio.wait_for(
            websocket.sending.wait(), timeout=2
        )

        task = self.manager.sender_tasks[websocket]

        await asyncio.wait_for(
            self.manager.disconnect(websocket),
            timeout=2,
        )

        self.assertTrue(task.done())
        self.assertNotIn(
            websocket, self.manager.clients
        )

    async def test_multiple_clients_isolated(self):
        first = await self.connect()
        second = await self.connect()

        await self.manager.disconnect(first)

        self.assertNotIn(
            first, self.manager.clients
        )
        self.assertIn(
            second, self.manager.clients
        )
        self.assertFalse(
            self.manager.sender_tasks[second].done()
        )

    async def test_slow_client_does_not_block_others(self):
        slow = await self.connect(blocked=True)
        fast = await self.connect()

        await asyncio.wait_for(
            slow.sending.wait(), timeout=2
        )

        self.manager._enqueue_packet({"id": 999})

        async def wait_for_packet():
            while not any(
                message.get("type") == "packet"
                and message.get("packet", {}).get("id") == 999
                for message in fast.messages
            ):
                await asyncio.sleep(0.001)

        await asyncio.wait_for(
            wait_for_packet(), timeout=2
        )

        self.assertEqual(len(slow.messages), 0)
        self.assertIn(slow, self.manager.clients)
        self.assertIn(fast, self.manager.clients)


if __name__ == "__main__":
    unittest.main()
