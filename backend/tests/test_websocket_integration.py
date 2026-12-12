import asyncio
import unittest
from unittest.mock import AsyncMock, patch

from app.packet_sniffer import PacketSniffer
from app.websocket_manager import WebSocketManager
from app.websocket_queue import ClientMessageQueue


class WebSocketIntegrationTests(
    unittest.IsolatedAsyncioTestCase
):

    async def asyncSetUp(self):
        self.manager = WebSocketManager(PacketSniffer())
        self.sockets = []

    async def asyncTearDown(self):
        for socket in self.sockets:
            await self.manager.disconnect(socket)

    def client(self, capacity=10, snapshot=0):
        socket = object()
        queue = ClientMessageQueue(capacity)

        self.sockets.append(socket)
        self.manager.clients[socket] = queue
        self.manager.client_snapshot_ids[socket] = snapshot

        return socket, queue

    def drain(self, queue):
        messages = []

        while not queue.empty():
            messages.append(queue.get_nowait())

        return messages

    async def test_control_survives_packet_pressure(self):
        socket, queue = self.client()

        control = {
            "type": "capture_status",
            "paused": True,
        }

        self.manager._broadcast_control(control)

        for i in range(1, 10001):
            self.manager._enqueue_packet({"id": i})

        messages = self.drain(queue)

        self.assertIn(control, messages)
        self.assertEqual(len(messages), 10)
        self.assertEqual(
            messages[-1]["packet"]["id"], 10000
        )

    async def test_snapshot_duplicate_filter(self):
        socket, queue = self.client(snapshot=100)

        self.manager._enqueue_packet({"id": 99})
        self.manager._enqueue_packet({"id": 100})
        self.manager._enqueue_packet({"id": 101})

        self.assertEqual(queue.qsize(), 1)
        self.assertEqual(
            queue.get_nowait()["packet"]["id"], 101
        )

    async def test_clear_purges_client_queue(self):
        socket, queue = self.client()

        self.manager.packet_id = 5

        for i in range(1, 6):
            self.manager._enqueue_packet({"id": i})

        await self.manager.handle_message(
            '{"action":"clear"}'
        )

        self.manager._enqueue_packet({"id": 5})
        self.manager._enqueue_packet({"id": 6})

        messages = self.drain(queue)

        self.assertEqual(len(messages), 2)
        self.assertEqual(messages[0]["type"], "cleared")
        self.assertEqual(
            messages[1]["packet"]["id"], 6
        )

    async def test_stats_coalesced_per_client(self):
        socket, queue = self.client()

        for i in range(1000):
            self.manager._broadcast_control({
                "type": "live_stats",
                "packets_per_second": i,
            })

        self.assertEqual(queue.qsize(), 1)
        self.assertEqual(
            queue.get_nowait()["packets_per_second"],
            999,
        )

    async def test_overloaded_client_isolated(self):
        slow, slow_queue = self.client(capacity=2)
        fast, fast_queue = self.client(capacity=10)

        started = asyncio.Event()

        async def sender():
            started.set()
            await asyncio.Event().wait()

        task = asyncio.create_task(sender())
        self.manager.sender_tasks[slow] = task

        await started.wait()

        for paused in (True, False, True):
            self.manager._broadcast_control({
                "type": "capture_status",
                "paused": paused,
            })

        await asyncio.gather(
            task, return_exceptions=True
        )

        self.assertTrue(task.cancelled())
        self.assertNotIn(slow, self.manager.clients)
        self.assertNotIn(
            slow, self.manager.client_snapshot_ids
        )
        self.assertIn(fast, self.manager.clients)
        self.assertEqual(fast_queue.qsize(), 3)

    async def test_drop_counter(self):
        socket, queue = self.client(capacity=2)

        for i in range(1, 11):
            self.manager._enqueue_packet({"id": i})

        self.assertEqual(queue.qsize(), 2)
        self.assertEqual(
            self.manager.client_packets_dropped, 8
        )

    async def test_connect_uses_new_queue(self):
        socket = AsyncMock()
        self.sockets.append(socket)

        with patch.object(
            self.manager, "_start_capture"
        ), patch.object(
            self.manager, "_start_stats_broadcaster"
        ):
            await self.manager.connect(socket)

        self.assertIsInstance(
            self.manager.clients[socket],
            ClientMessageQueue,
        )

        await self.manager.disconnect(socket)

        self.assertNotIn(
            socket, self.manager.client_snapshot_ids
        )

    async def test_latest_stats_delivery(self):
        socket, queue = self.client()

        self.manager.stats_delivery_scheduled = True

        self.manager._deliver_latest_stats()

        self.assertFalse(
            self.manager.stats_delivery_scheduled
        )
        self.assertEqual(
            queue.get_nowait()["type"], "live_stats"
        )


if __name__ == "__main__":
    unittest.main()
