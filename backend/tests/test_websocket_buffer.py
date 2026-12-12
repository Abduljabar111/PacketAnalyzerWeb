import asyncio
import unittest
from collections import deque
from types import SimpleNamespace

from app.packet_sniffer import PacketSniffer
from app.websocket_manager import (
    WebSocketManager,
    MAX_PENDING_PACKETS,
    PACKET_DRAIN_BATCH_SIZE,
)


class FakeLoop:

    def __init__(self):
        self.callbacks = deque()
        self.closed = False
        self.scheduled = 0

    def is_closed(self):
        return self.closed

    def call_soon_threadsafe(self, callback, *args):
        if self.closed:
            raise RuntimeError("Event loop closed")
        self.scheduled += 1
        self.callbacks.append((callback, args))

    def call_soon(self, callback, *args):
        self.call_soon_threadsafe(callback, *args)

    def run_next(self):
        callback, args = self.callbacks.popleft()
        callback(*args)

    def run_all(self):
        while self.callbacks:
            self.run_next()


class WebSocketBufferTests(unittest.TestCase):

    def setUp(self):
        self.manager = WebSocketManager(PacketSniffer())
        self.loop = FakeLoop()
        self.manager.event_loop = self.loop
        self.delivered = []
        self.manager._enqueue_packet = self.delivered.append

    @staticmethod
    def packet(packet_id):
        return SimpleNamespace(
            id=packet_id,
            model_dump=lambda **kwargs: {
                "id": packet_id
            },
        )

    def submit(self, count):
        for packet_id in range(1, count + 1):
            self.manager._schedule_packet_delivery(
                self.packet(packet_id)
            )

    def test_single_scheduled_callback(self):
        self.submit(1000)

        self.assertEqual(self.loop.scheduled, 1)
        self.assertEqual(len(self.loop.callbacks), 1)
        self.assertTrue(
            self.manager.packet_drain_scheduled
        )

    def test_buffer_capacity(self):
        self.submit(5000)

        self.assertEqual(
            len(self.manager.pending_packets),
            MAX_PENDING_PACKETS,
        )
        self.assertEqual(
            self.manager.pending_packets_dropped,
            5000 - MAX_PENDING_PACKETS,
        )

    def test_latest_packets_preserved(self):
        self.submit(5000)

        self.assertEqual(
            self.manager.pending_packets[0].id,
            5000 - MAX_PENDING_PACKETS + 1,
        )
        self.assertEqual(
            self.manager.pending_packets[-1].id,
            5000,
        )

    def test_batch_size(self):
        self.submit(500)
        self.loop.run_next()

        self.assertEqual(
            len(self.delivered),
            PACKET_DRAIN_BATCH_SIZE,
        )
        self.assertEqual(
            len(self.manager.pending_packets),
            500 - PACKET_DRAIN_BATCH_SIZE,
        )
        self.assertEqual(len(self.loop.callbacks), 1)

    def test_delivery_order(self):
        self.submit(500)
        self.loop.run_all()

        self.assertEqual(
            [packet["id"] for packet in self.delivered],
            list(range(1, 501)),
        )
        self.assertFalse(
            self.manager.packet_drain_scheduled
        )
        self.assertEqual(
            len(self.manager.pending_packets), 0
        )

    def test_clear_pending_packets(self):
        self.submit(500)
        self.manager.packet_id = 500

        asyncio.run(
            self.manager.handle_message(
                '{"action":"clear"}'
            )
        )

        self.loop.run_all()

        self.assertEqual(len(self.delivered), 0)
        self.assertEqual(
            len(self.manager.pending_packets), 0
        )
        self.assertEqual(
            self.manager.cleared_through_packet_id,
            500,
        )

    def test_old_packet_rejected_after_clear(self):
        self.manager.packet_id = 500

        asyncio.run(
            self.manager.handle_message(
                '{"action":"clear"}'
            )
        )

        self.manager._schedule_packet_delivery(
            self.packet(499)
        )
        self.manager._schedule_packet_delivery(
            self.packet(501)
        )

        self.loop.run_all()

        self.assertEqual(
            [packet["id"] for packet in self.delivered],
            [501],
        )

    def test_closed_event_loop(self):
        self.loop.closed = True
        self.submit(1000)

        self.assertEqual(
            len(self.manager.pending_packets), 0
        )
        self.assertEqual(len(self.loop.callbacks), 0)

    def test_100000_packet_stress(self):
        self.submit(100000)

        self.assertEqual(
            len(self.manager.pending_packets),
            MAX_PENDING_PACKETS,
        )
        self.assertEqual(
            self.manager.pending_packets_dropped,
            100000 - MAX_PENDING_PACKETS,
        )
        self.assertEqual(len(self.loop.callbacks), 1)

        self.loop.run_all()

        self.assertEqual(
            len(self.delivered),
            MAX_PENDING_PACKETS,
        )
        self.assertEqual(
            self.delivered[0]["id"],
            100000 - MAX_PENDING_PACKETS + 1,
        )
        self.assertEqual(
            self.delivered[-1]["id"],
            100000,
        )
        self.assertFalse(
            self.manager.packet_drain_scheduled
        )


if __name__ == "__main__":
    unittest.main()
