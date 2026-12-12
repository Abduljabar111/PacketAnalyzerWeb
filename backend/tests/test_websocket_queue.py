import asyncio
import unittest

from app.websocket_queue import (
    ClientMessageQueue,
    ControlQueueFull,
)


def packet(packet_id):
    return {
        "type": "packet",
        "packet": {"id": packet_id},
    }


def status(paused=False):
    return {
        "type": "capture_status",
        "paused": paused,
    }


def stats(value):
    return {
        "type": "live_stats",
        "packets_per_second": value,
    }


def cleared(boundary):
    return {
        "type": "cleared",
        "last_packet_id": boundary,
    }


def drain(queue):
    messages = []

    while not queue.empty():
        messages.append(queue.get_nowait())

    return messages


class WebSocketQueueTests(unittest.TestCase):

    def test_queue_capacity(self):
        queue = ClientMessageQueue(1000)

        for i in range(1, 5001):
            queue.put_nowait(packet(i))

        self.assertEqual(queue.qsize(), 1000)
        self.assertEqual(queue.dropped_packets, 4000)

    def test_latest_packets_retained(self):
        queue = ClientMessageQueue(3)

        for i in range(1, 11):
            queue.put_nowait(packet(i))

        ids = [
            message["packet"]["id"]
            for message in drain(queue)
        ]

        self.assertEqual(ids, [8, 9, 10])

    def test_control_protected_under_pressure(self):
        queue = ClientMessageQueue(10)

        queue.put_nowait(status(True))

        for i in range(1, 5001):
            queue.put_nowait(packet(i))

        messages = drain(queue)

        self.assertIn(status(True), messages)
        self.assertEqual(len(messages), 10)

    def test_control_can_enter_full_packet_queue(self):
        queue = ClientMessageQueue(3)

        for i in range(1, 4):
            queue.put_nowait(packet(i))

        queue.put_nowait(status(True))

        self.assertEqual(
            drain(queue),
            [packet(2), packet(3), status(True)],
        )

    def test_stats_coalescing(self):
        queue = ClientMessageQueue(10)

        for i in range(1000):
            queue.put_nowait(stats(i))

        self.assertEqual(queue.qsize(), 1)
        self.assertEqual(queue.coalesced_stats, 999)
        self.assertEqual(
            queue.get_nowait(),
            stats(999),
        )

    def test_stats_dropped_before_packets(self):
        queue = ClientMessageQueue(3)

        queue.put_nowait(stats(10))
        queue.put_nowait(packet(1))
        queue.put_nowait(packet(2))
        queue.put_nowait(packet(3))

        self.assertEqual(queue.dropped_stats, 1)
        self.assertEqual(queue.dropped_packets, 0)

        self.assertEqual(
            drain(queue),
            [packet(1), packet(2), packet(3)],
        )

    def test_clear_removes_old_packets(self):
        queue = ClientMessageQueue(10)

        for i in range(1, 6):
            queue.put_nowait(packet(i))

        queue.put_nowait(cleared(5))

        self.assertEqual(queue.cleared_packets, 5)
        self.assertEqual(
            drain(queue),
            [cleared(5)],
        )

    def test_clear_rejects_late_old_packets(self):
        queue = ClientMessageQueue(10)

        queue.put_nowait(cleared(100))

        self.assertFalse(
            queue.put_nowait(packet(99))
        )

        self.assertFalse(
            queue.put_nowait(packet(100))
        )

        self.assertTrue(
            queue.put_nowait(packet(101))
        )

        self.assertEqual(
            drain(queue),
            [cleared(100), packet(101)],
        )

    def test_control_order_preserved(self):
        queue = ClientMessageQueue(10)

        controls = [
            status(True),
            status(False),
            cleared(100),
            status(True),
        ]

        for message in controls:
            queue.put_nowait(message)

        self.assertEqual(drain(queue), controls)

    def test_control_only_overflow(self):
        queue = ClientMessageQueue(2)

        queue.put_nowait(status(True))
        queue.put_nowait(status(False))

        self.assertFalse(
            queue.put_nowait(packet(1))
        )

        self.assertFalse(
            queue.put_nowait(stats(100))
        )

        with self.assertRaises(ControlQueueFull):
            queue.put_nowait(status(True))

        self.assertEqual(queue.qsize(), 2)

        self.assertEqual(
            drain(queue),
            [status(True), status(False)],
        )

    def test_100000_packets_multiple_queues(self):
        queues = [
            ClientMessageQueue(1000)
            for _ in range(3)
        ]

        for queue in queues:
            queue.put_nowait(status(True))

        for i in range(1, 100001):
            for queue in queues:
                queue.put_nowait(packet(i))

            if i % 100 == 0:
                drain(queues[0])

        for queue in queues:
            self.assertLessEqual(queue.qsize(), 1000)

        for queue in queues[1:]:
            messages = drain(queue)

            self.assertIn(status(True), messages)
            self.assertEqual(
                messages[-1],
                packet(100000),
            )

        self.assertEqual(
            queues[0].dropped_packets, 0
        )

        self.assertGreater(
            queues[1].dropped_packets, 0
        )


class WebSocketQueueAsyncTests(
    unittest.IsolatedAsyncioTestCase
):

    async def test_waiting_consumer_wakes(self):
        queue = ClientMessageQueue(10)

        consumer = asyncio.create_task(queue.get())

        await asyncio.sleep(0)

        self.assertFalse(consumer.done())

        queue.put_nowait(packet(1))

        result = await asyncio.wait_for(
            consumer, timeout=2
        )

        self.assertEqual(result, packet(1))
        self.assertTrue(queue.empty())


if __name__ == "__main__":
    unittest.main()
