import asyncio
from collections import OrderedDict
from typing import Any


class ControlQueueFull(Exception):
    pass


class ClientMessageQueue:
    """Bounded FIFO queue owned by one asyncio event loop."""

    def __init__(self, maxsize: int = 1000):
        if maxsize < 1:
            raise ValueError("maxsize must be positive")

        self.maxsize = maxsize
        self._messages: OrderedDict[int, dict[str, Any]] = OrderedDict()
        self._packet_keys: OrderedDict[int, None] = OrderedDict()
        self._stats_key: int | None = None
        self._sequence = 0
        self._ready = asyncio.Event()

        self.dropped_packets = 0
        self.dropped_stats = 0
        self.coalesced_stats = 0
        self.cleared_packets = 0
        self.cleared_through_packet_id = 0

    def qsize(self) -> int:
        return len(self._messages)

    def empty(self) -> bool:
        return not self._messages

    def full(self) -> bool:
        return len(self._messages) >= self.maxsize

    def _remove_key(self, key: int) -> dict[str, Any]:
        message = self._messages.pop(key)
        message_type = message.get("type")

        if message_type == "packet":
            self._packet_keys.pop(key, None)
        elif message_type == "live_stats":
            self._stats_key = None

        if not self._messages:
            self._ready.clear()

        return message

    def _remove_first(self, message_type: str) -> bool:
        if message_type == "live_stats":
            key = self._stats_key
        elif message_type == "packet":
            key = next(iter(self._packet_keys), None)
        else:
            return False

        if key is None:
            return False

        self._remove_key(key)
        return True

    def _make_room(self) -> bool:
        if not self.full():
            return True

        if self._remove_first("live_stats"):
            self.dropped_stats += 1
            return True

        if self._remove_first("packet"):
            self.dropped_packets += 1
            return True

        return False

    def put_nowait(self, message: dict[str, Any]) -> bool:
        message_type = message.get("type")

        if message_type == "packet":
            packet_id = message["packet"]["id"]

            if packet_id <= self.cleared_through_packet_id:
                self.cleared_packets += 1
                return False

        elif message_type == "live_stats":
            if self._remove_first("live_stats"):
                self.coalesced_stats += 1

            if self.full():
                self.dropped_stats += 1
                return False

        elif message_type == "cleared":
            boundary = int(message["last_packet_id"])

            self.cleared_through_packet_id = max(
                self.cleared_through_packet_id,
                boundary,
            )

            for key in tuple(self._packet_keys):
                queued = self._messages[key]

                if (
                    queued["packet"]["id"]
                    <= self.cleared_through_packet_id
                ):
                    self._remove_key(key)
                    self.cleared_packets += 1

        if not self._make_room():
            if message_type == "packet":
                self.dropped_packets += 1
                return False

            if message_type == "live_stats":
                self.dropped_stats += 1
                return False

            raise ControlQueueFull(
                "Client queue contains only control messages"
            )

        self._sequence += 1
        key = self._sequence

        self._messages[key] = message

        if message_type == "packet":
            self._packet_keys[key] = None
        elif message_type == "live_stats":
            self._stats_key = key

        self._ready.set()

        return True

    def get_nowait(self) -> dict[str, Any]:
        if not self._messages:
            raise asyncio.QueueEmpty

        key = next(iter(self._messages))
        return self._remove_key(key)

    async def get(self) -> dict[str, Any]:
        while not self._messages:
            await self._ready.wait()

        return self.get_nowait()
