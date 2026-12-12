import asyncio
import json
import logging
import time
import uuid
from collections import deque
from threading import Event, Lock, Thread
from typing import Any, Callable

from fastapi import WebSocket
from starlette.websockets import WebSocketDisconnect

from app.models import CapturedPacket, LinkLayerObservation, PacketInfo
from app.packet_sniffer import PacketSniffer
from app.websocket_queue import ClientMessageQueue, ControlQueueFull

logger = logging.getLogger(__name__)
LIVE_STATS_WINDOW_SECONDS = 5
MAX_PENDING_PACKETS = 1024
PACKET_DRAIN_BATCH_SIZE = 64


class WebSocketManager:
    def __init__(
        self,
        sniffer: PacketSniffer,
        on_packet: Callable[[CapturedPacket], None] | None = None,
        on_link_layer: Callable[[LinkLayerObservation], None] | None = None,
    ) -> None:
        self.sniffer = sniffer
        self.on_packet = on_packet
        self.on_link_layer = on_link_layer
        self.clients: dict[WebSocket, ClientMessageQueue] = {}
        self.client_snapshot_ids: dict[WebSocket, int] = {}
        self.stats_delivery_scheduled = False
        self.sender_tasks: dict[WebSocket, asyncio.Task[None]] = {}
        self.event_loop: asyncio.AbstractEventLoop | None = None
        self.capture_thread: Thread | None = None
        self.stats_thread: Thread | None = None
        self.stop_event: Event | None = None
        self.stats_stop_event: Event | None = None
        self.pause_event = Event()
        self.stream_id = str(uuid.uuid4())
        self.packet_id = 0
        self.total_packets = 0
        self.packet_history: deque[PacketInfo] = deque(maxlen=500)
        self.rate_buckets: deque[tuple[int, int, int, int]] = deque(maxlen=6)
        self.history_lock = Lock()
        self.pending_lock = Lock()
        self.pending_packets: deque[PacketInfo] = deque(
            maxlen=MAX_PENDING_PACKETS
        )
        self.packet_drain_scheduled = False
        self.pending_packets_dropped = 0
        self.client_packets_dropped = 0
        self.last_drop_warning = 0.0
        self.cleared_through_packet_id = 0

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.event_loop = asyncio.get_running_loop()
        queue = ClientMessageQueue(maxsize=1000)
        with self.history_lock:
            queue.put_nowait({
                "type": "capture_status",
                "paused": self.pause_event.is_set(),
                "stream_id": self.stream_id,
                "total_packets": self.total_packets,
                "last_packet_id": self.packet_id,
            })
            for packet in self.packet_history:
                queue.put_nowait({"type": "packet", "packet": packet.model_dump(mode="json")})

            snapshot_id = self.packet_id
        queue.put_nowait({"type": "live_stats", **self._current_live_stats()})
        self.clients[websocket] = queue
        self.client_snapshot_ids[websocket] = snapshot_id
        self.sender_tasks[websocket] = asyncio.create_task(self._send_messages(websocket, queue))
        self._start_capture()
        self._start_stats_broadcaster()

    async def disconnect(self, websocket: WebSocket) -> None:
        self.clients.pop(websocket, None)
        self.client_snapshot_ids.pop(websocket, None)
        sender = self.sender_tasks.pop(websocket, None)
        if sender is not None and sender is not asyncio.current_task():
            sender.cancel()
            await asyncio.gather(
                sender, return_exceptions=True
            )

    def _start_capture(self) -> None:
        if self.capture_thread is not None and self.capture_thread.is_alive():
            return

        self.stop_event = Event()
        self.capture_thread = Thread(
            target=self._capture_worker,
            args=(self.stop_event,),
            name="packet-capture",
            daemon=True,
        )
        self.capture_thread.start()

    def _capture_worker(self, stop_event: Event) -> None:
        while not stop_event.is_set():
            try:
                self.sniffer.run(
                    self._publish_packet,
                    stop_event,
                    self.pause_event,
                    self.on_link_layer,
                )
            except Exception:
                logger.exception("Packet capture thread failed")
            if not stop_event.is_set():
                logger.warning("Packet capture exited; retrying in 2 seconds")
                stop_event.wait(2)

    def stop(self) -> None:
        if self.stop_event is not None:
            self.stop_event.set()
        if self.stats_stop_event is not None:
            self.stats_stop_event.set()

    def _publish_packet(self, packet: CapturedPacket) -> None:
        with self.history_lock:
            self.packet_id += 1
            self.total_packets += 1
            info = PacketInfo(
                id=self.packet_id,
                stream_id=self.stream_id,
                **packet.model_dump(),
            )
            self.packet_history.append(info)
        self._record_rate_sample(packet, time.monotonic())
        if self.on_packet is not None:
            self.on_packet(packet)
        if self.event_loop is None or self.event_loop.is_closed():
            return

        self._schedule_packet_delivery(info)

    def _schedule_packet_delivery(self, info: PacketInfo) -> None:
        loop = self.event_loop
        if loop is None or loop.is_closed():
            return

        with self.pending_lock:
            if info.id <= self.cleared_through_packet_id:
                return

            if len(self.pending_packets) >= MAX_PENDING_PACKETS:
                self.pending_packets_dropped += 1

            self.pending_packets.append(info)

            if self.packet_drain_scheduled:
                return

            self.packet_drain_scheduled = True

            try:
                loop.call_soon_threadsafe(self._drain_pending_packets)
            except RuntimeError:
                self.packet_drain_scheduled = False
                self.pending_packets.clear()

    def _drain_pending_packets(self) -> None:
        with self.pending_lock:
            batch = [
                self.pending_packets.popleft()
                for _ in range(
                    min(
                        len(self.pending_packets),
                        PACKET_DRAIN_BATCH_SIZE,
                    )
                )
            ]

        try:
            for info in batch:
                if info.id > self.cleared_through_packet_id:
                    self._enqueue_packet(
                        info.model_dump(mode="json")
                    )
        finally:
            with self.pending_lock:
                loop = self.event_loop
                if (
                    self.pending_packets
                    and loop is not None
                    and not loop.is_closed()
                ):
                    try:
                        loop.call_soon(self._drain_pending_packets)
                    except RuntimeError:
                        self.packet_drain_scheduled = False
                        self.pending_packets.clear()
                else:
                    self.packet_drain_scheduled = False

    def _start_stats_broadcaster(self) -> None:
        if self.stats_thread is not None and self.stats_thread.is_alive():
            return

        self.stats_stop_event = Event()
        self.stats_thread = Thread(
            target=self._stats_worker,
            args=(self.stats_stop_event,),
            name="live-stats",
            daemon=True,
        )
        self.stats_thread.start()

    def _stats_worker(self, stop_event: Event) -> None:
        while not stop_event.wait(1):
            event_loop = self.event_loop
            if event_loop is None or event_loop.is_closed():
                continue
            with self.pending_lock:
                if self.stats_delivery_scheduled:
                    continue

                self.stats_delivery_scheduled = True

                try:
                    event_loop.call_soon_threadsafe(
                        self._deliver_latest_stats
                    )
                except RuntimeError:
                    self.stats_delivery_scheduled = False
                    return

    def _deliver_latest_stats(self) -> None:
        try:
            self._broadcast_control({
                "type": "live_stats",
                **self._current_live_stats(),
            })
        finally:
            with self.pending_lock:
                self.stats_delivery_scheduled = False

    def _record_rate_sample(self, packet: CapturedPacket, observed_at: float) -> None:
        current_second = int(observed_at)
        packet_count, download_bytes, upload_bytes = 1, 0, 0
        if packet.direction == "Inbound":
            download_bytes = packet.size
        elif packet.direction == "Outbound":
            upload_bytes = packet.size

        with self.history_lock:
            if self.rate_buckets and self.rate_buckets[-1][0] == current_second:
                _, previous_count, previous_download, previous_upload = self.rate_buckets.pop()
                self.rate_buckets.append(
                    (
                        current_second,
                        previous_count + packet_count,
                        previous_download + download_bytes,
                        previous_upload + upload_bytes,
                    )
                )
            else:
                self.rate_buckets.append(
                    (current_second, packet_count, download_bytes, upload_bytes)
                )

    def _current_live_stats(self, observed_at: float | None = None) -> dict[str, float]:
        now = time.monotonic() if observed_at is None else observed_at
        earliest_second = int(now) - LIVE_STATS_WINDOW_SECONDS + 1
        with self.history_lock:
            packets = sum(
                bucket[1] for bucket in self.rate_buckets
                if bucket[0] >= earliest_second
            )
            download_bytes = sum(
                bucket[2] for bucket in self.rate_buckets
                if bucket[0] >= earliest_second
            )
            upload_bytes = sum(
                bucket[3] for bucket in self.rate_buckets
                if bucket[0] >= earliest_second
            )
        return {
            "download_bytes_per_second": download_bytes / LIVE_STATS_WINDOW_SECONDS,
            "upload_bytes_per_second": upload_bytes / LIVE_STATS_WINDOW_SECONDS,
            "packets_per_second": packets / LIVE_STATS_WINDOW_SECONDS,
            "sample_seconds": float(LIVE_STATS_WINDOW_SECONDS),
        }

    def _enqueue_packet(self, packet: dict[str, Any]) -> None:
        message = {"type": "packet", "packet": packet}

        for websocket, queue in tuple(self.clients.items()):
            if packet["id"] <= self.client_snapshot_ids.get(websocket, 0):
                continue

            before = queue.dropped_packets
            queue.put_nowait(message)
            dropped = queue.dropped_packets - before

            if dropped:
                self.client_packets_dropped += dropped
                now = time.monotonic()

                if now - self.last_drop_warning >= 10:
                    self.last_drop_warning = now
                    logger.warning(
                        "Slow WebSocket clients: %d packets dropped",
                        self.client_packets_dropped,
                    )

    async def _send_messages(
        self,
        websocket: WebSocket,
        queue: ClientMessageQueue,
    ) -> None:
        try:
            while True:
                message = await queue.get()
                await asyncio.wait_for(
                    websocket.send_json(message),
                    timeout=10.0,
                )
        except asyncio.CancelledError:
            raise
        except (RuntimeError, WebSocketDisconnect, OSError, asyncio.TimeoutError):
            logger.info("WebSocket client disconnected or timed out")
        except Exception:
            logger.exception("WebSocket sender failed")
        finally:
            if self.clients.get(websocket) is queue:
                self.clients.pop(websocket, None)
                self.client_snapshot_ids.pop(websocket, None)

            if self.sender_tasks.get(websocket) is asyncio.current_task():
                self.sender_tasks.pop(websocket, None)

                try:
                    await asyncio.wait_for(
                        websocket.close(code=1011),
                        timeout=2.0,
                    )
                except Exception:
                    logger.debug(
                        "WebSocket already closed or unavailable"
                    )

    async def handle_message(self, message: str) -> None:
        try:
            command = json.loads(message)
        except json.JSONDecodeError:
            logger.warning("Ignoring invalid WebSocket command")
            return

        if not isinstance(command, dict):
            logger.warning("Ignoring malformed WebSocket command")
            return

        action = command.get("action")
        if action == "pause":
            self.pause_event.set()
            self._broadcast_control(self._capture_status(paused=True))
        elif action == "resume":
            self.pause_event.clear()
            self._start_capture()
            self._broadcast_control(self._capture_status(paused=False))
        elif action == "clear":
            with self.history_lock:
                self.packet_history.clear()
                self.total_packets = 0
                last_packet_id = self.packet_id

            with self.pending_lock:
                self.cleared_through_packet_id = last_packet_id
                retained = [
                    info for info in self.pending_packets
                    if info.id > last_packet_id
                ]
                self.pending_packets.clear()
                self.pending_packets.extend(retained)

            self._broadcast_control({
                "type": "cleared",
                "stream_id": self.stream_id,
                "last_packet_id": last_packet_id,
            })
        else:
            logger.warning("Ignoring unknown WebSocket command: %s", action)

    def _capture_status(self, paused: bool) -> dict[str, Any]:
        with self.history_lock:
            return {
                "type": "capture_status",
                "paused": paused,
                "stream_id": self.stream_id,
                "total_packets": self.total_packets,
                "last_packet_id": self.packet_id,
            }

    def _broadcast_control(self, message: dict[str, Any]) -> None:
        for websocket, queue in tuple(self.clients.items()):
            before = queue.dropped_packets

            try:
                queue.put_nowait(message)
            except ControlQueueFull:
                logger.warning("Disconnecting overloaded WebSocket client")

                self.clients.pop(websocket, None)
                self.client_snapshot_ids.pop(websocket, None)

                sender = self.sender_tasks.get(websocket)
                if sender is not None:
                    sender.cancel()

            self.client_packets_dropped += (
                queue.dropped_packets - before
            )
