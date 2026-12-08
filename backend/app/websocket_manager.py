import asyncio
import json
import logging
import uuid
from collections import deque
from threading import Event, Lock, Thread
from typing import Any

from fastapi import WebSocket
from starlette.websockets import WebSocketDisconnect

from app.models import CapturedPacket, PacketInfo
from app.packet_sniffer import PacketSniffer

logger = logging.getLogger(__name__)


class WebSocketManager:
    def __init__(self, sniffer: PacketSniffer) -> None:
        self.sniffer = sniffer
        self.clients: dict[WebSocket, asyncio.Queue[dict[str, Any]]] = {}
        self.sender_tasks: dict[WebSocket, asyncio.Task[None]] = {}
        self.event_loop: asyncio.AbstractEventLoop | None = None
        self.capture_thread: Thread | None = None
        self.stop_event: Event | None = None
        self.pause_event = Event()
        self.stream_id = str(uuid.uuid4())
        self.packet_id = 0
        self.total_packets = 0
        self.packet_history: deque[PacketInfo] = deque(maxlen=500)
        self.history_lock = Lock()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.event_loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1000)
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
        self.clients[websocket] = queue
        self.sender_tasks[websocket] = asyncio.create_task(self._send_messages(websocket, queue))
        self._start_capture()

    async def disconnect(self, websocket: WebSocket) -> None:
        self.clients.pop(websocket, None)
        sender = self.sender_tasks.pop(websocket, None)
        if sender is not None:
            sender.cancel()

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
                self.sniffer.run(self._publish_packet, stop_event, self.pause_event)
            except Exception:
                logger.exception("Packet capture thread failed")
            if not stop_event.is_set():
                logger.warning("Packet capture exited; retrying in 2 seconds")
                stop_event.wait(2)

    def stop(self) -> None:
        if self.stop_event is not None:
            self.stop_event.set()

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
        if self.event_loop is None or self.event_loop.is_closed():
            return

        self.event_loop.call_soon_threadsafe(
            self._enqueue_packet,
            info.model_dump(mode="json"),
        )

    def _enqueue_packet(self, packet: dict[str, Any]) -> None:
        message = {"type": "packet", "packet": packet}
        for queue in tuple(self.clients.values()):
            if queue.full():
                queue.get_nowait()
                logger.warning("Dropping an old packet for a slow WebSocket client")
            queue.put_nowait(message)

    async def _send_messages(
        self,
        websocket: WebSocket,
        queue: asyncio.Queue[dict[str, Any]],
    ) -> None:
        try:
            while True:
                await websocket.send_json(await queue.get())
        except (RuntimeError, WebSocketDisconnect, OSError):
            logger.info("WebSocket client disconnected")
            self.clients.pop(websocket, None)
            self.sender_tasks.pop(websocket, None)
        except Exception:
            logger.exception("WebSocket sender failed")
            self.clients.pop(websocket, None)
            self.sender_tasks.pop(websocket, None)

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
        for queue in tuple(self.clients.values()):
            if queue.full():
                queue.get_nowait()
            queue.put_nowait(message)
