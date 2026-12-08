import asyncio
import os
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI, WebSocket, WebSocketDisconnect

from app.packet_sniffer import PacketSniffer
from app.websocket_manager import WebSocketManager

load_dotenv()

manager = WebSocketManager(
    PacketSniffer(interface=os.getenv("SNIFF_INTERFACE", "").strip() or None)
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    yield
    manager.stop()
    if manager.capture_thread is not None:
        await asyncio.to_thread(manager.capture_thread.join, 2)


app = FastAPI(title="PacketAnalyzerWeb", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, str | bool]:
    return {
        "status": "ok",
        "capture_running": bool(manager.capture_thread and manager.capture_thread.is_alive()),
        "capture_paused": manager.pause_event.is_set(),
    }


@app.websocket("/ws/packets")
async def packet_stream(websocket: WebSocket) -> None:
    await manager.connect(websocket)
    try:
        while True:
            await manager.handle_message(await websocket.receive_text())
    except WebSocketDisconnect:
        await manager.disconnect(websocket)
