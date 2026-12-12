import asyncio
import os
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.device_discovery import DeviceDiscovery, DeviceDiscoveryError
from app.models import (
    AuthorizedScanRequest,
    DeviceDiagnostics,
    DeviceInfo,
    ScanJobInfo,
)
from app.packet_sniffer import PacketSniffer
from app.dhcp_discovery import DhcpDiscovery, DhcpServerObservation
from app.dhcp_active import ActiveDhcpDiscovery, DhcpActiveError
from app.websocket_manager import WebSocketManager

load_dotenv()

interface = os.getenv("SNIFF_INTERFACE", "").strip() or None
device_discovery = DeviceDiscovery(interface=interface)
dhcp_discovery = DhcpDiscovery()
active_dhcp_discovery = ActiveDhcpDiscovery(
    device_discovery.resolve_capture_interface
)
manager = WebSocketManager(
    PacketSniffer(
        interface=interface,
        interface_resolver=device_discovery.resolve_capture_interface,
        on_dhcp_packet=dhcp_discovery.record_packet,
    ),
    on_packet=device_discovery.record_packet,
    on_link_layer=device_discovery.record_link_layer,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    try:
        yield
    finally:
        manager.stop()

        for websocket in tuple(manager.clients):
            await manager.disconnect(websocket)

        if manager.capture_thread is not None:
            await asyncio.to_thread(manager.capture_thread.join, 2)

        if manager.stats_thread is not None:
            await asyncio.to_thread(manager.stats_thread.join, 2)


app = FastAPI(title="PacketAnalyzerWeb", lifespan=lifespan)

from app.local_security import LocalSecurityMiddleware
app.add_middleware(LocalSecurityMiddleware)

from app.export_download import router as export_router
app.include_router(export_router)

from app.preferences import router as preferences_router
app.include_router(preferences_router)


@app.get("/health")
async def health() -> dict[str, str | bool]:
    return {
        "status": "ok",
        "capture_running": bool(manager.capture_thread and manager.capture_thread.is_alive()),
        "capture_paused": manager.pause_event.is_set(),
    }


@app.post("/api/dhcp/scan")
async def scan_dhcp_servers(request: Request):
    origin = request.headers.get("origin")
    server = request.scope.get("server")
    port = server[1] if server else None
    allowed_origins = set()

    if isinstance(port, int) and 1 <= port <= 65535:
        allowed_origins = {
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
        }

    if origin is not None and origin not in allowed_origins:
        raise HTTPException(
            status_code=403,
            detail="External origin is not allowed.",
        )

    content_type = request.headers.get(
        "content-type", ""
    ).split(";")[0].strip().lower()

    if content_type != "application/json":
        raise HTTPException(
            status_code=415,
            detail="JSON request required.",
        )

    try:
        payload = await request.json()
    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON request.",
        ) from error

    if (
        not isinstance(payload, dict)
        or payload.get("authorized") is not True
    ):
        raise HTTPException(
            status_code=403,
            detail="Explicit authorization required.",
        )

    try:
        return await asyncio.to_thread(
            active_dhcp_discovery.scan
        )
    except DhcpActiveError as error:
        message = str(error)

        if message in (
            "A DHCP discovery scan is already running.",
            "Please wait before scanning again.",
        ):
            raise HTTPException(
                status_code=429,
                detail=message,
            ) from error

        raise HTTPException(
            status_code=503,
            detail=message,
        ) from error

    except Exception as error:
        import logging

        logging.getLogger(__name__).exception(
            "Active DHCP discovery failed"
        )

        raise HTTPException(
            status_code=503,
            detail="Active DHCP discovery failed.",
        ) from error


@app.get("/api/dhcp/windows")
async def get_windows_dhcp():
    import json
    import platform
    import subprocess
    from datetime import datetime, timezone

    if platform.system() != "Windows":
        raise HTTPException(
            status_code=501,
            detail="Windows DHCP configuration is unavailable.",
        )

    def read_configuration():
        selected = device_discovery.resolve_capture_interface()
        adapter = device_discovery._resolve_interface(selected)
        index = int(adapter.index)

        command = (
            "Get-CimInstance Win32_NetworkAdapterConfiguration "
            f"-Filter 'InterfaceIndex = {index}' | "
            "Where-Object { $_.IPEnabled } | "
            "Select-Object Description, InterfaceIndex, "
            "DHCPEnabled, DHCPServer, DHCPLeaseObtained, "
            "DHCPLeaseExpires, IPAddress, IPSubnet, "
            "DefaultIPGateway, DNSServerSearchOrder | "
            "ConvertTo-Json -Depth 4 -Compress"
        )

        result = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                command,
            ],
            capture_output=True,
            text=True,
            timeout=8,
            check=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )

        if not result.stdout.strip():
            return None

        return {
            "source": "Windows configuration",
            "interface": selected,
            "interface_index": index,
            "read_at": datetime.now(timezone.utc).isoformat(),
            "configuration": json.loads(result.stdout),
        }

    try:
        return await asyncio.to_thread(read_configuration)
    except (
        DeviceDiscoveryError,
        subprocess.SubprocessError,
        OSError,
        ValueError,
    ) as error:
        raise HTTPException(
            status_code=503,
            detail="Could not read Windows DHCP configuration.",
        ) from error


@app.get("/api/dhcp/servers", response_model=list[DhcpServerObservation])
async def list_dhcp_servers() -> list[DhcpServerObservation]:
    return dhcp_discovery.list_servers()


@app.get("/api/devices", response_model=list[DeviceInfo])
async def list_devices() -> list[DeviceInfo]:
    return device_discovery.list_devices()


@app.get("/api/devices/diagnostics")
async def device_diagnostics() -> DeviceDiagnostics:
    return device_discovery.diagnostics()


@app.post("/api/devices/scan", response_model=list[DeviceInfo])
async def scan_devices() -> list[DeviceInfo]:
    try:
        return await asyncio.to_thread(device_discovery.scan, active_mdns=True)
    except DeviceDiscoveryError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@app.post("/api/devices/scans", response_model=ScanJobInfo, status_code=202)
async def start_authorized_device_scan(
    request: AuthorizedScanRequest,
) -> ScanJobInfo:
    try:
        return device_discovery.start_authorized_scan(request)
    except DeviceDiscoveryError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


@app.get("/api/devices/scans/{scan_id}", response_model=ScanJobInfo)
async def get_authorized_device_scan(scan_id: str) -> ScanJobInfo:
    try:
        return device_discovery.get_scan_job(scan_id)
    except DeviceDiscoveryError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.delete("/api/devices/scans/{scan_id}", response_model=ScanJobInfo)
async def stop_authorized_device_scan(scan_id: str) -> ScanJobInfo:
    try:
        return device_discovery.stop_authorized_scan(scan_id)
    except DeviceDiscoveryError as error:
        raise HTTPException(status_code=404, detail=str(error)) from error


@app.websocket("/ws/packets")
async def packet_stream(websocket: WebSocket) -> None:
    try:
        await manager.connect(websocket)
        while True:
            await manager.handle_message(
                await websocket.receive_text()
            )
    except WebSocketDisconnect:
        pass
    finally:
        await manager.disconnect(websocket)


frontend_dist = Path(
    os.getenv(
        "FRONTEND_DIST",
        str(Path(__file__).resolve().parents[2] / "frontend" / "dist"),
    )
).resolve()
frontend_assets = frontend_dist / "assets"
frontend_index = frontend_dist / "index.html"

if frontend_assets.is_dir() and frontend_index.is_file():
    app.mount("/assets", StaticFiles(directory=frontend_assets), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_frontend(full_path: str) -> FileResponse:
        requested_file = (frontend_dist / full_path).resolve()
        if requested_file.is_relative_to(frontend_dist) and requested_file.is_file():
            return FileResponse(requested_file)
        return FileResponse(frontend_index)
