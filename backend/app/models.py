from datetime import datetime

from pydantic import BaseModel


class PacketInfo(BaseModel):
    id: int
    stream_id: str
    source_ip: str
    destination_ip: str
    protocol: str
    size: int
    timestamp: datetime
    direction: str
    layers: list[str]
    source_port: int | None = None
    destination_port: int | None = None
    source_mac: str | None = None
    destination_mac: str | None = None
    summary: str


class CapturedPacket(BaseModel):
    source_ip: str
    destination_ip: str
    protocol: str
    size: int
    timestamp: datetime
    direction: str
    layers: list[str]
    source_port: int | None = None
    destination_port: int | None = None
    source_mac: str | None = None
    destination_mac: str | None = None
    summary: str
