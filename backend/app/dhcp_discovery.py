import ipaddress
from datetime import datetime, timezone
from threading import Lock

from pydantic import BaseModel, Field
from scapy.all import Ether, IP, UDP
from scapy.layers.dhcp import BOOTP, DHCP


class DhcpServerObservation(BaseModel):
    server_ip: str
    interface: str
    source_ip: str | None = None
    source_mac: str | None = None
    server_mac: str | None = None
    relay_ip: str | None = None
    message_type: str
    subnet_mask: str | None = None
    gateways: list[str] = Field(default_factory=list)
    dns_servers: list[str] = Field(default_factory=list)
    lease_seconds: int | None = None
    observed_at: datetime


def valid_ip(value):
    try:
        address = ipaddress.IPv4Address(str(value))
        if (
            address.is_unspecified
            or address.is_multicast
            or address.is_loopback
            or address == ipaddress.IPv4Address("255.255.255.255")
        ):
            return None
        return str(address)
    except (ValueError, TypeError):
        return None


def valid_subnet_mask(value):
    try:
        mask = int(ipaddress.IPv4Address(str(value)))
        inverse = mask ^ 0xffffffff

        if inverse & (inverse + 1):
            return None

        return str(ipaddress.IPv4Address(mask))

    except (ValueError, TypeError):
        return None


def valid_mac(value):
    try:
        raw = bytes.fromhex(str(value).replace(":", "").replace("-", ""))
        if len(raw) != 6 or raw == bytes(6) or raw[0] & 1:
            return None
        return raw.hex(":")
    except (ValueError, TypeError):
        return None


def ip_list(values):
    result = []
    for value in values:
        address = valid_ip(value)
        if address and address not in result:
            result.append(address)
    return result


def extract_dhcp_server(packet, interface):
    if not all(layer in packet for layer in (Ether, IP, UDP, BOOTP, DHCP)):
        return None

    bootp = packet[BOOTP]
    udp = packet[UDP]

    if int(bootp.op) != 2:
        return None

    if int(udp.sport) != 67 or int(udp.dport) not in (67, 68):
        return None

    options = {
        item[0]: item[1:]
        for item in packet[DHCP].options
        if isinstance(item, tuple) and len(item) > 1
    }

    def first(name):
        values = options.get(name, ())
        return values[0] if values else None

    message_types = {
        2: "Offer",
        5: "ACK",
        6: "NAK",
        "offer": "Offer",
        "ack": "ACK",
        "nak": "NAK",
    }

    raw_type = first("message-type")

    if not isinstance(raw_type, (int, str)):
        return None

    message_type = message_types.get(raw_type)

    if message_type is None:
        return None

    server_ip = valid_ip(first("server_id"))

    if server_ip is None:
        return None

    source_ip = valid_ip(packet[IP].src)
    source_mac = valid_mac(packet[Ether].src)
    relay_ip = valid_ip(bootp.giaddr)

    # Ethernet source is only the observed sender.
    # It may belong to a router or DHCP relay.
    server_mac = None

    lease = first("lease_time")

    if not isinstance(lease, int) or not 0 <= lease <= 4294967295:
        lease = None

    if message_type == "NAK":
        options = {}
        lease = None

    return DhcpServerObservation(
        server_ip=server_ip,
        interface=interface,
        source_ip=source_ip,
        source_mac=source_mac,
        server_mac=server_mac,
        relay_ip=relay_ip,
        message_type=message_type,
        subnet_mask=valid_subnet_mask(first("subnet_mask")),
        gateways=ip_list(options.get("router", ())),
        dns_servers=ip_list(options.get("name_server", ())),
        lease_seconds=lease,
        observed_at=datetime.now(timezone.utc),
    )


class DhcpDiscovery:
    def __init__(self):
        self._lock = Lock()
        self._servers = {}

    def record_packet(self, packet, interface):
        observation = extract_dhcp_server(packet, interface)

        if observation is None:
            return

        key = (
            observation.interface,
            observation.server_ip,
            observation.source_ip,
            observation.source_mac,
            observation.relay_ip,
        )

        with self._lock:
            if key not in self._servers and len(self._servers) >= 256:
                return

            self._servers[key] = observation

    def list_servers(self):
        with self._lock:
            return [
                item.model_copy(deep=True)
                for item in self._servers.values()
            ]
