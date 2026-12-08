import ipaddress
from datetime import datetime, timezone
from threading import Event
from typing import Callable

from scapy.all import Ether, IP, IPv6, ICMP, TCP, UDP, sniff
from scapy.packet import Packet

from app.models import CapturedPacket


class PacketSniffer:
    def __init__(self, interface: str | None = None) -> None:
        self.interface = interface or None

    def run(
        self,
        on_packet: Callable[[CapturedPacket], None],
        stop_event: Event,
        pause_event: Event,
    ) -> None:
        def handle_packet(packet: Packet) -> None:
            info = self._extract_packet(packet)
            if info is not None:
                on_packet(info)

        while not stop_event.is_set():
            if pause_event.is_set():
                stop_event.wait(0.2)
                continue
            sniff(
                iface=self.interface,
                prn=handle_packet,
                store=False,
                timeout=1,
            )

    @staticmethod
    def _extract_packet(packet: Packet) -> CapturedPacket | None:
        if IP in packet:
            network_layer = packet[IP]
        elif IPv6 in packet:
            network_layer = packet[IPv6]
        else:
            return None

        if TCP in packet:
            protocol = "TCP"
        elif UDP in packet:
            protocol = "UDP"
        elif ICMP in packet or (
            IPv6 in packet and packet[IPv6].nh == 58
        ):
            protocol = "ICMP"
        else:
            protocol = "OTHER"

        source_ip = network_layer.src
        destination_ip = network_layer.dst

        try:
            source_private = ipaddress.ip_address(source_ip).is_private
            destination_private = ipaddress.ip_address(destination_ip).is_private
            if source_private and destination_private:
                direction = "Local"
            elif source_private:
                direction = "Outbound"
            elif destination_private:
                direction = "Inbound"
            else:
                direction = "External"
        except ValueError:
            direction = "Unknown"

        transport = packet[TCP] if TCP in packet else packet[UDP] if UDP in packet else None
        ethernet = packet[Ether] if Ether in packet else None

        return CapturedPacket(
            source_ip=source_ip,
            destination_ip=destination_ip,
            protocol=protocol,
            size=len(packet),
            timestamp=datetime.now(timezone.utc),
            direction=direction,
            layers=[layer.__name__ for layer in packet.layers()],
            source_port=transport.sport if transport is not None else None,
            destination_port=transport.dport if transport is not None else None,
            source_mac=ethernet.src if ethernet is not None else None,
            destination_mac=ethernet.dst if ethernet is not None else None,
            summary=packet.summary(),
        )
