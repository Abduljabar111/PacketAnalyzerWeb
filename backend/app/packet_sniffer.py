import ipaddress
import logging
import time
from datetime import datetime, timezone
from threading import Event
from typing import Callable

from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, IP, IPv6, ICMP, TCP, UDP, conf, sniff
from scapy.layers.netbios import NBNSNodeStatusResponse
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.packet import Packet

from app.models import CapturedPacket, LinkLayerObservation


class PacketSniffer:
    def __init__(
        self,
        interface: str | None = None,
        interface_resolver: Callable[[], str] | None = None,
        on_dhcp_packet: Callable[[Packet, str], None] | None = None,
    ) -> None:
        self.interface = interface or None
        self.interface_resolver = interface_resolver
        self.on_dhcp_packet = on_dhcp_packet

    def run(
        self,
        on_packet: Callable[[CapturedPacket], None],
        stop_event: Event,
        pause_event: Event,
        on_link_layer: Callable[[LinkLayerObservation], None] | None = None,
    ) -> None:
        capture_adapter = None
        local_addresses = frozenset()
        next_interface_check = 0.0
        logger = logging.getLogger(__name__)

        def handle_packet(packet: Packet) -> None:
            sniffed_on = getattr(packet, "sniffed_on", None)
            selected_interface = sniffed_on or capture_adapter
            capture_interface = getattr(
                selected_interface,
                "network_name",
                None,
            ) or str(selected_interface)
            if self.on_dhcp_packet is not None and DHCP in packet:
                self.on_dhcp_packet(packet, str(capture_interface))
            if on_link_layer is not None:
                observation = self._extract_link_layer(
                    packet,
                    str(capture_interface),
                )
                if observation is not None:
                    on_link_layer(observation)
            info = self._extract_packet(
                packet,
                str(capture_interface),
                local_addresses,
            )
            if info is not None:
                on_packet(info)

        while not stop_event.is_set():
            if pause_event.is_set():
                stop_event.wait(0.2)
                continue
            now = time.monotonic()

            if capture_adapter is None or now >= next_interface_check:
                next_interface_check = now + 5.0

                try:
                    selected = (
                        self.interface_resolver()
                        if self.interface_resolver is not None
                        else self.interface
                    )

                    if not selected:
                        raise RuntimeError(
                            "No authorized capture interface selected."
                        )

                    if selected != capture_adapter:
                        logger.info(
                            "Capture interface changed: %s -> %s",
                            capture_adapter,
                            selected,
                        )

                    capture_adapter = selected
                    local_addresses = self._interface_addresses(selected)

                except Exception as error:
                    capture_adapter = None
                    logger.warning(
                        "Capture interface unavailable: %s", error
                    )
                    stop_event.wait(5.0)
                    continue

            try:
                sniff(
                    iface=capture_adapter,
                    prn=handle_packet,
                    store=False,
                    timeout=1,
                )
            except (OSError, RuntimeError) as error:
                logger.warning(
                    "Capture interrupted; retrying: %s", error
                )
                capture_adapter = None
                next_interface_check = 0.0
                stop_event.wait(2.0)

    @staticmethod
    def _interface_addresses(interface: str) -> frozenset[str]:
        addresses = set()

        try:
            adapter = conf.ifaces.dev_from_name(interface)
        except (ValueError, KeyError):
            try:
                adapter = conf.ifaces.dev_from_networkname(interface)
            except (ValueError, KeyError):
                return frozenset()

        for family_addresses in adapter.ips.values():
            for address in family_addresses:
                try:
                    parsed = ipaddress.ip_address(
                        str(address).split("%")[0]
                    )
                    if not parsed.is_unspecified and not parsed.is_multicast:
                        addresses.add(str(parsed))
                except ValueError:
                    continue

        return frozenset(addresses)

    @staticmethod
    def _extract_link_layer(
        packet: Packet,
        capture_interface: str,
    ) -> LinkLayerObservation | None:
        if Ether not in packet:
            return None
        if BOOTP in packet and DHCP in packet:
            bootp = packet[BOOTP]
            if int(bootp.op) != 1:
                return None
            client_mac = bytes(bootp.chaddr[:6]).hex(":")
            ethernet_mac = str(packet[Ether].src).lower().replace("-", ":")
            if client_mac != ethernet_mac:
                return None
            options = {
                option[0]: option[1]
                for option in packet[DHCP].options
                if isinstance(option, tuple) and len(option) > 1
            }
            if options.get("message-type") not in (1, 3, 8, "discover", "request", "inform"):
                return None
            hostname_value = options.get("hostname")
            hostname = (
                hostname_value.decode("ascii", errors="ignore").strip()
                if isinstance(hostname_value, bytes)
                else str(hostname_value).strip()
                if isinstance(hostname_value, str)
                else None
            )
            if hostname is not None and (
                not hostname
                or len(hostname) > 253
                or any(not (character.isalnum() or character in ".-_") for character in hostname)
            ):
                hostname = None
            try:
                client_ip = ipaddress.IPv4Address(str(bootp.ciaddr))
            except ipaddress.AddressValueError:
                client_ip = ipaddress.IPv4Address("0.0.0.0")
            return LinkLayerObservation(
                ip_address=None if client_ip.is_unspecified else str(client_ip),
                mac_address=client_mac,
                source="DHCP",
                interface=capture_interface,
                timestamp=datetime.now(timezone.utc),
                hostname=hostname,
                confidence="observed",
                confirmed=True,
            )
        if ARP not in packet:
            return None
        arp = packet[ARP]
        if int(arp.op) not in (1, 2):
            return None
        mac_address = str(arp.hwsrc).lower().replace("-", ":")
        ethernet_mac = str(packet[Ether].src).lower().replace("-", ":")
        if mac_address != ethernet_mac:
            return None
        try:
            source_ip = ipaddress.IPv4Address(str(arp.psrc))
        except ipaddress.AddressValueError:
            return None
        return LinkLayerObservation(
            ip_address=(
                None
                if source_ip.is_unspecified
                else str(source_ip)
            ),
            mac_address=mac_address,
            source="ARP",
            interface=capture_interface,
            timestamp=datetime.now(timezone.utc),
            confidence="verified" if int(arp.op) == 2 else "observed",
        )

    @staticmethod
    def _extract_packet(
        packet: Packet,
        capture_interface: str | None = None,
        local_addresses: frozenset[str] | None = None,
    ) -> CapturedPacket | None:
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
            if local_addresses is not None:
                src = str(ipaddress.ip_address(source_ip.split("%")[0]))
                dst = str(ipaddress.ip_address(destination_ip.split("%")[0]))
                source_local = src in local_addresses
                destination_local = dst in local_addresses

                if source_local and destination_local:
                    direction = "Local"
                elif source_local:
                    direction = "Outbound"
                elif destination_local:
                    direction = "Inbound"
                else:
                    direction = "External"
            elif source_private and destination_private:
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
        domain = None
        dns_message_type = None
        dns_query_type = None
        dns_answers: list[str] = []
        mdns_hostname = None
        mdns_address_records = []
        dns_sd_services = []
        ssdp_types = []
        from app.service_discovery import (
            extract_dns_sd_services,
            extract_ssdp_types,
        )
        netbios_name = PacketSniffer._extract_netbios_name(packet)
        if DNS in packet:
            dns_message_type = "response" if packet[DNS].qr else "query"
            if DNSQR in packet:
                question_name = packet[DNSQR].qname
                candidate = (
                    question_name.decode("ascii", errors="ignore")
                    if isinstance(question_name, bytes)
                    else str(question_name)
                ).rstrip(".")
                if candidate and len(candidate) <= 253 and all(
                    character.isalnum() or character in ".-_" for character in candidate
                ):
                    domain = candidate.lower()
                dns_query_type = int(packet[DNSQR].qtype)
            if packet[DNS].qr:
                dns_answers = PacketSniffer._extract_dns_answers(packet[DNS])
                if (
                    UDP in packet
                    and int(packet[UDP].sport) == 5353
                ):
                    mdns_address_records = PacketSniffer._mdns_records(
                        packet[DNS]
                    )
                    mdns_hostname = PacketSniffer._mdns_source_hostname(
                        packet[DNS], source_ip
                    )
                    dns_sd_services = extract_dns_sd_services(
                        packet[DNS], source_ip
                    )

        if UDP in packet and (
            int(packet[UDP].sport) == 1900
            or int(packet[UDP].dport) == 1900
        ):
            udp_payload = packet[UDP].payload
            if len(udp_payload) <= 8192:
                ssdp_types = extract_ssdp_types(bytes(udp_payload))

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
            capture_interface=capture_interface,
            domain=domain,
            dns_message_type=dns_message_type,
            dns_query_type=dns_query_type,
            dns_answers=dns_answers,
            mdns_hostname=mdns_hostname,
            mdns_address_records=mdns_address_records,
            dns_sd_services=dns_sd_services,
            ssdp_types=ssdp_types,
            netbios_name=netbios_name,
            tcp_flags=str(packet[TCP].flags) if TCP in packet else None,
            summary=packet.summary(),
        )

    @staticmethod
    def _dns_address_records(dns_packet: Packet):
        records = dns_packet.an
        if not records:
            return

        remaining = 16
        for first in records[:16]:
            record = first
            while isinstance(record, DNSRR) and remaining > 0:
                remaining -= 1
                if record.type in (1, 28):
                    try:
                        address = str(ipaddress.ip_address(str(record.rdata)))
                        raw_name = record.rrname
                        name = (
                            raw_name.decode("ascii")
                            if isinstance(raw_name, bytes)
                            else str(raw_name)
                        ).rstrip(".").lower()
                    except (ValueError, UnicodeError):
                        pass
                    else:
                        yield name, address
                record = record.payload

    @staticmethod
    def _extract_dns_answers(dns_packet: Packet) -> list[str]:
        return list(dict.fromkeys(
            address
            for _, address in PacketSniffer._dns_address_records(dns_packet)
        ))

    @staticmethod
    def _mdns_records(dns_packet: Packet) -> list[tuple[str, str]]:
        records = []
        remaining = 32

        for section in ("an", "ar"):
            entries = getattr(dns_packet, section, None)

            if not entries:
                continue

            if not isinstance(entries, (list, tuple)):
                entries = [entries]

            for first in entries[:32]:
                record = first

                while remaining > 0 and isinstance(record, Packet):
                    if not hasattr(record, "rrname"):
                        break

                    remaining -= 1

                    if isinstance(record, DNSRR) and record.type in (1, 28):
                        try:
                            raw_name = record.rrname
                            name = (
                                raw_name.decode("ascii")
                                if isinstance(raw_name, bytes)
                                else str(raw_name)
                            ).rstrip(".").lower()

                            address = ipaddress.ip_address(str(record.rdata))

                            valid = (
                                int(record.ttl) > 0
                                and int(record.rclass) & 0x7fff == 1
                                and name.endswith(".local")
                                and len(name) <= 253
                                and all(
                                    0 < len(label) <= 63
                                    and label[0].isalnum()
                                    and label[-1].isalnum()
                                    and all(
                                        c.isalnum() or c == "-"
                                        for c in label
                                    )
                                    for label in name.split(".")
                                )
                                and not address.is_multicast
                                and not address.is_unspecified
                                and not address.is_loopback
                            )

                        except (ValueError, TypeError, UnicodeError):
                            valid = False

                        if valid:
                            item = (name, str(address))
                            if item not in records:
                                records.append(item)

                    record = record.payload

                if remaining <= 0:
                    return records

        return records

    @staticmethod
    def _mdns_source_hostname(
        dns_packet: Packet,
        source_ip: str,
    ) -> str | None:
        names = {
            name
            for name, address in PacketSniffer._mdns_records(dns_packet)
            if address == source_ip
        }

        return next(iter(names)) if len(names) == 1 else None

    @staticmethod
    def _extract_netbios_name(packet: Packet) -> str | None:
        if NBNSNodeStatusResponse not in packet:
            return None

        entries = packet[NBNSNodeStatusResponse].NODE_NAME
        candidates = [
            entry
            for entry in entries
            if entry.SUFFIX == 0x00 and not int(entry.NAME_FLAGS) & 0x80
        ]
        if not candidates:
            candidates = [entry for entry in entries if not int(entry.NAME_FLAGS) & 0x80]
        for entry in candidates:
            name = bytes(entry.NETBIOS_NAME).decode("ascii", errors="ignore").strip()
            if name:
                return name
        return None
