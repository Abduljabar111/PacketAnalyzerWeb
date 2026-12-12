import ipaddress
import logging

from scapy.all import (
    Ether, IP, UDP, DNS, DNSQR, sniff, sendp
)

from app.packet_sniffer import PacketSniffer

logger = logging.getLogger(__name__)

MDNS_IP = "224.0.0.251"
MDNS_MAC = "01:00:5e:00:00:fb"

SERVICE_NAMES = (
    "_services._dns-sd._udp.local.",
    "_ipp._tcp.local.",
    "_ipps._tcp.local.",
    "_airplay._tcp.local.",
    "_googlecast._tcp.local.",
    "_adb-tls-connect._tcp.local.",
    "_smb._tcp.local.",
    "_workstation._tcp.local.",
)

MAX_RESPONSES = 256
RESPONSE_TIMEOUT = 3


def build_query(local_ip, local_mac):
    address = ipaddress.IPv4Address(local_ip)

    if (
        not address.is_private
        or address.is_loopback
        or address.is_unspecified
        or address.is_multicast
    ):
        raise ValueError("Invalid local mDNS source address")

    mac = bytes.fromhex(local_mac.replace(":", ""))

    if (
        len(mac) != 6
        or mac[0] & 1
        or not any(mac)
    ):
        raise ValueError("Invalid local mDNS source MAC")

    return (
        Ether(src=local_mac, dst=MDNS_MAC)
        / IP(src=str(address), dst=MDNS_IP, ttl=255)
        / UDP(sport=5353, dport=5353)
        / DNS(
            id=0,
            qr=0,
            rd=0,
            qd=[
                DNSQR(
                    qname=name,
                    qtype=12,
                    qclass=1,
                )
                for name in SERVICE_NAMES
            ],
        )
    )


def accept_response(
    packet,
    network,
    local_ip,
    local_mac,
):
    if not all(
        layer in packet
        for layer in (Ether, IP, UDP, DNS)
    ):
        return False

    try:
        address = ipaddress.IPv4Address(packet[IP].src)

        if (
            address not in network
            or address == network.network_address
            or address == network.broadcast_address
            or address.is_multicast
            or address.is_unspecified
            or str(address) == local_ip
        ):
            return False

        if int(packet[IP].ttl) != 255:
            return False

        if int(packet[UDP].sport) != 5353:
            return False

        if int(packet[UDP].dport) != 5353:
            return False

        if not int(packet[DNS].qr):
            return False

        if int(packet[DNS].opcode) != 0:
            return False

        if int(packet[DNS].rcode) != 0:
            return False

        destination = str(packet[IP].dst)

        if destination not in (MDNS_IP, local_ip):
            return False

        destination_mac = str(packet[Ether].dst).lower()

        expected_mac = (
            MDNS_MAC
            if destination == MDNS_IP
            else local_mac.lower()
        )

        if destination_mac != expected_mac:
            return False

        source_mac = bytes.fromhex(
            str(packet[Ether].src).replace(":", "")
        )

        if (
            len(source_mac) != 6
            or source_mac[0] & 1
            or not any(source_mac)
        ):
            return False

        return True

    except (ValueError, TypeError, AttributeError):
        return False


def discover_mdns(
    interface,
    network,
    local_ip,
    local_mac,
):
    network = ipaddress.IPv4Network(network)

    if not interface:
        raise ValueError("Missing capture interface")

    if ipaddress.IPv4Address(local_ip) not in network:
        raise ValueError("Local address outside selected network")

    if network.num_addresses > 4096:
        raise ValueError("Network exceeds discovery limit")

    query = build_query(local_ip, local_mac)

    responses = []
    seen = set()

    def handle(packet):
        if len(responses) >= MAX_RESPONSES:
            return

        if not accept_response(
            packet,
            network,
            local_ip,
            local_mac,
        ):
            return

        try:
            info = PacketSniffer._extract_packet(
                packet,
                str(interface),
                frozenset({local_ip}),
            )

            if info is None:
                return

            key = (
                info.source_ip,
                info.source_mac,
                info.mdns_hostname,
                tuple(sorted(info.mdns_address_records)),
                tuple(sorted(info.dns_sd_services)),
            )

            if key in seen:
                return

            seen.add(key)
            responses.append(info)

        except Exception:
            logger.debug(
                "Invalid mDNS response ignored",
                exc_info=True,
            )

    def send_query():
        sendp(
            query,
            iface=interface,
            count=1,
            verbose=False,
        )

    sniff(
        iface=interface,
        filter="udp and src port 5353",
        prn=handle,
        store=False,
        timeout=RESPONSE_TIMEOUT,
        started_callback=send_query,
        stop_filter=lambda _: len(responses) >= MAX_RESPONSES,
    )

    return responses
