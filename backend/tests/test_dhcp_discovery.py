import unittest

from scapy.all import Ether, IP, UDP
from scapy.layers.dhcp import BOOTP, DHCP

from app.dhcp_discovery import (
    DhcpDiscovery,
    extract_dhcp_server,
)


def make_packet(
    server="192.168.9.1",
    message=2,
    relay="0.0.0.0",
    source_ip=None,
    options=None,
    sport=67,
    dport=68,
    op=2,
):
    return (
        Ether(
            src="62:44:31:60:8e:ac",
            dst="ff:ff:ff:ff:ff:ff",
        )
        / IP(
            src=source_ip or server,
            dst="255.255.255.255",
        )
        / UDP(sport=sport, dport=dport)
        / BOOTP(op=op, giaddr=relay)
        / DHCP(options=[
            ("message-type", message),
            ("server_id", server),
            *(options or []),
            "end",
        ])
    )


class DhcpDiscoveryTests(unittest.TestCase):

    def test_offer_configuration(self):
        packet = make_packet(options=[
            ("subnet_mask", "255.255.255.0"),
            ("router", "192.168.9.1"),
            ("name_server", "192.168.9.1", "8.8.8.8"),
            ("lease_time", 86400),
        ])

        result = extract_dhcp_server(
            Ether(bytes(packet)), "test0"
        )

        self.assertIsNotNone(result)
        self.assertEqual(result.message_type, "Offer")
        self.assertEqual(result.lease_seconds, 86400)
        self.assertEqual(
            result.subnet_mask, "255.255.255.0"
        )
        self.assertEqual(
            result.dns_servers,
            ["192.168.9.1", "8.8.8.8"],
        )

    def test_ack_detection(self):
        result = extract_dhcp_server(
            make_packet(message=5), "test0"
        )
        self.assertEqual(result.message_type, "ACK")

    def test_nak_does_not_inherit_configuration(self):
        engine = DhcpDiscovery()

        engine.record_packet(
            make_packet(options=[
                ("lease_time", 86400),
                ("router", "192.168.9.1"),
            ]),
            "test0",
        )

        engine.record_packet(
            make_packet(message=6), "test0"
        )

        result = engine.list_servers()[0]

        self.assertEqual(result.message_type, "NAK")
        self.assertIsNone(result.lease_seconds)
        self.assertEqual(result.gateways, [])
        self.assertEqual(result.dns_servers, [])

    def test_ack_does_not_inherit_offer_options(self):
        engine = DhcpDiscovery()

        engine.record_packet(
            make_packet(options=[
                ("lease_time", 86400),
                ("name_server", "8.8.8.8"),
            ]),
            "test0",
        )

        engine.record_packet(
            make_packet(message=5),
            "test0",
        )

        result = engine.list_servers()[0]

        self.assertEqual(result.message_type, "ACK")
        self.assertIsNone(result.lease_seconds)
        self.assertEqual(result.dns_servers, [])

    def test_invalid_subnet_mask(self):
        result = extract_dhcp_server(
            make_packet(options=[
                ("subnet_mask", "255.0.255.0"),
            ]),
            "test0",
        )

        self.assertIsNone(result.subnet_mask)

    def test_valid_host_subnet_mask(self):
        result = extract_dhcp_server(
            make_packet(options=[
                ("subnet_mask", "255.255.255.255"),
            ]),
            "test0",
        )

        self.assertEqual(
            result.subnet_mask, "255.255.255.255"
        )

    def test_same_server_identifier_different_senders(self):
        engine = DhcpDiscovery()

        first = make_packet()
        second = make_packet()

        second[Ether].src = "02:11:22:33:44:55"

        engine.record_packet(first, "test0")
        engine.record_packet(second, "test0")

        self.assertEqual(len(engine.list_servers()), 2)

    def test_nak_options_are_not_configuration(self):
        result = extract_dhcp_server(
            make_packet(
                message=6,
                options=[
                    ("lease_time", 86400),
                    ("router", "192.168.9.1"),
                ],
            ),
            "test0",
        )

        self.assertIsNone(result.lease_seconds)
        self.assertEqual(result.gateways, [])

    def test_duplicate_server(self):
        engine = DhcpDiscovery()

        for _ in range(5):
            engine.record_packet(
                make_packet(), "test0"
            )

        self.assertEqual(len(engine.list_servers()), 1)

    def test_multiple_servers(self):
        engine = DhcpDiscovery()

        for address in ("192.168.9.1", "192.168.9.2"):
            engine.record_packet(
                make_packet(server=address), "test0"
            )

        self.assertEqual(len(engine.list_servers()), 2)

    def test_relay_mac_not_assigned_to_server(self):
        result = extract_dhcp_server(
            make_packet(
                server="10.50.0.5",
                relay="192.168.9.1",
                source_ip="192.168.9.1",
            ),
            "test0",
        )

        self.assertEqual(result.server_ip, "10.50.0.5")
        self.assertEqual(result.relay_ip, "192.168.9.1")
        self.assertIsNone(result.server_mac)

    def test_client_message_rejected(self):
        result = extract_dhcp_server(
            make_packet(
                message=1,
                sport=68,
                dport=67,
                op=1,
            ),
            "test0",
        )

        self.assertIsNone(result)

    def test_invalid_ports_rejected(self):
        result = extract_dhcp_server(
            make_packet(sport=12345), "test0"
        )

        self.assertIsNone(result)

    def test_interfaces_are_separated(self):
        engine = DhcpDiscovery()

        engine.record_packet(make_packet(), "test0")
        engine.record_packet(make_packet(), "test1")

        self.assertEqual(len(engine.list_servers()), 2)


if __name__ == "__main__":
    unittest.main()
