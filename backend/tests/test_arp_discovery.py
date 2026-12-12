import unittest
from unittest.mock import patch

from scapy.all import ARP, Ether

from app.arp_discovery import (
    match_arp_reply,
    collect_arp_replies,
)


class ArpDiscoveryTests(unittest.TestCase):

    def setUp(self):
        self.local_ip = "192.0.2.10"
        self.local_mac = "20:bd:1d:88:a4:dc"
        self.target_ip = "192.0.2.44"
        self.target_mac = "00:11:22:33:44:55"

        self.request = (
            Ether(
                src=self.local_mac,
                dst="ff:ff:ff:ff:ff:ff",
            )
            / ARP(
                op=1,
                hwsrc=self.local_mac,
                psrc=self.local_ip,
                pdst=self.target_ip,
            )
        )

        self.requests = {
            self.target_ip: self.request
        }

    def reply(self, **changes):
        fields = {
            "op": 2,
            "psrc": self.target_ip,
            "pdst": self.local_ip,
            "hwsrc": self.target_mac,
            "hwdst": self.local_mac,
        }

        fields.update(changes)

        return (
            Ether(
                src=fields["hwsrc"],
                dst=self.local_mac,
            )
            / ARP(**fields)
        )

    def test_valid_reply(self):
        packet = self.reply()
        result = match_arp_reply(packet, self.requests)

        self.assertIsNotNone(result)
        self.assertIs(result[0], self.request)

    def test_reject_unsolicited_ip(self):
        self.assertIsNone(
            match_arp_reply(
                self.reply(psrc="192.0.2.99"),
                self.requests,
            )
        )

    def test_reject_wrong_destination_ip(self):
        self.assertIsNone(
            match_arp_reply(
                self.reply(pdst="192.0.2.11"),
                self.requests,
            )
        )

    def test_reject_wrong_destination_mac(self):
        self.assertIsNone(
            match_arp_reply(
                self.reply(hwdst="00:11:22:33:44:99"),
                self.requests,
            )
        )

    def test_reject_wrong_ethernet_destination(self):
        packet = self.reply()
        packet[Ether].dst = "00:11:22:33:44:99"

        self.assertIsNone(
            match_arp_reply(packet, self.requests)
        )

    def test_reject_mismatched_sender_mac(self):
        packet = self.reply()
        packet[Ether].src = "00:11:22:33:44:99"

        self.assertIsNone(
            match_arp_reply(packet, self.requests)
        )

    def test_reject_zero_mac(self):
        self.assertIsNone(
            match_arp_reply(
                self.reply(hwsrc="00:00:00:00:00:00"),
                self.requests,
            )
        )

    def test_reject_broadcast_mac(self):
        self.assertIsNone(
            match_arp_reply(
                self.reply(hwsrc="ff:ff:ff:ff:ff:ff"),
                self.requests,
            )
        )

    def test_reject_multicast_mac(self):
        self.assertIsNone(
            match_arp_reply(
                self.reply(hwsrc="01:00:5e:00:00:01"),
                self.requests,
            )
        )

    def test_reject_local_mac_as_remote(self):
        self.assertIsNone(
            match_arp_reply(
                self.reply(hwsrc=self.local_mac),
                self.requests,
            )
        )

    def test_accept_randomized_unicast_mac(self):
        self.assertIsNotNone(
            match_arp_reply(
                self.reply(hwsrc="5a:36:df:63:2b:8e"),
                self.requests,
            )
        )

    def test_reject_arp_request(self):
        self.assertIsNone(
            match_arp_reply(
                self.reply(op=1),
                self.requests,
            )
        )

    def test_empty_scan_does_not_access_network(self):
        with (
            patch("app.arp_discovery.AsyncSniffer") as capture,
            patch("app.arp_discovery.sendp") as send,
        ):
            result = collect_arp_replies([], iface="test0")

        self.assertEqual(result, ([], []))
        capture.assert_not_called()
        send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
