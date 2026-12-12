import ipaddress
import unittest
from unittest.mock import patch

from scapy.all import Ether, IP, UDP, DNS, DNSRR

from app.mdns_active import (
    build_query,
    accept_response,
    discover_mdns,
    SERVICE_NAMES,
    MDNS_IP,
    MDNS_MAC,
    MAX_RESPONSES,
)

LOCAL_IP = "192.168.2.87"
LOCAL_MAC = "20:bd:1d:88:a4:dc"
NETWORK = ipaddress.IPv4Network("192.168.2.0/24")


def response(
    source="192.168.2.169",
    ttl=255,
    qr=1,
    sport=5353,
):
    return (
        Ether(
            src="2e:d2:0a:74:eb:12",
            dst=MDNS_MAC,
        )
        / IP(
            src=source,
            dst=MDNS_IP,
            ttl=ttl,
        )
        / UDP(sport=sport, dport=5353)
        / DNS(
            qr=qr,
            qd=[],
            an=[
                DNSRR(
                    rrname="galaxy-s22.local.",
                    type="A",
                    ttl=120,
                    rdata=source,
                )
            ],
        )
    )


class ActiveMdnsTests(unittest.TestCase):

    def accepted(self, packet):
        return accept_response(
            packet,
            NETWORK,
            LOCAL_IP,
            LOCAL_MAC,
        )

    def test_query(self):
        packet = build_query(LOCAL_IP, LOCAL_MAC)

        self.assertEqual(packet[IP].dst, MDNS_IP)
        self.assertEqual(packet[IP].ttl, 255)
        self.assertEqual(packet[Ether].dst, MDNS_MAC)
        self.assertEqual(packet[DNS].qr, 0)
        self.assertEqual(packet[DNS].rd, 0)

        self.assertEqual(
            len(packet[DNS].qd),
            len(SERVICE_NAMES),
        )

    def test_public_source_rejected(self):
        with self.assertRaises(ValueError):
            build_query("8.8.8.8", LOCAL_MAC)

    def test_invalid_mac_rejected(self):
        with self.assertRaises(ValueError):
            build_query(
                LOCAL_IP,
                "ff:ff:ff:ff:ff:ff",
            )

    def test_valid_response(self):
        self.assertTrue(self.accepted(response()))

    def test_outside_network(self):
        self.assertFalse(
            self.accepted(response("192.168.3.10"))
        )

    def test_local_sender(self):
        self.assertFalse(
            self.accepted(response(LOCAL_IP))
        )

    def test_wrong_ttl(self):
        self.assertFalse(
            self.accepted(response(ttl=64))
        )

    def test_query_not_response(self):
        self.assertFalse(
            self.accepted(response(qr=0))
        )

    def test_wrong_source_port(self):
        self.assertFalse(
            self.accepted(response(sport=53))
        )

    def test_wrong_destination_mac(self):
        packet = response()
        packet[Ether].dst = "ff:ff:ff:ff:ff:ff"
        self.assertFalse(self.accepted(packet))

    @patch("app.mdns_active.sendp")
    @patch("app.mdns_active.sniff")
    def test_discovery(self, capture, send):
        def simulate(**kwargs):
            kwargs["started_callback"]()

            kwargs["prn"](response())
            kwargs["prn"](response())

            kwargs["prn"](
                response("192.168.3.10")
            )

        capture.side_effect = simulate

        results = discover_mdns(
            "test0",
            NETWORK,
            LOCAL_IP,
            LOCAL_MAC,
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0].mdns_hostname,
            "galaxy-s22.local",
        )
        self.assertEqual(
            results[0].capture_interface,
            "test0",
        )

        send.assert_called_once()

        self.assertEqual(
            send.call_args.kwargs["iface"],
            "test0",
        )

        self.assertEqual(
            send.call_args.kwargs["count"],
            1,
        )

        self.assertFalse(
            capture.call_args.kwargs["store"]
        )

    @patch("app.mdns_active.sendp")
    @patch("app.mdns_active.sniff")
    def test_no_response(self, capture, send):
        capture.side_effect = (
            lambda **kwargs:
            kwargs["started_callback"]()
        )

        results = discover_mdns(
            "test0",
            NETWORK,
            LOCAL_IP,
            LOCAL_MAC,
        )

        self.assertEqual(results, [])
        send.assert_called_once()

    @patch("app.mdns_active.sendp")
    @patch("app.mdns_active.sniff")
    def test_response_limit(self, capture, send):
        def simulate(**kwargs):
            kwargs["started_callback"]()

            for index in range(MAX_RESPONSES + 20):
                packet = response()

                packet[DNS].an = [
                    DNSRR(
                        rrname=f"device-{index}.local.",
                        type="A",
                        ttl=120,
                        rdata="192.168.2.169",
                    )
                ]

                kwargs["prn"](packet)

        capture.side_effect = simulate

        results = discover_mdns(
            "test0",
            NETWORK,
            LOCAL_IP,
            LOCAL_MAC,
        )

        self.assertEqual(
            len(results),
            MAX_RESPONSES,
        )


if __name__ == "__main__":
    unittest.main()
