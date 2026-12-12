import ipaddress
import unittest
from unittest.mock import patch

from app.device_discovery import DeviceDiscovery
from app.packet_sniffer import PacketSniffer
from test_mdns_active import (
    response,
    NETWORK,
    LOCAL_IP,
    LOCAL_MAC,
)


class MdnsScanIntegrationTests(unittest.TestCase):

    def setUp(self):
        self.discovery = DeviceDiscovery()
        self.discovery._network = NETWORK
        self.discovery._networks["test0"] = NETWORK

    def run_discovery(self):
        return self.discovery._run_active_mdns(
            "test0",
            NETWORK,
            LOCAL_IP,
            LOCAL_MAC,
        )

    def packet(self, source="192.168.2.169"):
        return PacketSniffer._extract_packet(
            response(source),
            "test0",
            frozenset({LOCAL_IP}),
        )

    @patch("app.mdns_active.discover_mdns")
    def test_responder_identity(self, discover):
        discover.return_value = [self.packet()]

        confirmed = self.run_discovery()

        self.assertEqual(confirmed, {"192.168.2.169"})

        devices = list(self.discovery._devices.values())
        self.assertEqual(len(devices), 1)

        device = devices[0]

        self.assertEqual(device.ip_address, "192.168.2.169")
        self.assertEqual(device.mac_address, "2e:d2:0a:74:eb:12")
        self.assertEqual(device.hostname, "galaxy-s22.local")
        self.assertEqual(device.category, "Mobile Device")
        self.assertIn("mDNS", device.discovery_sources)
        self.assertIsNotNone(device.last_confirmed_at)

    @patch("app.mdns_active.discover_mdns")
    def test_duplicate_identity(self, discover):
        discover.return_value = [
            self.packet(),
            self.packet(),
        ]

        self.run_discovery()

        self.assertEqual(len(self.discovery._devices), 1)

    @patch("app.mdns_active.discover_mdns")
    def test_failure_is_nonfatal(self, discover):
        discover.side_effect = OSError("Simulated capture failure")

        self.assertEqual(self.run_discovery(), set())

    @patch("app.mdns_active.discover_mdns")
    def test_no_response(self, discover):
        discover.return_value = []

        self.assertEqual(self.run_discovery(), set())
        self.assertEqual(len(self.discovery._devices), 0)

    @patch("app.mdns_active.discover_mdns")
    def test_outside_scope(self, discover):
        discover.return_value = [
            self.packet("192.168.3.10"),
        ]

        self.assertEqual(self.run_discovery(), set())
        self.assertEqual(len(self.discovery._devices), 0)


if __name__ == "__main__":
    unittest.main()
