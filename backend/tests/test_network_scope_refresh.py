import unittest
from datetime import datetime, timezone
from ipaddress import IPv4Network
from unittest.mock import patch

from app.device_discovery import DeviceDiscovery, DeviceDiscoveryError


class NetworkScopeRefreshTests(unittest.TestCase):

    def setUp(self):
        self.discovery = DeviceDiscovery(interface="test0")
        self.old_network = IPv4Network("192.168.1.0/24")
        self.new_network = IPv4Network("192.168.2.0/24")
        self.discovery._network = self.old_network
        self.discovery._networks["test0"] = self.old_network
        self.discovery._local_ip = "192.168.1.5"
        self.discovery._gateway_ip = "192.168.1.1"
        self.discovery._last_scan_at = datetime.now(timezone.utc)

    def refresh(self, scope, restricted=False):
        with (
            patch("app.device_discovery.conf.ifaces.reload"),
            patch("app.device_discovery.conf.route.resync"),
            patch.object(self.discovery, "_local_scope", return_value=scope),
            patch.object(self.discovery, "_resolve_interface"),
            patch.object(self.discovery, "_interface_is_restricted",
                         return_value=restricted),
        ):
            return self.discovery.resolve_capture_interface()

    def test_network_change_updates_scope(self):
        self.refresh((
            "test0", self.new_network, "192.168.2.87",
            "02:11:22:33:44:55", "192.168.2.1"
        ))
        self.assertEqual(self.discovery._network, self.new_network)
        self.assertEqual(self.discovery._networks["test0"], self.new_network)
        self.assertEqual(self.discovery._local_ip, "192.168.2.87")
        self.assertEqual(self.discovery._gateway_ip, "192.168.2.1")
        self.assertIsNone(self.discovery._last_scan_at)

    def test_unchanged_scope_preserves_scan_cooldown(self):
        previous = self.discovery._last_scan_at
        self.refresh((
            "test0", self.old_network, "192.168.1.5",
            "02:11:22:33:44:55", "192.168.1.1"
        ))
        self.assertEqual(self.discovery._last_scan_at, previous)

    def test_restricted_interface_does_not_change_scope(self):
        with self.assertRaises(DeviceDiscoveryError):
            self.refresh((
                "test0", self.new_network, "192.168.2.87",
                "02:11:22:33:44:55", "192.168.2.1"
            ), restricted=True)

        self.assertEqual(self.discovery._network, self.old_network)
        self.assertEqual(self.discovery._local_ip, "192.168.1.5")


if __name__ == "__main__":
    unittest.main()
