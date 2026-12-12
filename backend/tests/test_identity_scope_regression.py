import unittest
from datetime import datetime, timezone
from ipaddress import IPv4Network
from unittest.mock import patch

from app.device_discovery import DeviceDiscovery


class IdentityScopeRegressionTests(unittest.TestCase):

    def setUp(self):
        self.discovery = DeviceDiscovery(interface="test0")
        self.discovery._network = IPv4Network("192.168.2.0/24")
        self.discovery._networks["test0"] = self.discovery._network
        self.now = datetime.now(timezone.utc)

        worker = patch.object(
            self.discovery, "_queue_hostname_lookup"
        )
        worker.start()
        self.addCleanup(worker.stop)

    def merge(self, ip, mac, scope, source="ARP"):
        with self.discovery._lock:
            return self.discovery._merge_device_locked(
                ip, mac, source, self.now,
                interface="test0",
                network_cidr=scope,
                identity_confidence="verified" if mac else "observed",
            )

    def test_host_scope_promoted_to_subnet_identity(self):
        self.merge(
            "192.168.2.44", None,
            "192.168.2.44/32", "mDNS"
        )
        self.merge(
            "192.168.2.44", "02:11:22:33:44:55",
            "192.168.2.0/24"
        )
        devices = self.discovery.list_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].mac_address, "02:11:22:33:44:55")
        self.assertIn("mDNS", devices[0].discovery_sources)
        self.assertIn("ARP", devices[0].discovery_sources)

    def test_conflicting_macs_across_host_and_subnet_scopes(self):
        self.merge(
            "192.168.2.44", "02:11:22:33:44:55",
            "192.168.2.44/32"
        )
        self.merge(
            "192.168.2.44", "02:11:22:33:44:66",
            "192.168.2.0/24"
        )
        devices = self.discovery.list_devices()
        self.assertEqual(len(devices), 2)
        self.assertTrue(all(d.identity_conflicts for d in devices))

    def test_addresses_not_indexed_under_unrelated_subnets(self):
        self.merge(
            "192.168.1.5", "02:11:22:33:44:55",
            "192.168.1.0/24"
        )
        self.merge(
            "192.168.2.87", "02:11:22:33:44:55",
            "192.168.2.0/24"
        )
        with self.discovery._lock:
            self.assertEqual(
                self.discovery._lookup_device_ids_locked(
                    "192.168.1.5", "test0", "192.168.2.0/24"
                ), []
            )
            self.assertEqual(
                self.discovery._lookup_device_ids_locked(
                    "192.168.2.87", "test0", "192.168.1.0/24"
                ), []
            )
        self.assertEqual(len(self.discovery.list_devices()), 1)


if __name__ == "__main__":
    unittest.main()
