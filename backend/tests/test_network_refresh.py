import unittest
from unittest.mock import patch
from ipaddress import IPv4Network

from app.device_discovery import DeviceDiscovery


class NetworkRefreshTests(unittest.TestCase):

    def test_capture_resolver_refreshes_network_information(self):
        discovery = DeviceDiscovery()

        scope = (
            "test0",
            IPv4Network("192.168.10.0/24"),
            "192.168.10.20",
            "00:11:22:33:44:55",
            "192.168.10.1",
        )

        with (
            patch("app.device_discovery.conf.ifaces.reload") as reload,
            patch("app.device_discovery.conf.route.resync") as resync,
            patch.object(discovery, "_local_scope", return_value=scope),
            patch.object(discovery, "_resolve_interface"),
            patch.object(
                discovery,
                "_interface_is_restricted",
                return_value=False
            ),
        ):
            self.assertEqual(
                discovery.resolve_capture_interface(),
                "test0"
            )
            reload.assert_called_once()
            resync.assert_called_once()


if __name__ == "__main__":
    unittest.main()
