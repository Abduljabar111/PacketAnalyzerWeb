import ipaddress
import time
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

from scapy.all import ARP, ICMP, IP, Ether

from app.device_discovery import (
    DeviceDiscovery,
    DeviceDiscoveryError,
    NeighborCacheEntry,
)
from app.models import AuthorizedScanRequest, DeviceInfo


class DeviceDiscoveryTests(unittest.TestCase):

    def test_diagnostics_initial_scan_state(self):
        discovery = DeviceDiscovery(interface="test0")
        diagnostics = discovery.diagnostics()

        self.assertFalse(diagnostics.scan_in_progress)
        self.assertIsNone(diagnostics.current_scan_started_at)
        self.assertIsNone(diagnostics.last_scan_completed_at)

    def test_diagnostics_preserve_previous_completed_scan(self):
        discovery = DeviceDiscovery(interface="test0")
        now = datetime.now(timezone.utc)
        previous_start = now - timedelta(seconds=20)
        previous_end = now - timedelta(seconds=10)

        discovery._previous_scan_diagnostics = (
            discovery._diagnostics.model_copy(
                update={
                    "last_scan_at": previous_start,
                    "last_scan_completed_at": previous_end,
                    "scan_duration_ms": 10000,
                    "scan_target_count": 254,
                    "requests_sent": 506,
                    "responses_received": 2,
                    "unique_confirmed_devices": 3,
                }
            )
        )

        discovery._diagnostics = discovery._diagnostics.model_copy(
            update={
                "scan_in_progress": True,
                "current_scan_started_at": now,
                "last_scan_at": now,
                "scan_duration_ms": 0,
                "requests_sent": 0,
            }
        )

        diagnostics = discovery.diagnostics()

        self.assertTrue(diagnostics.scan_in_progress)
        self.assertEqual(diagnostics.current_scan_started_at, now)
        self.assertEqual(diagnostics.last_scan_at, previous_start)
        self.assertEqual(diagnostics.last_scan_completed_at, previous_end)
        self.assertEqual(diagnostics.scan_duration_ms, 10000)
        self.assertEqual(diagnostics.requests_sent, 506)
        self.assertEqual(diagnostics.responses_received, 2)
        self.assertEqual(diagnostics.unique_confirmed_devices, 3)

    def test_diagnostics_successful_scan_lifecycle(self):
        discovery = DeviceDiscovery(interface="test0")
        active_states = []

        def observe_scan(*args, **kwargs):
            active_states.append(discovery.diagnostics())
            return [], []

        with (
            patch.object(discovery, "_local_scope", return_value=(
                "test0",
                ipaddress.IPv4Network("192.0.2.0/24"),
                "192.0.2.10",
                "66:77:88:99:aa:bb",
                "192.0.2.1",
            )),
            patch.object(discovery, "_read_neighbor_cache", return_value=[]),
            patch.object(DeviceDiscovery, "_scan_arp_packets", side_effect=observe_scan),
            patch.object(discovery, "_icmp_echo_reply", return_value=False),
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            discovery.scan()

        self.assertEqual(len(active_states), 1)
        self.assertTrue(active_states[0].scan_in_progress)
        self.assertIsNotNone(active_states[0].current_scan_started_at)

        diagnostics = discovery.diagnostics()

        self.assertFalse(diagnostics.scan_in_progress)
        self.assertIsNone(diagnostics.current_scan_started_at)
        self.assertIsNotNone(diagnostics.last_scan_completed_at)
        self.assertIsNone(diagnostics.last_scan_error)
        self.assertIsNone(discovery._previous_scan_diagnostics)

        self.assertGreaterEqual(
            diagnostics.last_scan_completed_at,
            diagnostics.last_scan_at,
        )

    def test_diagnostics_failed_scan_lifecycle(self):
        discovery = DeviceDiscovery(interface="test0")
        now = datetime.now(timezone.utc)

        discovery._previous_scan_diagnostics = (
            discovery._diagnostics.model_copy(deep=True)
        )

        discovery._diagnostics = discovery._diagnostics.model_copy(
            update={
                "scan_in_progress": True,
                "current_scan_started_at": now,
                "last_scan_at": now,
            }
        )

        discovery._record_scan_error(
            OSError("Simulated scan failure"),
            scan_duration_ms=250,
        )

        diagnostics = discovery.diagnostics()

        self.assertFalse(diagnostics.scan_in_progress)
        self.assertIsNone(diagnostics.current_scan_started_at)
        self.assertIsNotNone(diagnostics.last_scan_completed_at)
        self.assertEqual(diagnostics.scan_duration_ms, 250)
        self.assertEqual(
            diagnostics.last_scan_error,
            "Simulated scan failure",
        )
        self.assertIsNone(discovery._previous_scan_diagnostics)


    def test_post_scan_neighbor_enriches_icmp_device(self):
        discovery = DeviceDiscovery(interface="test0")

        with (
            patch("app.device_discovery.platform.system", return_value="Windows"),
            patch.object(discovery, "_local_scope", return_value=(
                "test0",
                ipaddress.IPv4Network("192.0.2.0/24"),
                "192.0.2.10",
                "66:77:88:99:aa:bb",
                "192.0.2.1",
            )),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(
                discovery,
                "_read_neighbor_cache",
                side_effect=[
                    [],
                    [
                        NeighborCacheEntry(
                            "192.0.2.44", "00:11:22:33:44:55", "Reachable"
                        ),
                        NeighborCacheEntry(
                            "192.0.2.45", "00:11:22:33:44:66", "Stale"
                        ),
                    ],
                ],
            ) as cache,
            patch.object(
                discovery,
                "_icmp_echo_reply",
                side_effect=lambda target, *args: target == "192.0.2.44",
            ),
            patch.object(discovery, "_native_arp_mac") as native,
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        matches = [d for d in devices if d.ip_address == "192.0.2.44"]

        self.assertEqual(len(matches), 1)

        device = matches[0]

        self.assertEqual(device.mac_address, "00:11:22:33:44:55")
        self.assertEqual(device.status, "Online")
        self.assertIn("ICMP", device.discovery_sources)
        self.assertIn("Local ARP Cache", device.discovery_sources)
        self.assertEqual(
            device.last_confirmed_at,
            device.last_successful_reachability_check,
        )
        self.assertIsNotNone(device.last_cache_read)

        self.assertFalse(
            any(d.ip_address == "192.0.2.45" for d in devices)
        )

        self.assertEqual(cache.call_count, 2)
        native.assert_not_called()

    def test_post_scan_neighbor_rejects_conflicting_macs(self):
        discovery = DeviceDiscovery(interface="test0")

        with (
            patch("app.device_discovery.platform.system", return_value="Windows"),
            patch.object(discovery, "_local_scope", return_value=(
                "test0",
                ipaddress.IPv4Network("192.0.2.0/24"),
                "192.0.2.10",
                "66:77:88:99:aa:bb",
                "192.0.2.1",
            )),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(
                discovery,
                "_read_neighbor_cache",
                side_effect=[
                    [],
                    [
                        NeighborCacheEntry(
                            "192.0.2.44", "00:11:22:33:44:55", "Reachable"
                        ),
                        NeighborCacheEntry(
                            "192.0.2.44", "00:11:22:33:44:66", "Stale"
                        ),
                    ],
                ],
            ),
            patch.object(
                discovery,
                "_icmp_echo_reply",
                side_effect=lambda target, *args: target == "192.0.2.44",
            ),
            patch.object(
                discovery, "_native_arp_mac", return_value=None
            ) as native,
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        matches = [d for d in devices if d.ip_address == "192.0.2.44"]

        self.assertEqual(len(matches), 1)
        self.assertIsNone(matches[0].mac_address)
        self.assertEqual(matches[0].status, "Online")
        native.assert_called_once()


    def test_native_neighbor_uses_selected_interface(self):
        interface_map = {
            "test0": SimpleNamespace(name="test0", index=7),
            "vpn": SimpleNamespace(name="vpn", index=5),
        }

        with (
            patch("app.device_discovery.conf.ifaces", interface_map),
            patch(
                "app.windows_neighbor.read_neighbors",
                return_value=[
                    ("192.0.2.1", "00:11:22:33:44:55", 5),
                    ("192.0.2.2", None, 0),
                    ("192.0.2.3", "00:11:22:33:44:66", 4),
                ],
            ) as native,
            patch("app.device_discovery.subprocess.run") as fallback,
        ):
            neighbors = DeviceDiscovery._read_windows_neighbor_cache("test0")

        native.assert_called_once_with(7)
        fallback.assert_not_called()

        self.assertEqual(
            neighbors,
            [
                NeighborCacheEntry(
                    "192.0.2.1", "00:11:22:33:44:55", "Reachable"
                ),
                NeighborCacheEntry(
                    "192.0.2.2", None, "Unreachable"
                ),
                NeighborCacheEntry(
                    "192.0.2.3", "00:11:22:33:44:66", "Stale"
                ),
            ],
        )

    def test_native_neighbor_empty_table_does_not_trigger_fallback(self):
        with (
            patch(
                "app.device_discovery.conf.ifaces",
                {"test0": SimpleNamespace(name="test0", index=7)},
            ),
            patch(
                "app.windows_neighbor.read_neighbors",
                return_value=[],
            ) as native,
            patch("app.device_discovery.subprocess.run") as fallback,
        ):
            neighbors = DeviceDiscovery._read_windows_neighbor_cache("test0")

        self.assertEqual(neighbors, [])
        native.assert_called_once_with(7)
        fallback.assert_not_called()

    def test_native_neighbor_rejects_unknown_interface(self):
        with (
            patch("app.device_discovery.conf.ifaces", {}),
            patch("app.windows_neighbor.read_neighbors") as native,
            patch("app.device_discovery.subprocess.run") as fallback,
        ):
            neighbors = DeviceDiscovery._read_windows_neighbor_cache("unknown")

        self.assertEqual(neighbors, [])
        native.assert_not_called()
        fallback.assert_not_called()


    def test_native_arp_enriches_icmp_device(self):
        discovery = DeviceDiscovery(interface="test0")

        with (
            patch("app.device_discovery.platform.system", return_value="Windows"),
            patch.object(discovery, "_local_scope", return_value=(
                "test0",
                ipaddress.IPv4Network("192.0.2.0/24"),
                "192.0.2.10",
                "66:77:88:99:aa:bb",
                "192.0.2.1",
            )),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(discovery, "_read_neighbor_cache", return_value=[]),
            patch.object(discovery, "_icmp_echo_reply",
                         side_effect=lambda target, *args: target == "192.0.2.44"),
            patch.object(discovery, "_native_arp_mac",
                         return_value="00:11:22:33:44:55") as native,
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        matches = [d for d in devices if d.ip_address == "192.0.2.44"]
        self.assertEqual(len(matches), 1)
        device = matches[0]
        self.assertEqual(device.mac_address, "00:11:22:33:44:55")
        self.assertEqual(device.status, "Online")
        self.assertIn("ICMP", device.discovery_sources)
        self.assertIn("ARP", device.discovery_sources)
        self.assertEqual(device.last_confirmed_at,
                         device.last_successful_reachability_check)
        self.assertEqual(discovery.diagnostics().arp_response_count, 0)
        native.assert_called_once()

    def test_native_arp_skips_known_mac(self):
        discovery = DeviceDiscovery(interface="test0")

        with (
            patch("app.device_discovery.platform.system", return_value="Windows"),
            patch.object(discovery, "_local_scope", return_value=(
                "test0",
                ipaddress.IPv4Network("192.0.2.0/24"),
                "192.0.2.10",
                "66:77:88:99:aa:bb",
                "192.0.2.1",
            )),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(discovery, "_read_neighbor_cache", return_value=[
                NeighborCacheEntry(
                    "192.0.2.44", "00:11:22:33:44:55", "Reachable"
                )
            ]),
            patch.object(discovery, "_icmp_echo_reply",
                         side_effect=lambda target, *args: target == "192.0.2.44"),
            patch.object(discovery, "_native_arp_mac") as native,
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        device = next(d for d in devices if d.ip_address == "192.0.2.44")
        self.assertEqual(device.mac_address, "00:11:22:33:44:55")
        self.assertEqual(device.identity_confidence, "verified")
        native.assert_not_called()

    def test_native_arp_rejects_routed_target(self):
        discovery = DeviceDiscovery(interface="test0")
        network = ipaddress.IPv4Network("192.0.2.0/24")

        with (
            patch("app.device_discovery.platform.system", return_value="Windows"),
            patch("app.device_discovery.conf.route.route",
                  return_value=("test0", "192.0.2.10", "192.0.2.1")),
            patch.object(discovery, "_resolve_interface",
                         return_value=SimpleNamespace(index=6)),
            patch("app.windows_arp.resolve_mac") as native,
        ):
            result = discovery._native_arp_mac(
                "192.0.2.44", "192.0.2.10", "test0", network
            )

        self.assertIsNone(result)
        native.assert_not_called()

    def test_native_arp_rejects_other_interface(self):
        discovery = DeviceDiscovery(interface="test0")
        network = ipaddress.IPv4Network("192.0.2.0/24")

        with (
            patch("app.device_discovery.platform.system", return_value="Windows"),
            patch("app.device_discovery.conf.route.route",
                  return_value=("vpn", "192.0.2.10", "0.0.0.0")),
            patch.object(discovery, "_resolve_interface",
                         side_effect=lambda name: SimpleNamespace(
                             index=6 if name == "test0" else 5
                         )),
            patch("app.windows_arp.resolve_mac") as native,
        ):
            result = discovery._native_arp_mac(
                "192.0.2.44", "192.0.2.10", "test0", network
            )

        self.assertIsNone(result)
        native.assert_not_called()

    def test_identity_confidence_cannot_be_downgraded(self):
        discovery = DeviceDiscovery(interface="test0")
        now = datetime.now(timezone.utc)

        with patch.object(discovery, "_queue_hostname_lookup"):
            with discovery._lock:
                device_id = discovery._merge_device_locked(
                    "192.0.2.44",
                    "00:11:22:33:44:55",
                    "ARP",
                    observed_at=now,
                    interface="test0",
                    network_cidr="192.0.2.0/24",
                    confirmed=True,
                    identity_confidence="verified",
                )

                discovery._merge_device_locked(
                    "192.0.2.44",
                    None,
                    "ICMP",
                    observed_at=now + timedelta(seconds=1),
                    interface="test0",
                    network_cidr="192.0.2.0/24",
                    confirmed=True,
                    identity_confidence="observed",
                )

                device = discovery._devices[device_id]

        self.assertEqual(device.identity_confidence, "verified")
        self.assertEqual(device.mac_address, "00:11:22:33:44:55")

    def test_selects_the_most_specific_connected_subnet(self) -> None:
        routes = [
            (
                int(ipaddress.IPv4Address("192.0.2.0")),
                int(ipaddress.IPv4Address("255.255.255.0")),
                "0.0.0.0",
                "test0",
                "192.0.2.10",
                0,
            ),
            (
                int(ipaddress.IPv4Address("192.0.2.10")),
                int(ipaddress.IPv4Address("255.255.255.255")),
                "0.0.0.0",
                "test0",
                "192.0.2.10",
                0,
            ),
        ]

        with (
            patch("app.device_discovery.conf.route.route", return_value=("test0", "192.0.2.10", "192.0.2.1")),
            patch("app.device_discovery.conf.route.routes", routes),
            patch("app.device_discovery.get_if_addr", return_value="192.0.2.10"),
            patch("app.device_discovery.get_if_hwaddr", return_value="00:11:22:33:44:55"),
        ):
            interface, network, local_ip, _, gateway = DeviceDiscovery()._local_scope()

        self.assertEqual(interface, "test0")
        self.assertEqual(network, ipaddress.IPv4Network("192.0.2.0/24"))
        self.assertEqual(local_ip, "192.0.2.10")
        self.assertEqual(gateway, "192.0.2.1")

    def test_discovers_local_and_responding_devices_without_live_network_access(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        response = Ether(src="00:11:22:33:44:55") / ARP(
            op=2,
            psrc="192.0.2.20",
            hwsrc="00:11:22:33:44:55",
        )

        with (
            patch.object(
                discovery,
                "_local_scope",
                return_value=(
                    "test0",
                    ipaddress.IPv4Network("192.0.2.0/24"),
                    "192.0.2.10",
                    "66:77:88:99:aa:bb",
                    "192.0.2.1",
                ),
            ),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([(None, response)], [])) as scan,
            patch.object(discovery, "_icmp_echo_reply", return_value=False) as icmp_scan,
            patch.object(discovery, "_read_neighbor_cache", return_value=[]),
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        self.assertEqual(
            {device.ip_address for device in devices},
            {"192.0.2.1", "192.0.2.10", "192.0.2.20"},
        )
        by_ip = {device.ip_address: device for device in devices}
        self.assertEqual(by_ip["192.0.2.10"].status, "Online")
        self.assertEqual(by_ip["192.0.2.20"].status, "Online")
        self.assertEqual(by_ip["192.0.2.1"].status, "Unknown")
        self.assertIn("Local Interface", by_ip["192.0.2.10"].discovery_sources)
        self.assertIn("Default Gateway", by_ip["192.0.2.1"].discovery_sources)
        self.assertIn("Gateway", by_ip["192.0.2.1"].network_roles)
        self.assertEqual(by_ip["192.0.2.1"].category, "Network Device")
        self.assertIn("ARP", by_ip["192.0.2.20"].discovery_sources)
        self.assertEqual(discovery.diagnostics().arp_discovery_count, 1)
        self.assertEqual(discovery.diagnostics().neighbor_cache_discovery_count, 0)
        scan.assert_called_once()
        targets = [packet[ARP].pdst for packet in scan.call_args.args[0]]
        self.assertEqual(len(targets), 253)
        self.assertNotIn("192.0.2.10", targets)
        self.assertEqual((targets[0], targets[-1]), ("192.0.2.1", "192.0.2.254"))
        self.assertTrue(all(isinstance(target, str) for target in targets))
        icmp_targets = {call.args[0] for call in icmp_scan.call_args_list}
        self.assertEqual(len(icmp_targets), 252)
        self.assertNotIn("192.0.2.10", icmp_targets)
        self.assertNotIn("192.0.2.20", icmp_targets)
        self.assertEqual(
            icmp_targets,
            set(targets) - {"192.0.2.20"}
        )
        self.assertEqual(
            discovery.diagnostics().scan_target_count, 254
        )
        self.assertEqual(
            discovery.diagnostics().requests_sent, 505
        )

    def test_rejects_subnets_larger_than_4096_addresses_before_arp_scan(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        routes = [
            (
                int(ipaddress.IPv4Address("192.0.2.0")),
                int(ipaddress.IPv4Address("255.255.224.0")),
                "0.0.0.0",
                "test0",
                "192.0.2.10",
                0,
            )
        ]

        with (
            patch("app.device_discovery.get_if_addr", return_value="192.0.2.10"),
            patch("app.device_discovery.get_if_hwaddr", return_value="00:11:22:33:44:55"),
            patch(
                "app.device_discovery.conf.route.route",
                return_value=("test0", "192.0.2.10", "192.0.2.1"),
            ),
            patch("app.device_discovery.conf.route.routes", routes),
            patch.object(DeviceDiscovery, "_scan_arp_packets") as scan,
            patch.object(discovery, "_icmp_echo_reply", return_value=False),
        ):
            with self.assertRaisesRegex(DeviceDiscoveryError, "4096-address"):
                discovery.scan()
            with self.assertRaisesRegex(DeviceDiscoveryError, "4096-address"):
                discovery.scan()

        scan.assert_not_called()

    def test_marks_unseen_devices_offline_after_the_freshness_window(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        stale_device = DeviceInfo(
            ip_address="192.0.2.20",
            mac_address="00:11:22:33:44:55",
            hostname=None,
            vendor=None,
            status="Online",
            last_seen=datetime.now(timezone.utc) - timedelta(minutes=4),
        )
        discovery._devices[stale_device.ip_address] = stale_device

        with (
            patch.object(
                discovery,
                "_local_scope",
                return_value=(
                    "test0",
                    ipaddress.IPv4Network("192.0.2.0/24"),
                    "192.0.2.10",
                    "66:77:88:99:aa:bb",
                    "192.0.2.1",
                ),
            ),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(discovery, "_icmp_echo_reply", return_value=False),
            patch.object(discovery, "_read_neighbor_cache", return_value=[]),
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        stale = next(device for device in devices if device.ip_address == "192.0.2.20")
        self.assertEqual(stale.status, "Offline")

    def test_records_scope_and_no_response_warnings_in_diagnostics(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        with (
            patch.object(
                discovery,
                "_local_scope",
                return_value=(
                    "test0",
                    ipaddress.IPv4Network("192.0.2.0/24"),
                    "192.0.2.10",
                    "66:77:88:99:aa:bb",
                    "192.0.2.1",
                ),
            ),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(discovery, "_icmp_echo_reply", return_value=False),
            patch.object(discovery, "_read_neighbor_cache", return_value=[]),
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            discovery.scan()

        diagnostics = discovery.diagnostics()
        self.assertEqual(diagnostics.selected_interface, "test0")
        self.assertEqual(diagnostics.local_ip, "192.0.2.10")
        self.assertEqual(diagnostics.network_cidr, "192.0.2.0/24")
        self.assertEqual(diagnostics.gateway, "192.0.2.1")
        self.assertEqual(diagnostics.scan_target_range, "192.0.2.1 - 192.0.2.254")
        self.assertEqual(diagnostics.scan_target_count, 254)
        self.assertEqual(diagnostics.arp_response_count, 0)
        self.assertIn("no_arp_responses", diagnostics.warnings)
        self.assertIn("client_isolation_possible", diagnostics.warnings)

    def test_merges_local_neighbor_entries_and_counts_distinct_sources(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        neighbor_entries = [
            NeighborCacheEntry("192.0.2.1", "00:11:22:33:44:55", "Reachable"),
            NeighborCacheEntry("192.0.2.30", "00:11:22:33:44:66", "Stale"),
        ]
        with (
            patch.object(
                discovery,
                "_local_scope",
                return_value=(
                    "test0",
                    ipaddress.IPv4Network("192.0.2.0/24"),
                    "192.0.2.10",
                    "66:77:88:99:aa:bb",
                    "192.0.2.1",
                ),
            ),
            patch.object(
                discovery,
                "_read_neighbor_cache",
                return_value=neighbor_entries,
            ),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(discovery, "_icmp_echo_reply", return_value=False),
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        by_ip = {device.ip_address: device for device in devices}
        gateway = by_ip["192.0.2.1"]
        neighbor = by_ip["192.0.2.30"]
        self.assertIn("Gateway Neighbor", gateway.discovery_sources)
        self.assertIn("Local ARP Cache", neighbor.discovery_sources)
        self.assertEqual(gateway.category, "Network Device")
        self.assertIn("Router", gateway.network_roles)
        diagnostics = discovery.diagnostics()
        self.assertEqual(diagnostics.neighbor_cache_discovery_count, 2)
        self.assertEqual(diagnostics.arp_discovery_count, 0)

    def test_reads_windows_neighbor_cache_for_only_the_selected_interface(self) -> None:
        interface_map = {
            "test0": SimpleNamespace(name="test0", index=7),
        }
        powershell_output = (
            '[{"IPAddress":"192.0.2.1","LinkLayerAddress":"00-11-22-33-44-55",'
            '"State":"Reachable"},{"IPAddress":"192.0.2.2",'
            '"LinkLayerAddress":"00-11-22-33-44-66","State":"Incomplete"}]'
        )
        with (
            patch("app.device_discovery.conf.ifaces", interface_map),
            patch(
                "app.windows_neighbor.read_neighbors",
                side_effect=OSError("Simulated native API failure"),
            ),
            patch(
                "app.device_discovery.subprocess.run",
                return_value=SimpleNamespace(
                    returncode=0,
                    stdout=powershell_output,
                    stderr="",
                ),
            ) as run,
        ):
            neighbors = DeviceDiscovery._read_windows_neighbor_cache("test0")

        self.assertEqual(
            neighbors,
            [
                NeighborCacheEntry("192.0.2.1", "00-11-22-33-44-55", "Reachable"),
                NeighborCacheEntry("192.0.2.2", "00-11-22-33-44-66", "Incomplete"),
            ],
        )
        self.assertIn("InterfaceIndex 7", run.call_args.args[0][-1])

    def test_neighbor_cache_reader_preserves_entries_for_shared_validation(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        with (
            patch("app.device_discovery.platform.system", return_value="Windows"),
            patch.object(
                discovery,
                "_read_windows_neighbor_cache",
                return_value=[
                    NeighborCacheEntry("192.0.2.20", "00:11:22:33:44:55", "Reachable"),
                    NeighborCacheEntry("192.0.3.20", "00:11:22:33:44:66", "Stale"),
                    NeighborCacheEntry("192.0.2.21", "01:11:22:33:44:77", "Reachable"),
                ],
            ),
        ):
            neighbors = discovery._read_neighbor_cache("test0")

        self.assertEqual(len(neighbors), 3)
        self.assertEqual(neighbors[1].ip_address, "192.0.3.20")
        self.assertEqual(neighbors[2].mac_address, "01:11:22:33:44:77")

    def test_observed_dns_answers_enrich_only_known_local_devices(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
        with discovery._lock:
            discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
            discovery._merge_device_locked(
                "192.0.2.20",
                "00:11:22:33:44:55",
                "ARP",
                datetime.now(timezone.utc),
            )

        discovery.record_dns_answers(
            "Workstation.Local.",
            ["192.0.2.20", "8.8.8.8", "not-an-address"],
        )
        discovery._dns_update_queue.join()

        self.assertEqual(discovery.list_devices()[0].hostname, "workstation.local")
        self.assertIn("DNS", discovery.list_devices()[0].discovery_sources)
        self.assertEqual(len(discovery.list_devices()), 1)

    def test_vendor_lookup_ignores_randomized_macs_and_caches_result(self) -> None:
        discovery = DeviceDiscovery()
        with patch(
            "app.device_discovery.conf.manufdb._get_manuf",
            return_value="Example Vendor",
        ) as lookup:
            self.assertEqual(
                discovery._vendor_for("00:11:22:33:44:55"),
                "Example Vendor",
            )
            self.assertEqual(
                discovery._vendor_for("00:11:22:33:44:55"),
                "Example Vendor",
            )
            self.assertIsNone(discovery._vendor_for("02:11:22:33:44:55"))

        lookup.assert_called_once()


    def test_vendor_prefers_full_name(self) -> None:
        discovery = DeviceDiscovery()

        with (
            patch(
                "app.device_discovery.conf.manufdb._get_manuf",
                return_value="Example Networks Corporation",
            ) as full,
            patch(
                "app.device_discovery.conf.manufdb._get_short_manuf",
                return_value="Example",
            ) as short,
        ):
            self.assertEqual(
                discovery._vendor_for("00:11:22:33:44:55"),
                "Example Networks Corporation",
            )

            full.assert_called_once()
            short.assert_not_called()

    def test_vendor_falls_back_to_short_name(self) -> None:
        discovery = DeviceDiscovery()

        with (
            patch(
                "app.device_discovery.conf.manufdb._get_manuf",
                return_value="Unknown",
            ),
            patch(
                "app.device_discovery.conf.manufdb._get_short_manuf",
                return_value="Example",
            ) as short,
        ):
            self.assertEqual(
                discovery._vendor_for("00:11:22:33:44:55"),
                "Example",
            )

            short.assert_called_once()

    def test_vendor_full_lookup_failure_uses_fallback(self) -> None:
        discovery = DeviceDiscovery()

        with (
            patch(
                "app.device_discovery.conf.manufdb._get_manuf",
                side_effect=RuntimeError("Database error"),
            ),
            patch(
                "app.device_discovery.conf.manufdb._get_short_manuf",
                return_value="Example",
            ),
        ):
            self.assertEqual(
                discovery._vendor_for("00:11:22:33:44:55"),
                "Example",
            )

    def test_vendor_database_failure_does_not_crash(self) -> None:
        discovery = DeviceDiscovery()

        with (
            patch(
                "app.device_discovery.conf.manufdb._get_manuf",
                side_effect=RuntimeError("Database error"),
            ),
            patch(
                "app.device_discovery.conf.manufdb._get_short_manuf",
                side_effect=RuntimeError("Database error"),
            ),
        ):
            self.assertIsNone(
                discovery._vendor_for("00:11:22:33:44:55")
            )

    def test_vendor_rejects_mac_as_manufacturer(self) -> None:
        discovery = DeviceDiscovery()

        with (
            patch(
                "app.device_discovery.conf.manufdb._get_manuf",
                return_value="00:11:22:33:44:55",
            ) as full,
            patch(
                "app.device_discovery.conf.manufdb._get_short_manuf",
                return_value="00:11:22",
            ) as short,
        ):
            self.assertIsNone(
                discovery._vendor_for("00:11:22:33:44:55")
            )

            self.assertIsNone(
                discovery._vendor_for("00:11:22:33:44:55")
            )

            full.assert_called_once()
            short.assert_called_once()

    def test_reverse_dns_adds_hostname_and_discovery_source_asynchronously(self) -> None:
        discovery = DeviceDiscovery()
        observed_at = datetime.now(timezone.utc)
        with patch(
            "app.device_discovery.socket.gethostbyaddr",
            return_value=("workstation.local.", [], []),
        ):
            with discovery._lock:
                discovery._merge_device_locked(
                    "192.0.2.20",
                    "00:11:22:33:44:55",
                    "Passive Traffic",
                    observed_at,
                )
            discovery._hostname_queue.join()

        device = discovery.list_devices()[0]
        self.assertEqual(device.hostname, "workstation.local")
        self.assertIn("Reverse DNS", device.discovery_sources)

    def test_ignores_reverse_dns_result_for_device_with_replaced_mac(self) -> None:
        discovery = DeviceDiscovery()
        with discovery._lock:
            device_id = discovery._merge_device_locked(
                "192.0.2.20",
                "00:11:22:aa:bb:cc",
                "ARP",
                datetime.now(timezone.utc),
                interface="test0",
                network_cidr="192.0.2.0/24",
            )

        discovery._set_hostname_if_current(
            device_id,
            "192.0.2.20",
            "00:11:22:33:44:55",
            "stale-host.local",
        )

        self.assertIsNone(discovery.list_devices()[0].hostname)

    def test_reverse_dns_result_is_ignored_when_ip_has_conflicting_identities(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        observed_at = datetime.now(timezone.utc)
        with patch.object(discovery, "_queue_hostname_lookup"):
            with discovery._lock:
                first_id = discovery._merge_device_locked(
                    "192.168.1.20",
                    "00:11:22:33:44:55",
                    "ARP",
                    observed_at,
                    interface="test0",
                    network_cidr="192.168.1.0/24",
                    identity_confidence="verified",
                )
                discovery._merge_device_locked(
                    "192.168.1.20",
                    "00:11:22:33:44:66",
                    "ARP",
                    observed_at + timedelta(seconds=1),
                    interface="test0",
                    network_cidr="192.168.1.0/24",
                    identity_confidence="verified",
                )

        discovery._set_hostname_if_current(
            first_id,
            "192.168.1.20",
            "00:11:22:33:44:55",
            "stale-host.local",
        )

        self.assertTrue(all(device.hostname is None for device in discovery.list_devices()))

    def test_rejects_non_unicast_macs_but_accepts_randomized_unicast(self) -> None:
        for mac_address in (
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "01:00:5e:00:00:01",
            "not-a-mac",
        ):
            with self.subTest(mac_address=mac_address):
                self.assertIsNone(DeviceDiscovery._usable_mac(mac_address))

        self.assertEqual(
            DeviceDiscovery._usable_mac("02:11:22:33:44:55"),
            "02:11:22:33:44:55",
        )

    def test_windows_neighbor_states_are_normalized_from_numeric_json(self) -> None:
        self.assertEqual(DeviceDiscovery._normalize_neighbor_state(0), "Unreachable")
        self.assertEqual(DeviceDiscovery._normalize_neighbor_state(1), "Incomplete")
        self.assertEqual(DeviceDiscovery._normalize_neighbor_state(4), "Stale")
        self.assertEqual(DeviceDiscovery._normalize_neighbor_state(5), "Reachable")

    def test_custom_ranges_are_private_bounded_and_deduplicated(self) -> None:
        targets, labels = DeviceDiscovery._expand_authorized_ranges(
            ["192.168.1.10-192.168.1.12", "192.168.1.11", "10.0.0.5/32"]
        )
        self.assertEqual(
            targets,
            ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.5"],
        )
        self.assertEqual(labels["192.168.1.11"], "192.168.1.10-192.168.1.12")
        for invalid_range in ("8.8.8.8", "192.168.0.0/16", "10.0.0.5-10.0.0.4"):
            with self.subTest(invalid_range=invalid_range):
                with self.assertRaises(DeviceDiscoveryError):
                    DeviceDiscovery._expand_authorized_ranges([invalid_range])

    def test_authorized_routed_scan_discovers_ip_without_mac(self) -> None:
        discovery = DeviceDiscovery()
        with (
            patch(
                "app.device_discovery.conf.route.route",
                return_value=("test0", "192.168.2.87", "192.168.2.1"),
            ),
            patch.object(discovery, "_icmp_echo_reply", return_value=True) as icmp_scan,
        ):
            job = discovery.start_authorized_scan(
                AuthorizedScanRequest(
                    ranges=["10.50.0.8"],
                    interface="test0",
                )
            )
            for _ in range(100):
                job = discovery.get_scan_job(job.scan_id)
                if job.status in ("completed", "failed", "stopped"):
                    break
                time.sleep(0.01)

        self.assertEqual(job.status, "completed")
        device = next(
            device
            for device in discovery.list_devices()
            if device.ip_address == "10.50.0.8"
        )
        self.assertIsNone(device.mac_address)
        self.assertEqual(device.discovery_mode, "routed")
        self.assertIn("ICMP", device.discovery_sources)
        self.assertEqual(icmp_scan.call_args.args[0], "10.50.0.8")

    def test_authorized_same_l2_scan_uses_arp_without_routing_remote_mac(self) -> None:
        discovery = DeviceDiscovery()
        interface = SimpleNamespace(name="test0", network_name="test0")
        response = Ether(src="20:88:10:8f:f7:e6") / ARP(
            op=2,
            psrc="192.168.1.64",
            hwsrc="20:88:10:8f:f7:e6",
        )
        with (
            patch("app.device_discovery.conf.ifaces", {"test0": interface}),
            patch("app.device_discovery.get_if_addr", return_value="192.168.2.87"),
            patch("app.device_discovery.get_if_hwaddr", return_value="20:bd:1d:88:a4:dc"),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([(None, response)], [])) as arp_scan,
            patch.object(discovery, "_icmp_echo_reply") as icmp_scan,
        ):
            job = discovery.start_authorized_scan(
                AuthorizedScanRequest(
                    ranges=["192.168.1.64"],
                    interface="test0",
                    mode="same_l2",
                )
            )
            for _ in range(100):
                job = discovery.get_scan_job(job.scan_id)
                if job.status in ("completed", "failed", "stopped"):
                    break
                time.sleep(0.01)

        self.assertEqual(job.status, "completed")
        device = next(
            device
            for device in discovery.list_devices()
            if device.ip_address == "192.168.1.64"
        )
        self.assertEqual(device.mac_address, "20:88:10:8f:f7:e6")
        self.assertEqual(device.discovery_mode, "same_l2")
        probes = arp_scan.call_args.args[0]
        self.assertEqual(len(probes), 1)
        self.assertEqual(probes[0][ARP].pdst, "192.168.1.64")
        icmp_scan.assert_not_called()

    def test_unresponsive_scan_targets_are_not_registered_as_devices(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        with (
            patch.object(
                discovery,
                "_local_scope",
                return_value=(
                    "test0",
                    ipaddress.IPv4Network("192.0.2.0/24"),
                    "192.0.2.10",
                    "66:77:88:99:aa:bb",
                    "192.0.2.1",
                ),
            ),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(discovery, "_icmp_echo_reply", return_value=False),
            patch.object(discovery, "_read_neighbor_cache", return_value=[]),
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        self.assertEqual(
            {ip for device in devices for ip in device.ip_addresses},
            {"192.0.2.1", "192.0.2.10"},
        )
        self.assertEqual(discovery.diagnostics().unresolved_targets, 253)

    def test_invalid_mac_and_neighbor_states_are_rejected_during_scan(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        neighbor_entries = [
            NeighborCacheEntry("192.168.1.20", "00:00:00:00:00:00", "Reachable"),
            NeighborCacheEntry("192.168.1.21", "ff:ff:ff:ff:ff:ff", "Reachable"),
            NeighborCacheEntry("192.168.1.22", "01:11:22:33:44:55", "Reachable"),
            NeighborCacheEntry("192.168.1.23", "00:11:22:33:44:66", "Incomplete"),
            NeighborCacheEntry("192.168.1.24", "00:11:22:33:44:77", "Unreachable"),
            NeighborCacheEntry("192.168.2.25", "00:11:22:33:44:88", "Stale"),
        ]
        with (
            patch.object(
                discovery,
                "_local_scope",
                return_value=(
                    "test0",
                    ipaddress.IPv4Network("192.168.1.0/24"),
                    "192.168.1.10",
                    "66:77:88:99:aa:bb",
                    "192.168.1.1",
                ),
            ),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(discovery, "_icmp_echo_reply", return_value=False),
            patch.object(
                discovery,
                "_read_neighbor_cache",
                return_value=neighbor_entries,
            ),
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        discovered_ips = {ip for device in devices for ip in device.ip_addresses}
        self.assertEqual(discovered_ips, {"192.168.1.1", "192.168.1.10"})
        reasons = discovery.diagnostics().rejection_reasons
        self.assertEqual(reasons["invalid_neighbor_mac"], 3)
        self.assertEqual(reasons["neighbor_incomplete"], 1)
        self.assertEqual(reasons["neighbor_unreachable"], 1)
        self.assertEqual(reasons["neighbor_outside_selected_network"], 1)

    def test_icmp_reply_discovers_an_ip_only_device(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        with (
            patch.object(
                discovery,
                "_local_scope",
                return_value=(
                    "test0",
                    ipaddress.IPv4Network("192.0.2.0/24"),
                    "192.0.2.10",
                    "66:77:88:99:aa:bb",
                    "192.0.2.1",
                ),
            ),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(
                discovery,
                "_icmp_echo_reply",
                side_effect=lambda address, *_: address == "192.0.2.44",
            ),
            patch.object(discovery, "_read_neighbor_cache", return_value=[]),
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        device = next(device for device in devices if device.ip_address == "192.0.2.44")
        self.assertIsNone(device.mac_address)
        self.assertEqual(device.status, "Online")
        self.assertIn("ICMP", device.discovery_sources)
        self.assertEqual(discovery.diagnostics().icmp_response_count, 1)

    def test_icmp_probe_requires_target_echo_reply_and_uses_selected_interface(self) -> None:
        target = "192.0.2.44"
        echo_reply = IP(src=target) / ICMP(type=0)
        with (
            patch("app.device_discovery.platform.system", return_value="Linux"),
            patch(
                "app.device_discovery.sr",
                return_value=([(None, echo_reply)], []),
            ) as ping,
        ):
            self.assertTrue(
                DeviceDiscovery._icmp_echo_reply(
                    target,
                    "192.0.2.10",
                    "test0",
                    timeout_seconds=0.5,
                    retries=0,
                )
            )

        self.assertEqual(ping.call_args.args[0][IP].src, "192.0.2.10")
        self.assertEqual(ping.call_args.kwargs["iface"], "test0")
        self.assertEqual(ping.call_args.kwargs["timeout"], 0.5)

        with (
            patch("app.device_discovery.platform.system", return_value="Linux"),
            patch(
                "app.device_discovery.sr",
                return_value=(
                    [(None, IP(src="192.0.2.1") / ICMP(type=0))],
                    [],
                ),
            ),
        ):
            self.assertFalse(
                DeviceDiscovery._icmp_echo_reply(
                    target,
                    "192.0.2.10",
                    "test0",
                    timeout_seconds=0.5,
                    retries=0,
                )
            )

    def test_windows_icmp_resolves_npf_interface(self) -> None:
        from types import SimpleNamespace

        npf = r"\Device\NPF_{TEST}"
        vpn = r"\Device\NPF_{VPN}"

        interfaces = {
            npf: SimpleNamespace(index=6),
            vpn: SimpleNamespace(index=5),
        }

        with (
            patch("app.device_discovery.platform.system", return_value="Windows"),
            patch("app.device_discovery.conf.ifaces", interfaces),
            patch("app.device_discovery.conf.route.route") as route,
            patch("app.windows_icmp.icmp_echo_reply", return_value=True) as native,
        ):
            route.return_value = (npf, "192.0.2.10", "0.0.0.0")

            self.assertTrue(DeviceDiscovery._icmp_echo_reply(
                "192.0.2.44", "192.0.2.10", npf, 1, 0
            ))

            native.assert_called_once_with(
                "192.0.2.44", "192.0.2.10", 1, 0
            )

            native.reset_mock()

            route.return_value = (vpn, "192.0.2.10", "0.0.0.0")

            self.assertFalse(DeviceDiscovery._icmp_echo_reply(
                "192.0.2.44", "192.0.2.10", npf, 1, 0
            ))

            native.assert_not_called()

    def test_windows_native_icmp_route_protection(self) -> None:
        from types import SimpleNamespace

        selected = SimpleNamespace(index=6)
        other = SimpleNamespace(index=5)

        with (
            patch("app.device_discovery.platform.system", return_value="Windows"),
            patch("app.device_discovery.conf.route.route") as route,
            patch("app.device_discovery.conf.ifaces.dev_from_name") as resolve,
            patch("app.windows_icmp.icmp_echo_reply", return_value=True) as native,
        ):
            resolve.side_effect = lambda name: selected if name == "wifi" else other

            route.return_value = ("wifi", "192.0.2.10", "0.0.0.0")

            self.assertTrue(DeviceDiscovery._icmp_echo_reply(
                "192.0.2.44", "192.0.2.10", "wifi", 1, 0
            ))

            native.assert_called_once_with(
                "192.0.2.44", "192.0.2.10", 1, 0
            )

            native.reset_mock()

            route.return_value = ("vpn", "192.0.2.10", "0.0.0.0")

            self.assertFalse(DeviceDiscovery._icmp_echo_reply(
                "192.0.2.44", "192.0.2.10", "wifi", 1, 0
            ))

            route.return_value = ("wifi", "192.0.2.99", "0.0.0.0")

            self.assertFalse(DeviceDiscovery._icmp_echo_reply(
                "192.0.2.44", "192.0.2.10", "wifi", 1, 0
            ))

            native.assert_not_called()

    def test_conflicting_verified_macs_are_kept_as_separate_identities(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        now = datetime.now(timezone.utc)
        with discovery._lock:
            discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
            discovery._networks["test0"] = discovery._network
            discovery._merge_device_locked(
                "192.0.2.48",
                "20:88:10:8f:f7:e6",
                "ARP",
                now,
                interface="test0",
                network_cidr="192.0.2.0/24",
                identity_confidence="verified",
            )
            discovery._merge_device_locked(
                "192.0.2.48",
                "02:00:00:00:51:00",
                "ARP",
                now + timedelta(seconds=1),
                interface="test0",
                network_cidr="192.0.2.0/24",
                identity_confidence="verified",
            )

        devices = discovery.list_devices()
        self.assertEqual(len(devices), 2)
        self.assertEqual(
            {device.mac_address for device in devices},
            {"20:88:10:8f:f7:e6", "02:00:00:00:51:00"},
        )
        self.assertTrue(all(device.identity_conflicts for device in devices))

    def test_reachable_neighbors_are_actively_verified(self) -> None:
        discovery = DeviceDiscovery(interface="test0")

        neighbors = [
            NeighborCacheEntry(
                "192.0.2.1", "00:11:22:33:44:55", "Reachable"
            ),
            NeighborCacheEntry(
                "192.0.2.30", "00:11:22:33:44:66", "Reachable"
            ),
        ]

        with (
            patch.object(
                discovery,
                "_local_scope",
                return_value=(
                    "test0",
                    ipaddress.IPv4Network("192.0.2.0/24"),
                    "192.0.2.10",
                    "66:77:88:99:aa:bb",
                    "192.0.2.1",
                ),
            ),
            patch.object(
                discovery,
                "_read_neighbor_cache",
                return_value=neighbors,
            ),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(
                discovery,
                "_icmp_echo_reply",
                side_effect=lambda address, *_: address == "192.0.2.1",
            ) as probe,
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        targets = {call.args[0] for call in probe.call_args_list}

        self.assertIn("192.0.2.1", targets)
        self.assertIn("192.0.2.30", targets)
        self.assertNotIn("192.0.2.10", targets)

        by_ip = {device.ip_address: device for device in devices}

        gateway = by_ip["192.0.2.1"]
        neighbor = by_ip["192.0.2.30"]

        self.assertEqual(gateway.status, "Online")
        self.assertEqual(gateway.mac_address, "00:11:22:33:44:55")
        self.assertIn("ICMP", gateway.discovery_sources)
        self.assertIsNotNone(gateway.last_confirmed_at)

        self.assertEqual(neighbor.status, "Unknown")
        self.assertIsNone(neighbor.last_confirmed_at)

        self.assertEqual(
            discovery.diagnostics().icmp_response_count, 1
        )

    def test_stale_neighbor_cache_does_not_refresh_last_seen(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        previous_seen = datetime.now(timezone.utc) - timedelta(minutes=5)
        with discovery._lock:
            discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
            discovery._networks["test0"] = discovery._network
            discovery._merge_device_locked(
                "192.0.2.20",
                "00:11:22:33:44:55",
                "ARP",
                previous_seen,
                interface="test0",
                network_cidr="192.0.2.0/24",
            )

        with (
            patch.object(
                discovery,
                "_local_scope",
                return_value=(
                    "test0",
                    ipaddress.IPv4Network("192.0.2.0/24"),
                    "192.0.2.10",
                    "66:77:88:99:aa:bb",
                    "192.0.2.1",
                ),
            ),
            patch.object(DeviceDiscovery, "_scan_arp_packets", return_value=([], [])),
            patch.object(discovery, "_icmp_echo_reply", return_value=False),
            patch.object(
                discovery,
                "_read_neighbor_cache",
                return_value=[
                    NeighborCacheEntry(
                        "192.0.2.20",
                        "00:11:22:33:44:55",
                        "Stale",
                    )
                ],
            ),
            patch.object(discovery, "_queue_hostname_lookup"),
        ):
            devices = discovery.scan()

        device = next(device for device in devices if device.ip_address == "192.0.2.20")
        self.assertEqual(device.last_seen, previous_seen)
        self.assertEqual(device.last_cache_read.date(), datetime.now(timezone.utc).date())


if __name__ == "__main__":
    unittest.main()
