import asyncio
import ipaddress
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from scapy.all import ARP, DNS, DNSQR, DNSRR, Ether, IP, TCP, UDP
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.netbios import (
    NBNSHeader,
    NBNSNodeStatusResponse,
    NBNSNodeStatusResponseService,
)

from app.device_discovery import DeviceDiscovery, DeviceEvidence
from app.packet_sniffer import PacketSniffer
from app.websocket_manager import WebSocketManager


class PacketProcessingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.packet = Ether(
            src="00:11:22:33:44:55",
            dst="66:77:88:99:aa:bb",
        ) / IP(src="10.1.2.3", dst="8.8.8.8") / TCP(sport=12345, dport=443)

    def test_extracts_metadata_without_packet_payload(self) -> None:
        packet = PacketSniffer._extract_packet(self.packet)

        self.assertIsNotNone(packet)
        assert packet is not None
        self.assertEqual(packet.protocol, "TCP")
        self.assertEqual(packet.source_ip, "10.1.2.3")
        self.assertEqual(packet.destination_ip, "8.8.8.8")
        self.assertEqual(packet.source_port, 12345)
        self.assertEqual(packet.destination_port, 443)
        self.assertEqual(packet.source_mac, "00:11:22:33:44:55")
        self.assertEqual(packet.destination_mac, "66:77:88:99:aa:bb")
        self.assertIn("TCP", packet.layers)
        self.assertIn("S", packet.tcp_flags or "")
        self.assertGreater(packet.size, 0)

    def test_extracts_and_records_passive_arp_and_mac_only_observations(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        raw_packet = Ether(src="02:11:22:33:44:55") / ARP(
            op=1,
            hwsrc="02:11:22:33:44:55",
            psrc="0.0.0.0",
            pdst="192.168.1.64",
        )
        observation = PacketSniffer._extract_link_layer(raw_packet, "test0")
        self.assertIsNotNone(observation)
        assert observation is not None
        self.assertIsNone(observation.ip_address)
        self.assertEqual(observation.mac_address, "02:11:22:33:44:55")

        discovery.record_link_layer(observation)

        device = discovery.list_devices()[0]
        self.assertIsNone(device.ip_address)
        self.assertEqual(device.mac_address, "02:11:22:33:44:55")
        self.assertEqual(device.discovery_mode, "mac_only")
        self.assertEqual(device.status, "Online")

    def test_out_of_subnet_arp_is_recorded_as_same_layer_two_evidence(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        discovery._network = ipaddress.IPv4Network("192.168.2.0/24")
        discovery._networks["test0"] = discovery._network
        packet = Ether(src="20:88:10:8f:f7:e6") / ARP(
            op=2,
            hwsrc="20:88:10:8f:f7:e6",
            psrc="192.168.1.64",
            pdst="192.168.2.87",
        )
        observation = PacketSniffer._extract_link_layer(packet, "test0")
        self.assertIsNotNone(observation)
        assert observation is not None

        discovery.record_link_layer(observation)

        device = discovery.list_devices()[0]
        self.assertEqual(device.ip_address, "192.168.1.64")
        self.assertEqual(device.discovery_mode, "same_l2")
        self.assertEqual(device.network_cidrs, ["192.168.1.64/32"])

    def test_passive_dhcp_request_records_consistent_mac_and_hostname(self) -> None:
        client_mac = "02:11:22:33:44:55"
        packet = (
            Ether(src=client_mac, dst="ff:ff:ff:ff:ff:ff")
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, chaddr=bytes.fromhex(client_mac.replace(":", "")))
            / DHCP(options=[("message-type", "discover"), ("hostname", "laptop-01"), "end"])
        )

        observation = PacketSniffer._extract_link_layer(packet, "test0")

        self.assertIsNotNone(observation)
        assert observation is not None
        self.assertEqual(observation.source, "DHCP")
        self.assertEqual(observation.mac_address, client_mac)
        self.assertIsNone(observation.ip_address)
        self.assertEqual(observation.hostname, "laptop-01")
        self.assertTrue(observation.confirmed)
        self.assertEqual(observation.interface, "test0")

        discovery = DeviceDiscovery(interface="test0")
        discovery.record_link_layer(observation)
        device = discovery.list_devices()[0]
        self.assertIsNone(device.ip_address)
        self.assertEqual(device.mac_address, client_mac)
        self.assertEqual(device.hostname, "laptop-01")
        self.assertEqual(device.discovery_mode, "mac_only")
        self.assertEqual(device.status, "Online")
        self.assertEqual(discovery.diagnostics().dhcp_discovery_count, 1)

    def test_passive_dhcp_ignores_server_replies_and_mac_mismatch(self) -> None:
        client_mac = "02:11:22:33:44:55"
        options = [("message-type", "discover"), "end"]
        response = (
            Ether(src="00:11:22:33:44:66", dst="ff:ff:ff:ff:ff:ff")
            / IP(src="192.0.2.1", dst="255.255.255.255")
            / UDP(sport=67, dport=68)
            / BOOTP(op=2, chaddr=bytes.fromhex(client_mac.replace(":", "")))
            / DHCP(options=options)
        )
        mismatched_request = (
            Ether(src="00:11:22:33:44:66", dst="ff:ff:ff:ff:ff:ff")
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(op=1, chaddr=bytes.fromhex(client_mac.replace(":", "")))
            / DHCP(options=options)
        )

        self.assertIsNone(PacketSniffer._extract_link_layer(response, "test0"))
        self.assertIsNone(PacketSniffer._extract_link_layer(mismatched_request, "test0"))

    def test_out_of_subnet_mdns_responder_is_recorded_without_a_mac(self) -> None:
        discovery = DeviceDiscovery(interface="test0")
        discovery._network = ipaddress.IPv4Network("192.168.2.0/24")
        discovery._networks["test0"] = discovery._network
        packet = (
            Ether(src="02:11:22:33:44:55")
            / IP(src="192.168.1.25", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / DNS(qr=1, qd=DNSQR(qname=b"camera.local."))
        )
        captured = PacketSniffer._extract_packet(packet, "test0")
        assert captured is not None

        discovery.record_packet(captured)

        device = next(
            device
            for device in discovery.list_devices()
            if device.ip_address == "192.168.1.25"
        )
        self.assertIsNone(device.mac_address)
        self.assertEqual(device.discovery_mode, "same_l2")
        self.assertIn("mDNS", device.discovery_sources)

    def test_passive_llmnr_response_enriches_hostname_and_diagnostics(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
        packet = (
            Ether(src="02:11:22:33:44:55")
            / IP(src="192.0.2.46", dst="224.0.0.252")
            / UDP(sport=5355, dport=5355)
            / DNS(
                qr=1,
                qd=DNSQR(qname=b"office-pc.local."),
                ancount=1,
                an=DNSRR(rrname=b"office-pc.local.", type=1, rdata="192.0.2.46"),
            )
        )
        captured = PacketSniffer._extract_packet(packet)
        assert captured is not None

        with patch.object(discovery, "_queue_hostname_lookup"):
            discovery.record_packet(captured)
            discovery._dns_update_queue.join()

        device = discovery.list_devices()[0]
        self.assertEqual(device.hostname, "office-pc.local")
        self.assertIn("LLMNR", device.discovery_sources)
        self.assertEqual(discovery.diagnostics().llmnr_discovery_count, 1)

    def test_arp_mac_mismatch_is_rejected(self) -> None:
        packet = Ether(src="02:11:22:33:44:55") / ARP(
            op=2,
            hwsrc="00:11:22:33:44:55",
            psrc="192.168.2.20",
        )
        self.assertIsNone(PacketSniffer._extract_link_layer(packet, "test0"))

    def test_extracts_dns_queries_and_response_address_records(self) -> None:
        query = Ether() / IP() / UDP(dport=53) / DNS(
            qr=0,
            qd=DNSQR(qname=b"example.com.", qtype=1),
        )
        response = Ether() / IP() / UDP(sport=53) / DNS(
            qr=1,
            qd=DNSQR(qname=b"example.com."),
            ancount=2,
            an=DNSRR(rrname=b"example.com.", type=1, rdata="192.0.2.20")
            / DNSRR(rrname=b"example.com.", type=28, rdata="2001:db8::20"),
        )

        query_info = PacketSniffer._extract_packet(query)
        response_info = PacketSniffer._extract_packet(response)

        self.assertIsNotNone(query_info)
        self.assertIsNotNone(response_info)
        assert query_info is not None
        assert response_info is not None
        self.assertEqual(query_info.domain, "example.com")
        self.assertEqual(query_info.dns_message_type, "query")
        self.assertEqual(query_info.dns_query_type, 1)
        self.assertEqual(response_info.domain, "example.com")
        self.assertEqual(response_info.dns_message_type, "response")
        self.assertEqual(response_info.dns_answers, ["192.0.2.20", "2001:db8::20"])

    def test_dns_response_enriches_known_device_hostname(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
        manager = WebSocketManager(
            PacketSniffer(),
            on_packet=discovery.record_packet,
        )
        response = Ether() / IP() / UDP(sport=53) / DNS(
            qr=1,
            qd=DNSQR(qname=b"workstation.local."),
            ancount=1,
            an=DNSRR(rrname=b"workstation.local.", type=1, rdata="192.0.2.20"),
        )
        packet = PacketSniffer._extract_packet(response)
        assert packet is not None
        with discovery._lock:
            discovery._merge_device_locked(
                "192.0.2.20",
                "00:11:22:33:44:55",
                "ARP",
                packet.timestamp,
            )

        manager._publish_packet(packet)
        discovery._dns_update_queue.join()

        self.assertEqual(discovery.list_devices()[0].hostname, "workstation.local")
        self.assertIn("DNS", discovery.list_devices()[0].discovery_sources)

    def test_passive_traffic_and_mdns_are_merged_as_discovery_sources(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
        packet = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.0.2.30", dst="192.0.2.10")
            / UDP(sport=5353, dport=5353)
            / DNS(
                qr=1,
                qd=DNSQR(qname=b"printer.local."),
                ancount=1,
                an=DNSRR(rrname=b"printer.local.", type=1, ttl=120, rdata="192.0.2.31"),
            )
        )
        captured = PacketSniffer._extract_packet(packet)
        assert captured is not None

        with patch.object(discovery, "_queue_hostname_lookup"):
            discovery.record_packet(captured)
            discovery._dns_update_queue.join()

        devices = {device.ip_address: device for device in discovery.list_devices()}
        self.assertIn("Passive Traffic", devices["192.0.2.30"].discovery_sources)
        self.assertIn("mDNS", devices["192.0.2.31"].discovery_sources)
        self.assertEqual(devices["192.0.2.31"].hostname, "printer.local")
        self.assertIsNone(devices["192.0.2.30"].hostname)
        self.assertIsNone(devices["192.0.2.31"].last_confirmed_at)
        self.assertIn("mDNS", devices["192.0.2.30"].discovery_sources)
        diagnostics = discovery.diagnostics()
        self.assertEqual(diagnostics.passive_discovery_count, 1)
        self.assertEqual(diagnostics.mdns_discovery_count, 2)

    def test_mdns_response_discovers_responder_without_an_address_answer(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
        packet = (
            Ether(src="00:11:22:33:44:55")
            / IP(src="192.0.2.35", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / DNS(qr=1, qd=DNSQR(qname=b"camera.local."))
        )
        captured = PacketSniffer._extract_packet(packet)
        assert captured is not None

        with patch.object(discovery, "_queue_hostname_lookup"):
            discovery.record_packet(captured)

        device = next(
            device
            for device in discovery.list_devices()
            if device.ip_address == "192.0.2.35"
        )
        self.assertIn("mDNS", device.discovery_sources)
        self.assertIsNone(device.hostname)
        self.assertEqual(discovery.diagnostics().mdns_discovery_count, 1)

    def test_dns_answer_discovers_an_in_scope_device_without_arp(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")

        with patch.object(discovery, "_queue_hostname_lookup"):
            discovery.record_dns_answers("workstation.example", ["192.0.2.41"])
            discovery._dns_update_queue.join()

        device = discovery.list_devices()[0]
        self.assertEqual(device.ip_address, "192.0.2.41")
        self.assertEqual(device.hostname, "workstation.example")
        self.assertIn("DNS", device.discovery_sources)
        self.assertEqual(device.category, "Computer")
        self.assertEqual(discovery.diagnostics().dns_discovery_count, 1)

    def test_hostname_evidence_classifies_a_mobile_device(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")

        with patch.object(discovery, "_queue_hostname_lookup"):
            discovery.record_dns_answers("iphone-14.local", ["192.0.2.42"])
            discovery._dns_update_queue.join()

        device = discovery.list_devices()[0]
        self.assertEqual(device.category, "Mobile Device")

    def test_passive_netbios_node_status_response_sets_hostname(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
        service = NBNSNodeStatusResponseService(
            NETBIOS_NAME=b"OFFICE-PC     ",
            SUFFIX=0,
            NAME_FLAGS=0,
        )
        packet = (
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.0.2.45", dst="192.0.2.10")
            / UDP(sport=137, dport=137)
            / NBNSHeader(RESPONSE=1, ANCOUNT=1)
            / NBNSNodeStatusResponse(NUM_NAMES=1, NODE_NAME=[service])
        )
        captured = PacketSniffer._extract_packet(packet)
        assert captured is not None

        with patch.object(discovery, "_queue_hostname_lookup"):
            discovery.record_packet(captured)

        device = next(
            device
            for device in discovery.list_devices()
            if device.ip_address == "192.0.2.45"
        )
        self.assertEqual(device.hostname, "OFFICE-PC")
        self.assertIn("NetBIOS", device.discovery_sources)
        self.assertEqual(device.category, "Computer")
        self.assertEqual(discovery.diagnostics().netbios_discovery_count, 1)

    def test_passive_ip_traffic_does_not_assign_ethernet_mac_to_either_endpoint(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
        packet = (
            Ether(
                src="02:00:00:00:51:00",
                dst="00:11:22:33:44:55",
            )
            / IP(src="192.0.2.48", dst="192.0.2.87")
            / TCP(sport=443, dport=50000)
        )
        captured = PacketSniffer._extract_packet(packet, "test0")
        assert captured is not None
        discovery._networks["test0"] = discovery._network

        discovery.record_packet(captured)

        devices = {device.ip_address: device for device in discovery.list_devices()}
        self.assertIsNone(devices["192.0.2.48"].mac_address)
        self.assertNotIn("192.0.2.87", devices)
        self.assertEqual(devices["192.0.2.48"].interface, "test0")

    def test_destination_only_traffic_does_not_confirm_device(self):
        from datetime import datetime, timezone, timedelta

        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")

        old_time = datetime.now(timezone.utc) - timedelta(minutes=10)

        with patch.object(discovery, "_queue_hostname_lookup"):
            with discovery._lock:
                discovery._merge_device_locked(
                    "192.0.2.40",
                    "00:11:22:33:44:55",
                    "ARP",
                    observed_at=old_time,
                    confirmed=True,
                )

            packet = (
                Ether()
                / IP(src="192.0.2.10", dst="192.0.2.40")
                / TCP(sport=45000, dport=9100)
            )

            captured = PacketSniffer._extract_packet(packet)
            assert captured is not None
            discovery.record_packet(captured)

            devices = {
                device.ip_address: device
                for device in discovery.list_devices()
            }

            self.assertEqual(devices["192.0.2.40"].status, "Offline")
            self.assertEqual(
                devices["192.0.2.40"].last_confirmed_at,
                old_time,
            )
            self.assertEqual(devices["192.0.2.10"].status, "Online")

            reply = (
                Ether()
                / IP(src="192.0.2.40", dst="192.0.2.10")
                / TCP(sport=9100, dport=45000)
            )

            captured = PacketSniffer._extract_packet(reply)
            assert captured is not None
            discovery.record_packet(captured)

            devices = {
                device.ip_address: device
                for device in discovery.list_devices()
            }

            self.assertEqual(devices["192.0.2.40"].status, "Online")
            self.assertEqual(
                devices["192.0.2.40"].mac_address,
                "00:11:22:33:44:55",
            )

    def test_ports_alone_do_not_determine_device_category(self) -> None:
        discovery = DeviceDiscovery()
        discovery._network = ipaddress.IPv4Network("192.0.2.0/24")
        packets = [
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")
            / IP(src="192.0.2.40", dst="192.0.2.10")
            / TCP(sport=9100, dport=45000),
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bc")
            / IP(src="192.0.2.41", dst="192.0.2.10")
            / TCP(sport=554, dport=45001),
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bd")
            / IP(src="192.0.2.42", dst="192.0.2.10")
            / UDP(sport=161, dport=45002),
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bd")
            / IP(src="192.0.2.42", dst="192.0.2.10")
            / TCP(sport=22, dport=45003),
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:be")
            / IP(src="192.0.2.43", dst="192.0.2.10")
            / UDP(sport=5246, dport=45004),
            Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bf")
            / IP(src="192.0.2.44", dst="192.0.2.10")
            / UDP(sport=49999, dport=45005),
        ]

        with patch.object(discovery, "_queue_hostname_lookup"):
            for raw_packet in packets:
                captured = PacketSniffer._extract_packet(raw_packet)
                assert captured is not None
                discovery.record_packet(captured)

        devices = {device.ip_address: device for device in discovery.list_devices()}
        expected_ports = {
            "192.0.2.40": {9100},
            "192.0.2.41": {554},
            "192.0.2.42": {161, 22},
            "192.0.2.43": {5246},
            "192.0.2.44": {49999},
        }

        for ip, ports in expected_ports.items():
            with self.subTest(ip=ip):
                self.assertIn(ip, devices)
                device = devices[ip]

                self.assertEqual(device.category, "Unknown")
                self.assertEqual(device.device_type, "Unknown")
                self.assertEqual(device.network_roles, [])

                evidence = discovery._device_evidence[device.device_id]
                self.assertTrue(ports.issubset(evidence.ports))


    def test_hostname_profiles_for_voip_devices(self) -> None:
        samples = [
            ("GRP2601W", "IP Phone"),
            ("GXP1625", "IP Phone"),
            ("UCM6301", "PBX / VoIP System"),
        ]

        for hostname, device_type in samples:
            with self.subTest(hostname=hostname):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(hostname),
                    ("VoIP Device", device_type),
                )

    def test_hostname_profiles_for_network_devices(self) -> None:
        samples = [
            ("GWN7630", "Wireless Access Point"),
            ("GWN7811", "Switch"),
            ("GWN7812P", "Switch"),
            ("homerouter.cpe", "Router"),
        ]

        for hostname, device_type in samples:
            with self.subTest(hostname=hostname):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(hostname),
                    ("Network Device", device_type),
                )

    def test_switch_roles_require_specific_evidence(self) -> None:
        discovery = DeviceDiscovery()

        for hostname, expected_roles in [
            ("Switch-01", []),
            ("GWN7811", ["Managed Switch"]),
            ("GWN7630", ["Access Point"]),
        ]:
            with self.subTest(hostname=hostname):
                category, roles = discovery._classify_device(
                    "192.0.2.50",
                    hostname,
                    None,
                    [],
                    None,
                )
                self.assertEqual(category, "Network Device")
                self.assertEqual(roles, expected_roles)

    def test_hostname_profiles_for_printers_storage_and_cameras(self) -> None:
        samples = [
            ("EPSON863204", "Printer", "Printer"),
            ("Synology-NAS", "Storage Device", "NAS / Storage"),
            ("DiskStation", "Storage Device", "NAS / Storage"),
            ("DVR-01", "Camera", "DVR / NVR"),
            ("NVR-01", "Camera", "DVR / NVR"),
            ("IPCAM-01", "Camera", "IP Camera"),
        ]

        for hostname, category, device_type in samples:
            with self.subTest(hostname=hostname):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(hostname),
                    (category, device_type),
                )

    def test_hostname_profiles_for_mobile_devices(self) -> None:
        samples = [
            ("Abduljabar-s-S22-Ultra", "Mobile Device", "Mobile Phone"),
            ("Galaxy-A15", "Mobile Device", "Mobile Phone"),
            ("iPhone-15", "Mobile Device", "Mobile Phone"),
            ("iPad", "Mobile Device", "Tablet"),
            ("Galaxy-Tab-S9", "Mobile Device", "Tablet"),
        ]

        for hostname, category, device_type in samples:
            with self.subTest(hostname=hostname):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(hostname),
                    (category, device_type),
                )

    def test_hostname_profiles_for_computers(self) -> None:
        samples = [
            ("DESKTOP-ABC123", "Desktop Computer"),
            ("LAPTOP-ABC123", "Laptop"),
            ("SRV-01", "Server"),
            ("PC-01", "Unknown"),
            ("IT", "Unknown"),
        ]

        for hostname, device_type in samples:
            with self.subTest(hostname=hostname):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(hostname),
                    ("Computer", device_type),
                )

    def test_ambiguous_hostnames_remain_unknown(self) -> None:
        for hostname in [
            "Huawei",
            "Grandstream",
            "MikroTik",
            "Dell",
            "IPCUSTOM",
            "APCUSTOM",
            "UnknownDevice",
        ]:
            with self.subTest(hostname=hostname):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(hostname),
                    ("Unknown", "Unknown"),
                )

    def test_verified_printer_identity_is_not_overridden_by_network_service_evidence(self) -> None:
        discovery = DeviceDiscovery()
        with discovery._lock:
            device_id = discovery._merge_device_locked(
                "192.168.1.109",
                "64:c6:d2:86:32:04",
                "ARP",
                datetime.now(timezone.utc),
                hostname="EPSON863204",
                interface="test0",
                network_cidr="192.168.1.0/24",
                identity_confidence="verified",
            )
            discovery._device_evidence[device_id] = DeviceEvidence(
                protocols={"UDP", "TCP"},
                ports={161, 443, 9100},
            )
            discovery._refresh_classification_locked(device_id)

        printer = next(
            device
            for device in discovery.list_devices()
            if device.device_id == device_id
        )
        self.assertEqual(printer.mac_address, "64:c6:d2:86:32:04")
        self.assertEqual(printer.category, "Printer")
        self.assertEqual(printer.device_type, "Printer")

    def test_vendor_alone_does_not_determine_device_type(self) -> None:
        discovery = DeviceDiscovery()
        with patch(
            "app.device_discovery.conf.manufdb._get_manuf",
            return_value="MikroTik",
        ):
            with discovery._lock:
                discovery._merge_device_locked(
                    "192.168.1.30",
                    "dc:2c:6e:11:22:33",
                    "ARP",
                    datetime.now(timezone.utc),
                    interface="test0",
                    network_cidr="192.168.1.0/24",
                )

        device = discovery.list_devices()[0]
        self.assertEqual(device.vendor, "MikroTik")
        self.assertEqual(device.category, "Unknown")
        self.assertEqual(device.device_type, "Unknown")

    def test_grandstream_gwn_hostname_is_classified_as_access_point(self) -> None:
        discovery = DeviceDiscovery()
        with discovery._lock:
            discovery._merge_device_locked(
                "192.168.1.31",
                None,
                "Reverse DNS",
                datetime.now(timezone.utc),
                hostname="GWN7630",
                interface="test0",
                network_cidr="192.168.1.0/24",
                confirmed=False,
            )

        device = discovery.list_devices()[0]
        self.assertEqual(device.category, "Network Device")
        self.assertEqual(device.device_type, "Wireless Access Point")
        self.assertIn("Access Point", device.network_roles)

    def test_retains_latest_500_packets_until_explicit_clear(self) -> None:
        manager = WebSocketManager(PacketSniffer())
        packet = PacketSniffer._extract_packet(self.packet)
        assert packet is not None

        for _ in range(501):
            manager._publish_packet(packet)

        self.assertEqual(len(manager.packet_history), 500)
        self.assertEqual(manager.packet_history[0].id, 2)
        self.assertEqual(manager.packet_history[-1].id, 501)
        self.assertEqual(manager.total_packets, 501)

        asyncio.run(manager.handle_message('{"action":"clear"}'))

        self.assertEqual(len(manager.packet_history), 0)
        self.assertEqual(manager.total_packets, 0)
        self.assertEqual(manager.packet_id, 501)

    def test_live_rates_use_recent_packet_samples_and_zero_when_stale(self) -> None:
        manager = WebSocketManager(PacketSniffer())
        outbound = PacketSniffer._extract_packet(self.packet)
        assert outbound is not None
        inbound = outbound.model_copy(update={"direction": "Inbound", "size": 300})

        manager._record_rate_sample(outbound, observed_at=100.25)
        manager._record_rate_sample(inbound, observed_at=101.5)

        stats = manager._current_live_stats(observed_at=104.9)
        self.assertEqual(stats["packets_per_second"], 0.4)
        self.assertEqual(stats["download_bytes_per_second"], 60.0)
        self.assertEqual(stats["upload_bytes_per_second"], outbound.size / 5)

        stale_stats = manager._current_live_stats(observed_at=106.6)
        self.assertEqual(stale_stats["packets_per_second"], 0.0)
        self.assertEqual(stale_stats["download_bytes_per_second"], 0.0)
        self.assertEqual(stale_stats["upload_bytes_per_second"], 0.0)


if __name__ == "__main__":
    unittest.main()
