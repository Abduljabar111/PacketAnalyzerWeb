import unittest
from datetime import datetime, timezone

from scapy.all import Ether, IP, UDP, TCP, DNS, DNSRR, Raw
from scapy.layers.dns import DNSRRSRV

from app.models import CapturedPacket
from app.packet_sniffer import PacketSniffer
from app.device_discovery import DeviceDiscovery, DeviceEvidence


class ServiceIntegrationTests(unittest.TestCase):

    def packet(self, services=None, ssdp=None, protocol="UDP"):
        return CapturedPacket(
            source_ip="192.0.2.30",
            destination_ip="192.0.2.10",
            protocol=protocol,
            size=100,
            timestamp=datetime.now(timezone.utc),
            direction="Local",
            layers=[],
            source_port=5353 if services else 1900,
            destination_port=5353 if services else 1900,
            dns_sd_services=services or [],
            ssdp_types=ssdp or [],
            summary="Synthetic service evidence",
        )

    def test_dns_sd_packet_extraction(self):
        dns = DNS(
            qr=1,
            qd=[],
            an=[
                DNSRR(
                    rrname="_ipp._tcp.local.",
                    type="PTR",
                    ttl=120,
                    rdata="Printer._ipp._tcp.local.",
                ),
            ],
            ar=[
                DNSRRSRV(
                    rrname="Printer._ipp._tcp.local.",
                    ttl=120,
                    port=631,
                    target="printer.local.",
                ),
                DNSRR(
                    rrname="printer.local.",
                    type="A",
                    ttl=120,
                    rdata="192.0.2.30",
                ),
            ],
        )

        packet = (
            Ether(
                src="00:11:22:33:44:55",
                dst="01:00:5e:00:00:fb",
            )
            / IP(src="192.0.2.30", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / dns
        )

        result = PacketSniffer._extract_packet(packet)

        self.assertEqual(result.dns_sd_services, ["_ipp._tcp"])

    def test_ssdp_packet_extraction(self):
        packet = (
            IP(src="192.0.2.30", dst="239.255.255.250")
            / UDP(sport=1900, dport=1900)
            / Raw(
                b"NOTIFY * HTTP/1.1\r\n"
                b"NT: urn:schemas-upnp-org:device:Printer:1\r\n"
                b"NTS: ssdp:alive\r\n\r\n"
            )
        )

        result = PacketSniffer._extract_packet(packet)

        self.assertEqual(
            result.ssdp_types,
            ["urn:schemas-upnp-org:device:printer:1"],
        )

    def test_service_evidence_is_recorded(self):
        evidence = DeviceEvidence()

        evidence.observe(self.packet(services=["_ipp._tcp"]))

        self.assertEqual(evidence.dns_sd_services, {"_ipp._tcp"})

    def test_service_evidence_is_bounded(self):
        evidence = DeviceEvidence()

        for i in range(100):
            evidence.observe(
                self.packet(services=[f"_service{i}._tcp"])
            )

        self.assertLessEqual(len(evidence.dns_sd_services), 32)

    def test_tcp_does_not_record_service_evidence(self):
        evidence = DeviceEvidence()

        evidence.observe(
            self.packet(services=["_ipp._tcp"], protocol="TCP")
        )

        self.assertEqual(evidence.dns_sd_services, set())

    def test_printer_service_profile(self):
        evidence = DeviceEvidence(dns_sd_services={"_ipp._tcp"})

        self.assertEqual(
            DeviceDiscovery._service_profile(evidence),
            ("Printer", "Printer"),
        )

    def test_gateway_service_is_not_router_proof(self):
        evidence = DeviceEvidence(ssdp_types={
            "urn:schemas-upnp-org:device:internetgatewaydevice:1",
        })

        self.assertEqual(
            DeviceDiscovery._service_profile(evidence),
            ("Network Device", "Unknown"),
        )

    def test_generic_services_do_not_classify_device(self):
        evidence = DeviceEvidence(
            dns_sd_services={"_airplay._tcp", "_smb._tcp"},
            ssdp_types={
                "urn:schemas-upnp-org:device:mediarenderer:1",
            },
        )

        self.assertEqual(
            DeviceDiscovery._service_profile(evidence),
            ("Unknown", "Unknown"),
        )

    def test_conflicting_services_remain_unknown(self):
        evidence = DeviceEvidence(
            dns_sd_services={"_ipp._tcp"},
            ssdp_types={
                "urn:schemas-upnp-org:device:internetgatewaydevice:1",
            },
        )

        self.assertEqual(
            DeviceDiscovery._service_profile(evidence),
            ("Unknown", "Unknown"),
        )

    def test_service_classification_and_confidence(self):
        discovery = DeviceDiscovery.__new__(DeviceDiscovery)
        discovery._gateway_ip = "192.0.2.1"

        evidence = DeviceEvidence(dns_sd_services={"_ipp._tcp"})

        category, roles = discovery._classify_device(
            "192.0.2.30", None, None, [], evidence
        )

        self.assertEqual(category, "Printer")
        self.assertEqual(roles, [])

        device_type = discovery._device_type_for(
            category, "192.0.2.30", None, evidence
        )

        self.assertEqual(device_type, "Printer")

        details = discovery._classification_details(
            "192.0.2.30", None, [], category, device_type, evidence
        )

        self.assertEqual(details["classification_confidence"], "low")

        self.assertIn(
            "network_service_evidence",
            details["classification_reasons"],
        )

    def test_hostname_takes_priority_over_service(self):
        discovery = DeviceDiscovery.__new__(DeviceDiscovery)
        discovery._gateway_ip = "192.0.2.1"

        evidence = DeviceEvidence(dns_sd_services={"_ipp._tcp"})

        category, _ = discovery._classify_device(
            "192.0.2.30",
            "Galaxy-S22.local",
            None,
            [],
            evidence,
        )

        self.assertEqual(category, "Mobile Device")

    def test_default_gateway_takes_priority(self):
        discovery = DeviceDiscovery.__new__(DeviceDiscovery)
        discovery._gateway_ip = "192.0.2.1"

        evidence = DeviceEvidence(dns_sd_services={"_ipp._tcp"})

        category, roles = discovery._classify_device(
            "192.0.2.1", None, None, [], evidence
        )

        self.assertEqual(category, "Network Device")
        self.assertIn("Gateway", roles)

        device_type = discovery._device_type_for(
            category, "192.0.2.1", None, evidence
        )

        self.assertEqual(device_type, "Router")


if __name__ == "__main__":
    unittest.main()
