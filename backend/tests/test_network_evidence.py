import unittest

from scapy.all import Ether, IP, TCP, UDP, ICMP

from app.device_discovery import DeviceEvidence
from app.packet_sniffer import PacketSniffer


class NetworkEvidenceTests(unittest.TestCase):

    def observe(self, evidence, transport):
        raw = (
            Ether(
                src="00:11:22:33:44:55",
                dst="00:11:22:33:44:66",
            )
            / IP(src="192.0.2.10", dst="192.0.2.20")
            / transport
        )

        packet = PacketSniffer._extract_packet(raw)
        self.assertIsNotNone(packet)
        evidence.observe(packet)
        return packet

    def test_tcp_and_udp_ports_remain_separate(self):
        evidence = DeviceEvidence()

        self.observe(evidence, TCP(sport=161, dport=50000))
        self.observe(evidence, UDP(sport=161, dport=50000))

        self.assertEqual(
            evidence.source_endpoints,
            {("TCP", 161), ("UDP", 161)},
        )

    def test_source_and_destination_are_separate(self):
        evidence = DeviceEvidence()

        self.observe(evidence, TCP(sport=50000, dport=443))

        self.assertEqual(
            evidence.source_endpoints,
            {("TCP", 50000)},
        )
        self.assertEqual(
            evidence.destination_endpoints,
            {("TCP", 443)},
        )
        self.assertNotIn(443, evidence.ports)

    def test_tcp_syn_ack_records_service_hint(self):
        evidence = DeviceEvidence()

        packet = self.observe(
            evidence,
            TCP(sport=443, dport=50000, flags="SA"),
        )

        self.assertEqual(packet.tcp_flags, "SA")
        self.assertEqual(evidence.tcp_syn_ack_ports, {443})

    def test_tcp_syn_does_not_record_service_hint(self):
        evidence = DeviceEvidence()

        self.observe(
            evidence,
            TCP(sport=50000, dport=443, flags="S"),
        )

        self.assertEqual(evidence.tcp_syn_ack_ports, set())

    def test_ack_rst_and_fin_are_not_syn_ack_evidence(self):
        for flags in ["A", "RA", "FA", "SRA", "SFA"]:
            with self.subTest(flags=flags):
                evidence = DeviceEvidence()

                self.observe(
                    evidence,
                    TCP(sport=443, dport=50000, flags=flags),
                )

                self.assertEqual(
                    evidence.tcp_syn_ack_ports,
                    set(),
                )

    def test_udp_does_not_create_tcp_service_evidence(self):
        evidence = DeviceEvidence()

        self.observe(evidence, UDP(sport=443, dport=50000))

        self.assertEqual(evidence.tcp_syn_ack_ports, set())
        self.assertIn(("UDP", 443), evidence.source_endpoints)

    def test_duplicate_observations_are_deduplicated(self):
        evidence = DeviceEvidence()

        for _ in range(10):
            self.observe(
                evidence,
                TCP(sport=443, dport=50000, flags="SA"),
            )

        self.assertEqual(len(evidence.source_endpoints), 1)
        self.assertEqual(len(evidence.destination_endpoints), 1)
        self.assertEqual(len(evidence.tcp_syn_ack_ports), 1)

    def test_icmp_does_not_create_port_evidence(self):
        evidence = DeviceEvidence()

        self.observe(evidence, ICMP())

        self.assertIn("ICMP", evidence.protocols)
        self.assertEqual(evidence.source_endpoints, set())
        self.assertEqual(evidence.destination_endpoints, set())
        self.assertEqual(evidence.tcp_syn_ack_ports, set())


if __name__ == "__main__":
    unittest.main()
