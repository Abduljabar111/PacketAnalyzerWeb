import unittest
from types import SimpleNamespace

from app.device_discovery import (
    DeviceEvidence,
    MAX_EVIDENCE_PORTS,
    MAX_EVIDENCE_PROTOCOLS,
)


class EvidenceLimitsTests(unittest.TestCase):

    @staticmethod
    def packet(source=443, destination=50000,
               protocol="TCP", flags="SA"):
        return SimpleNamespace(
            protocol=protocol,
            source_port=source,
            destination_port=destination,
            tcp_flags=flags,
        )

    def test_protocol_limit(self):
        evidence = DeviceEvidence()

        for i in range(1000):
            evidence.observe(
                self.packet(protocol=f"TEST{i}")
            )

        self.assertEqual(
            len(evidence.protocols),
            MAX_EVIDENCE_PROTOCOLS,
        )

    def test_source_port_limit(self):
        evidence = DeviceEvidence()

        for port in range(1, 5001):
            evidence.observe(self.packet(source=port))

        self.assertEqual(
            len(evidence.ports),
            MAX_EVIDENCE_PORTS,
        )
        self.assertEqual(
            len(evidence.source_endpoints),
            MAX_EVIDENCE_PORTS,
        )

    def test_destination_endpoint_limit(self):
        evidence = DeviceEvidence()

        for port in range(1, 5001):
            evidence.observe(
                self.packet(destination=port)
            )

        self.assertEqual(
            len(evidence.destination_endpoints),
            MAX_EVIDENCE_PORTS,
        )

    def test_syn_ack_limit(self):
        evidence = DeviceEvidence()

        for port in range(1, 5001):
            evidence.observe(
                self.packet(source=port, flags="SA")
            )

        self.assertEqual(
            len(evidence.tcp_syn_ack_ports),
            MAX_EVIDENCE_PORTS,
        )

    def test_existing_evidence_preserved(self):
        evidence = DeviceEvidence()

        evidence.observe(self.packet(source=443))

        for port in range(1000, 10000):
            evidence.observe(self.packet(source=port))

        self.assertIn(443, evidence.ports)
        self.assertIn(
            ("TCP", 443),
            evidence.source_endpoints,
        )
        self.assertIn(
            443,
            evidence.tcp_syn_ack_ports,
        )

    def test_100000_packet_stress(self):
        evidence = DeviceEvidence()

        for i in range(100000):
            evidence.observe(
                self.packet(
                    source=(i % 65535) + 1,
                    destination=((i * 7) % 65535) + 1,
                    protocol="TCP" if i % 2 else "UDP",
                )
            )

        self.assertEqual(
            len(evidence.protocols), 2
        )

        for values in (
            evidence.ports,
            evidence.source_endpoints,
            evidence.destination_endpoints,
            evidence.tcp_syn_ack_ports,
        ):
            self.assertEqual(
                len(values), MAX_EVIDENCE_PORTS
            )


if __name__ == "__main__":
    unittest.main()
