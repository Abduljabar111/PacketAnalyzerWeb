import unittest

from scapy.all import DNS, DNSRR, Ether, IP, UDP
from app.packet_sniffer import PacketSniffer


class MdnsRecognitionTests(unittest.TestCase):

    def test_multiple_address_records(self):
        dns = DNS(
            qr=1,
            qd=[],
            an=[
                DNSRR(ttl=120, rrname="Galaxy-S22.local.", type="A",
                      rdata="192.168.2.169"),
                DNSRR(ttl=120, rrname="Printer.local.", type="A",
                      rdata="192.168.2.109"),
            ],
        )
        self.assertEqual(
            PacketSniffer._extract_dns_answers(dns),
            ["192.168.2.169", "192.168.2.109"],
        )

    def test_mdns_without_question(self):
        packet = (
            Ether()
            / IP(src="192.168.2.169", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / DNS(
                qr=1,
                qd=[],
                an=[DNSRR(ttl=120,
                    rrname="Galaxy-S22.local.",
                    type="A",
                    rdata="192.168.2.169",
                )],
            )
        )
        result = PacketSniffer._extract_packet(packet)
        self.assertIsNone(result.domain)
        self.assertEqual(result.mdns_hostname, "galaxy-s22.local")
        self.assertEqual(result.dns_answers, ["192.168.2.169"])

    def test_other_host_not_attributed_to_sender(self):
        dns = DNS(
            qr=1,
            qd=[],
            an=[DNSRR(ttl=120,
                rrname="Galaxy-S22.local.",
                type="A",
                rdata="192.168.2.170",
            )],
        )
        self.assertIsNone(
            PacketSniffer._mdns_source_hostname(
                dns, "192.168.2.169"
            )
        )

    def test_ambiguous_names_not_attributed(self):
        dns = DNS(
            qr=1,
            qd=[],
            an=[
                DNSRR(ttl=120, rrname="Galaxy.local.", type="A",
                      rdata="192.168.2.169"),
                DNSRR(ttl=120, rrname="Printer.local.", type="A",
                      rdata="192.168.2.169"),
            ],
        )
        self.assertIsNone(
            PacketSniffer._mdns_source_hostname(
                dns, "192.168.2.169"
            )
        )


    def test_additional_address_record(self):
        dns = DNS(
            qr=1,
            qd=[],
            an=[],
            ar=[DNSRR(
                rrname="Galaxy-S22.local.",
                type="A",
                ttl=120,
                rdata="192.168.2.169",
            )],
        )

        self.assertEqual(
            PacketSniffer._mdns_source_hostname(
                dns, "192.168.2.169"
            ),
            "galaxy-s22.local",
        )

        self.assertEqual(
            PacketSniffer._extract_dns_answers(dns), []
        )

    def test_goodbye_record_ignored(self):
        dns = DNS(
            qr=1,
            qd=[],
            an=[DNSRR(
                rrname="Galaxy-S22.local.",
                type="A",
                ttl=0,
                rdata="192.168.2.169",
            )],
        )

        self.assertEqual(
            PacketSniffer._mdns_records(dns), []
        )

        self.assertEqual(
            PacketSniffer._extract_dns_answers(dns),
            ["192.168.2.169"],
        )

    def test_ambiguous_additional_record(self):
        dns = DNS(
            qr=1,
            qd=[],
            an=[DNSRR(
                rrname="Galaxy.local.",
                type="A",
                ttl=120,
                rdata="192.168.2.169",
            )],
            ar=[DNSRR(
                rrname="Printer.local.",
                type="A",
                ttl=120,
                rdata="192.168.2.169",
            )],
        )

        self.assertIsNone(
            PacketSniffer._mdns_source_hostname(
                dns, "192.168.2.169"
            )
        )

    def test_independent_address_owners(self):
        dns = DNS(
            qr=1,
            an=[
                DNSRR(
                    rrname="Printer.local.",
                    type="A",
                    ttl=120,
                    rdata="192.168.2.31",
                ),
                DNSRR(
                    rrname="Galaxy-S22.local.",
                    type="A",
                    ttl=120,
                    rdata="192.168.2.169",
                ),
            ],
        )

        self.assertEqual(
            set(PacketSniffer._mdns_records(dns)),
            {
                ("printer.local", "192.168.2.31"),
                ("galaxy-s22.local", "192.168.2.169"),
            },
        )


if __name__ == "__main__":
    unittest.main()
