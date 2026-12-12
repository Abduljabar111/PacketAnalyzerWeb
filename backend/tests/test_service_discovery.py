import unittest

from scapy.all import DNS, DNSRR
from scapy.layers.dns import DNSRRSRV

from app.service_discovery import (
    extract_dns_sd_services,
    extract_ssdp_types,
)


class ServiceDiscoveryTests(unittest.TestCase):

    def make_dns(
        self,
        address="192.168.2.169",
        ttl=120,
        qr=1,
        include_ptr=True,
        include_srv=True,
    ):
        service = "_ipp._tcp.local."
        instance = "OfficePrinter._ipp._tcp.local."
        host = "printer.local."

        answers = []
        additional = []

        if include_ptr:
            answers.append(DNSRR(
                rrname=service,
                type="PTR",
                ttl=ttl,
                rdata=instance,
            ))

        if include_srv:
            additional.append(DNSRRSRV(
                rrname=instance,
                ttl=ttl,
                port=631,
                target=host,
            ))

        additional.append(DNSRR(
            rrname=host,
            type="A",
            ttl=ttl,
            rdata=address,
        ))

        return DNS(
            qr=qr,
            qd=[],
            an=answers,
            ar=additional,
        )

    def test_dns_sd_owned_service(self):
        dns = self.make_dns()

        self.assertEqual(
            extract_dns_sd_services(dns, "192.168.2.169"),
            ["_ipp._tcp"],
        )

    def test_dns_sd_wire_format(self):
        dns = DNS(bytes(self.make_dns()))

        self.assertEqual(
            extract_dns_sd_services(dns, "192.168.2.169"),
            ["_ipp._tcp"],
        )

    def test_dns_sd_other_device_not_attributed(self):
        self.assertEqual(
            extract_dns_sd_services(
                self.make_dns(), "192.168.2.50"
            ),
            [],
        )

    def test_dns_sd_missing_srv(self):
        self.assertEqual(
            extract_dns_sd_services(
                self.make_dns(include_srv=False),
                "192.168.2.169",
            ),
            [],
        )

    def test_dns_sd_missing_ptr(self):
        self.assertEqual(
            extract_dns_sd_services(
                self.make_dns(include_ptr=False),
                "192.168.2.169",
            ),
            [],
        )

    def test_dns_sd_goodbye(self):
        self.assertEqual(
            extract_dns_sd_services(
                self.make_dns(ttl=0),
                "192.168.2.169",
            ),
            [],
        )

    def test_dns_sd_query_not_evidence(self):
        self.assertEqual(
            extract_dns_sd_services(
                self.make_dns(qr=0),
                "192.168.2.169",
            ),
            [],
        )

    def test_dns_sd_ambiguous_target(self):
        dns = self.make_dns()

        self.assertEqual(len(dns.ar), 2)

        # Explicit assignment is required for Scapy 2.8.0.
        dns.ar = list(dns.ar) + [DNSRRSRV(
            rrname="OfficePrinter._ipp._tcp.local.",
            ttl=120,
            port=631,
            target="other.local.",
        )]

        self.assertEqual(len(dns.ar), 3)

        self.assertEqual(
            extract_dns_sd_services(
                dns, "192.168.2.169"
            ),
            [],
        )

        # Verify the conflicting records survive serialization.
        dns = DNS(bytes(dns))

        self.assertEqual(len(dns.ar), 3)

        targets = {
            record.target
            for record in dns.ar
            if int(record.type) == 33
        }

        self.assertEqual(
            targets,
            {
                b"printer.local.",
                b"other.local.",
            },
        )

        self.assertEqual(
            extract_dns_sd_services(
                dns, "192.168.2.169"
            ),
            [],
        )

    def test_ssdp_response(self):
        payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
            b"LOCATION: http://192.168.2.20/device.xml\r\n"
            b"\r\n"
        )

        self.assertEqual(
            extract_ssdp_types(payload),
            ["urn:schemas-upnp-org:device:mediarenderer:1"],
        )

    def test_ssdp_alive(self):
        payload = (
            b"NOTIFY * HTTP/1.1\r\n"
            b"NT: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
            b"NTS: ssdp:alive\r\n\r\n"
        )

        self.assertEqual(
            extract_ssdp_types(payload),
            ["urn:schemas-upnp-org:device:internetgatewaydevice:1"],
        )

    def test_ssdp_search_is_not_identity(self):
        payload = (
            b"M-SEARCH * HTTP/1.1\r\n"
            b"ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
            b"\r\n"
        )

        self.assertEqual(
            extract_ssdp_types(payload),
            [],
        )

    def test_ssdp_byebye_ignored(self):
        payload = (
            b"NOTIFY * HTTP/1.1\r\n"
            b"NT: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
            b"NTS: ssdp:byebye\r\n\r\n"
        )

        self.assertEqual(
            extract_ssdp_types(payload),
            [],
        )

    def test_ssdp_generic_type_not_evidence(self):
        self.assertEqual(
            extract_ssdp_types(
                b"HTTP/1.1 200 OK\r\nST: ssdp:all\r\n\r\n"
            ),
            [],
        )

    def test_ssdp_oversized_rejected(self):
        self.assertEqual(
            extract_ssdp_types(b"A" * 8193),
            [],
        )

    def test_ssdp_conflicting_headers_rejected(self):
        payload = (
            b"HTTP/1.1 200 OK\r\n"
            b"ST: urn:schemas-upnp-org:device:Printer:1\r\n"
            b"ST: urn:schemas-upnp-org:device:MediaRenderer:1\r\n"
            b"\r\n"
        )

        self.assertEqual(
            extract_ssdp_types(payload),
            [],
        )


if __name__ == "__main__":
    unittest.main()
