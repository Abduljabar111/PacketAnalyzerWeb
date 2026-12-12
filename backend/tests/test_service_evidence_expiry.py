import unittest
from types import SimpleNamespace
from unittest.mock import patch

from app.device_discovery import DeviceEvidence


def packet(service=None, ssdp=None):
    return SimpleNamespace(
        protocol="UDP",
        source_port=1900 if ssdp else 5353,
        destination_port=1900 if ssdp else 5353,
        dns_sd_services=(service,) if service else (),
        ssdp_types=(ssdp,) if ssdp else (),
        tcp_flags=None,
    )


class ServiceEvidenceExpiryTests(unittest.TestCase):

    def test_mdns_expires(self):
        evidence = DeviceEvidence()
        with patch("app.device_discovery.monotonic", return_value=100.0):
            evidence.observe(packet("_ipp._tcp"))

        self.assertFalse(evidence.expire_services(399.0))
        self.assertIn("_ipp._tcp", evidence.dns_sd_services)
        self.assertTrue(evidence.expire_services(400.0))
        self.assertNotIn("_ipp._tcp", evidence.dns_sd_services)
        self.assertFalse(evidence.expire_services(401.0))

    def test_refresh_extends_expiry(self):
        evidence = DeviceEvidence()

        with patch("app.device_discovery.monotonic", return_value=100.0):
            evidence.observe(packet("_ipp._tcp"))

        with patch("app.device_discovery.monotonic", return_value=250.0):
            evidence.observe(packet("_ipp._tcp"))

        self.assertFalse(evidence.expire_services(400.0))
        self.assertTrue(evidence.expire_services(550.0))

    def test_ssdp_expires(self):
        evidence = DeviceEvidence()
        value = "urn:schemas-upnp-org:device:printer:1"

        with patch("app.device_discovery.monotonic", return_value=100.0):
            evidence.observe(packet(ssdp=value))

        self.assertIn(value, evidence.ssdp_types)
        self.assertTrue(evidence.expire_services(400.0))
        self.assertNotIn(value, evidence.ssdp_types)

    def test_independent_deadlines(self):
        evidence = DeviceEvidence()

        with patch("app.device_discovery.monotonic", return_value=100.0):
            evidence.observe(packet("_ipp._tcp"))

        with patch("app.device_discovery.monotonic", return_value=200.0):
            evidence.observe(packet("_ipps._tcp"))

        self.assertTrue(evidence.expire_services(400.0))
        self.assertNotIn("_ipp._tcp", evidence.dns_sd_services)
        self.assertIn("_ipps._tcp", evidence.dns_sd_services)

    def test_bounded_services(self):
        evidence = DeviceEvidence()

        with patch("app.device_discovery.monotonic", return_value=100.0):
            for index in range(100):
                evidence.observe(packet(f"_service{index}._tcp"))

        self.assertEqual(len(evidence.dns_sd_services), 32)
        self.assertEqual(len(evidence.dns_sd_expiry), 32)

        evidence.expire_services(400.0)
        self.assertEqual(len(evidence.dns_sd_services), 0)
        self.assertEqual(len(evidence.dns_sd_expiry), 0)

    def test_other_evidence_preserved(self):
        evidence = DeviceEvidence()

        with patch("app.device_discovery.monotonic", return_value=100.0):
            evidence.observe(packet("_ipp._tcp"))

        evidence.expire_services(400.0)

        self.assertIn("UDP", evidence.protocols)
        self.assertIn(5353, evidence.ports)
        self.assertIn(("UDP", 5353), evidence.source_endpoints)


if __name__ == "__main__":
    unittest.main()
