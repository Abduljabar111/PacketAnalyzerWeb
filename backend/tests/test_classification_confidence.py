import unittest

from app.device_discovery import DeviceDiscovery
from app.models import DeviceInfo


class ClassificationConfidenceTests(unittest.TestCase):

    def setUp(self):
        self.discovery = DeviceDiscovery()
        self.discovery._gateway_ip = "192.168.9.1"

    def details(self, hostname, category, device_type,
                sources=None, ip="192.168.9.50"):
        return self.discovery._classification_details(
            ip,
            hostname,
            sources or [],
            category,
            device_type,
        )

    def test_default_gateway_high_confidence(self):
        result = self.details(
            "homerouter.cpe", "Network Device",
            "Router", ip="192.168.9.1"
        )
        self.assertEqual(
            result["classification_confidence"], "high"
        )
        self.assertIn(
            "default_gateway",
            result["classification_reasons"]
        )

    def test_mobile_hostname_medium_confidence(self):
        result = self.details(
            "Abduljabar-s-S22-Ultra",
            "Mobile Device", "Mobile Phone"
        )
        self.assertEqual(
            result["classification_confidence"], "medium"
        )
        self.assertIn(
            "hostname_type_match",
            result["classification_reasons"]
        )

    def test_printer_hostname_medium_confidence(self):
        result = self.details(
            "EPSON863204", "Printer", "Printer"
        )
        self.assertEqual(
            result["classification_confidence"], "medium"
        )

    def test_voip_hostname_medium_confidence(self):
        result = self.details(
            "GRP2601W", "VoIP Device", "IP Phone"
        )
        self.assertEqual(
            result["classification_confidence"], "medium"
        )

    def test_unknown_device(self):
        result = self.details(
            None, "Unknown", "Unknown"
        )
        self.assertEqual(
            result["classification_confidence"], "unknown"
        )
        self.assertIn(
            "insufficient_evidence",
            result["classification_reasons"]
        )

    def test_local_computer_unknown_subtype(self):
        result = self.details(
            "IT", "Computer", "Unknown",
            ["Local Interface"]
        )
        self.assertEqual(
            result["classification_confidence"], "medium"
        )
        self.assertIn(
            "local_interface",
            result["classification_reasons"]
        )
        self.assertIn(
            "device_subtype_unknown",
            result["classification_reasons"]
        )

    def test_netbios_computer_evidence(self):
        result = self.details(
            None, "Computer", "Unknown",
            ["NetBIOS"]
        )
        self.assertEqual(
            result["classification_confidence"], "low"
        )
        self.assertIn(
            "netbios_evidence",
            result["classification_reasons"]
        )

    def test_limited_evidence_low_confidence(self):
        result = self.details(
            None, "Printer", "Printer"
        )
        self.assertEqual(
            result["classification_confidence"], "low"
        )
        self.assertIn(
            "limited_classification_evidence",
            result["classification_reasons"]
        )

    def test_router_hostname_is_not_gateway_proof(self):
        result = self.details(
            "homerouter.cpe",
            "Network Device", "Router"
        )
        self.assertEqual(
            result["classification_confidence"], "medium"
        )
        self.assertNotIn(
            "default_gateway",
            result["classification_reasons"]
        )

    def test_identity_and_classification_are_independent(self):
        device = DeviceInfo(
            identity_confidence="verified"
        )
        self.assertEqual(
            device.identity_confidence, "verified"
        )
        self.assertEqual(
            device.classification_confidence, "unknown"
        )
        self.assertEqual(
            device.classification_reasons, []
        )



    def test_netbios_classification_is_conservative(self):
        category, roles = self.discovery._classify_device(
            "192.168.9.50", None, None, ["NetBIOS"], None
        )
        self.assertEqual(category, "Unknown")
        self.assertEqual(roles, [])
        self.assertEqual(
            self.discovery._device_type_for(
                category, "192.168.9.50", None, None
            ),
            "Unknown"
        )

    def test_ambiguous_vendors_remain_unknown(self):
        for vendor in [
            "Grandstream", "HP", "Apple", "Samsung",
            "Dell", "MikroTik", "Synology", "Ubiquiti",
        ]:
            with self.subTest(vendor=vendor):
                category, roles = self.discovery._classify_device(
                    "192.168.9.50", None, vendor, ["ARP"], None
                )
                self.assertEqual(category, "Unknown")
                self.assertEqual(roles, [])

    def test_hostname_overrides_generic_netbios_hint(self):
        category, _ = self.discovery._classify_device(
            "192.168.9.50", "DiskStation",
            "Synology", ["NetBIOS"], None
        )
        self.assertEqual(category, "Storage Device")

    def test_vendor_does_not_override_explicit_hostname(self):
        category, _ = self.discovery._classify_device(
            "192.168.9.50", "GWN7630",
            "Grandstream", ["ARP"], None
        )
        self.assertEqual(category, "Network Device")



    def test_netbios_printer_vendor_is_not_computer(self):
        category, roles = self.discovery._classify_device(
            "192.168.9.50",
            "AWADADMIN4",
            "Brother",
            ["ARP", "NetBIOS"],
            None,
        )
        self.assertEqual(category, "Unknown")
        self.assertEqual(roles, [])

    def test_samsung_x_series_tablet(self):
        self.assertEqual(
            self.discovery._hostname_profile("SM-X710"),
            ("Mobile Device", "Tablet"),
        )
        self.assertEqual(
            DeviceInfo.infer_vendor_from_hostname("SM-X710"),
            "Samsung",
        )

    def test_galaxy_book_is_not_phone(self):
        self.assertEqual(
            self.discovery._hostname_profile("Galaxy-Book4"),
            ("Computer", "Laptop"),
        )

    def test_galaxy_watch_is_not_phone(self):
        self.assertEqual(
            self.discovery._hostname_profile("Galaxy-Watch6"),
            ("Unknown", "Unknown"),
        )

    def test_netbios_explicit_computer_hostname(self):
        category, roles = self.discovery._classify_device(
            "192.168.9.50",
            "OFFICE-PC",
            None,
            ["NetBIOS"],
            None,
        )
        self.assertEqual(category, "Computer")

    def test_netbios_explicit_printer_hostname(self):
        category, roles = self.discovery._classify_device(
            "192.168.9.50",
            "EPSON863204",
            "Epson",
            ["NetBIOS"],
            None,
        )
        self.assertEqual(category, "Printer")


if __name__ == "__main__":
    unittest.main()
