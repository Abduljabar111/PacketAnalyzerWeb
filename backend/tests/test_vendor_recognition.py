import unittest

from app.models import DeviceInfo


class VendorRecognitionTests(unittest.TestCase):

    def test_samsung_models(self):
        for name in ("SM-A155F", "SM-S928B", "Galaxy-S22.local"):
            with self.subTest(name=name):
                self.assertEqual(
                    DeviceInfo.infer_vendor_from_hostname(name),
                    "Samsung",
                )

    def test_apple_models(self):
        for name in ("iPhone", "iPad", "MacBook-Pro"):
            with self.subTest(name=name):
                self.assertEqual(
                    DeviceInfo.infer_vendor_from_hostname(name),
                    "Apple",
                )

    def test_network_and_printer_models(self):
        cases = {
            "GWN7630": "Grandstream",
            "GRP2601W": "Grandstream",
            "MikroTik": "MikroTik",
            "DiskStation": "Synology",
            "LaserJet": "HP",
        }

        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(
                    DeviceInfo.infer_vendor_from_hostname(name),
                    expected,
                )

    def test_generic_names_not_attributed(self):
        for name in (None, "Android", "Samsung", "Unknown", "PC-01"):
            with self.subTest(name=name):
                self.assertIsNone(
                    DeviceInfo.infer_vendor_from_hostname(name)
                )

    def test_conflicting_names_not_attributed(self):
        self.assertIsNone(
            DeviceInfo.infer_vendor_from_hostname("iPhone-Galaxy-S22")
        )

    def test_locally_administered_mac(self):
        self.assertIs(
            DeviceInfo.is_locally_administered_mac("02:11:22:33:44:55"),
            True,
        )

    def test_global_mac(self):
        self.assertIs(
            DeviceInfo.is_locally_administered_mac("00:11:22:33:44:55"),
            False,
        )

    def test_invalid_mac(self):
        for mac in (None, "", "invalid", "ff:ff:ff:ff:ff:ff",
                    "00:00:00:00:00:00"):
            with self.subTest(mac=mac):
                self.assertIsNone(
                    DeviceInfo.is_locally_administered_mac(mac)
                )

    def test_vendor_fields_remain_separate(self):
        device = DeviceInfo(
            vendor="Example MAC Vendor",
            inferred_vendor="Samsung",
            mac_is_locally_administered=True,
        )

        self.assertEqual(device.vendor, "Example MAC Vendor")
        self.assertEqual(device.inferred_vendor, "Samsung")
        self.assertTrue(device.mac_is_locally_administered)


if __name__ == "__main__":
    unittest.main()
