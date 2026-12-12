import unittest

from app.device_discovery import DeviceDiscovery


class MobileRecognitionTests(unittest.TestCase):

    def test_samsung_phone_models(self):
        for name in (
            "SM-A155F",
            "SM-S928B",
            "SM-F946B",
            "SM-M146B",
            "SM-G991B",
            "SM-N986B",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(name),
                    ("Mobile Device", "Mobile Phone"),
                )

    def test_samsung_tablet_models(self):
        for name in ("SM-T870", "SM-T735", "SM-T505"):
            with self.subTest(name=name):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(name),
                    ("Mobile Device", "Tablet"),
                )

    def test_android_tv_not_phone(self):
        for name in ("Android-TV", "Smart-TV", "Google-TV"):
            with self.subTest(name=name):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(name),
                    ("IoT Device", "IoT Device"),
                )

    def test_generic_samsung_not_assumed_phone(self):
        self.assertEqual(
            DeviceDiscovery._hostname_profile("Samsung"),
            ("Unknown", "Unknown"),
        )

    def test_unrelated_model_not_assumed_phone(self):
        self.assertEqual(
            DeviceDiscovery._hostname_profile("ASM-A155F"),
            ("Unknown", "Unknown"),
        )

    def test_existing_profiles_preserved(self):
        cases = {
            "Galaxy-S22.local": ("Mobile Device", "Mobile Phone"),
            "iPhone": ("Mobile Device", "Mobile Phone"),
            "Galaxy-Tab": ("Mobile Device", "Tablet"),
            "GWN7630": ("Network Device", "Wireless Access Point"),
            "awad-srv": ("Computer", "Server"),
            "LaserJet": ("Printer", "Printer"),
        }

        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(
                    DeviceDiscovery._hostname_profile(name),
                    expected,
                )


if __name__ == "__main__":
    unittest.main()
