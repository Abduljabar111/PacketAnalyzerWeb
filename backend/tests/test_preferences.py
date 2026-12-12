import tempfile
import unittest
from pathlib import Path

from pydantic import ValidationError
from app.preferences import (
    Preferences,
    PreferenceUpdate,
    read_preferences,
    save_preferences,
)


class PreferencesTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "preferences.json"

    def test_defaults(self):
        self.assertEqual(
            read_preferences(self.path), Preferences()
        )

    def test_language_persistence(self):
        save_preferences(
            self.path, PreferenceUpdate(language="ar")
        )
        self.assertEqual(
            read_preferences(self.path).language, "ar"
        )

    def test_theme_preserves_language(self):
        save_preferences(
            self.path, PreferenceUpdate(language="ar")
        )
        save_preferences(
            self.path, PreferenceUpdate(theme="light")
        )
        result = read_preferences(self.path)
        self.assertEqual(result.language, "ar")
        self.assertEqual(result.theme, "light")

    def test_scan_ranges(self):
        save_preferences(
            self.path,
            PreferenceUpdate(scan_ranges=[
                {"value": "192.168.1.0/24", "enabled": True}
            ]),
        )
        result = read_preferences(self.path)
        self.assertEqual(
            result.scan_ranges[0].value, "192.168.1.0/24"
        )

    def test_invalid_theme(self):
        with self.assertRaises(ValidationError):
            PreferenceUpdate(theme="invalid")

    def test_invalid_language(self):
        with self.assertRaises(ValidationError):
            PreferenceUpdate(language="invalid")

    def test_corrupt_file(self):
        self.path.write_text("{", encoding="utf-8")
        self.assertEqual(
            read_preferences(self.path), Preferences()
        )

    def test_unknown_fields(self):
        with self.assertRaises(ValidationError):
            PreferenceUpdate.model_validate(
                {"path": "arbitrary-file"}
            )
