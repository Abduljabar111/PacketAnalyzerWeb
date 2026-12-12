import unittest
from fastapi import HTTPException
from app.export_download import build_download


class ExportDownloadTests(unittest.TestCase):
    def test_json(self):
        response = build_download(
            "packet-analyzer-devices.json", '[{"ip":"192.168.1.1"}]'
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment", response.headers["content-disposition"])
        self.assertEqual(response.headers["cache-control"], "no-store")

    def test_arabic_csv(self):
        response = build_download(
            "packet-analyzer-devices.csv", "\u062c\u0647\u0627\u0632"
        )
        self.assertTrue(response.body.startswith(b"\xef\xbb\xbf"))
        self.assertEqual(
            response.body.decode("utf-8-sig"), "\u062c\u0647\u0627\u0632"
        )

    def test_invalid_filename(self):
        with self.assertRaises(HTTPException):
            build_download("../test.json", "[]")

    def test_invalid_json(self):
        with self.assertRaises(HTTPException):
            build_download("packet-analyzer-devices.json", "{")

    def test_packet_export(self):
        response = build_download(
            "packets-2026-12-09T02-30-00-000Z.json", "[]"
        )
        self.assertEqual(response.body, b"[]")
