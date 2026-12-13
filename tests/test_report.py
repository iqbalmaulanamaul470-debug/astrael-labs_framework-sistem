import json
import os
import tempfile
import unittest

from astrael.models import Report, make_finding
from astrael.report import render_html, render_markdown, render_text, write_report


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.report = Report(
            mode="test",
            targets=["127.0.0.1:8080"],
            findings=[
                make_finding(
                    title="High <script> finding",
                    severity="high",
                    category="test",
                    target="http://127.0.0.1:8080/",
                    detail="<script>alert(1)</script>",
                    remediation="Fix it",
                    source="test",
                ),
                make_finding(
                    title="Low info",
                    severity="low",
                    category="test",
                    target="127.0.0.1:8080",
                    detail="minor",
                ),
            ],
        )

    def test_text_and_markdown(self):
        text = render_text(self.report)
        self.assertIn("[HIGH] High", text)
        self.assertIn("Total findings: 2", text)
        markdown = render_markdown(self.report)
        self.assertIn("| high |", markdown)
        self.assertIn("## Details", markdown)

    def test_html_escapes_untrusted_values(self):
        html = render_html(self.report)
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("HIGH", html)

    def test_write_report_json_and_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = os.path.join(tmp, "report.json")
            written = write_report(self.report, json_path, fmt="json")
            self.assertEqual(written, "json")
            with open(json_path, encoding="utf-8") as handle:
                payload = json.load(handle)
            self.assertEqual(payload["summary"]["total"], 2)
            self.assertEqual(payload["summary"]["by_severity"]["high"], 1)

            html_path = os.path.join(tmp, "report.html")
            write_report(self.report, html_path)
            self.assertTrue(os.path.getsize(html_path) > 1000)
            with open(html_path, encoding="utf-8") as handle:
                self.assertIn("<!doctype html>", handle.read())


if __name__ == "__main__":
    unittest.main()