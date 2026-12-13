import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

from astrael.brief import build_brief
from astrael.cli import main


class BriefTests(unittest.TestCase):
    def test_brief_contains_red_blue_sections(self):
        report = {
            "tool": "astrael",
            "mode": "assess",
            "generated_at": "2026-01-01T00:00:00Z",
            "targets": ["127.0.0.1"],
            "findings": [
                {
                    "title": "CORS reflects arbitrary origin with credentials",
                    "severity": "high",
                    "category": "cors",
                    "target": "https://example.com",
                    "detail": "Synthetic high finding",
                    "remediation": "Use a strict origin allowlist.",
                },
                {
                    "title": "Missing header",
                    "severity": "low",
                    "category": "headers",
                    "target": "https://example.com",
                    "detail": "Synthetic low finding",
                },
            ],
        }
        rendered = build_brief(report)
        self.assertIn("Kertas merah", rendered)
        self.assertIn("Kertas biru", rendered)
        self.assertIn("CORS reflects arbitrary origin with credentials", rendered)
        self.assertIn("strict origin allowlist", rendered)
        self.assertIn("non-destructive test", rendered)
        self.assertIn("## Validasi manual aman", rendered)

    def test_brief_cli_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            report_path = os.path.join(tmp, "report.json")
            brief_path = os.path.join(tmp, "brief.md")
            with open(report_path, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "tool": "astrael",
                        "mode": "scan",
                        "targets": ["127.0.0.1"],
                        "findings": [
                            {
                                "title": "High finding",
                                "severity": "high",
                                "category": "web",
                                "target": "http://127.0.0.1:8080",
                                "detail": "Synthetic",
                                "remediation": "Fix it",
                            }
                        ],
                    },
                    handle,
                )
            output = StringIO()
            with redirect_stdout(output):
                code = main(["brief", report_path, "--output", brief_path])
            self.assertEqual(code, 0)
            with open(brief_path, encoding="utf-8") as handle:
                self.assertIn("Kertas merah", handle.read())
            self.assertIn("Brief written", output.getvalue())


if __name__ == "__main__":
    unittest.main()