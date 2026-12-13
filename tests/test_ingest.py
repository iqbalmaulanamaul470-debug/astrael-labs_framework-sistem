import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO

from astrael.cli import main
from astrael.ingest import ingest_files


class IngestTests(unittest.TestCase):
    def test_nuclei_zap_burp_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            nuclei = os.path.join(tmp, "nuclei.json")
            with open(nuclei, "w", encoding="utf-8") as handle:
                json.dump(
                    [
                        {
                            "template-id": "cve-2024-0001",
                            "template-name": "CVE-2024-0001 test",
                            "severity": "high",
                            "host": "https://example.com",
                            "url": "https://example.com/admin",
                            "matcher-name": "status",
                            "extracted-results": {"token": "synthetic"},
                            "evidence": "matched",
                        },
                        {
                            "template-id": "info-exposure",
                            "template-name": "Info exposure",
                            "severity": "info",
                            "host": "https://example.com",
                            "url": "https://example.com/.env",
                        },
                    ],
                    handle,
                )

            zap = os.path.join(tmp, "zap.json")
            with open(zap, "w", encoding="utf-8") as handle:
                json.dump(
                    {
                        "site": [
                            {
                                "host": "example.com",
                                "baseUrl": "https://example.com",
                                "alerts": [
                                    {
                                        "alert": "Cross-site scripting",
                                        "riskcode": 3,
                                        "description": "Reflected input",
                                        "instances": [
                                            {
                                                "uri": "https://example.com/search",
                                                "method": "GET",
                                                "param": "q",
                                            }
                                        ],
                                    }
                                ],
                            }
                        ]
                    },
                    handle,
                )

            burp = os.path.join(tmp, "burp.xml")
            with open(burp, "w", encoding="utf-8") as handle:
                handle.write(
                    "<scan><issue><name>Reflected XSS</name><severity>High</severity>"
                    "<detail>Synthetic issue</detail><instances><instance>"
                    "<protocol>http</protocol><host>example.com</host><port>80</port>"
                    "<path>/search</path></instance></instances></issue></scan>"
                )

            csv_path = os.path.join(tmp, "findings.csv")
            with open(csv_path, "w", encoding="utf-8", newline="") as handle:
                handle.write("title,severity,url,detail,evidence\n")
                handle.write("Weak header,medium,https://example.com,Missing header,evidence\n")

            findings, errors = ingest_files([nuclei, zap, burp, csv_path])
            self.assertEqual(errors, [])
            titles = {finding.title for finding in findings}
            self.assertIn("CVE-2024-0001 test", titles)
            self.assertIn("Info exposure", titles)
            self.assertIn("Cross-site scripting", titles)
            self.assertIn("Reflected XSS", titles)
            self.assertIn("Weak header", titles)
            self.assertIn("https://example.com/search", {finding.target for finding in findings})
            high = [finding for finding in findings if finding.severity == "high"]
            self.assertTrue(high)

    def test_jsonl_generic(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "findings.jsonl")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(json.dumps({"title": "JSONL one", "severity": "low", "url": "https://example.test/a"}) + "\n")
                handle.write(json.dumps({"title": "JSONL two", "severity": "high", "url": "https://example.test/b"}) + "\n")
            findings, errors = ingest_files([path])
            self.assertEqual(errors, [])
            self.assertEqual(len(findings), 2)
            self.assertEqual({finding.title for finding in findings}, {"JSONL one", "JSONL two"})

    def test_unsupported_format_reports_error(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as handle:
            handle.write("not a report")
            path = handle.name
        try:
            findings, errors = ingest_files([path])
            self.assertEqual(findings, [])
            self.assertTrue(errors)
        finally:
            os.unlink(path)

    def test_intake_cli_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(
                [
                    {
                        "template-id": "xss",
                        "template-name": "Reflected XSS",
                        "severity": "high",
                        "url": "https://example.com/?q=<script>",
                    }
                ],
                handle,
            )
            path = handle.name
        try:
            output = StringIO()
            with redirect_stdout(output):
                code = main(["intake", path, "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(len(payload["findings"]), 1)
            self.assertEqual(payload["findings"][0]["title"], "Reflected XSS")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()