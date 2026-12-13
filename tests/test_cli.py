import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

from astrael.cli import main

from .helpers import start_http, stop_http


class CliTests(unittest.TestCase):
    def setUp(self):
        self.server, self.thread = start_http()
        self.port = self.server.server_port

    def tearDown(self):
        stop_http(self.server, self.thread)

    def test_scan_json(self):
        output = StringIO()
        with redirect_stdout(output):
            code = main(["scan", "127.0.0.1", "--ports", str(self.port), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertIn(self.port, payload["metadata"]["host"]["open_port_numbers"])

    def test_assess_json(self):
        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "assess",
                    "127.0.0.1",
                    "--ports",
                    str(self.port),
                    "--web-timeout",
                    "3",
                    "--json",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertIn(self.port, payload["metadata"]["host"]["open_port_numbers"])
        self.assertGreater(len(payload["findings"]), 0)

    def test_assess_non_loopback_requires_authorization(self):
        stderr = StringIO()
        with redirect_stderr(stderr):
            code = main(["assess", "8.8.8.8", "--ports", "22"])
        self.assertEqual(code, 2)
        self.assertIn("--authorized", stderr.getvalue())

    def test_web_json(self):
        output = StringIO()
        with redirect_stdout(output):
            code = main(["web", f"http://127.0.0.1:{self.port}/", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertGreater(len(payload["findings"]), 0)
        titles = {finding["title"] for finding in payload["findings"]}
        self.assertIn("Wildcard CORS with credentials", titles)

    def test_web_new_flags(self):
        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "web",
                    f"http://127.0.0.1:{self.port}/reflect?x=1",
                    "--no-methods",
                    "--no-cors",
                    "--json",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        titles = {finding["title"] for finding in payload["findings"]}
        self.assertIn("Input reflected in response", titles)

    def test_assess_new_flags(self):
        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "assess",
                    "127.0.0.1",
                    "--ports",
                    str(self.port),
                    "--no-reflection",
                    "--no-cors",
                    "--check-paths",
                    "--json",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        titles = {finding["title"] for finding in payload["findings"]}
        self.assertIn("Sensitive path exposed: /.env", titles)

    def test_non_loopback_scan_requires_authorization(self):
        stderr = StringIO()
        with redirect_stderr(stderr):
            code = main(["scan", "8.8.8.8", "--ports", "22"])
        self.assertEqual(code, 2)
        self.assertIn("--authorized", stderr.getvalue())

    def test_baseline_create_and_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "sample.txt")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("original")
            baseline = os.path.join(tmp, "baseline.json")
            output = StringIO()
            with redirect_stdout(output):
                self.assertEqual(
                    main(["baseline", "create", "--output", baseline, target]),
                    0,
                )
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("changed")
            output = StringIO()
            with redirect_stdout(output):
                code = main(["baseline", "verify", baseline, "--json"])
            self.assertEqual(code, 0)  # fail-on defaults to none
            payload = json.loads(output.getvalue())
            self.assertEqual(payload["metadata"]["summary"]["modified"], 1)

    def test_detect_cli(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            handle.write(
                "2026-12-13 00:00:00 sshd[1]: Failed password for alice from 203.0.113.10 port 40001 ssh2\n"
                "2026-12-13 00:00:01 sshd[1]: Failed password for alice from 203.0.113.10 port 40002 ssh2\n"
                "2026-12-13 00:00:02 sshd[1]: Failed password for alice from 203.0.113.10 port 40003 ssh2\n"
                "2026-12-13 00:00:03 sshd[1]: Failed password for alice from 203.0.113.10 port 40004 ssh2\n"
                "2026-12-13 00:00:04 sshd[1]: Failed password for alice from 203.0.113.10 port 40005 ssh2\n"
                "2026-12-13 00:00:05 sshd[1]: Failed password for alice from 203.0.113.10 port 40006 ssh2\n"
                "2026-12-13 00:00:06 sshd[1]: Accepted password for alice from 203.0.113.10 port 40007 ssh2\n"
            )
            path = handle.name
        try:
            output = StringIO()
            with redirect_stdout(output):
                code = main(["detect", path, "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(output.getvalue())
            rules = {alert["rule_id"] for alert in payload["metadata"]["detection"]["alerts"]}
            self.assertIn("ssh_bruteforce", rules)
            self.assertIn("ssh_success_after_failures", rules)
        finally:
            os.unlink(path)

    def test_audit_perms_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "world.file")
            with open(target, "w", encoding="utf-8") as handle:
                handle.write("x")
            os.chmod(target, 0o666)
            output = StringIO()
            with redirect_stdout(output):
                code = main(["audit-perms", tmp, "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(output.getvalue())
            self.assertTrue(any(f["title"] == "World-writable file" for f in payload["findings"]))

    def test_fail_on_high(self):
        output = StringIO()
        with redirect_stdout(output):
            code = main(["web", f"http://127.0.0.1:{self.port}/", "--fail-on", "high"])
        self.assertEqual(code, 1)

    def test_version(self):
        with self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()