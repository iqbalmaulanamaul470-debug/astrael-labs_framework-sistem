import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from astrael.detect import detect_file


def _syslog(offset: int, now: datetime) -> str:
    return (now - timedelta(seconds=offset)).strftime("%b %d %H:%M:%S")


def _apache(offset: int, now: datetime) -> str:
    return (now - timedelta(seconds=offset)).strftime("%d/%b/%Y:%H:%M:%S +0000")


def _bruteforce_log() -> str:
    now = datetime.now(timezone.utc)
    lines = []
    users = ["alice", "alice", "alice", "alice", "bob", "carol", "dave", "erin"]
    for index, user in enumerate(users):
        lines.append(
            f"{_syslog(100 - index * 4, now)} sshd[4242]: Failed password for {user} "
            f"from 203.0.113.10 port 491{100 + index:03d} ssh2"
        )
    lines.append(
        f"{_syslog(10, now)} sshd[4242]: Accepted password for alice "
        f"from 203.0.113.10 port 49200 ssh2"
    )
    for index in range(25):
        lines.append(
            f'203.0.113.20 - - [{_apache(25 - index, now)}] "GET /item/{index} HTTP/1.1" '
            f"200 1234 \"-\" \"Mozilla/5.0\""
        )
    for index, path in enumerate(["/.env", "/wp-admin", "/phpmyadmin"]):
        lines.append(
            f'203.0.113.21 - - [{_apache(20 - index * 3, now)}] "GET {path} HTTP/1.1" '
            f"403 512 \"-\" \"Mozilla/5.0\""
        )
    lines.append(
        f'203.0.113.22 - - [{_apache(5, now)}] "GET /admin HTTP/1.1" '
        f"404 153 \"-\" \"Nikto/2.5.0\""
    )
    return "\n".join(lines) + "\n"


def _clean_log() -> str:
    now = datetime.now(timezone.utc)
    lines = [
        f"{_syslog(60, now)} sshd[1]: Failed password for root from 203.0.113.30 port 40001 ssh2",
        f"{_syslog(50, now)} sshd[1]: Failed password for root from 203.0.113.30 port 40002 ssh2",
        f'203.0.113.31 - - [{_apache(40, now)}] "GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
        f'203.0.113.31 - - [{_apache(35, now)}] "GET /about HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
        f'203.0.113.31 - - [{_apache(30, now)}] "GET /contact HTTP/1.1" 200 100 "-" "Mozilla/5.0"',
    ]
    return "\n".join(lines) + "\n"


class DetectionTests(unittest.TestCase):
    def test_ssh_and_http_patterns(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            handle.write(_bruteforce_log())
            path = handle.name
        try:
            result = detect_file(path)
            self.assertGreater(result.parsed_events, 20)
            rules = {alert.rule_id for alert in result.alerts}
            self.assertIn("ssh_bruteforce", rules)
            self.assertIn("ssh_password_spray", rules)
            self.assertIn("ssh_success_after_failures", rules)
            self.assertIn("http_path_scan", rules)
            self.assertIn("http_sensitive_path_probe", rules)
            self.assertIn("http_scanner_user_agent", rules)
            self.assertFalse(result.errors)
        finally:
            os.unlink(path)

    def test_clean_log_has_no_alerts(self):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as handle:
            handle.write(_clean_log())
            path = handle.name
        try:
            result = detect_file(path)
            self.assertEqual(result.parsed_events, 5)
            self.assertEqual(result.alerts, [])
        finally:
            os.unlink(path)

    def test_jsonl_large_upload(self):
        line = json.dumps(
            {
                "ts": "2026-12-13T00:00:00Z",
                "event_type": "http_request",
                "src_ip": "203.0.113.44",
                "path": "/upload",
                "upload_bytes": 11 * 1024 * 1024,
            }
        )
        with tempfile.NamedTemporaryFile("w", suffix=".jsonl", delete=False) as handle:
            handle.write(line + "\n")
            path = handle.name
        try:
            result = detect_file(path)
            self.assertEqual(len(result.alerts), 1)
            self.assertEqual(result.alerts[0].rule_id, "http_large_upload")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()