"""End-to-end local demo: live sockets, HTTP/TLS, config/permission audits,
file integrity, and log detection against 127.0.0.1 only.

The demo uses synthetic credentials/paths and RFC 5737 documentation addresses.
It never touches a remote system.
"""

from __future__ import annotations

import http.server
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from typing import Optional

from .audit import audit_permissions, audit_ssh_config, create_baseline, verify_baseline
from .detect import detect_file
from .models import Finding
from .pipeline import build_report, findings_from_detection
from .recon import scan_host
from .report import render_text, write_report
from .web import check_url


class DemoHandler(http.server.BaseHTTPRequestHandler):
    server_version = "nginx/1.18.0"
    sys_version = ""

    def version_string(self) -> str:  # noqa: D401 - trivial override
        return "nginx/1.18.0"

    def _send(self, body: bytes, *, secure: bool) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if secure:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Set-Cookie", "session=good; Path=/; Secure; HttpOnly; SameSite=Lax")
        else:
            self.send_header("Server", "nginx/1.18.0")
            self.send_header("X-Powered-By", "PHP/8.1")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Set-Cookie", "session=weak; Path=/")
            if self.path.startswith("/secure"):
                # Over plain HTTP this exercises the clean-header path without
                # tripping the HTTP-specific checks.
                self.send_header("Strict-Transport-Security", "max-age=31536000")
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Permissions-Policy", "geolocation=()")
                self.send_header("Set-Cookie", "session=good; Path=/; Secure; HttpOnly; SameSite=Lax")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not getattr(self, "_head", False):
            self.wfile.write(body)

    def do_HEAD(self) -> None:  # noqa: N802
        self._head = True
        self.do_GET()

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        if self.path.startswith("/secure"):
            self._send(b"ok\n", secure=True)
        else:
            body = b"<html><body><h1>Directory listing for /</h1><p>index of /</p></body></html>"
            self._send(body, secure=False)

    def log_message(self, fmt: str, *args: object) -> None:
        return


class RunningHTTPServer:
    def __init__(self, httpd: http.server.ThreadingHTTPServer):
        self.httpd = httpd
        self.port = httpd.server_port
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self._thread.join(timeout=3)


class _BannerListener:
    def __init__(self, banner: bytes):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(50)
        self.port = int(self._sock.getsockname()[1])
        self._banner = banner
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.sendall(self._banner)
        finally:
            conn.close()

    def stop(self) -> None:
        self._sock.close()


def _start_http() -> RunningHTTPServer:
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
    httpd.daemon_threads = True
    return RunningHTTPServer(httpd)


def _start_tls(cert_path: str, key_path: str) -> RunningHTTPServer:
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
    httpd.daemon_threads = True
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    return RunningHTTPServer(httpd)


def _start_banner(banner: bytes) -> _BannerListener:
    return _BannerListener(banner)


def _make_self_signed(directory: str) -> tuple[str, str]:
    key_path = os.path.join(directory, "key.pem")
    cert_path = os.path.join(directory, "cert.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key_path,
            "-out",
            cert_path,
            "-days",
            "2",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return cert_path, key_path


def _syslog(offset_seconds: int, now: datetime) -> str:
    return (now - timedelta(seconds=offset_seconds)).strftime("%b %d %H:%M:%S")


def _apache(offset_seconds: int, now: datetime) -> str:
    return (now - timedelta(seconds=offset_seconds)).strftime("%d/%b/%Y:%H:%M:%S +0000")


def _build_log(path: str) -> None:
    now = datetime.now(timezone.utc)
    lines: list[str] = []

    ssh_users = ["alice", "alice", "alice", "alice", "bob", "carol", "dave", "erin"]
    for index, user in enumerate(ssh_users):
        lines.append(
            f"{_syslog(100 - index * 8, now)} sshd[4242]: Failed password for {user} "
            f"from 203.0.113.10 port 491{20 + index:03d} ssh2"
        )
    lines.append(
        f"{_syslog(12, now)} sshd[4242]: Accepted password for alice "
        f"from 203.0.113.10 port 49199 ssh2"
    )

    for index in range(25):
        lines.append(
            f'203.0.113.20 - - [{_apache(40 - index, now)}] "GET /item/{index} HTTP/1.1" '
            f"200 1234 \"-\" \"Mozilla/5.0\""
        )
    for index, sensitive_path in enumerate(["/.env", "/wp-admin", "/phpmyadmin"]):
        lines.append(
            f'203.0.113.21 - - [{_apache(20 - index * 3, now)}] "GET {sensitive_path} HTTP/1.1" '
            f"403 512 \"-\" \"Mozilla/5.0\""
        )
    lines.append(
        f'203.0.113.22 - - [{_apache(10, now)}] "GET /admin HTTP/1.1" '
        f"404 153 \"-\" \"Nikto/2.5.0\""
    )

    with open(path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def run_demo(
    output: str = "astrael-demo-report.html",
    timeout: float = 2.0,
    web_timeout: float = 5.0,
) -> int:
    """Run the full local demonstration and write a report.

    Returns 0 when the expected live findings, alerts, and integrity change are
    observed; 1 otherwise.
    """

    with tempfile.TemporaryDirectory(prefix="astrael-demo-") as tmp:
        tmp_path = os.path.abspath(tmp)
        ssh_config = os.path.join(tmp_path, "sshd_config")
        perms_root = os.path.join(tmp_path, "perms")
        integrity_root = os.path.join(tmp_path, "integrity")
        log_path = os.path.join(tmp_path, "auth.log")
        baseline_path = os.path.join(tmp_path, "baseline.json")

        with open(ssh_config, "w", encoding="utf-8") as handle:
            handle.write(
                "PermitRootLogin yes\n"
                "PasswordAuthentication yes\n"
                "PermitEmptyPasswords yes\n"
                "MaxAuthTries 12\n"
                "X11Forwarding yes\n"
                "AllowAgentForwarding yes\n"
                "Ciphers aes128-cbc,3des-cbc\n"
                "MACs hmac-md5,hmac-sha1\n"
                "KexAlgorithms diffie-hellman-group14-sha1\n"
                "HostKeyAlgorithms ssh-rsa\n"
            )

        os.makedirs(perms_root, mode=0o755)
        world_file = os.path.join(perms_root, "world.file")
        with open(world_file, "w", encoding="utf-8") as handle:
            handle.write("world writable\n")
        os.chmod(world_file, 0o666)
        shared = os.path.join(perms_root, "shared")
        os.makedirs(shared, mode=0o777)
        os.chmod(shared, 0o777)
        key_file = os.path.join(perms_root, "id_rsa")
        with open(key_file, "w", encoding="utf-8") as handle:
            handle.write("synthetic private key\n")
        os.chmod(key_file, 0o644)

        os.makedirs(integrity_root, mode=0o755)
        important = os.path.join(integrity_root, "important.txt")
        with open(important, "w", encoding="utf-8") as handle:
            handle.write("original\n")
        baseline = create_baseline([integrity_root])
        with open(baseline_path, "w", encoding="utf-8") as handle:
            json.dump(baseline, handle, indent=2)
        with open(important, "w", encoding="utf-8") as handle:
            handle.write("tampered\n")

        _build_log(log_path)

        http_server = _start_http()
        tls_server: Optional[RunningHTTPServer] = None
        banner_listener: Optional[_BannerListener] = None
        try:
            try:
                cert_path, key_path = _make_self_signed(tmp_path)
                tls_server = _start_tls(cert_path, key_path)
            except (OSError, subprocess.CalledProcessError) as exc:
                print(f"[demo] HTTPS skipped: {exc}")
            banner_listener = _start_banner(b"SSH-2.0-AstraelDemo_1.0\r\n")

            ports = [banner_listener.port, http_server.port]
            if tls_server is not None:
                ports.append(tls_server.port)
            scan = scan_host(
                "127.0.0.1",
                ports=tuple(sorted(ports)),
                timeout=timeout,
                concurrency=10,
            )

            web_results = [
                check_url(f"http://127.0.0.1:{http_server.port}", timeout=web_timeout),
                check_url(f"http://127.0.0.1:{http_server.port}/secure", timeout=web_timeout),
            ]
            if tls_server is not None:
                web_results.append(
                    check_url(f"https://127.0.0.1:{tls_server.port}", timeout=web_timeout)
                )

            findings: list[Finding] = []
            for result in web_results:
                findings.extend(result.findings)
            findings.extend(audit_ssh_config([ssh_config]))
            findings.extend(audit_permissions([perms_root]))
            integrity_findings, integrity_summary = verify_baseline(baseline_path)
            findings.extend(integrity_findings)

            detection = detect_file(log_path)
            findings.extend(findings_from_detection(detection))

            targets = [
                "127.0.0.1",
                ssh_config,
                perms_root,
                log_path,
                baseline_path,
            ]
            metadata = {
                "scan": scan.to_dict(),
                "web_results": [result.to_dict() for result in web_results],
                "detection": detection.to_dict(),
                "integrity_summary": integrity_summary,
                "note": "Synthetic local demo; RFC 5737 addresses; no remote targets.",
            }
            report = build_report("demo", targets, findings, metadata)

            # Remove the baseline file from the report targets to keep the report
            # focused; it is still verified above.
            report.targets = [target for target in targets if target != baseline_path]

            write_report(report, output, fmt="html")
            text = render_text(report)
            counts = report.counts()

            print(f"Astrael demo report: {os.path.abspath(output)}")
            print(f"Open local ports observed: {', '.join(str(port.number) for port in scan.ports) or 'none'}")
            print(
                "Findings: "
                f"total={len(report.findings)} "
                f"critical={counts['critical']} high={counts['high']} "
                f"medium={counts['medium']} low={counts['low']} info={counts['info']}"
            )
            print(
                "Detection alerts: "
                f"{len(detection.alerts)} parsed_events={detection.parsed_events}"
            )
            print(
                "Integrity summary: "
                f"checked={integrity_summary['checked']} modified={integrity_summary['modified']} "
                f"missing={integrity_summary['missing']} added={integrity_summary['added']}"
            )
            print()
            print(text)

            expected = (
                len(scan.ports) >= 2
                and counts["high"] >= 2
                and counts["medium"] >= 2
                and len(detection.alerts) >= 3
                and integrity_summary["modified"] == 1
            )
            if not expected:
                print("[demo] FAIL: expected live findings/alerts/integrity change were not observed.")
                return 1
            print("[demo] PASS: live TCP, HTTP/TLS, config/permission, integrity, and log-detection paths executed.")
            return 0
        finally:
            if banner_listener is not None:
                banner_listener.stop()
            if tls_server is not None:
                tls_server.stop()
            http_server.stop()


if __name__ == "__main__":
    raise SystemExit(run_demo())