"""Shared local test servers and certificates."""

from __future__ import annotations

import http.server
import os
import ssl
import subprocess
import threading
from urllib.parse import parse_qs, urlsplit


class DemoHandler(http.server.BaseHTTPRequestHandler):
    server_version = "secure-server"
    sys_version = ""

    def version_string(self) -> str:
        if self.path.startswith("/secure"):
            return "secure-server"
        return "nginx/1.18.0"

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/reflect"):
            params = parse_qs(urlsplit(self.path).query)
            value = params.get("astrael_probe", [""])[0]
            body = f"<html><body>{value}</body></html>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self._write(body)
            return

        if self.path in ("/.env", "/secret.env"):
            body = b"DB_PASSWORD=synthetic-secret\nAPP_KEY=synthetic-key\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self._write(body)
            return

        if self.path.startswith("/cors"):
            origin = self.headers.get("Origin")
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self._write(body)
            return

        if self.path.startswith("/csp"):
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self._write(body)
            return

        if self.path.startswith("/secure"):
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
            self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Set-Cookie", "session=good; Path=/; Secure; HttpOnly; SameSite=Lax")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self._write(body)
            return

        body = b"<html><body><h1>Directory listing for /</h1><p>index of /</p></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-Powered-By", "PHP/8.1")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "session=weak; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self._write(body)

    def _write(self, body: bytes) -> None:
        if not getattr(self, "_head", False):
            self.wfile.write(body)

    def do_HEAD(self) -> None:  # noqa: N802
        self._head = True
        self.do_GET()

    def do_OPTIONS(self) -> None:  # noqa: N802
        if self.path.startswith("/methods"):
            body = b""
            self.send_response(200)
            self.send_header("Allow", "GET, TRACE, PUT, DELETE")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            return
        self.send_error(405, "Method Not Allowed")

    def log_message(self, fmt: str, *args: object) -> None:
        return


def start_http() -> tuple[http.server.ThreadingHTTPServer, threading.Thread]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def stop_http(server: http.server.ThreadingHTTPServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=3)


def make_self_signed(directory: str) -> tuple[str, str]:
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


def start_tls(cert_path: str, key_path: str) -> tuple[http.server.ThreadingHTTPServer, threading.Thread]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread