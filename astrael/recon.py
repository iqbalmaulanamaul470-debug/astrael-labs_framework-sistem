"""TCP connect-only port discovery and light banner/service probes.

This is an unprivileged TCP connect scanner. It does not perform SYN scanning,
OS fingerprinting, vulnerability exploitation, or denial-of-service testing.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
from typing import Iterable

from .models import HostResult, PortResult
from .util import map_concurrent, truncate

DEFAULT_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 111, 143, 443, 445, 587, 993, 995,
    1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900, 6379,
    8000, 8080, 8443, 8888, 9000, 9090, 27017,
)

HTTP_PORTS = {80, 8000, 8080, 8888, 3000, 5000}
HTTPS_PORTS = {443, 8443, 9443}

BANNER_ONLY_PORTS = {
    21, 22, 23, 25, 53, 110, 143, 445, 993, 995, 1433, 1521, 2049,
    2375, 3306, 3389, 5432, 5900, 6379, 27017,
}

SERVICE_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    587: "smtp-submission",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    2049: "nfs",
    2375: "docker",
    3000: "http",
    3306: "mysql",
    3389: "rdp",
    5000: "http",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8000: "http",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http",
    9000: "http",
    9090: "http",
    27017: "mongodb",
}

_WS = re.compile(r"\s+")


def parse_ports(value: str) -> tuple[int, ...]:
    """Parse ``common``, ``all``, ``22,80,443`` or ``1-1024`` specifications."""

    text = (value or "common").strip().lower()
    if text in {"", "common", "top", "default"}:
        return DEFAULT_PORTS
    if text == "all":
        return tuple(range(1, 65536))
    ports: set[int] = set()
    for raw in text.split(","):
        part = raw.strip()
        if not part:
            continue
        if "-" in part:
            bounds = part.split("-", 1)
            try:
                start = int(bounds[0])
                end = int(bounds[1])
            except ValueError as exc:
                raise ValueError(f"invalid port range: {part!r}") from exc
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"port range out of bounds: {part!r}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError as exc:
                raise ValueError(f"invalid port: {part!r}") from exc
            if not (1 <= port <= 65535):
                raise ValueError(f"port out of bounds: {port}")
            ports.add(port)
    if not ports:
        raise ValueError("no ports specified")
    return tuple(sorted(ports))


def _banner_text(data: bytes, limit: int = 500) -> str:
    text = data.decode("iso-8859-1", errors="replace")
    return truncate(_WS.sub(" ", text).strip(), limit)


def _probe_banner(sock: socket.socket, host: str, port: int, timeout: float) -> tuple[str, str]:
    """Return (service_hint, banner) after connecting."""

    service = SERVICE_PORTS.get(port, "unknown")
    sock.settimeout(min(2.0, max(0.5, timeout)))

    if port in HTTPS_PORTS:
        try:
            context = ssl._create_unverified_context()
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                version = tls_sock.version() or "unknown"
                cipher = tls_sock.cipher()[0] if tls_sock.cipher() else "unknown"
                return "https", f"TLS {version} | cipher {cipher}"
        except (ssl.SSLError, OSError):
            # The port may be plain HTTP despite an HTTPS port number.
            pass

    if port in HTTP_PORTS:
        request = (
            f"HEAD / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: astrael-labs-framework/1.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        try:
            sock.sendall(request)
            data = sock.recv(4096)
        except OSError:
            data = b""
        first_line = data.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
        if first_line.startswith("HTTP/"):
            return "http", first_line
        return service, _banner_text(data)

    if port in BANNER_ONLY_PORTS:
        try:
            data = sock.recv(1024)
        except OSError:
            data = b""
        banner = _banner_text(data)
        if port == 22 and banner.startswith("SSH-"):
            service = "ssh"
        elif port == 21 and banner[:3].isdigit():
            service = "ftp"
        elif port == 25 and banner[:3].isdigit():
            service = "smtp"
        return service, banner

    # Unknown ports: try a harmless HTTP HEAD first. This catches HTTP services
    # on ephemeral or custom ports without guessing.
    request = (
        f"HEAD / HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"User-Agent: astrael-labs-framework/1.0\r\n"
        f"Accept: */*\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii", errors="ignore")
    try:
        sock.sendall(request)
        data = sock.recv(4096)
    except OSError:
        data = b""
    first_line = data.split(b"\r\n", 1)[0].decode("iso-8859-1", errors="replace")
    if first_line.startswith("HTTP/"):
        return "http", first_line
    banner = _banner_text(data)
    if not banner:
        try:
            data = sock.recv(1024)
            banner = _banner_text(data)
        except OSError:
            pass
    return service, banner


def _check_port(host: str, port: int, timeout: float, grab_banner: bool) -> PortResult | None:
    started = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            latency_ms = int((time.perf_counter() - started) * 1000)
            service = SERVICE_PORTS.get(port, "unknown")
            banner = ""
            if grab_banner:
                try:
                    service, banner = _probe_banner(sock, host, port, timeout)
                except OSError:
                    pass
            return PortResult(
                number=port,
                state="open",
                service=service,
                banner=banner,
                latency_ms=latency_ms,
            )
    except (OSError, ValueError):
        return None


def scan_host(
    host: str,
    ports: Iterable[int] = DEFAULT_PORTS,
    timeout: float = 2.0,
    concurrency: int = 50,
    grab_banner: bool = True,
) -> HostResult:
    """Scan one host with a thread pool and return only open ports."""

    started = time.perf_counter()
    port_list = tuple(ports)
    address, _ = _resolve_first_address(host)
    try:
        socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return HostResult(
            target=host,
            address=address,
            scanned=len(port_list),
            duration_ms=int((time.perf_counter() - started) * 1000),
            error=f"DNS resolution failed: {exc}",
        )

    results = map_concurrent(
        port_list,
        lambda port: _check_port(host, port, timeout, grab_banner),
        workers=max(1, min(concurrency, len(port_list) or 1)),
    )
    open_ports = sorted(
        (result for result in results if result is not None),
        key=lambda item: item.number,
    )
    return HostResult(
        target=host,
        address=address,
        ports=open_ports,
        scanned=len(port_list),
        duration_ms=int((time.perf_counter() - started) * 1000),
    )


def _resolve_first_address(host: str) -> tuple[str, int | None]:
    try:
        info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return "", None
    if not info:
        return "", None
    family, _, _, _, sockaddr = info[0]
    return sockaddr[0], family