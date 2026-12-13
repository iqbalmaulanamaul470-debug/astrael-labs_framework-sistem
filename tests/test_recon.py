import socket
import threading

from astrael.recon import DEFAULT_PORTS, parse_ports, scan_host


class BannerServer:
    def __init__(self, banner: bytes):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(20)
        self.port = self._sock.getsockname()[1]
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

    @staticmethod
    def _serve(conn: socket.socket, banner: bytes) -> None:
        try:
            conn.sendall(banner)
        finally:
            conn.close()

    def _serve(self, conn: socket.socket) -> None:
        try:
            conn.sendall(self._banner)
        finally:
            conn.close()

    def stop(self) -> None:
        self._sock.close()


def test_parse_ports_common_and_ranges():
    ports = parse_ports("22,80-82,443")
    assert 22 in ports
    assert 80 in ports and 81 in ports and 82 in ports
    assert 443 in ports
    assert parse_ports("common") == DEFAULT_PORTS


def test_parse_ports_invalid():
    for value in ("0", "65536", "80-79", "abc"):
        try:
            parse_ports(value)
        except ValueError:
            pass
        else:
            raise AssertionError(f"expected ValueError for {value!r}")


def test_scan_finds_open_ssh_banner():
    banner = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n"
    server = BannerServer(banner)
    try:
        result = scan_host("127.0.0.1", ports=(server.port,), timeout=1.0, concurrency=1)
    finally:
        server.stop()
    assert result.error is None
    assert len(result.ports) == 1
    port = result.ports[0]
    assert port.number == server.port
    assert port.state == "open"
    assert port.service == "ssh"
    assert "SSH-2.0" in port.banner
    assert port.latency_ms is not None


def test_scan_closed_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    result = scan_host("127.0.0.1", ports=(port,), timeout=0.5)
    assert result.error is None
    assert result.ports == []