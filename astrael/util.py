"""Small shared helpers: concurrency, targets, formatting."""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Iterable, TypeVar

from .models import Finding, make_finding

T = TypeVar("T")
R = TypeVar("R")


def map_concurrent(
    items: Iterable[T],
    worker: Callable[[T], R],
    workers: int = 20,
) -> list[R]:
    """Run worker over items and preserve input order."""

    materialized = list(items)
    if not materialized:
        return []
    limit = max(1, min(workers, len(materialized)))
    with ThreadPoolExecutor(max_workers=limit) as executor:
        return list(executor.map(worker, materialized))


def is_loopback(host: str) -> bool:
    value = host.strip().lower()
    if value in {"localhost", "localhost.localdomain"}:
        return True
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def is_private_or_local(host: str) -> bool:
    value = host.strip().strip("[]").lower()
    if value in {"localhost", "localhost.localdomain"}:
        return True
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local


def require_authorization(target: str, authorized: bool) -> None:
    """Refuse active network checks against non-local hosts without a flag.

    Loopback targets are treated as local laboratory targets. Everything else
    requires an explicit ``--authorized`` declaration.
    """

    host = target.split(":", 1)[0] if target.count(":") == 1 else target
    if "://" in target:
        from urllib.parse import urlsplit

        host = urlsplit(target).hostname or target
    if not is_loopback(host) and not authorized:
        raise PermissionError(
            f"active check against {target!r} requires --authorized; "
            "use it only for systems you own or have written permission to test"
        )


def parse_host_port(value: str, default_port: int = 80) -> tuple[str, int]:
    value = value.strip()
    if value.startswith("["):  # IPv6 literal: [::1]:8080
        end = value.find("]")
        if end == -1:
            raise ValueError(f"invalid target: {value!r}")
        host = value[1:end]
        remainder = value[end + 1 :]
        port = int(remainder[1:]) if remainder.startswith(":") and remainder[1:] else default_port
        return host, port
    if value.count(":") == 1:
        host, port_text = value.split(":", 1)
        if port_text.isdigit():
            return host, int(port_text)
    if value.count(":") == 0:
        return value, default_port
    # Bare IPv6 address.
    return value, default_port


def resolve_first_address(host: str) -> tuple[str, int | None]:
    try:
        info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return "", None
    if not info:
        return "", None
    family, _, _, _, sockaddr = info[0]
    return sockaddr[0], family


def truncate(value: str, limit: int = 500) -> str:
    value = (value or "").replace("\r", " ").replace("\n", " ")
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def finding_from_error(
    title: str,
    target: str,
    error: Exception | str,
    source: str,
) -> Finding:
    message = str(error) if isinstance(error, Exception) else error
    return make_finding(
        title=title,
        severity="info",
        category="error",
        target=target,
        detail=message,
        remediation="Check the target, path, permissions, and network reachability.",
        source=source,
    )