"""Log ingestion and lightweight detection for SSH and HTTP access logs.

The detector is intentionally conservative: it looks for clear enumeration or
brute-force patterns in data the operator supplies. It is not a full SIEM and
does not replace packet capture, endpoint telemetry, or threat intelligence.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Iterable
from urllib.parse import urlsplit

from .models import Alert, DetectionResult
from .util import truncate

SSH_FAILED_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive) for (?:invalid user )?(\S+) from (\S+) port \d+"
)
SSH_SUCCESS_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive) for (\S+) from (\S+) port \d+"
)
SSH_INVALID_RE = re.compile(r"Invalid user (\S+) from (\S+)")
SYSLOG_TS_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(.*)$")
ISO_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+(.*)$"
)
COMBINED_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>\S+)(?: [^"]*)?" '
    r"(?P<status>\d{3}) (?P<size>\S+)"
    r'(?: "[^"]*" "(?P<ua>[^"]*)")?'
)

BRUTEFORCE_WINDOW = 120
BRUTEFORCE_THRESHOLD = 6
SPRAY_THRESHOLD = 5
SUCCESS_WINDOW = 300
SUCCESS_BEFORE = 3
HTTP_SCAN_WINDOW = 30
HTTP_SCAN_THRESHOLD = 20
SENSITIVE_WINDOW = 60
SENSITIVE_THRESHOLD = 3
ALERT_COOLDOWN = 600
SCANNER_COOLDOWN = 300
LARGE_UPLOAD_BYTES = 10 * 1024 * 1024

SENSITIVE_PATHS = {
    "/.env",
    "/.git",
    "/.aws/credentials",
    "/wp-admin",
    "/phpmyadmin",
    "/admin",
    "/actuator/env",
    "/server-status",
    "/config.json",
    "/.svn",
    "/.ds_store",
}

SCANNER_UA_PATTERNS = (
    "nikto",
    "nmap",
    "sqlmap",
    "gobuster",
    "dirbuster",
    "dirb",
    "masscan",
    "zgrab",
    "nuclei",
    "ffuf",
    "wpscan",
    "hydra",
    "metasploit",
)


def _parse_timestamp(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        pass
    try:
        return datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        pass
    now = datetime.now(timezone.utc)
    try:
        parsed = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
        parsed = parsed.replace(tzinfo=timezone.utc)
        if parsed > now + timedelta(days=1):
            parsed = parsed.replace(year=now.year - 1)
        return parsed
    except ValueError:
        return None


def _public(event: dict) -> dict:
    return {key: value for key, value in event.items() if key != "_dt"}


def _json_event(obj: dict) -> dict | None:
    timestamp = obj.get("ts") or obj.get("timestamp") or obj.get("time")
    if not isinstance(timestamp, str):
        return None
    dt = _parse_timestamp(timestamp)
    if dt is None:
        return None

    event_type = obj.get("event_type") or obj.get("type")
    ip = obj.get("src_ip") or obj.get("source_ip") or obj.get("ip")
    user = obj.get("user") or obj.get("username")
    path = obj.get("path")
    user_agent = obj.get("user_agent") or obj.get("ua")
    status = obj.get("status")
    size = obj.get("bytes", obj.get("size", obj.get("body_bytes")))

    if not event_type:
        if path is not None or status is not None:
            event_type = "http_request"
        elif user is not None and ("success" in obj or "failure" in obj):
            event_type = "ssh_success" if obj.get("success") else "ssh_failed"
        else:
            return None

    event = {
        "ts": dt.isoformat(),
        "_dt": dt,
        "event_type": str(event_type),
        "src_ip": str(ip) if ip is not None else "",
        "user": str(user) if user is not None else "",
        "path": str(path) if path is not None else "",
        "user_agent": str(user_agent) if user_agent is not None else "",
        "status": int(status) if isinstance(status, (int, str)) and str(status).isdigit() else None,
        "bytes": int(size) if isinstance(size, (int, str)) and str(size).isdigit() else 0,
        "upload_bytes": obj.get("upload_bytes"),
    }
    if event["upload_bytes"] is not None:
        try:
            event["upload_bytes"] = int(event["upload_bytes"])
        except (TypeError, ValueError):
            event["upload_bytes"] = 0
    return event


def parse_line(line: str) -> dict | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            return None
        if isinstance(obj, dict):
            return _json_event(obj)
        return None

    timestamp: str | None = None
    message = stripped
    syslog = SYSLOG_TS_RE.match(stripped)
    iso_prefix = ISO_TS_RE.match(stripped)
    if syslog:
        timestamp, message = syslog.group(1), syslog.group(2)
    elif iso_prefix:
        timestamp, message = iso_prefix.group(1), iso_prefix.group(2)

    match = SSH_FAILED_RE.search(message)
    if match:
        user, ip = match.groups()
        dt = _parse_timestamp(timestamp) if timestamp else None
        if dt is None:
            return None
        return {
            "ts": dt.isoformat(),
            "_dt": dt,
            "event_type": "ssh_failed",
            "src_ip": ip,
            "user": user,
            "path": "",
            "user_agent": "",
            "status": None,
            "bytes": 0,
        }

    match = SSH_SUCCESS_RE.search(message)
    if match:
        user, ip = match.groups()
        dt = _parse_timestamp(timestamp) if timestamp else None
        if dt is None:
            return None
        return {
            "ts": dt.isoformat(),
            "_dt": dt,
            "event_type": "ssh_success",
            "src_ip": ip,
            "user": user,
            "path": "",
            "user_agent": "",
            "status": None,
            "bytes": 0,
        }

    match = SSH_INVALID_RE.search(message)
    if match:
        user, ip = match.groups()
        dt = _parse_timestamp(timestamp) if timestamp else None
        if dt is None:
            return None
        return {
            "ts": dt.isoformat(),
            "_dt": dt,
            "event_type": "ssh_failed",
            "src_ip": ip,
            "user": user,
            "path": "",
            "user_agent": "",
            "status": None,
            "bytes": 0,
        }

    match = COMBINED_RE.match(stripped)
    if match:
        groups = match.groupdict()
        dt = _parse_timestamp(groups["ts"])
        if dt is None:
            return None
        size = groups.get("size") or "0"
        try:
            size_bytes = int(size)
        except ValueError:
            size_bytes = 0
        return {
            "ts": dt.isoformat(),
            "_dt": dt,
            "event_type": "http_request",
            "src_ip": groups["ip"],
            "user": "",
            "path": groups["target"],
            "user_agent": groups.get("ua") or "",
            "status": int(groups["status"]),
            "bytes": size_bytes,
        }

    return None


def _alert(
    rule_id: str,
    title: str,
    severity: str,
    category: str,
    target: str,
    window_start: datetime,
    window_end: datetime,
    count: int,
    detail: str,
    samples: list[dict],
    mitre: str,
    remediation: str,
) -> Alert:
    return Alert(
        rule_id=rule_id,
        title=title,
        severity=severity,
        category=category,
        target=target,
        window_start=window_start.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        window_end=window_end.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        count=count,
        detail=detail,
        samples=samples[-5:],
        mitre=mitre,
        remediation=remediation,
    )


def detect_events(events: Iterable[dict]) -> list[Alert]:
    ordered = sorted(
        (event for event in events if "_dt" in event and isinstance(event.get("_dt"), datetime)),
        key=lambda event: event["_dt"],
    )
    alerts: list[Alert] = []
    last_alert: dict[str, datetime] = {}

    def cooldown(key: str, now: datetime) -> bool:
        previous = last_alert.get(key)
        return previous is not None and (now - previous).total_seconds() < ALERT_COOLDOWN

    def record(alert: Alert, key: str) -> None:
        alerts.append(alert)
        last_alert[key] = datetime.fromisoformat(alert.window_end.replace("Z", "+00:00"))

    failures_by_ip: dict[str, list[dict]] = defaultdict(list)
    http_by_ip: dict[str, list[dict]] = defaultdict(list)
    sensitive_by_ip: dict[str, list[dict]] = defaultdict(list)
    failures_by_user: dict[tuple[str, str], list[dict]] = defaultdict(list)

    for event in ordered:
        etype = event.get("event_type")
        ip = event.get("src_ip") or ""
        now = event["_dt"]

        if etype == "ssh_failed":
            failures_by_ip[ip].append(event)
            failures_by_user[(ip, event.get("user") or "")].append(event)
            cutoff = now - timedelta(seconds=BRUTEFORCE_WINDOW)
            window = [item for item in failures_by_ip[ip] if item["_dt"] >= cutoff]
            if len(window) >= BRUTEFORCE_THRESHOLD:
                key = f"ssh_bruteforce|{ip}"
                if not cooldown(key, now):
                    record(
                        _alert(
                            "ssh_bruteforce",
                            "SSH brute-force burst",
                            "high",
                            "ssh",
                            ip,
                            window[0]["_dt"],
                            now,
                            len(window),
                            f"{len(window)} failed SSH authentications from {ip} within {BRUTEFORCE_WINDOW}s.",
                            [_public(item) for item in window],
                            "T1110.001",
                            "Disable weak passwords, enforce key/MFA, rate-limit, and block the source after verification.",
                        ),
                        key,
                    )

            users = {item.get("user") for item in window if item.get("user")}
            if len(users) >= SPRAY_THRESHOLD:
                key = f"ssh_password_spray|{ip}"
                if not cooldown(key, now):
                    record(
                        _alert(
                            "ssh_password_spray",
                            "SSH password spray across accounts",
                            "high",
                            "ssh",
                            ip,
                            window[0]["_dt"],
                            now,
                            len(users),
                            f"{len(users)} distinct usernames saw failed authentication from {ip} within {BRUTEFORCE_WINDOW}s.",
                            [_public(item) for item in window],
                            "T1110.003",
                            "Enforce MFA/passkeys, lock or throttle accounts, and review password policy.",
                        ),
                        key,
                    )

        elif etype == "ssh_success":
            lookup_key = (ip, event.get("user") or "")
            recent_failures = [
                item
                for item in failures_by_user.get(lookup_key, [])
                if now - timedelta(seconds=SUCCESS_WINDOW) <= item["_dt"] <= now
            ]
            if len(recent_failures) >= SUCCESS_BEFORE:
                alert_key = f"ssh_success_after_failures|{ip}|{event.get('user') or ''}"
                if not cooldown(alert_key, now):
                    record(
                        _alert(
                            "ssh_success_after_failures",
                            "SSH success after repeated failures",
                            "high",
                            "ssh",
                            ip,
                            recent_failures[0]["_dt"],
                            now,
                            len(recent_failures) + 1,
                            f"Successful login for {event.get('user') or 'unknown'} from {ip} after {len(recent_failures)} failures within {SUCCESS_WINDOW}s.",
                            [_public(item) for item in recent_failures[-5:]] + [_public(event)],
                            "T1078.001",
                            "Validate the source/account, review authentication logs, and force MFA or session review if suspicious.",
                        ),
                        alert_key,
                    )

        elif etype == "http_request":
            http_by_ip[ip].append(event)
            cutoff = now - timedelta(seconds=HTTP_SCAN_WINDOW)
            window = [item for item in http_by_ip[ip] if item["_dt"] >= cutoff]
            paths = {item.get("path") for item in window if item.get("path")}
            if len(paths) >= HTTP_SCAN_THRESHOLD:
                key = f"http_path_scan|{ip}"
                if not cooldown(key, now):
                    record(
                        _alert(
                            "http_path_scan",
                            "HTTP path enumeration",
                            "medium",
                            "http",
                            ip,
                            window[0]["_dt"],
                            now,
                            len(paths),
                            f"{len(paths)} distinct request paths from {ip} within {HTTP_SCAN_WINDOW}s.",
                            [_public(item) for item in window][-5:],
                            "T1595.004",
                            "Rate-limit and monitor path probing; review WAF/edge logs and block abusive sources.",
                        ),
                        key,
                    )

            sensitive = [
                item
                for item in window
                if _is_sensitive_path(item.get("path") or "")
            ]
            if len(sensitive) >= SENSITIVE_THRESHOLD:
                key = f"http_sensitive_path_probe|{ip}"
                if not cooldown(key, now):
                    record(
                        _alert(
                            "http_sensitive_path_probe",
                            "Sensitive path probing",
                            "high",
                            "http",
                            ip,
                            sensitive[0]["_dt"],
                            now,
                            len(sensitive),
                            f"{len(sensitive)} requests to sensitive paths from {ip} within {SENSITIVE_WINDOW}s.",
                            [_public(item) for item in sensitive][-5:],
                            "T1595",
                            "Protect administrative/secrets paths, return 404 where appropriate, and review edge logs.",
                        ),
                        key,
                    )

            user_agent = (event.get("user_agent") or "").lower()
            if any(pattern in user_agent for pattern in SCANNER_UA_PATTERNS):
                key = f"http_scanner_ua|{ip}"
                if not cooldown(key, now):
                    record(
                        _alert(
                            "http_scanner_user_agent",
                            "Known scanning user-agent",
                            "medium",
                            "http",
                            ip,
                            now,
                            now,
                            1,
                            f"Request from {ip} used a known scanning user-agent: {event.get('user_agent')[:200]}",
                            [_public(event)],
                            "T1595",
                            "Block or challenge known scanner user-agents at the edge and verify the source.",
                        ),
                        key,
                    )

            upload_bytes = event.get("upload_bytes")
            if isinstance(upload_bytes, int) and upload_bytes >= LARGE_UPLOAD_BYTES:
                key = f"http_large_upload|{ip}"
                if not cooldown(key, now):
                    record(
                        _alert(
                            "http_large_upload",
                            "Large HTTP upload",
                            "high",
                            "http",
                            ip,
                            now,
                            now,
                            1,
                            f"Upload of {upload_bytes} bytes from {ip} exceeds the {LARGE_UPLOAD_BYTES}-byte threshold.",
                            [_public(event)],
                            "T1048",
                            "Enforce request body limits, authentication, and content/inspection controls.",
                        ),
                        key,
                    )

    alerts.sort(
        key=lambda alert: (
            alert.window_end,
            -(_severity_rank(alert.severity)),
            alert.rule_id,
        )
    )
    return alerts


def _severity_rank(severity: str) -> int:
    from .models import severity_rank

    return severity_rank(severity)


def _is_sensitive_path(path: str) -> bool:
    try:
        parsed = urlsplit(path)
    except ValueError:
        return False
    normalized = re.sub(r"/+", "/", parsed.path or "/").lower().rstrip("/") or "/"
    return any(normalized == item or normalized.startswith(item + "/") for item in SENSITIVE_PATHS)


def detect_file(path: str) -> DetectionResult:
    events: list[dict] = []
    errors: list[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                event = parse_line(line)
                if event is None:
                    if line.strip() and not line.strip().startswith("#"):
                        errors.append(f"unparsed line: {line.strip()[:200]}")
                else:
                    events.append(event)
    except OSError as exc:
        return DetectionResult(source=path, errors=[str(exc)])
    return DetectionResult(
        source=path,
        parsed_events=len(events),
        alerts=detect_events(events),
        errors=errors[:50],
    )


def detect_files(paths: Iterable[str]) -> DetectionResult:
    paths_list = list(paths)
    alerts: list[Alert] = []
    parsed = 0
    errors: list[str] = []
    for path in paths_list:
        result = detect_file(path)
        parsed += result.parsed_events
        alerts.extend(result.alerts)
        errors.extend(f"{path}: {error}" for error in result.errors[:10])
    alerts.sort(
        key=lambda alert: (
            alert.window_end,
            -(_severity_rank(alert.severity)),
            alert.rule_id,
        )
    )
    return DetectionResult(
        source="multiple" if len(paths_list) != 1 else paths_list[0],
        parsed_events=parsed,
        alerts=alerts,
        errors=errors[:100],
    )