"""Data models for Astrael Labs Framework System."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

TOOL_NAME = "astrael-labs_framework-sistem"
TOOL_VERSION = "1.0.0"

SEVERITIES: tuple[str, ...] = ("info", "low", "medium", "high", "critical")
_SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso_now() -> str:
    return utc_now().isoformat(timespec="seconds").replace("+00:00", "Z")


def normalize_severity(value: str) -> str:
    normalized = (value or "info").strip().lower()
    if normalized not in _SEVERITY_RANK:
        raise ValueError(f"invalid severity: {value!r}")
    return normalized


def severity_rank(severity: str) -> int:
    return _SEVERITY_RANK[normalize_severity(severity)]


def severity_counts(findings: list["Finding"]) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def sort_findings(findings: list["Finding"]) -> list["Finding"]:
    return sorted(
        findings,
        key=lambda item: (
            -severity_rank(item.severity),
            item.category,
            item.target,
            item.title.lower(),
        ),
    )


@dataclass(frozen=True)
class Finding:
    title: str
    severity: str
    category: str
    target: str
    detail: str
    evidence: str = ""
    remediation: str = ""
    source: str = ""
    key: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "severity", normalize_severity(self.severity))
        if not self.key:
            raw = "\x1f".join(
                [
                    self.category,
                    self.target,
                    self.title.lower(),
                    self.evidence[:200].lower(),
                ]
            )
            object.__setattr__(
                self,
                "key",
                hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24],
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def make_finding(
    title: str,
    severity: str,
    category: str,
    target: str,
    detail: str,
    evidence: str = "",
    remediation: str = "",
    source: str = "",
) -> Finding:
    return Finding(
        title=title,
        severity=severity,
        category=category,
        target=target,
        detail=detail,
        evidence=evidence[:4000],
        remediation=remediation,
        source=source,
    )


def dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[str] = set()
    unique: list[Finding] = []
    for finding in findings:
        if finding.key in seen:
            continue
        seen.add(finding.key)
        unique.append(finding)
    return sort_findings(unique)


@dataclass(frozen=True)
class PortResult:
    number: int
    state: str = "open"
    service: str = "unknown"
    banner: str = ""
    latency_ms: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class HostResult:
    target: str
    address: str = ""
    ports: list[PortResult] = field(default_factory=list)
    scanned: int = 0
    duration_ms: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "address": self.address,
            "scanned_ports": self.scanned,
            "open_ports": [port.to_dict() for port in self.ports],
            "open_port_numbers": [port.number for port in self.ports],
            "duration_ms": self.duration_ms,
            "error": self.error,
        }


@dataclass
class TlsInfo:
    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    days_until_expiry: int | None = None
    version: str = ""
    cipher: str = ""
    verified: bool | None = None
    verify_error: str = ""
    self_signed: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class WebResult:
    url: str
    final_url: str = ""
    status: int | None = None
    headers: dict[str, list[str]] = field(default_factory=dict)
    tls: TlsInfo | None = None
    redirects: list[str] = field(default_factory=list)
    elapsed_ms: int = 0
    body_snippet: str = ""
    error: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "final_url": self.final_url,
            "status": self.status,
            "elapsed_ms": self.elapsed_ms,
            "headers": self.headers,
            "tls": self.tls.to_dict() if self.tls else None,
            "redirects": self.redirects,
            "body_snippet": self.body_snippet[:1000],
            "error": self.error,
            "findings": [finding.to_dict() for finding in self.findings],
        }


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    category: str
    target: str
    window_start: str
    window_end: str
    count: int
    detail: str
    samples: list[dict[str, Any]] = field(default_factory=list)
    mitre: str = ""
    remediation: str = ""

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "target": self.target,
            "window_start": self.window_start,
            "window_end": self.window_end,
            "count": self.count,
            "detail": self.detail,
            "samples": self.samples,
            "mitre": self.mitre,
            "remediation": self.remediation,
        }


@dataclass
class DetectionResult:
    source: str
    parsed_events: int = 0
    alerts: list[Alert] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "parsed_events": self.parsed_events,
            "alerts": [alert.to_dict() for alert in self.alerts],
            "errors": self.errors,
        }


@dataclass
class Report:
    mode: str
    targets: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    generated_at: str = field(default_factory=iso_now)
    tool: str = TOOL_NAME
    version: str = TOOL_VERSION

    def counts(self) -> dict[str, int]:
        return severity_counts(self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "version": self.version,
            "generated_at": self.generated_at,
            "mode": self.mode,
            "targets": self.targets,
            "summary": {
                "total": len(self.findings),
                "by_severity": self.counts(),
            },
            "findings": [finding.to_dict() for finding in self.findings],
            "metadata": self.metadata,
        }