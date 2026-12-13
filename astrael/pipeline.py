"""Assessment orchestration and report assembly."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .audit import verify_baseline
from .detect import DetectionResult, detect_events, detect_file
from .models import Finding, HostResult, Report, WebResult, dedupe_findings, make_finding
from .recon import DEFAULT_PORTS, HTTPS_PORTS, HTTP_PORTS, scan_host
from .util import require_authorization
from .web import check_url


@dataclass
class Assessment:
    host: HostResult
    web_results: list[WebResult] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host.to_dict(),
            "web_results": [result.to_dict() for result in self.web_results],
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _web_urls(host: str, ports) -> list[str]:
    urls: list[str] = []
    for port in ports:
        if port.number in HTTPS_PORTS or port.service.startswith("https"):
            urls.append(f"https://{host}:{port.number}")
        elif port.number in HTTP_PORTS or port.service.startswith("http"):
            urls.append(f"http://{host}:{port.number}")
    return urls


def assess_host(
    host: str,
    ports: tuple[int, ...] = DEFAULT_PORTS,
    timeout: float = 2.0,
    concurrency: int = 50,
    web_timeout: float = 5.0,
    authorized: bool = False,
    check_methods: bool = True,
    check_reflection: bool = True,
    check_cors: bool = True,
    check_paths: bool = False,
    sensitive_paths: list[str] | None = None,
) -> Assessment:
    """Scan a host and check HTTP/HTTPS endpoints on common web ports."""

    require_authorization(host, authorized)
    host_result = scan_host(host, ports=ports, timeout=timeout, concurrency=concurrency)
    findings: list[Finding] = []
    if host_result.error:
        findings.append(
            make_finding(
                title="Port scan failed",
                severity="info",
                category="scan",
                target=host,
                detail=host_result.error,
                remediation="Check DNS, routing, firewall rules, and the host/port syntax.",
                source="recon",
            )
        )

    web_results: list[WebResult] = []
    for url in _web_urls(host, host_result.ports):
        result = check_url(
            url,
            timeout=web_timeout,
            check_methods=check_methods,
            check_reflection=check_reflection,
            check_cors=check_cors,
            check_paths=check_paths,
            sensitive_paths=sensitive_paths,
        )
        web_results.append(result)
        findings.extend(result.findings)
        if result.error:
            findings.append(
                make_finding(
                    title="HTTP/HTTPS check failed",
                    severity="info",
                    category="scan",
                    target=url,
                    detail=result.error,
                    remediation="Verify the service is listening, speaks HTTP/HTTPS, and is reachable on that port.",
                    source="web",
                )
            )

    return Assessment(host=host_result, web_results=web_results, findings=dedupe_findings(findings))


def findings_from_detection(result: DetectionResult) -> list[Finding]:
    findings: list[Finding] = []
    for alert in result.alerts:
        evidence = (
            f"rule={alert.rule_id}; window={alert.window_start}..{alert.window_end}; "
            f"count={alert.count}; mitre={alert.mitre or 'n/a'}"
        )
        if alert.samples:
            evidence += "; sample=" + str(alert.samples[-1])[:500]
        findings.append(
            make_finding(
                title=alert.title,
                severity=alert.severity,
                category=alert.category,
                target=alert.target,
                detail=alert.detail,
                evidence=evidence,
                remediation=alert.remediation,
                source=f"detect:{alert.rule_id}",
            )
        )
    return findings


def build_report(
    mode: str,
    targets: list[str],
    findings: list[Finding],
    metadata: dict[str, Any] | None = None,
) -> Report:
    return Report(
        mode=mode,
        targets=targets,
        findings=dedupe_findings(findings),
        metadata=metadata or {},
    )


def detect_log_file(path: str) -> DetectionResult:
    return detect_file(path)


def evaluate_events(events: list[dict]) -> list[Finding]:
    return findings_from_detection(
        DetectionResult(source="events", parsed_events=len(events), alerts=detect_events(events))
    )