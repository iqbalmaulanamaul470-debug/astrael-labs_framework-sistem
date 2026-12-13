"""Normalize findings from common assessment tools into Astrael findings.

This is a report/triage adapter, not an exploit executor. It ingests Nuclei
JSON/JSONL, OWASP ZAP JSON, Burp XML, generic JSON/JSONL, and CSV exports and
returns normalized Finding objects plus parse errors.
"""

from __future__ import annotations

import csv
import json
import os
import xml.etree.ElementTree as ET
from typing import Any, Iterable

from .models import Finding, make_finding, dedupe_findings

_SEVERITY_MAP = {
    "critical": "critical",
    "blocker": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "med": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "none": "info",
}


def _norm_severity(value: Any) -> str:
    text = str(value or "info").strip().lower()
    if text in _SEVERITY_MAP:
        return _SEVERITY_MAP[text]
    if text.isdigit():
        code = int(text)
        return {0: "info", 1: "low", 2: "medium", 3: "high"}.get(code, "info")
    return "info"


def _pick(obj: Any, *keys: str, default: Any = "") -> Any:
    if not isinstance(obj, dict):
        return default
    lowered = {str(key).lower(): value for key, value in obj.items()}
    for key in keys:
        value = lowered.get(key.lower())
        if value not in (None, ""):
            return value
    return default


def _text(value: Any, limit: int = 4000) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, default=str)[:limit]
    return str(value)[:limit]


def _finding_from_item(item: Any, source: str) -> Finding | None:
    if not isinstance(item, dict):
        return None

    title = _text(
        _pick(
            item,
            "title",
            "name",
            "alert",
            "issue",
            "template-name",
            "template-id",
            "matcher-name",
            "id",
        ),
        500,
    ).strip()
    target = _text(_pick(item, "url", "host", "target", "uri", "ip", "path"), 1000).strip()
    severity = _norm_severity(_pick(item, "severity", "risk", "riskcode", "level"))
    detail = _text(
        _pick(item, "detail", "description", "message", "details", "matcher-name", "template-id"),
        3000,
    ).strip()
    evidence = _text(
        _pick(item, "evidence", "extracted-results", "evidence-data", "details"),
        3000,
    ).strip()
    remediation = _text(
        _pick(item, "remediation", "remediation-detail", "fix", "solution"),
        2000,
    ).strip()
    if not title and not target:
        return None
    if not title:
        title = "Finding from assessment report"
    if not detail:
        detail = f"Finding reported by {source}."
    return make_finding(
        title=title,
        severity=severity,
        category="framework",
        target=target or "unknown",
        detail=detail,
        evidence=evidence,
        remediation=remediation,
        source=f"report:{source}",
    )


def _json_items(data: Any) -> list[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("results", "findings", "alerts", "issues", "vulnerabilities"):
            value = data.get(key)
            if isinstance(value, list):
                return value
        if any(
            key in data
            for key in (
                "template-id",
                "url",
                "title",
                "alert",
                "name",
                "issue",
                "host",
            )
        ):
            return [data]
    return []


def _zap_severity(value: Any) -> str:
    if isinstance(value, int):
        return {0: "info", 1: "low", 2: "medium", 3: "high"}.get(value, "info")
    return _norm_severity(value)


def _zap_findings(data: dict[str, Any], source: str) -> list[Finding]:
    findings: list[Finding] = []
    sites = data.get("site") or data.get("sites") or []
    for site in sites if isinstance(sites, list) else []:
        base_url = str(site.get("baseUrl") or site.get("url") or "")
        host = str(site.get("host") or "")
        alerts = site.get("alerts") or []
        for alert in alerts if isinstance(alerts, list) else []:
            name = str(alert.get("alert") or alert.get("name") or "ZAP alert")
            severity = _zap_severity(alert.get("risk") or alert.get("riskcode"))
            instances = alert.get("instances") or [{}]
            for instance in instances if isinstance(instances, list) else [{}]:
                target = (
                    instance.get("uri")
                    or instance.get("url")
                    or base_url
                    or host
                    or "unknown"
                )
                detail = str(alert.get("description") or name)
                evidence = " ".join(
                    str(instance.get(key, ""))
                    for key in ("method", "param", "evidence")
                    if instance.get(key)
                )
                findings.append(
                    make_finding(
                        title=name,
                        severity=severity,
                        category="framework",
                        target=str(target),
                        detail=detail,
                        evidence=evidence[:3000],
                        remediation=str(alert.get("remediation") or ""),
                        source=f"zap:{source}",
                    )
                )
    return findings


def _text_value(parent: ET.Element, path: str) -> str:
    node = parent.find(path)
    if node is None or node.text is None:
        return ""
    return node.text.strip()


def _burp_findings(path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise ValueError(f"invalid Burp XML: {exc}") from exc

    for issue in root.iter("issue"):
        name = _text_value(issue, "name") or "Burp issue"
        severity = _norm_severity(_text_value(issue, "severity"))
        detail = _text_value(issue, "detail") or name
        instances = issue.findall("instances/instance")
        if not instances:
            instances = [issue]
        for instance in instances:
            protocol = _text_value(instance, "protocol") or "http"
            host = _text_value(instance, "host")
            port = _text_value(instance, "port")
            path_value = _text_value(instance, "path")
            authority = host
            if port and port not in {"80", "443"}:
                authority = f"{host}:{port}"
            target = f"{protocol}://{authority}{path_value}" if authority else "unknown"
            findings.append(
                make_finding(
                    title=name,
                    severity=severity,
                    category="framework",
                    target=target,
                    detail=detail,
                    evidence=_text_value(instance, "evidence") or _text_value(instance, "request")[:2000],
                    remediation=_text_value(issue, "remediation") or _text_value(issue, "detail")[:2000],
                    source=f"burp:{path}",
                )
            )
    return findings


def _json_file_findings(path: str) -> list[Finding]:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        data = json.load(handle)
    if isinstance(data, dict) and ("site" in data or "sites" in data):
        return _zap_findings(data, path)
    return [
        finding
        for item in _json_items(data)
        if (finding := _finding_from_item(item, path)) is not None
    ]


def _jsonl_file_findings(path: str) -> list[Finding]:
    findings: list[Finding] = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                data = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"line {line_number}: invalid JSON: {exc}") from exc
            if isinstance(data, dict) and ("site" in data or "sites" in data):
                findings.extend(_zap_findings(data, path))
            else:
                for item in _json_items(data):
                    finding = _finding_from_item(item, path)
                    if finding is not None:
                        findings.append(finding)
    return findings


def _csv_file_findings(path: str) -> list[Finding]:
    findings: list[Finding] = []
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            finding = _finding_from_item(row, path)
            if finding is not None:
                findings.append(finding)
    return findings


def load_file_findings(path: str) -> list[Finding]:
    suffix = os.path.splitext(path)[1].lower()
    if suffix == ".csv":
        return _csv_file_findings(path)
    if suffix == ".xml":
        return _burp_findings(path)
    if suffix in {".json", ".jsonl", ".ndjson"}:
        if suffix == ".json":
            return _json_file_findings(path)
        return _jsonl_file_findings(path)
    raise ValueError(f"unsupported report format: {suffix or '(none)'}")


def ingest_files(paths: Iterable[str]) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    errors: list[str] = []
    for path in paths:
        try:
            findings.extend(load_file_findings(path))
        except (OSError, ValueError, json.JSONDecodeError, ET.ParseError) as exc:
            errors.append(f"{path}: {exc}")
    return dedupe_findings(findings), errors