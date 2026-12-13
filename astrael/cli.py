"""Astrael Labs Framework System command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .audit import audit_permissions, audit_ssh_config, create_baseline, verify_baseline
from .brief import build_brief, load_report, write_brief
from .demo import run_demo
from .detect import detect_files
from .ingest import ingest_files
from .models import Report, TOOL_NAME, TOOL_VERSION, make_finding, severity_rank, sort_findings
from .pipeline import assess_host, findings_from_detection
from .recon import parse_ports, scan_host
from .report import write_report
from .util import require_authorization
from .web import check_url


def _build_report(
    mode: str,
    targets: list[str],
    findings: list,
    metadata: dict | None = None,
) -> Report:
    return Report(mode=mode, targets=targets, findings=findings, metadata=metadata or {})


def _print_findings(findings: list) -> None:
    if not findings:
        print("  (no findings)")
        return
    for finding in sort_findings(findings):
        print(f"  [{finding.severity.upper()}] {finding.title}")
        print(f"    target: {finding.target}")
        print(f"    detail: {finding.detail}")
        if finding.evidence:
            print(f"    evidence: {finding.evidence}")
        if finding.remediation:
            print(f"    fix: {finding.remediation}")


def _exit_code(findings: list, fail_on: str) -> int:
    if fail_on == "none":
        return 0
    threshold = severity_rank(fail_on)
    return 1 if any(severity_rank(finding.severity) >= threshold for finding in findings) else 0


def _write_output(report: Report, output: str | None, as_json: bool) -> None:
    if not output:
        return
    fmt = "json" if as_json else None
    write_report(report, output, fmt=fmt)
    print(f"Report written: {output}")


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        require_authorization(args.target, args.authorized)
    except PermissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    host_result = scan_host(
        args.target,
        ports=ports,
        timeout=args.timeout,
        concurrency=args.concurrency,
        grab_banner=not args.no_banner,
    )
    report = _build_report("scan", [args.target], [], {"host": host_result.to_dict()})
    if host_result.error:
        report.findings = [make_finding("Port scan failed", "info", "scan", args.target, host_result.error, remediation="Check DNS, routing, and firewall rules.", source="recon")]

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Target: {host_result.target} ({host_result.address or 'unresolved'})")
        print(f"Scanned: {host_result.scanned} ports in {host_result.duration_ms} ms")
        if host_result.error:
            print(f"Error: {host_result.error}")
        if not host_result.ports:
            print("No open ports found in the selected set.")
        for port in host_result.ports:
            banner = f" | {port.banner}" if port.banner else ""
            latency = f"{port.latency_ms} ms" if port.latency_ms is not None else "?"
            print(f"  {port.number:<5} open  {port.service:<16} {latency:>10}{banner}")
    _write_output(report, args.output, args.json)
    return _exit_code(report.findings, args.fail_on)


def cmd_web(args: argparse.Namespace) -> int:
    sensitive_paths = [path.strip() for path in args.paths.split(",") if path.strip()] or None
    result = check_url(
        args.url,
        timeout=args.timeout,
        max_redirects=args.max_redirects,
        check_methods=not args.no_methods,
        check_reflection=not args.no_reflection,
        check_cors=not args.no_cors,
        check_paths=args.check_paths,
        sensitive_paths=sensitive_paths,
    )
    findings = list(result.findings)
    if result.error:
        findings.append(
            make_finding(
                "HTTP/HTTPS check failed",
                "info",
                "scan",
                args.url,
                result.error,
                remediation="Verify the URL, port, TLS certificate, and network reachability.",
                source="web",
            )
        )
    report = _build_report("web", [args.url], findings, {"web": result.to_dict()})

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"URL: {result.url}")
        print(f"Final: {result.final_url or '-'}  status={result.status if result.status is not None else '?'}  elapsed={result.elapsed_ms} ms")
        if result.tls:
            tls = result.tls
            print(
                "TLS: "
                f"{tls.version or '?'} / {tls.cipher or '?'} | "
                f"verified={tls.verified if tls.verified is not None else 'n/a'} | "
                f"expires_in={tls.days_until_expiry if tls.days_until_expiry is not None else '?'} days"
            )
            if tls.verify_error:
                print(f"Verify error: {tls.verify_error}")
        if result.redirects:
            print("Redirects:")
            for item in result.redirects:
                print(f"  -> {item}")
        if result.error:
            print(f"Error: {result.error}")
        _print_findings(findings)
    _write_output(report, args.output, args.json)
    return _exit_code(findings, args.fail_on)


def cmd_audit_ssh(args: argparse.Namespace) -> int:
    findings = audit_ssh_config(args.paths)
    report = _build_report("audit-ssh", args.paths, findings, {"paths": args.paths})
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"SSH config audit: {len(args.paths)} path(s), {len(findings)} finding(s)")
        _print_findings(findings)
    _write_output(report, args.output, args.json)
    return _exit_code(findings, args.fail_on)


def cmd_audit_perms(args: argparse.Namespace) -> int:
    findings = audit_permissions(args.paths, max_files=args.max_files)
    report = _build_report("audit-perms", args.paths, findings, {"paths": args.paths, "max_files": args.max_files})
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Permission audit: {len(args.paths)} path(s), {len(findings)} finding(s)")
        _print_findings(findings)
    _write_output(report, args.output, args.json)
    return _exit_code(findings, args.fail_on)


def cmd_baseline_create(args: argparse.Namespace) -> int:
    try:
        baseline = create_baseline(args.paths)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(baseline, handle, indent=2)
        handle.write("\n")
    if args.json:
        print(json.dumps(baseline, indent=2))
    else:
        print(f"Baseline written: {args.output}")
        print(f"Entries: {len(baseline['entries'])} roots: {', '.join(baseline['roots']) or 'none'}")
    return 0


def cmd_baseline_verify(args: argparse.Namespace) -> int:
    try:
        findings, summary = verify_baseline(args.baseline)
    except (OSError, KeyError, ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = _build_report("integrity", [args.baseline], findings, {"summary": summary})
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(
            "Integrity verify: "
            f"checked={summary['checked']} modified={summary['modified']} "
            f"missing={summary['missing']} added={summary['added']} findings={len(findings)}"
        )
        _print_findings(findings)
    _write_output(report, args.output, args.json)
    return _exit_code(findings, args.fail_on)


def cmd_detect(args: argparse.Namespace) -> int:
    result = detect_files(args.logs)
    findings = findings_from_detection(result)
    report = _build_report("detect", args.logs, findings, {"detection": result.to_dict()})
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Detection: parsed={result.parsed_events} alerts={len(result.alerts)} errors={len(result.errors)}")
        for alert in result.alerts:
            print(f"  [{alert.severity.upper()}] {alert.title} ({alert.rule_id}) count={alert.count} target={alert.target}")
            print(f"    window: {alert.window_start} .. {alert.window_end}")
            print(f"    detail: {alert.detail}")
        _print_findings(findings)
        for error in result.errors[:10]:
            print(f"  warning: {error}")
    _write_output(report, args.output, args.json)
    return _exit_code(findings, args.fail_on)


def cmd_intake(args: argparse.Namespace) -> int:
    findings, errors = ingest_files(args.reports)
    report = _build_report(
        "intake",
        args.reports,
        findings,
        {"errors": errors, "source_count": len(args.reports)},
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Intake: sources={len(args.reports)} findings={len(findings)} errors={len(errors)}")
        for error in errors:
            print(f"  error: {error}")
        _print_findings(findings)
    _write_output(report, args.output, args.json)
    return _exit_code(findings, args.fail_on)


def cmd_brief(args: argparse.Namespace) -> int:
    rendered = build_brief(load_report(args.report))
    if args.output:
        write_brief(args.report, args.output)
        print(f"Brief written: {args.output}")
        return 0
    print(rendered)
    return 0


def cmd_assess(args: argparse.Namespace) -> int:
    try:
        assessment = assess_host(
            args.target,
            ports=parse_ports(args.ports),
            timeout=args.timeout,
            concurrency=args.concurrency,
            web_timeout=args.web_timeout,
            authorized=args.authorized,
            check_methods=not args.no_methods,
            check_reflection=not args.no_reflection,
            check_cors=not args.no_cors,
            check_paths=args.check_paths,
            sensitive_paths=[path.strip() for path in args.paths.split(",") if path.strip()] or None,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except PermissionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = _build_report(
        "assess",
        [args.target],
        assessment.findings,
        {"host": assessment.host.to_dict(), "web_results": [result.to_dict() for result in assessment.web_results]},
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"Target: {assessment.host.target} ({assessment.host.address or 'unresolved'})")
        print(f"Scanned: {assessment.host.scanned} ports in {assessment.host.duration_ms} ms")
        for port in assessment.host.ports:
            print(f"  {port.number:<5} open  {port.service:<16} {port.latency_ms if port.latency_ms is not None else '?'} ms")
        for result in assessment.web_results:
            print(f"Web: {result.url} -> {result.final_url or '-'} status={result.status if result.status is not None else '?'}")
            if result.error:
                print(f"  error: {result.error}")
        _print_findings(assessment.findings)
    _write_output(report, args.output, args.json)
    return _exit_code(assessment.findings, args.fail_on)


def cmd_demo(args: argparse.Namespace) -> int:
    return run_demo(output=args.output, timeout=args.timeout, web_timeout=args.web_timeout)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="astrael",
        description=f"{TOOL_NAME} v{TOOL_VERSION} — authorized offensive/defensive assessment framework.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    def add_common(subparser: argparse.ArgumentParser, *, fail_on: bool = True) -> None:
        subparser.add_argument("--json", action="store_true", help="emit JSON to stdout")
        subparser.add_argument("--output", help="write a report to this path (.json/.md/.html/.txt)")
        if fail_on:
            subparser.add_argument(
                "--fail-on",
                choices=("none", "info", "low", "medium", "high", "critical"),
                default="none",
                help="exit 1 if a finding is at or above this severity (default: none)",
            )

    scan = subparsers.add_parser("scan", help="TCP connect scan and banner probes")
    add_common(scan)
    scan.add_argument("target", help="host or host:port")
    scan.add_argument("--ports", default="common", help="common, all, 22,80,443, or 1-1024")
    scan.add_argument("--timeout", type=float, default=2.0, help="per-connection timeout seconds")
    scan.add_argument("--concurrency", type=int, default=50, help="maximum concurrent connections")
    scan.add_argument("--no-banner", action="store_true", help="skip banner/service probes")
    scan.add_argument("--authorized", action="store_true", help="declare authorization for non-loopback targets")
    scan.set_defaults(func=cmd_scan)

    web = subparsers.add_parser("web", help="HTTP/HTTPS security header, cookie, CORS, and TLS checks")
    add_common(web)
    web.add_argument("url")
    web.add_argument("--timeout", type=float, default=5.0)
    web.add_argument("--max-redirects", type=int, default=5)
    web.add_argument("--no-methods", action="store_true", help="skip OPTIONS method checks")
    web.add_argument("--no-reflection", action="store_true", help="skip benign reflection probe")
    web.add_argument("--no-cors", action="store_true", help="skip CORS origin reflection check")
    web.add_argument("--check-paths", action="store_true", help="opt-in sensitive path probes")
    web.add_argument("--paths", default="", help="comma-separated known paths: .env,.git/config,.git/HEAD,actuator/env,server-status,wp-admin,phpmyadmin")
    web.set_defaults(func=cmd_web)

    audit_ssh = subparsers.add_parser("audit-ssh", help="audit sshd_config security settings")
    add_common(audit_ssh)
    audit_ssh.add_argument("paths", nargs="+", help="path(s) to sshd_config")
    audit_ssh.set_defaults(func=cmd_audit_ssh)

    audit_perms = subparsers.add_parser("audit-perms", help="audit file/directory permissions")
    add_common(audit_perms)
    audit_perms.add_argument("paths", nargs="+", help="path(s) to inspect")
    audit_perms.add_argument("--max-files", type=int, default=2000)
    audit_perms.set_defaults(func=cmd_audit_perms)

    baseline = subparsers.add_parser("baseline", help="create or verify a SHA-256 file baseline")
    baseline_sub = baseline.add_subparsers(dest="baseline_command", required=True)
    create = baseline_sub.add_parser("create", help="create a baseline")
    create.add_argument("--json", action="store_true", help="emit JSON to stdout")
    create.add_argument("--output", required=True, help="baseline JSON output path")
    create.add_argument("paths", nargs="+", help="file(s) and/or directory path(s)")
    create.set_defaults(func=cmd_baseline_create)
    verify = baseline_sub.add_parser("verify", help="verify a baseline")
    add_common(verify)
    verify.add_argument("baseline", help="baseline JSON path")
    verify.set_defaults(func=cmd_baseline_verify)

    detect = subparsers.add_parser("detect", help="detect SSH brute force/spray and HTTP probing in logs")
    add_common(detect)
    detect.add_argument("logs", nargs="+", help="log file(s)")
    detect.set_defaults(func=cmd_detect)

    intake = subparsers.add_parser(
        "intake",
        help="normalize findings from Nuclei/ZAP/Burp/JSON/CSV reports",
    )
    add_common(intake)
    intake.add_argument("reports", nargs="+", help="report file(s): .json, .jsonl, .csv, .xml")
    intake.set_defaults(func=cmd_intake)

    brief = subparsers.add_parser(
        "brief",
        help="render a red-team/blue-team narrative from an Astrael report JSON",
    )
    brief.add_argument("report", help="Astrael report JSON")
    brief.add_argument("--output", help="write brief to file")
    brief.set_defaults(func=cmd_brief)

    assess = subparsers.add_parser("assess", help="scan a host and check web endpoints on common ports")
    add_common(assess)
    assess.add_argument("target", help="host or host:port")
    assess.add_argument("--ports", default="common")
    assess.add_argument("--timeout", type=float, default=2.0)
    assess.add_argument("--concurrency", type=int, default=50)
    assess.add_argument("--web-timeout", type=float, default=5.0)
    assess.add_argument("--authorized", action="store_true")
    assess.add_argument("--no-methods", action="store_true")
    assess.add_argument("--no-reflection", action="store_true")
    assess.add_argument("--no-cors", action="store_true")
    assess.add_argument("--check-paths", action="store_true")
    assess.add_argument("--paths", default="")
    assess.set_defaults(func=cmd_assess)

    demo = subparsers.add_parser("demo", help="run the local end-to-end demonstration")
    demo.add_argument("--output", default="astrael-demo-report.html")
    demo.add_argument("--timeout", type=float, default=2.0)
    demo.add_argument("--web-timeout", type=float, default=5.0)
    demo.set_defaults(func=cmd_demo)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())