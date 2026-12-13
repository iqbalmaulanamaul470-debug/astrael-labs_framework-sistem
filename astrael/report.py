"""Renderers for text, Markdown, HTML, and JSON reports."""

from __future__ import annotations

import html
import json
import os
from typing import Any

from .models import Report, TOOL_NAME, TOOL_VERSION, severity_counts, sort_findings


def _counts(findings) -> dict[str, int]:
    return severity_counts(findings)


def _summary_lines(report: Report) -> list[str]:
    counts = _counts(report.findings)
    return [
        f"Total findings: {len(report.findings)}",
        f"  critical: {counts['critical']}",
        f"  high:     {counts['high']}",
        f"  medium:   {counts['medium']}",
        f"  low:      {counts['low']}",
        f"  info:     {counts['info']}",
    ]


def render_text(report: Report) -> str:
    findings = sort_findings(report.findings)
    lines = [
        f"{TOOL_NAME} v{TOOL_VERSION}",
        f"Mode: {report.mode}",
        f"Generated: {report.generated_at}",
        f"Targets: {', '.join(report.targets) if report.targets else '(none)'}",
        "",
        "Summary",
        "------",
        *_summary_lines(report),
        "",
    ]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines)

    for finding in findings:
        lines.extend(
            [
                f"[{finding.severity.upper()}] {finding.title}",
                f"  category: {finding.category}",
                f"  target:   {finding.target}",
                f"  detail:   {finding.detail}",
            ]
        )
        if finding.evidence:
            lines.append(f"  evidence: {finding.evidence}")
        if finding.remediation:
            lines.append(f"  fix:      {finding.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_markdown(report: Report) -> str:
    findings = sort_findings(report.findings)
    counts = _counts(report.findings)
    lines = [
        f"# {TOOL_NAME} report",
        "",
        f"- **Mode:** `{report.mode}`",
        f"- **Generated:** {report.generated_at}",
        f"- **Targets:** {', '.join(f'`{target}`' for target in report.targets) if report.targets else 'none'}",
        f"- **Total findings:** {len(findings)} "
        f"(critical {counts['critical']}, high {counts['high']}, medium {counts['medium']}, "
        f"low {counts['low']}, info {counts['info']})",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            "| Severity | Category | Title | Target |",
            "| --- | --- | --- | --- |",
        ]
    )
    for finding in findings:
        title = finding.title.replace("|", "\\|")
        target = finding.target.replace("|", "\\|")
        lines.append(
            f"| {finding.severity} | {finding.category} | {title} | `{target}` |"
        )
    lines.extend(["", "## Details", ""])
    for finding in findings:
        lines.extend(
            [
                f"### [{finding.severity}] {finding.title}",
                "",
                f"- **Category:** `{finding.category}`",
                f"- **Target:** `{finding.target}`",
                f"- **Detail:** {finding.detail}",
            ]
        )
        if finding.evidence:
            lines.append(f"- **Evidence:** `{finding.evidence.replace('`', '\\`')}`")
        if finding.remediation:
            lines.append(f"- **Remediation:** {finding.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_html(report: Report) -> str:
    findings = sort_findings(report.findings)
    counts = _counts(report.findings)
    esc = html.escape

    def badge(severity: str) -> str:
        return f'<span class="badge {esc(severity)}">{esc(severity.upper())}</span>'

    cards: list[str] = []
    for finding in findings:
        evidence = f"<div class='ev'><strong>Evidence:</strong> {esc(finding.evidence)}</div>" if finding.evidence else ""
        remediation = f"<div class='fix'><strong>Remediation:</strong> {esc(finding.remediation)}</div>" if finding.remediation else ""
        cards.append(
            "<article class='finding'>"
            f"<div class='finding-head'>{badge(finding.severity)}<strong>{esc(finding.title)}</strong></div>"
            f"<div class='meta'>{esc(finding.category)} &middot; {esc(finding.target)}</div>"
            f"<p>{esc(finding.detail)}</p>"
            f"{evidence}{remediation}"
            "</article>"
        )

    target_list = "".join(f"<li>{esc(target)}</li>" for target in report.targets) or "<li>none</li>"
    metadata = ""
    if report.metadata:
        metadata_items = []
        for key, value in report.metadata.items():
            if isinstance(value, (list, dict)):
                value = json.dumps(value, default=str)
            metadata_items.append(f"<dt>{esc(str(key))}</dt><dd>{esc(str(value))}</dd>")
        metadata = "<dl>" + "".join(metadata_items) + "</dl>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(TOOL_NAME)} report</title>
<style>
:root {{ color-scheme: light dark; --bg: #0f172a; --card: #111c33; --text: #e8eefc; --muted: #9fb0d0; --line: #26365c; }}
@media (prefers-color-scheme: light) {{
:root {{ --bg: #f6f8fc; --card: #ffffff; --text: #14203a; --muted: #52617d; --line: #d8e0ee; }}
}}
body {{ margin: 0; padding: 2rem; font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--text); }}
main {{ max-width: 1100px; margin: 0 auto; }}
h1 {{ margin: 0 0 .25rem; font-size: 1.6rem; }}
.sub {{ color: var(--muted); margin: 0 0 1.5rem; }}
.cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: .75rem; margin: 1rem 0 1.5rem; }}
.stat {{ background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: .8rem; }}
.stat strong {{ display: block; font-size: 1.4rem; }}
.stat span {{ color: var(--muted); font-size: .85rem; text-transform: uppercase; letter-spacing: .04em; }}
section {{ background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 1rem 1.1rem; margin: 1rem 0; }}
h2 {{ margin-top: 0; font-size: 1.1rem; }}
ul {{ margin: .3rem 0 0 1.1rem; padding: 0; }}
.finding {{ border: 1px solid var(--line); border-left: 5px solid var(--line); border-radius: 9px; padding: .8rem .95rem; margin: .75rem 0; }}
.finding-head {{ display: flex; gap: .6rem; align-items: baseline; flex-wrap: wrap; }}
.meta {{ color: var(--muted); font-size: .88rem; margin: .2rem 0 .45rem; }}
p {{ margin: .4rem 0; }}
.ev, .fix {{ font-size: .9rem; color: var(--muted); margin-top: .45rem; }}
.badge {{ display: inline-block; padding: .1rem .45rem; border-radius: 999px; font-size: .72rem; font-weight: 700; letter-spacing: .04em; text-transform: uppercase; }}
.badge.critical {{ background: #7f1d1d; color: #ffe4e4; }}
.badge.high {{ background: #9a3412; color: #fff3e8; }}
.badge.medium {{ background: #854d0e; color: #fff8e6; }}
.badge.low {{ background: #1e3a8a; color: #e8efff; }}
.badge.info {{ background: #334155; color: #e2e8f0; }}
@media (prefers-color-scheme: light) {{
.badge.critical {{ background: #fecaca; color: #7f1d1d; }}
.badge.high {{ background: #ffedd5; color: #9a3412; }}
.badge.medium {{ background: #fef3c7; color: #854d0e; }}
.badge.low {{ background: #dbeafe; color: #1e3a8a; }}
.badge.info {{ background: #e2e8f0; color: #334155; }}
}}
</style>
</head>
<body>
<main>
<h1>{esc(TOOL_NAME)}</h1>
<p class="sub">Mode: {esc(report.mode)} &middot; Generated: {esc(report.generated_at)}</p>
<div class="cards">
<div class="stat"><strong>{len(findings)}</strong><span>total</span></div>
<div class="stat"><strong>{counts['critical']}</strong><span>critical</span></div>
<div class="stat"><strong>{counts['high']}</strong><span>high</span></div>
<div class="stat"><strong>{counts['medium']}</strong><span>medium</span></div>
<div class="stat"><strong>{counts['low']}</strong><span>low</span></div>
<div class="stat"><strong>{counts['info']}</strong><span>info</span></div>
</div>
<section><h2>Targets</h2><ul>{target_list}</ul></section>
<section><h2>Summary</h2><ul>
<li>Critical: {counts['critical']}</li>
<li>High: {counts['high']}</li>
<li>Medium: {counts['medium']}</li>
<li>Low: {counts['low']}</li>
<li>Info: {counts['info']}</li>
</ul>{metadata}</section>
<section><h2>Findings ({len(findings)})</h2>{''.join(cards) if cards else '<p>No findings.</p>'}</section>
</main>
</body>
</html>
"""


def write_report(report: Report, path: str, fmt: str | None = None) -> str:
    """Write a report and return the rendered format."""

    chosen = (fmt or "").lower()
    if not chosen:
        extension = os.path.splitext(path)[1].lower()
        chosen = {
            ".json": "json",
            ".md": "markdown",
            ".markdown": "markdown",
            ".html": "html",
            ".txt": "text",
            ".text": "text",
        }.get(extension, "json")

    if chosen == "json":
        payload = json.dumps(report.to_dict(), indent=2, sort_keys=False)
        rendered = payload + "\n"
    elif chosen == "markdown":
        rendered = render_markdown(report)
    elif chosen == "html":
        rendered = render_html(report)
    else:
        rendered = render_text(report)

    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(rendered)
    return chosen