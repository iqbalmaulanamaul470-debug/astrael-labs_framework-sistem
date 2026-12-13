"""Generate a red-team/blue-team narrative from an Astrael JSON report.

This is decision support, not an exploit planner. It turns findings into
hypotheses, defensive controls, and manual-validation guidance.
"""

from __future__ import annotations

import json
import os
from typing import Any

from .models import severity_rank

CATEGORY_PHASE = {
    "scan": "Rekonansi / permukaan serangan",
    "network": "Rekonansi / permukaan serangan",
    "web": "Permukaan aplikasi web",
    "headers": "Permukaan aplikasi web / header",
    "transport": "Transport / TLS redirect",
    "cookie": "Sesi web",
    "cors": "CORS / akses lintas asal",
    "injection": "Input / injeksi (perlu validasi manual)",
    "exposure": "Exposure file/path",
    "tls": "Transport / kriptografi",
    "ssh-config": "Akses remote / initial access",
    "permissions": "Permission / privesc review",
    "integrity": "Integritas / post-compromise",
    "http": "HTTP behavior / method",
    "ssh": "SSH behavior / authentication",
    "detect": "Deteksi / monitoring",
    "framework": "Laporan tool / triase temuan",
    "error": "Kesalahan pemindaian",
}

BLUE_CONTROLS = {
    "web": "Terapkan header/CSP/HSTS di edge, batasi method, tinjau log 4xx/403/Origin, dan uji ulang secara authorized.",
    "headers": "Pasang HSTS/CSP/XFO/nosniff/Referrer-Policy secara konsisten; pantau regresi header.",
    "transport": "Redirect HTTP ke HTTPS, aktifkan HSTS, dan pastikan cert/chain valid.",
    "cookie": "Set Secure/HttpOnly/SameSite; roboot sesi dan jelaskan batas skop cookie.",
    "cors": "Gunakan allowlist origin eksplisit; jangan refleksi Origin dengan credentials.",
    "injection": "Validasi input, output encoding kontekstual, dan review otentikasi/authorization; jangan andalkan filter tunggal.",
    "exposure": "Tutup file/path sensitif, hak akses minimum, dan monitoring akses pada path tersebut.",
    "tls": "Pantau kedaluwarsa cert, pakai TLS 1.2+/cipher modern, dan kelola CA/chain.",
    "ssh-config": "Konsolidasikan sshd config, pakai key/MFA, dan alert pada failure/spray/success setelah failure.",
    "permissions": "Baseline permission, gunakan auditd/watch, dan cek drift secara berkala.",
    "integrity": "FIM dengan baseline di luar root, change approval, dan alert untuk hash baru/berubah/hilang.",
    "http": "Batasi method yang diperlukan, proteksi endpoint write, dan review log method/405/5xx.",
    "ssh": "Kumpulkan log auth, alert brute force/spray, dan review sumber login sukses.",
    "detect": "Tuning threshold, retensi log, triase alert, dan ukur MTTD/MTTR.",
    "framework": "Korelasikan temuan dengan inventaris aset, exposure, dan validation manual berizin.",
    "error": "Perbaiki reachability/permission/path, lalu jalankan ulang pingmen.",
}


def _phase(finding: dict[str, Any]) -> str:
    category = str(finding.get("category", "")).lower()
    return CATEGORY_PHASE.get(category, "Kategori lain")


def _severity_rank(severity: str) -> int:
    return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}.get(severity, 0)


def _top_findings(report: dict[str, Any], limit: int = 12) -> list[dict[str, Any]]:
    findings = report.get("findings", [])
    prioritized = [finding for finding in findings if _severity_rank(finding.get("severity", "info")) >= 3]
    prioritized.sort(
        key=lambda item: (
            -_severity_rank(item.get("severity", "info")),
            str(item.get("category", "")),
            str(item.get("target", "")),
        )
    )
    return prioritized[:limit]


def build_brief(report: dict[str, Any]) -> str:
    findings = sorted(
        report.get("findings", []),
        key=lambda item: (
            -severity_rank(str(item.get("severity", "info"))),
            str(item.get("category", "")),
            str(item.get("target", "")),
            str(item.get("title", "")).lower(),
        ),
    )
    counts = {severity: 0 for severity in ("info", "low", "medium", "high", "critical")}
    for finding in findings:
        counts[finding.get("severity", "info")] = counts.get(finding.get("severity", "info"), 0) + 1
    categories: dict[str, int] = {}
    for finding in findings:
        category = str(finding.get("category", "unknown"))
        categories[category] = categories.get(category, 0) + 1

    lines = [
        f"# {report.get('tool', 'Astrael')} — Red/Blue Brief",
        "",
        f"- Mode: `{report.get('mode', 'unknown')}`",
        f"- Generated: {report.get('generated_at', 'unknown')}",
        f"- Targets: {', '.join(f'`{target}`' for target in report.get('targets', [])) or 'none'}",
        f"- Total findings: {len(findings)} "
        f"(critical {counts['critical']}, high {counts['high']}, medium {counts['medium']}, "
        f"low {counts['low']}, info {counts['info']})",
        "",
        "## Peta permukaan serangan",
        "",
    ]
    if categories:
        for category, count in sorted(categories.items(), key=lambda item: (-item[1], item[0])):
            lines.append(f"- `{category}`: {count} — {_phase({'category': category})}")
    else:
        lines.append("- No findings.")

    lines.extend(["", "## Temuan prioritas", ""])
    priority = _top_findings(report)
    if not priority:
        lines.append("- Tidak ada finding high/critical.")
    for finding in priority:
        lines.append(
            f"- [{finding.get('severity', 'info').upper()}] {finding.get('title', 'Finding')} "
            f"({finding.get('category', 'unknown')} / {finding.get('target', 'unknown')})\n"
            f"  {finding.get('detail', '')}"
        )
        if finding.get("remediation"):
            lines.append(f"  Remediation: {finding['remediation']}")

    lines.extend(["", "## Kertas merah — hipotesis jalur serangan (bukan eksekusi)", ""])
    if priority:
        for finding in priority:
            title = str(finding.get("title", "finding"))
            target = str(finding.get("target", "target"))
            lines.append(
                f"- If **{title}** is valid on `{target}`, treat it as a potential entry/"
                f"positioning/impact path. Validate manually in an authorized, non-destructive "
                f"test; do not run automated exploit/payload tooling without a separate approved plan."
            )
    else:
        lines.append("- No high/critical hypotheses to prioritize.")

    lines.extend(["", "## Kertas biru — kontrol dan deteksi", ""])
    covered = {str(finding.get("category", "")) for finding in findings}
    for category in sorted(covered):
        lines.append(f"- `{category}`: {BLUE_CONTROLS.get(category, 'Review kontrol, retensi log, dan validasi berizin.')}")

    lines.extend(
        [
            "",
            "## Validasi manual aman",
            "",
            "- Konfirmasi izin, scope, target, dan jendela waktu sebelum menguji.",
            "- Gunakan metode non-destructive; hindari exploit/payload/DoS tanpa rencana terpisah.",
            "- Batasi rate/concurrency, backup konfigurasi/data, dan punya rollback.",
            "- Dokumentasikan bukti, batas temuan, dan langkah remediation; laporkan ke pemilik sistem.",
            "- Jangan simpan kredensial/bukti sensitif di repo atau path publik.",
            "",
            "## Batasan",
            "",
            "Brief ini adalah narasi keputusan, bukan bukti eksploitasi. Tool ini tidak menjalankan",
            "exploit, tidak melakukan autentikasi, dan bukan pengganti DAST ter-autentikasi/",
            "pentest profesional. Temuan perlu divalidasi manual dan dikontekstualkan.",
            "",
        ]
    )
    return "\n".join(lines)


def load_report(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("report JSON must be an object")
    return data


def write_brief(report_path: str, output: str) -> str:
    report = load_report(report_path)
    rendered = build_brief(report)
    parent = os.path.dirname(os.path.abspath(output))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(output, "w", encoding="utf-8") as handle:
        handle.write(rendered)
    return output