"""Local configuration, permission, and file-integrity audits.

Everything is path-scoped. This module does not modify system configuration.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from typing import Any, Iterable

from .models import Finding, make_finding
from .util import truncate

WEAK_KEX = {
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
}
WEAK_CIPHERS = {
    "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "3des-cbc",
    "cast128-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc",
}
WEAK_MACS = {
    "hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96",
    "hmac-ripemd160",
}
WEAK_HOSTKEYS = {"ssh-rsa"}

PRIVATE_KEY_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ec"}
PRIVATE_KEY_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".jks", ".keystore")
SENSITIVE_NAMES = {"shadow", "gshadow"}


def _parse_ssh_config(path: str) -> tuple[dict[str, str], list[str]]:
    values: dict[str, str] = {}
    warnings: list[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            # sshd_config comments start with #; values are not quoted strings.
            stripped = stripped.split("#", 1)[0].strip()
            if not stripped:
                continue
            parts = stripped.split(None, 1)
            if len(parts) < 2:
                continue
            key, value = parts[0].lower(), parts[1].strip()
            if key == "match":
                warnings.append("Match blocks are not interpreted; review the effective configuration manually.")
                continue
            values.setdefault(key, value)
    return values, warnings


def _algorithm_finding(
    key: str,
    label: str,
    weak: set[str],
    values: dict[str, str],
    target: str,
    severity: str,
) -> Finding | None:
    raw = values.get(key)
    if not raw:
        return None
    tokens = {token.strip().lower() for token in raw.split(",") if token.strip()}
    found = sorted(tokens & weak)
    if not found:
        return None
    return make_finding(
        title=f"Weak SSH {label} algorithm configured",
        severity=severity,
        category="ssh-config",
        target=target,
        detail=f"{label} includes legacy algorithm(s): {', '.join(found)}",
        evidence=f"{key}={raw[:500]}",
        remediation=f"Remove {', '.join(found)} from {key} and allow only modern algorithms. Run `sshd -t` and reload after changes.",
        source="audit",
    )


def audit_ssh_config(paths: Iterable[str]) -> list[Finding]:
    findings: list[Finding] = []
    for path in paths:
        target = os.path.abspath(path)
        if not os.path.isfile(target):
            findings.append(
                make_finding(
                    title="SSH config file not found",
                    severity="info",
                    category="ssh-config",
                    target=target,
                    detail="The path does not exist or is not a regular file.",
                    remediation="Provide the correct sshd_config path (for example /etc/ssh/sshd_config).",
                    source="audit",
                )
            )
            continue
        try:
            values, warnings = _parse_ssh_config(target)
        except OSError as exc:
            findings.append(
                make_finding(
                    title="Could not read SSH config",
                    severity="info",
                    category="ssh-config",
                    target=target,
                    detail=str(exc),
                    remediation="Check file permissions and run the audit as a user that can read the file.",
                    source="audit",
                )
            )
            continue

        for warning in warnings:
            findings.append(
                make_finding(
                    title="SSH config parsing limitation",
                    severity="info",
                    category="ssh-config",
                    target=target,
                    detail=warning,
                    evidence="include/match directive present",
                    remediation="Review the effective configuration with `sshd -T` as root.",
                    source="audit",
                )
            )

        root_login = values.get("permitrootlogin", "").lower()
        if root_login in {"yes", "true"}:
            findings.append(
                make_finding(
                    title="PermitRootLogin enables direct root login",
                    severity="high",
                    category="ssh-config",
                    target=target,
                    detail="PermitRootLogin is set to allow direct root authentication.",
                    evidence=f"permitrootlogin={root_login}",
                    remediation="Set PermitRootLogin no (preferred) or prohibit-password, and use a non-root sudo account.",
                    source="audit",
                )
            )
        elif root_login in {"without-password", "prohibit-password"}:
            findings.append(
                make_finding(
                    title="Direct root key login is enabled",
                    severity="medium",
                    category="ssh-config",
                    target=target,
                    detail="PermitRootLogin allows root public-key authentication.",
                    evidence=f"permitrootlogin={root_login}",
                    remediation="Set PermitRootLogin no unless direct root login is a documented requirement.",
                    source="audit",
                )
            )

        if values.get("passwordauthentication", "").lower() in {"yes", "true"}:
            findings.append(
                make_finding(
                    title="SSH password authentication is enabled",
                    severity="medium",
                    category="ssh-config",
                    target=target,
                    detail="PasswordAuthentication is yes, allowing password-based brute-force attempts.",
                    evidence=f"passwordauthentication={values['passwordauthentication'].lower()}",
                    remediation="Disable password authentication and use keys or a strong MFA/access-policy design.",
                    source="audit",
                )
            )

        if values.get("permitemptypasswords", "").lower() in {"yes", "true"}:
            findings.append(
                make_finding(
                    title="SSH empty passwords are permitted",
                    severity="high",
                    category="ssh-config",
                    target=target,
                    detail="PermitEmptyPasswords is enabled.",
                    evidence=f"permitemptypasswords={values['permitemptypasswords'].lower()}",
                    remediation="Set PermitEmptyPasswords no.",
                    source="audit",
                )
            )

        try:
            max_auth = int(values.get("maxauthtries", "0"))
        except ValueError:
            max_auth = 0
        if max_auth > 6:
            findings.append(
                make_finding(
                    title="SSH MaxAuthTries is too permissive",
                    severity="medium",
                    category="ssh-config",
                    target=target,
                    detail=f"MaxAuthTries is {max_auth}; 6 or fewer is recommended.",
                    evidence=f"maxauthtries={values.get('maxauthtries')}",
                    remediation="Set MaxAuthTries to 4 or 6 and monitor authentication failures.",
                    source="audit",
                )
            )

        if values.get("x11forwarding", "").lower() in {"yes", "true"}:
            findings.append(
                make_finding(
                    title="SSH X11 forwarding is enabled",
                    severity="low",
                    category="ssh-config",
                    target=target,
                    detail="X11Forwarding is yes; only enable it when required.",
                    evidence=f"x11forwarding={values['x11forwarding'].lower()}",
                    remediation="Set X11Forwarding no unless remote X11 applications are required.",
                    source="audit",
                )
            )

        if values.get("allowagentforwarding", "").lower() in {"yes", "true"}:
            findings.append(
                make_finding(
                    title="SSH agent forwarding is enabled",
                    severity="low",
                    category="ssh-config",
                    target=target,
                    detail="AllowAgentForwarding is yes; a compromised host could use the forwarded agent.",
                    evidence=f"allowagentforwarding={values['allowagentforwarding'].lower()}",
                    remediation="Set AllowAgentForwarding no unless agent forwarding is required.",
                    source="audit",
                )
            )

        if values.get("clientaliveinterval", "0") in {"0", ""}:
            findings.append(
                make_finding(
                    title="SSH client keepalive is not configured",
                    severity="info",
                    category="ssh-config",
                    target=target,
                    detail="ClientAliveInterval is 0 or unset; idle sessions may not be reaped predictably.",
                    evidence=f"clientaliveinterval={values.get('clientaliveinterval', 'unset')}",
                    remediation="Consider ClientAliveInterval 300 and ClientAliveCountMax 2 for session hygiene.",
                    source="audit",
                )
            )

        checks = (
            ("kexalgorithms", "key exchange", WEAK_KEX, "high"),
            ("ciphers", "cipher", WEAK_CIPHERS, "medium"),
            ("macs", "MAC", WEAK_MACS, "medium"),
            ("hostkeyalgorithms", "host key", WEAK_HOSTKEYS, "medium"),
        )
        for key, label, weak, severity in checks:
            finding = _algorithm_finding(key, label, weak, values, target, severity)
            if finding is not None:
                findings.append(finding)

    return findings


def _looks_private_key(path: str) -> bool:
    name = os.path.basename(path).lower()
    return name in PRIVATE_KEY_NAMES or name.endswith(PRIVATE_KEY_SUFFIXES)


def _check_path(path: str, findings: list[Finding], seen: set[str]) -> None:
    try:
        st = os.lstat(path)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        return
    if path in seen:
        return
    seen.add(path)

    mode = stat.S_IMODE(st.st_mode)
    mode_text = stat.filemode(mode)
    octal = f"{mode:04o}"

    if stat.S_ISREG(st.st_mode):
        if mode & 0o002:
            findings.append(
                make_finding(
                    title="World-writable file",
                    severity="medium",
                    category="permissions",
                    target=path,
                    detail="A regular file is writable by other users.",
                    evidence=f"mode={octal} ({mode_text})",
                    remediation="Remove world-write permission (for example chmod go-w) and review the file's ownership.",
                    source="audit",
                )
            )
        if mode & (stat.S_ISUID | stat.S_ISGID):
            findings.append(
                make_finding(
                    title="Setuid or setgid file",
                    severity="medium",
                    category="permissions",
                    target=path,
                    detail="A file carries a setuid/setgid bit, which can elevate privileges.",
                    evidence=f"mode={octal} ({mode_text})",
                    remediation="Remove the bit unless the file is an approved, reviewed privilege-escalation binary.",
                    source="audit",
                )
            )
        if _looks_private_key(path) and (mode & 0o077):
            findings.append(
                make_finding(
                    title="Private key accessible to group/other",
                    severity="high",
                    category="permissions",
                    target=path,
                    detail="A key-like file is readable or writable by group/other.",
                    evidence=f"mode={octal} ({mode_text})",
                    remediation="Restrict the key to the owning user/service (for example chmod 600) and rotate it if exposure is possible.",
                    source="audit",
                )
            )
        if os.path.basename(path).lower() in SENSITIVE_NAMES and (mode & 0o077):
            findings.append(
                make_finding(
                    title="Sensitive account file is group/other accessible",
                    severity="high",
                    category="permissions",
                    target=path,
                    detail="shadow/gshadow is readable or writable by group/other.",
                    evidence=f"mode={octal} ({mode_text})",
                    remediation="Restrict to root and the shadow group (for example chmod 640 root:shadow).",
                    source="audit",
                )
            )
    elif stat.S_ISDIR(st.st_mode):
        if (mode & 0o002) and not (mode & stat.S_ISVTX):
            findings.append(
                make_finding(
                    title="World-writable directory without sticky bit",
                    severity="high",
                    category="permissions",
                    target=path,
                    detail="Other users can create, replace, or delete entries in this directory.",
                    evidence=f"mode={octal} ({mode_text})",
                    remediation="Remove world-write or add the sticky bit where shared temporary behavior is intended.",
                    source="audit",
                )
            )


def audit_permissions(paths: Iterable[str], max_files: int = 2000) -> list[Finding]:
    path_list = [os.path.abspath(path) for path in paths]
    findings: list[Finding] = []
    seen: set[str] = set()
    scanned = 0
    skipped_symlinks = 0
    truncated = False
    scan_root = path_list[0] if path_list else ""

    for raw_path in path_list:
        target = os.path.abspath(raw_path)
        if not os.path.exists(target):
            findings.append(
                make_finding(
                    title="Path not found",
                    severity="info",
                    category="permissions",
                    target=target,
                    detail="The path does not exist.",
                    remediation="Provide an existing path or check the container/host mount.",
                    source="audit",
                )
            )
            continue

        if os.path.isfile(target):
            _check_path(target, findings, seen)
            scanned += 1
            continue
        if not os.path.isdir(target):
            continue

        _check_path(target, findings, seen)
        for root, dirs, files in os.walk(target, followlinks=False):
            for name in list(dirs):
                child = os.path.join(root, name)
                if os.path.islink(child):
                    skipped_symlinks += 1
                    dirs.remove(name)
                    continue
                _check_path(child, findings, seen)
            for name in files:
                child = os.path.join(root, name)
                if os.path.islink(child):
                    skipped_symlinks += 1
                    continue
                _check_path(child, findings, seen)
                scanned += 1
                if scanned >= max_files:
                    truncated = True
                    dirs[:] = []
                    break
            if truncated:
                break
        if truncated:
            break

    if truncated:
        findings.append(
            make_finding(
                title="Permission scan truncated",
                severity="info",
                category="permissions",
                target=scan_root,
                detail=f"Scan stopped after {max_files} entries; raise max_files for full coverage.",
                evidence=f"max_files={max_files}",
                remediation="Re-run with a higher max_files or narrower paths.",
                source="audit",
            )
        )
    if skipped_symlinks:
        # Symlinks are deliberately not followed; this is informational only.
        findings.append(
            make_finding(
                title="Symlinks skipped during permission scan",
                severity="info",
                category="permissions",
                target=scan_root,
                detail=f"{skipped_symlinks} symlink entries were not followed.",
                evidence=f"skipped={skipped_symlinks}",
                remediation="Inspect symlink targets manually if they matter for the audit scope.",
                source="audit",
            )
        )
    return findings


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _collect_targets(targets: Iterable[str]) -> tuple[dict[str, dict[str, Any]], list[str]]:
    entries: dict[str, dict[str, Any]] = {}
    roots: list[str] = []
    for raw in targets:
        target = os.path.abspath(raw)
        if os.path.isfile(target):
            entries[target] = {"sha256": _sha256(target), "size": os.path.getsize(target)}
        elif os.path.isdir(target):
            roots.append(target)
            for root, dirs, files in os.walk(target, followlinks=False):
                dirs[:] = [name for name in dirs if not os.path.islink(os.path.join(root, name))]
                for name in files:
                    path = os.path.join(root, name)
                    if os.path.islink(path):
                        continue
                    entries[path] = {"sha256": _sha256(path), "size": os.path.getsize(path)}
        else:
            raise FileNotFoundError(target)
    return entries, roots


def create_baseline(targets: Iterable[str]) -> dict[str, Any]:
    entries, roots = _collect_targets(targets)
    return {
        "version": 1,
        "algorithm": "sha256",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "roots": sorted(set(roots)),
        "entries": entries,
    }


def verify_baseline(baseline_path: str) -> tuple[list[Finding], dict[str, Any]]:
    with open(baseline_path, "r", encoding="utf-8") as handle:
        baseline = json.load(handle)
    entries = baseline.get("entries", {})
    roots = baseline.get("roots", [])
    findings: list[Finding] = []
    summary = {"checked": 0, "modified": 0, "missing": 0, "added": 0}

    for path, expected in entries.items():
        summary["checked"] += 1
        if not os.path.exists(path):
            summary["missing"] += 1
            findings.append(
                make_finding(
                    title="Baseline file is missing",
                    severity="high",
                    category="integrity",
                    target=path,
                    detail="A file present in the integrity baseline no longer exists.",
                    evidence=f"expected_sha256={expected.get('sha256', 'unknown')}",
                    remediation="Restore the file or confirm that removal was an authorized change.",
                    source="integrity",
                )
            )
            continue
        actual = _sha256(path)
        if actual != expected.get("sha256"):
            summary["modified"] += 1
            findings.append(
                make_finding(
                    title="Baseline file content changed",
                    severity="high",
                    category="integrity",
                    target=path,
                    detail="File content differs from the SHA-256 baseline.",
                    evidence=f"expected={expected.get('sha256')}; actual={actual}",
                    remediation="Investigate the change; restore from a trusted copy or record an approved change.",
                    source="integrity",
                )
            )

    seen = set(entries)
    for root in roots:
        if not os.path.isdir(root):
            continue
        for current, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [name for name in dirs if not os.path.islink(os.path.join(current, name))]
            for name in files:
                path = os.path.join(current, name)
                if os.path.islink(path):
                    continue
                if path in seen:
                    continue
                summary["added"] += 1
                findings.append(
                    make_finding(
                        title="Untracked file appeared under baseline root",
                        severity="high",
                        category="integrity",
                        target=path,
                        detail="The file exists inside a baseline directory but was not in the baseline.",
                        evidence=f"root={root}",
                        remediation="Determine whether the file is authorized; add it to the baseline or remove it if unauthorized.",
                        source="integrity",
                    )
                )

    return findings, summary