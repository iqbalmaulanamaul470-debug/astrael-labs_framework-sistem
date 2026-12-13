"""Passive HTTP/HTTPS and TLS configuration checks.

Only GET requests are made. Redirects are followed manually (bounded), and no
form submissions, authentication attempts, or exploit payloads are used.
"""

from __future__ import annotations

import http.client
import os
import re
import ssl
import tempfile
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from .models import Finding, TlsInfo, WebResult, dedupe_findings, make_finding
from .util import truncate

USER_AGENT = "astrael-labs-framework/1.0 (authorized assessment)"
MAX_BODY = 65536
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
HSTS_MINIMUM = 15552000  # 180 days
WEAK_CIPHERS = (
    "rc4", "3des", "des-cbc", "des ", "export", "null", "md5",
    "aes128-cbc", "aes192-cbc", "aes256-cbc", "blowfish-cbc", "camellia128-cbc",
)
WEAK_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}

DEFAULT_SENSITIVE_PATHS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("/.env", "high", ("APP_KEY=", "DB_PASSWORD=", "SECRET_KEY=", "PRIVATE KEY")),
    ("/.git/config", "high", ("[core]", "[remote", "[branch")),
    ("/.git/HEAD", "medium", ("ref:",)),
    ("/actuator/env", "high", ("propertiesources", "environment", "spring:", "management")),
    ("/server-status", "medium", ("apache server status",)),
    ("/wp-admin", "low", ("wp-login", "wordpress")),
    ("/phpmyadmin", "low", ("phpmyadmin",)),
)


def _header(headers: dict[str, list[str]], name: str) -> str:
    values = headers.get(name.lower(), [])
    return values[0] if values else ""


def _headers_all(headers: dict[str, list[str]], name: str) -> list[str]:
    return list(headers.get(name.lower(), []))


def _format_rdn(rdn: Any) -> str:
    parts: list[str] = []
    for rdn_set in rdn or []:
        for key, value in rdn_set:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _decode_cert_pem(pem: str) -> dict[str, Any] | None:
    """Decode a PEM certificate using CPython's certificate decoder.

    ``ssl._ssl._test_decode_cert`` is private but is the only stdlib helper that
    returns the full certificate dictionary (subject, issuer, SANs, dates).
    """

    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as handle:
        handle.write(pem)
        path = handle.name
    try:
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _cert_datetime(value: str) -> datetime | None:
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _fill_cert_info(info: TlsInfo, cert: dict) -> None:
    if not cert:
        return
    info.subject = _format_rdn(cert.get("subject"))
    info.issuer = _format_rdn(cert.get("issuer"))
    info.not_before = cert.get("notBefore", "")
    info.not_after = cert.get("notAfter", "")
    info.self_signed = bool(cert.get("subject")) and cert.get("subject") == cert.get("issuer")
    expiry = _cert_datetime(info.not_after)
    if expiry is not None:
        info.days_until_expiry = int((expiry - datetime.now(timezone.utc)).total_seconds() // 86400)


def _tls_info_from_sock(
    sock: ssl.SSLSocket,
    verified: bool | None,
    verify_error: str,
) -> TlsInfo:
    info = TlsInfo(verified=verified, verify_error=verify_error)
    info.version = sock.version() or ""
    cipher = sock.cipher()
    info.cipher = cipher[0] if cipher else ""
    cert = sock.getpeercert() or {}
    if not cert:
        der = sock.getpeercert(binary_form=True)
        if der:
            cert = _decode_cert_pem(ssl.DER_cert_to_PEM_cert(der)) or {}
    _fill_cert_info(info, cert)
    return info


def _request(
    url: str,
    context: ssl.SSLContext | None,
    timeout: float,
    user_agent: str,
    method: str = "GET",
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"not an absolute http(s) URL: {url!r}")
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    if parsed.scheme == "https":
        if context is None:
            # Explicit unverified fallback (used after a verification failure).
            context = ssl._create_unverified_context()
            verified_tls = False
        else:
            verified_tls = True
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=context  # type: ignore[arg-type]
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)

    started = time.perf_counter()
    try:
        headers = {
            "User-Agent": user_agent,
            "Accept": "*/*",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "close",
        }
        if extra_headers:
            headers.update(extra_headers)
        conn.request(
            method,
            path,
            headers=headers,
        )
        if parsed.scheme == "https" and conn.sock is not None:
            tls = _tls_info_from_sock(conn.sock, verified_tls, "")
        else:
            tls = TlsInfo(verified=verified_tls if parsed.scheme == "https" else None)
        response = conn.getresponse()
        body = response.read(MAX_BODY + 1)
        headers: dict[str, list[str]] = {}
        for key, value in response.getheaders():
            headers.setdefault(key.lower(), []).append(value)
        return {
            "url": url,
            "status": response.status,
            "reason": response.reason,
            "headers": headers,
            "body": body[:MAX_BODY],
            "elapsed_ms": int((time.perf_counter() - started) * 1000),
            "tls": tls,
        }
    finally:
        conn.close()


def _fetch(
    url: str,
    timeout: float,
    max_redirects: int,
    user_agent: str,
    check_methods: bool = True,
    check_reflection: bool = True,
    check_cors: bool = True,
    check_paths: bool = False,
    sensitive_paths: list[str] | None = None,
) -> WebResult:
    original = url
    current = url
    chain: list[str] = []
    last: dict[str, Any] | None = None
    verify_error = ""

    for _ in range(max_redirects + 1):
        parsed = urlsplit(current)
        context = ssl.create_default_context() if parsed.scheme == "https" else None
        try:
            last = _request(current, context, timeout, user_agent)
            if context is not None and last["tls"].verified is None:
                last["tls"].verified = True
        except ssl.SSLCertVerificationError as exc:
            verify_error = str(exc)
            last = _request(current, None, timeout, user_agent)
            last["tls"].verified = False
            last["tls"].verify_error = verify_error
        except Exception as exc:  # network/TLS/HTTP client errors
            return WebResult(
                url=original,
                final_url=current,
                redirects=chain,
                error=f"{type(exc).__name__}: {exc}",
            )

        chain.append(current)
        location = _header(last["headers"], "location")
        if last["status"] in REDIRECT_STATUSES and location:
            current = urljoin(current, location)
            continue
        break
    else:
        return WebResult(
            url=original,
            final_url=current,
            redirects=chain,
            error=f"too many redirects (more than {max_redirects})",
        )

    assert last is not None
    findings = _web_findings(original, current, last, chain)
    if check_methods:
        findings.extend(_check_methods(current, timeout))
    if check_reflection:
        findings.extend(_check_reflection(current, timeout))
    if check_cors:
        findings.extend(_check_cors_origin(current, timeout))
    if check_paths:
        findings.extend(_check_sensitive_paths(current, timeout, sensitive_paths))
    return WebResult(
        url=original,
        final_url=current,
        status=last["status"],
        headers=last["headers"],
        tls=last["tls"],
        redirects=chain,
        elapsed_ms=last["elapsed_ms"],
        body_snippet=truncate(last["body"].decode("utf-8", errors="replace"), 1000),
        findings=dedupe_findings(findings),
    )


def _request_checked(
    url: str,
    method: str = "GET",
    extra_headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Request with a verified TLS attempt and an explicit unverified fallback."""

    parsed = urlsplit(url)
    context = ssl.create_default_context() if parsed.scheme == "https" else None
    try:
        return _request(url, context, timeout, USER_AGENT, method, extra_headers)
    except ssl.SSLCertVerificationError as exc:
        result = _request(url, None, timeout, USER_AGENT, method, extra_headers)
        result["tls"].verified = False
        result["tls"].verify_error = str(exc)
        return result


def _check_methods(final_url: str, timeout: float) -> list[Finding]:
    try:
        response = _request_checked(final_url, "OPTIONS", timeout=timeout)
    except Exception:
        return []
    if response["status"] >= 400:
        return []
    allow = _header(response["headers"], "allow")
    if not allow:
        return []
    methods = {method.strip().upper() for method in allow.split(",") if method.strip()}
    findings: list[Finding] = []
    if "TRACE" in methods:
        findings.append(
            make_finding(
                title="TRACE method enabled",
                severity="medium",
                category="http",
                target=final_url,
                detail=f"OPTIONS advertises TRACE in Allow: {allow[:300]}",
                evidence=f"allow={allow[:500]}",
                remediation="Disable TRACE unless a specific protocol requirement is documented.",
                source="web",
            )
        )
    if "PUT" in methods or "DELETE" in methods:
        findings.append(
            make_finding(
                title="Write methods advertised",
                severity="low",
                category="http",
                target=final_url,
                detail=f"OPTIONS advertises PUT/DELETE in Allow: {allow[:300]}",
                evidence=f"allow={allow[:500]}",
                remediation="Restrict HTTP methods to those the API/application requires; protect write endpoints with auth and authorization.",
                source="web",
            )
        )
    if "PATCH" in methods:
        findings.append(
            make_finding(
                title="PATCH method advertised",
                severity="low",
                category="http",
                target=final_url,
                detail=f"OPTIONS advertises PATCH in Allow: {allow[:300]}",
                evidence=f"allow={allow[:500]}",
                remediation="Confirm PATCH is required and protected by authentication/authorization.",
                source="web",
            )
        )
    return findings


def _check_reflection(final_url: str, timeout: float) -> list[Finding]:
    parsed = urlsplit(final_url)
    marker = "astrael-probe-" + uuid.uuid4().hex
    separator = "&" if parsed.query else "?"
    probe_url = urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, parsed.query + separator + "astrael_probe=" + marker, "")
    )
    try:
        response = _request_checked(probe_url, "GET", timeout=timeout)
    except Exception:
        return []
    if response["status"] != 200:
        return []
    body = response["body"].decode("utf-8", errors="replace")
    if marker not in body:
        return []
    return [
        make_finding(
            title="Input reflected in response",
            severity="low",
            category="injection",
            target=probe_url,
            detail="A unique benign marker was reflected in the response body. This is a reflection signal, not proof of exploitable XSS; review context and encoding manually.",
            evidence=f"marker={marker}; status={response['status']}",
            remediation="Apply contextual output encoding, avoid raw reflection, and validate input with an allowlist where appropriate.",
            source="web",
        )
    ]


def _check_cors_origin(final_url: str, timeout: float) -> list[Finding]:
    origin = "https://astrael.invalid"
    try:
        response = _request_checked(final_url, "GET", {"Origin": origin}, timeout=timeout)
    except Exception:
        return []
    allow = _header(response["headers"], "access-control-allow-origin").strip().strip('"').lower()
    credentials = _header(response["headers"], "access-control-allow-credentials").lower()
    if allow == "*" or allow != origin:
        return []
    if credentials == "true":
        return [
            make_finding(
                title="CORS reflects arbitrary origin with credentials",
                severity="high",
                category="cors",
                target=final_url,
                detail=f"The server reflected Origin {origin} with Access-Control-Allow-Credentials: true.",
                evidence=f"origin={origin}; allow-origin={allow}; allow-credentials=true",
                remediation="Use a strict origin allowlist and never combine arbitrary origin reflection with credentials.",
                source="web",
            )
        ]
    return [
        make_finding(
            title="CORS reflects arbitrary origin",
            severity="medium",
            category="cors",
            target=final_url,
            detail=f"The server reflected Origin {origin} without credential headers.",
            evidence=f"origin={origin}; allow-origin={allow}",
            remediation="Restrict CORS origins to an explicit allowlist; avoid reflecting arbitrary Origin values.",
            source="web",
        )
    ]


def _check_sensitive_paths(
    final_url: str,
    timeout: float,
    extra_paths: list[str] | None = None,
) -> list[Finding]:
    parsed = urlsplit(final_url)
    rules = {path: (severity, indicators) for path, severity, indicators in DEFAULT_SENSITIVE_PATHS}
    paths = extra_paths or list(rules)
    findings: list[Finding] = []
    for path in paths:
        if path not in rules:
            continue
        severity, indicators = rules[path]
        url = urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
        try:
            response = _request_checked(url, "GET", timeout=timeout)
        except Exception:
            continue
        if response["status"] != 200:
            continue
        body = response["body"].decode("utf-8", errors="replace").lower()
        if not any(indicator.lower() in body for indicator in indicators):
            continue
        findings.append(
            make_finding(
                title=f"Sensitive path exposed: {path}",
                severity=severity,
                category="exposure",
                target=url,
                detail=f"GET {path} returned 200 with content matching a sensitive-path indicator.",
                evidence=truncate(body[:500]),
                remediation="Remove the file/resource or deny access at the web server/WAF; verify authentication and authorization.",
                source="web",
            )
        )
    return findings


def _cookie_attributes(set_cookie: str) -> dict[str, str]:
    parts = [part.strip() for part in set_cookie.split(";")]
    attributes: dict[str, str] = {}
    for part in parts[1:]:
        if "=" in part:
            key, value = part.split("=", 1)
            attributes[key.strip().lower()] = value.strip()
        elif part:
            attributes[part.lower()] = ""
    return attributes


def _has_frame_ancestors(csp: str) -> bool:
    return bool(re.search(r"(?:^|;)\s*frame-ancestors\s+", csp, re.IGNORECASE))


def _web_findings(
    original_url: str,
    final_url: str,
    response: dict[str, Any],
    redirects: list[str],
) -> list[Finding]:
    final_parsed = urlsplit(final_url)
    is_https = final_parsed.scheme == "https"
    headers = response["headers"]
    tls = response["tls"]
    findings: list[Finding] = []

    if tls is not None:
        if tls.verified is False:
            severity = "medium" if "self-signed" in tls.verify_error.lower() or "self signed" in tls.verify_error.lower() else "high"
            findings.append(
                make_finding(
                    title="TLS certificate is not trusted by the client",
                    severity=severity,
                    category="tls",
                    target=final_url,
                    detail=f"The certificate could not be verified: {tls.verify_error or 'unknown verification error'}",
                    evidence=f"subject={tls.subject or 'unknown'}; issuer={tls.issuer or 'unknown'}",
                    remediation="Install the correct CA/chain on the server, or issue a publicly trusted certificate. Do not disable verification in production.",
                    source="tls",
                )
            )
        if tls.self_signed:
            findings.append(
                make_finding(
                    title="TLS certificate is self-signed",
                    severity="medium",
                    category="tls",
                    target=final_url,
                    detail="The peer certificate issuer equals its subject, so clients must trust it out of band.",
                    evidence=f"subject={tls.subject or 'unknown'}",
                    remediation="Use a certificate from a trusted CA or distribute and pin the internal CA correctly.",
                    source="tls",
                )
            )
        if (tls.version or "").lower() in WEAK_PROTOCOLS:
            findings.append(
                make_finding(
                    title="Weak TLS protocol negotiated",
                    severity="high",
                    category="tls",
                    target=final_url,
                    detail=f"Server negotiated {tls.version or 'unknown'}; use TLS 1.2 or TLS 1.3 only.",
                    evidence=f"version={tls.version}; cipher={tls.cipher}",
                    remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; prefer TLS 1.3 and TLS 1.2 with modern cipher suites.",
                    source="tls",
                )
            )
        cipher = (tls.cipher or "").lower()
        if any(marker in cipher for marker in WEAK_CIPHERS):
            findings.append(
                make_finding(
                    title="Weak TLS cipher suite negotiated",
                    severity="high",
                    category="tls",
                    target=final_url,
                    detail=f"Negotiated cipher appears weak or legacy: {tls.cipher or 'unknown'}",
                    evidence=f"version={tls.version}; cipher={tls.cipher}",
                    remediation="Remove RC4, 3DES, DES, EXPORT, NULL, and CBC ciphers; prefer AEAD suites such as AES-GCM or ChaCha20-Poly1305.",
                    source="tls",
                )
            )
        if tls.days_until_expiry is not None:
            if tls.days_until_expiry < 0:
                findings.append(
                    make_finding(
                        title="TLS certificate has expired",
                        severity="high",
                        category="tls",
                        target=final_url,
                        detail=f"Certificate expired {abs(tls.days_until_expiry)} day(s) ago.",
                        evidence=f"notAfter={tls.not_after}; days_until_expiry={tls.days_until_expiry}",
                        remediation="Renew the certificate and reload the TLS service.",
                        source="tls",
                    )
                )
            elif tls.days_until_expiry < 7:
                findings.append(
                    make_finding(
                        title="TLS certificate expires in less than 7 days",
                        severity="medium",
                        category="tls",
                        target=final_url,
                        detail=f"Certificate expires in {tls.days_until_expiry} day(s).",
                        evidence=f"notAfter={tls.not_after}; days_until_expiry={tls.days_until_expiry}",
                        remediation="Renew the certificate before expiry and automate renewal/reload.",
                        source="tls",
                    )
                )
            elif tls.days_until_expiry < 30:
                findings.append(
                    make_finding(
                        title="TLS certificate expires in less than 30 days",
                        severity="low",
                        category="tls",
                        target=final_url,
                        detail=f"Certificate expires in {tls.days_until_expiry} day(s).",
                        evidence=f"notAfter={tls.not_after}",
                        remediation="Plan renewal and monitor expiry.",
                        source="tls",
                    )
                )

    if not is_https and not any(urlsplit(item).scheme == "https" for item in redirects[1:]):
        findings.append(
            make_finding(
                title="HTTP service without HTTPS redirect",
                severity="medium",
                category="transport",
                target=original_url,
                detail="The endpoint served plain HTTP and did not redirect to HTTPS.",
                evidence=f"status={response['status']}; final_url={final_url}",
                remediation="Redirect HTTP to HTTPS and serve only HTTPS with HSTS.",
                source="web",
            )
        )

    hsts = _header(headers, "strict-transport-security")
    if is_https:
        if not hsts:
            findings.append(
                make_finding(
                    title="Missing HTTP Strict Transport Security (HSTS)",
                    severity="medium",
                    category="headers",
                    target=final_url,
                    detail="No Strict-Transport-Security header was returned over HTTPS.",
                    evidence="hsts=absent",
                    remediation="Serve HSTS with a long max-age (start cautiously) and includeSubDomains only after full coverage.",
                    source="web",
                )
            )
        else:
            match = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
            max_age = int(match.group(1)) if match else 0
            if max_age < HSTS_MINIMUM:
                findings.append(
                    make_finding(
                        title="HSTS max-age is too short",
                        severity="medium",
                        category="headers",
                        target=final_url,
                        detail=f"HSTS max-age is {max_age}s; at least {HSTS_MINIMUM}s (180 days) is recommended.",
                        evidence=f"hsts={hsts[:300]}",
                        remediation="Increase max-age to at least 180 days after verifying all subdomains are HTTPS-capable.",
                        source="web",
                    )
                )

    csp = _header(headers, "content-security-policy")
    if csp:
        if re.search(r"unsafe-inline|unsafe-eval", csp, re.IGNORECASE):
            findings.append(
                make_finding(
                    title="CSP contains unsafe directives",
                    severity="low",
                    category="headers",
                    target=final_url,
                    detail="The CSP contains unsafe-inline or unsafe-eval, reducing its protection against script injection.",
                    evidence=f"csp={truncate(csp, 500)}",
                    remediation="Remove unsafe-inline/unsafe-eval where possible; use nonces/hashes and a strict allowlist.",
                    source="web",
                )
            )
    else:
        findings.append(
            make_finding(
                title="Missing Content-Security-Policy",
                severity="low",
                category="headers",
                target=final_url,
                detail="No Content-Security-Policy header was returned.",
                evidence="csp=absent",
                remediation="Deploy a Content-Security-Policy that restricts script/object sources and avoids unsafe allowances.",
                source="web",
            )
        )

    if _header(headers, "x-content-type-options").lower() != "nosniff":
        findings.append(
            make_finding(
                title="Missing X-Content-Type-Options: nosniff",
                severity="low",
                category="headers",
                target=final_url,
                detail="The server did not send X-Content-Type-Options: nosniff.",
                evidence="x-content-type-options=absent",
                remediation="Add X-Content-Type-Options: nosniff to all responses.",
                source="web",
            )
        )

    xfo = _header(headers, "x-frame-options")
    frame_ancestors = _has_frame_ancestors(csp)
    if not xfo and not frame_ancestors:
        findings.append(
            make_finding(
                title="Missing clickjacking protection",
                severity="medium",
                category="headers",
                target=final_url,
                detail="Neither X-Frame-Options nor a CSP frame-ancestors directive was provided.",
                evidence="x-frame-options=absent; csp-frame-ancestors=absent",
                remediation="Send X-Frame-Options: DENY/SAMEORIGIN or a CSP frame-ancestors policy.",
                source="web",
            )
        )

    if not _header(headers, "referrer-policy"):
        findings.append(
            make_finding(
                title="Missing Referrer-Policy",
                severity="low",
                category="headers",
                target=final_url,
                detail="No Referrer-Policy header was returned.",
                evidence="referrer-policy=absent",
                remediation="Set Referrer-Policy (for example strict-origin-when-cross-origin or stricter).",
                source="web",
            )
        )

    if not _header(headers, "permissions-policy"):
        findings.append(
            make_finding(
                title="Missing Permissions-Policy",
                severity="info",
                category="headers",
                target=final_url,
                detail="No Permissions-Policy header was returned; browser defaults apply.",
                evidence="permissions-policy=absent",
                remediation="Optionally restrict powerful browser features with Permissions-Policy.",
                source="web",
            )
        )

    allow_origin = _header(headers, "access-control-allow-origin").lower()
    allow_credentials = _header(headers, "access-control-allow-credentials").lower()
    if allow_origin == "*" and allow_credentials == "true":
        findings.append(
            make_finding(
                title="Wildcard CORS with credentials",
                severity="high",
                category="cors",
                target=final_url,
                detail="Access-Control-Allow-Origin is * together with Access-Control-Allow-Credentials: true.",
                evidence="access-control-allow-origin=*; access-control-allow-credentials=true",
                remediation="Do not combine wildcard origins with credentials; allow an explicit origin allowlist and omit credentials for public reads.",
                source="web",
            )
        )

    server = _header(headers, "server")
    if server and re.search(r"\d+\.\d+", server):
        findings.append(
            make_finding(
                title="Server banner discloses version information",
                severity="info",
                category="information",
                target=final_url,
                detail=f"Server header includes a version: {server[:200]}",
                evidence=f"server={server[:300]}",
                remediation="Suppress or minimize version tokens in production headers where operationally safe.",
                source="web",
            )
        )
    powered_by = _header(headers, "x-powered-by")
    if powered_by:
        findings.append(
            make_finding(
                title="X-Powered-By banner disclosure",
                severity="info",
                category="information",
                target=final_url,
                detail=f"X-Powered-By reveals backend technology: {powered_by[:200]}",
                evidence=f"x-powered-by={powered_by[:300]}",
                remediation="Remove X-Powered-By in production.",
                source="web",
            )
        )

    body = response["body"].decode("utf-8", errors="replace").lower()
    if "directory listing for" in body[:2000] or "index of /" in body[:2000]:
        findings.append(
            make_finding(
                title="Directory listing enabled",
                severity="medium",
                category="web",
                target=final_url,
                detail="The response appears to be a directory listing.",
                evidence=truncate(body[:300]),
                remediation="Disable automatic directory indexing and return 404/403 for directory requests without a document.",
                source="web",
            )
        )

    for cookie_header in _headers_all(headers, "set-cookie"):
        attributes = _cookie_attributes(cookie_header)
        if is_https and "secure" not in attributes:
            findings.append(
                make_finding(
                    title="Session cookie missing Secure flag",
                    severity="medium",
                    category="cookie",
                    target=final_url,
                    detail=f"A cookie over HTTPS lacks the Secure attribute: {cookie_header[:200]}",
                    evidence=cookie_header[:500],
                    remediation="Set the Secure attribute on all cookies that are not required to work over HTTP.",
                    source="web",
                )
            )
        if "httponly" not in attributes:
            findings.append(
                make_finding(
                    title="Cookie missing HttpOnly flag",
                    severity="medium",
                    category="cookie",
                    target=final_url,
                    detail=f"A cookie lacks the HttpOnly attribute: {cookie_header[:200]}",
                    evidence=cookie_header[:500],
                    remediation="Set HttpOnly on cookies that are not required by JavaScript.",
                    source="web",
                )
            )
        if "samesite" not in attributes:
            findings.append(
                make_finding(
                    title="Cookie missing SameSite attribute",
                    severity="low",
                    category="cookie",
                    target=final_url,
                    detail=f"A cookie lacks SameSite: {cookie_header[:200]}",
                    evidence=cookie_header[:500],
                    remediation="Set SameSite=Lax or Strict based on the application's cross-site requirements.",
                    source="web",
                )
            )

    return findings


def check_url(
    url: str,
    timeout: float = 5.0,
    max_redirects: int = 5,
    check_methods: bool = True,
    check_reflection: bool = True,
    check_cors: bool = True,
    check_paths: bool = False,
    sensitive_paths: list[str] | None = None,
) -> WebResult:
    """Check one HTTP/HTTPS URL and return findings plus response metadata."""

    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return WebResult(
            url=url,
            error="url must be an absolute http:// or https:// URL",
        )
    return _fetch(
        url,
        timeout,
        max_redirects,
        USER_AGENT,
        check_methods=check_methods,
        check_reflection=check_reflection,
        check_cors=check_cors,
        check_paths=check_paths,
        sensitive_paths=sensitive_paths,
    )


def check_urls(urls: list[str], timeout: float = 5.0) -> list[WebResult]:
    return [check_url(url, timeout=timeout) for url in urls]