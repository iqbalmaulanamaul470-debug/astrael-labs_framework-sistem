# Verification record

Environment: Linux, Python 3.13.5, OpenSSL 3.5.10, project root
`/root/workspace/astrael-labs_framework-sistem`.

## Test suite

Command:

```bash
make test
```

Observed result:

```text
Ran 39 tests in ~9-10s
OK
```

Coverage:

- TCP connect scan against a live banner-bearing listener and a closed port.
- Port parsing (common, ranges, invalid bounds).
- HTTP checks: weak CORS/cookies/headers/directory listing, secure endpoint,
  HTTPS self-signed trust failure, invalid URL, OPTIONS/TRACE/PUT, benign
  reflection, CORS origin reflection, CSP unsafe directives, and optional
  sensitive paths.
- SSH config weak settings and missing file.
- Permission audit: world-writable file/directory and private key exposure.
- Integrity baseline: modified, added, and missing files.
- Detection: SSH brute force/spray/success-after-failure, HTTP path scan,
  sensitive path probe, scanner UA, JSONL large upload, and a clean log with
  no alerts.
- Ingestion: Nuclei JSON/JSONL, ZAP JSON, Burp XML, generic JSON/CSV,
  unsupported-format errors, and CLI intake JSON.
- Brief: red/blue sections, manual-validation checklist, and CLI `--output`.
- Report renderers: text/Markdown/HTML, JSON summary, HTML escaping.
- CLI: scan JSON, assess JSON, detect JSON, audit-perms JSON,
  non-loopback authorization gate, web JSON and new web flags,
  baseline create/verify, `--fail-on high`, and `--version`.
- End-to-end demo: live HTTP/HTTPS/SSH listeners, scan, web/TLS checks,
  SSH/permission audits, integrity change, and log detection.

## Demo

Command:

```bash
make demo
```

Observed result (last run):

```text
Open local ports observed: 38223, 40259, 42909
Findings: total=51 critical=0 high=12 medium=21 low=10 info=8
Detection alerts: 6 parsed_events=38
Integrity summary: checked=1 modified=1 missing=0 added=0
[demo] PASS: live TCP, HTTP/TLS, config/permission, integrity, and log-detection paths executed.
```

Exit code: 0. The demo starts ephemeral local servers, creates a self-signed
certificate with `openssl`, scans them, audits weak synthetic config/permissions,
tampers with a baselined file, and detects patterns in a synthetic auth/access
log. The core logic is real; the demo data is synthetic.

## GitHub verification

Repository: https://github.com/iqbalmaulanamaul470-debug/astrael-labs_framework-sistem

Verified from a fresh shallow clone:

```bash
git clone --depth 1 https://github.com/iqbalmaulanamaul470-debug/astrael-labs_framework-sistem.git
cd astrael-labs_framework-sistem
make test
make demo
```

Observed:

```text
Ran 39 tests in ~10-18s
OK

Findings: total=51 critical=0 high=12 medium=21 low=10 info=8
Detection alerts: 6 parsed_events=38
Integrity summary: checked=1 modified=1 missing=0 added=0
[demo] PASS: live TCP, HTTP/TLS, config/permission, integrity, and log-detection paths executed.
```

## Reproduce

```bash
cd /root/workspace/astrael-labs_framework-sistem
make clean
make test
make demo
```

`make clean` removes the demo report and Python caches. The demo writes
`astrael-demo-report.html` by default.

## Notes

- Finding counts can vary slightly with certificate expiry timing and runtime
  conditions. The demo's exit code remains the functional gate: it requires at
  least two local ports, high and medium findings, at least three detection
  alerts, and exactly one modified baselined file.
- Tests use ephemeral ports and temporary directories; they do not depend on a
  specific free port or external network.