# Astrael Labs Framework System

Astrael Labs Framework System (`astrael`) is a standard-library-only Python
assessment framework for authorized network reconnaissance, HTTP/HTTPS/TLS
checks, SSH configuration and permission audits, file-integrity verification,
and log-based detection.

Repository: https://github.com/iqbalmaulanamaul470-debug/astrael-labs_framework-sistem

It is a working tool, not a placeholder: the core performs real TCP connects,
HTTP/TLS handshakes, file hashing, permission checks, and log parsing. The demo
uses live local servers and synthetic weak configuration/log data.

## Scope

Offensive/reconnaissance (non-destructive):

- TCP connect scan with concurrency/timeouts, banner probes, HTTP HEAD, and TLS handshake hints.
- HTTP checks: redirects, security headers, cookie flags, CORS, directory listings, banner disclosure, OPTIONS methods, benign reflection probes, CORS origin reflection, CSP unsafe directives, and optional sensitive-path checks.
- TLS checks: certificate trust/self-signed status, protocol version, cipher, expiry.
- Report ingestion: Nuclei JSON/JSONL, OWASP ZAP JSON, Burp XML, generic JSON/JSONL, and CSV, normalized into the same Finding model.
- Red/blue brief: a report JSON becomes attack hypotheses (not execution), defensive/detection guidance, and a manual authorized-validation checklist.

Defensive:

- `sshd_config` auditing (root login, passwords, empty passwords, MaxAuthTries, forwarding, weak algorithms).
- Permission auditing (world-writable files/directories, setuid/setgid, private keys, shadow/gshadow).
- SHA-256 baseline/verification, including new files under baseline roots.
- Log detection for SSH brute force/spray, success after failures, HTTP path enumeration, sensitive path probes, scanner user-agents, and large JSONL uploads.

Not included: exploits, payloads, ransomware, credential cracking, malware,
persistence, DoS, or authenticated attack chains. This is an assessment and
hardening framework for systems you own or are explicitly authorized to test.

## Quick start

```bash
cd /root/workspace/astrael-labs_framework-sistem
python3 -m astrael --version
python3 -m astrael demo --output astrael-demo-report.html
```

Commands:

```bash
python3 -m astrael scan 127.0.0.1 --ports 22,80,443,8080 --json
python3 -m astrael web https://example.com --json
python3 -m astrael assess 192.0.2.10 --ports common --authorized
python3 -m astrael audit-ssh /etc/ssh/sshd_config
python3 -m astrael audit-perms /etc/ssh /var/www
python3 -m astrael baseline create baseline.json /etc/ssh /var/www
python3 -m astrael baseline verify baseline.json
python3 -m astrael detect /var/log/auth.log /var/log/nginx/access.log
python3 -m astrael intake nuclei.json zap.json burp.xml findings.csv
python3 -m astrael brief report.json --output brief.md
```

Non-loopback active checks require `--authorized`. That flag is a declaration,
not legal proof. `--fail-on high` makes CI exit nonzero for high/critical findings.

### Framework reports and brief

`intake` reads local Nuclei, OWASP ZAP, Burp, generic JSON/JSONL, and CSV reports
and normalizes findings into the Astrael model. It is a report/triage adapter,
not an executor: it does not call Metasploit/Nuclei/Burp or run modules/exploits.
`brief` reads a report JSON and produces red-team hypotheses (not execution),
blue-team controls/detection guidance, and a manual authorized-validation checklist.

Output formats: `.json`, `.md`, `.html`, `.txt`; use `--json` for stdout JSON.

## Verification

```bash
make test
make demo
```

Observed on this workspace:

```text
make test: Ran 39 tests ... OK
make demo: PASS
  open local ports: 3
  findings: 51 (12 high, 21 medium, 10 low, 8 info)
  detection alerts: 6 (parsed_events=38)
  integrity: modified=1
```

Counts can shift with certificate timing/environment; the demo PASS/FAIL gate
checks live ports, high/medium findings, detection alerts, and an integrity change.

See `docs/verification.md` for the exact run records and `docs/security-model.md`
for scope, limits, and safety model.