# Security model

## Purpose

Astrael is an authorized assessment and hardening framework. It supports
defensive auditing and non-destructive reconnaissance. It is not an exploit
framework, malware, or a denial-of-service tool.

## Authorization and safe defaults

- Loopback targets (`localhost`, `127.0.0.1`, `::1`) are treated as local lab
  targets and do not require `--authorized`.
- Any other host requires `--authorized` for `scan` and `assess`.
- `--authorized` is an operator declaration; Astrael cannot verify consent or
  legal authority. The operator remains responsible for authorization, scope,
  and applicable law/policy.
- Active behavior is limited to TCP connects, optional banner reads, HTTP GET
  with manual redirects (default max 5), optional OPTIONS method checks, a
  benign unique reflection marker, an Origin reflection check, and optional
  sensitive-path probes (`--check-paths`). There are no POST, login attempts,
  exploit payloads, or denial-of-service load generators. The reflection probe
  uses a random marker and only inspects response bodies; sensitive-path probes
  are off by default.

## Data and reports

- The tool is offline; it does not phone home or use external services.
- `intake` reads local report files only: Nuclei JSON/JSONL, ZAP JSON, Burp
  XML, generic JSON/JSONL, and CSV. It does not call exploit frameworks or
  execute their modules.
- `brief` renders a decision-support narrative from a local report JSON; it
  does not execute exploits or produce proof-of-concept code.
- Reports can contain target URLs, IPs, paths, headers, certificate details, and
  file paths. Treat reports as sensitive: store them with restrictive
  permissions (for example `umask 077` or an ACL-limited directory).
- Log ingestion can process sensitive operational data. Do not feed logs that
  contain credentials, tokens, or personal data unless that is within policy.
  The detector logs only parsed fields and alert metadata in reports.
- The demo and tests use synthetic data and RFC 5737 documentation addresses
  (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24). No real credentials are used.

## Trust boundaries and limitations

- The tool is not a full SIEM, DAST scanner, credentialed vulnerability
  scanner, or exploit validation platform. Results are indicators requiring
  analyst confirmation.
- TCP connect scanning is unprivileged and cannot see filtered SYN behavior
  identically to raw scanning. Banners are hints, not authoritative versions.
- HTTP checks are shallow GET/redirect checks; they do not crawl, authenticate,
  or test business-logic flaws.
- SSH config parsing does not follow `Include` or evaluate `Match` blocks; it
  emits a parsing-limitation finding and recommends `sshd -T` for effective
  configuration. Values are first-match, similar to sshd's first-obtained-value
  behavior for simple configs.
- Permission audits are path-scoped, skip symlinks, and stop at `max_files`.
  Symlink targets and mount namespaces need manual review.
- Integrity baselines hash content. Metadata/permission changes are not content
  changes. Store baselines outside scanned roots, otherwise the baseline file
  can appear as an added file. SHA-256 is used for integrity, not as a
  replacement for access control or signing.
- Detection thresholds are heuristics. Legitimate traffic can trigger alerts;
  attackers can evade naive patterns. Tune windows/thresholds and enrich with
  endpoint/identity/packet telemetry.
- Log parser support is intentionally explicit: sshd-style syslog, common
  combined access logs, and JSONL with recognized fields. Unknown formats are
  reported as unparsed lines/errors rather than silently guessed.
- Report ingestion supports Nuclei JSON/JSONL, ZAP JSON, Burp XML, generic
  JSON/JSONL, and CSV. Other tool exports may not be parsed; unknown or
  malformed files are reported as errors rather than silently guessed.

## Operational safeguards

- Keep reports and baselines out of web roots and version control.
- Run scans from a controlled network position; obey rate/concurrency limits.
- Review changes before applying remediation; test SSH/config changes with
  `sshd -t` and a maintenance window.
- Do not disable TLS verification in production to silence findings; fix the
  trust chain instead.
- The demo binds only to 127.0.0.1 and stops its servers afterward.

## Explicit non-goals

- Exploit development or exploitation.
- Calling into exploit frameworks, executing their modules, or producing
  weaponized payloads.
- Credential cracking, brute-force tooling, or password auditing.
- Malware, persistence, evasion, or data exfiltration.
- Automated attack chains against third-party systems.
- Replacing legal authorization, change management, or professional remediation.