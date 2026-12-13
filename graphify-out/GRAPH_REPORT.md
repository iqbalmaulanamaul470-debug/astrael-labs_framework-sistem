# Graph Report - astrael-labs_framework-sistem  (2026-12-13)

## Corpus Check
- 26 files · ~14,410 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 2 file(s) not represented in the graph (top: (none) 2)

## Summary
- 313 nodes · 806 edges · 16 communities (13 shown, 3 thin omitted)
- Extraction: 95% EXTRACTED · 5% INFERRED · 0% AMBIGUOUS · INFERRED: 38 edges (avg confidence: 0.92)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- pipeline.py
- recon.py
- detect.py
- web.py
- models.py
- main
- cli.py
- demo.py
- run_demo
- astrael-labs_framework-sistem
- Security model
- Verification record
- DemoHandler
- Astrael Labs Framework System
- astrael-labs-framework-system

## God Nodes (most connected - your core abstractions)
1. `run_demo()` - 27 edges
2. `Finding` - 23 edges
3. `make_finding()` - 20 edges
4. `Report` - 17 edges
5. `scan_host()` - 16 edges
6. `check_url()` - 16 edges
7. `verify_baseline()` - 15 edges
8. `write_report()` - 15 edges
9. `build_parser()` - 14 edges
10. `main()` - 14 edges

## Surprising Connections (you probably didn't know these)
- `ReportTests` --uses--> `Report`  [INFERRED]
  tests/test_report.py → astrael/models.py
- `test_parse_ports_common_and_ranges()` --calls--> `parse_ports()`  [EXTRACTED]
  tests/test_recon.py → astrael/recon.py
- `test_parse_ports_invalid()` --calls--> `parse_ports()`  [EXTRACTED]
  tests/test_recon.py → astrael/recon.py
- `test_scan_closed_port()` --calls--> `scan_host()`  [EXTRACTED]
  tests/test_recon.py → astrael/recon.py
- `verify_baseline()` --uses--> `Finding`  [INFERRED]
  astrael/audit.py → astrael/models.py

## Import Cycles
- None detected.

## Communities (16 total, 3 thin omitted)

### Community 0 - "pipeline.py"
Cohesion: 0.10
Nodes (21): _algorithm_finding(), audit_permissions(), audit_ssh_config(), _check_path(), _looks_private_key(), _parse_ssh_config(), dedupe_findings(), Finding (+13 more)

### Community 1 - "recon.py"
Cohesion: 0.09
Nodes (14): HostResult, PortResult, _banner_text(), _check_port(), parse_ports(), _probe_banner(), _resolve_first_address(), scan_host() (+6 more)

### Community 2 - "detect.py"
Cohesion: 0.11
Nodes (17): _alert(), detect_events(), detect_file(), _is_sensitive_path(), _json_event(), parse_line(), _parse_timestamp(), _public() (+9 more)

### Community 3 - "web.py"
Cohesion: 0.13
Nodes (18): TlsInfo, WebResult, truncate(), _cert_datetime(), check_url(), check_urls(), _cookie_attributes(), _decode_cert_pem() (+10 more)

### Community 4 - "models.py"
Cohesion: 0.15
Nodes (12): iso_now(), Report, severity_counts(), sort_findings(), utc_now(), _counts(), render_html(), render_markdown() (+4 more)

### Community 5 - "main"
Cohesion: 0.12
Nodes (7): main(), _make_self_signed(), make_self_signed(), start_http(), start_tls(), stop_http(), CliTests

### Community 6 - "cli.py"
Cohesion: 0.27
Nodes (17): build_parser(), _build_report(), cmd_assess(), cmd_audit_perms(), cmd_audit_ssh(), cmd_baseline_create(), cmd_baseline_verify(), cmd_demo() (+9 more)

### Community 7 - "demo.py"
Cohesion: 0.11
Nodes (9): _apache(), _BannerListener, _build_log(), DemoHandler, RunningHTTPServer, _start_banner(), _start_http(), _start_tls() (+1 more)

### Community 8 - "run_demo"
Cohesion: 0.16
Nodes (8): _collect_targets(), create_baseline(), _sha256(), verify_baseline(), run_demo(), IntegrityTests, PermissionAuditTests, DemoTests

### Community 9 - "astrael-labs_framework-sistem"
Cohesion: 0.20
Nodes (9): astrael-labs_framework-sistem, Batasan dan keandalan, Cakupan, Demo, Dokumen, Etika dan izin, Quick start, Struktur (+1 more)

### Community 10 - "Security model"
Cohesion: 0.25
Nodes (7): Authorization and safe defaults, Data and reports, Explicit non-goals, Operational safeguards, Purpose, Security model, Trust boundaries and limitations

### Community 11 - "Verification record"
Cohesion: 0.33
Nodes (5): Demo, Notes, Reproduce, Test suite, Verification record

### Community 13 - "Astrael Labs Framework System"
Cohesion: 0.40
Nodes (4): Astrael Labs Framework System, Quick start, Scope, Verification

## Knowledge Gaps
- **1 isolated node(s):** `astrael-labs-framework-system`
  These have ≤1 connection - possible missing edges or undocumented components. (Counts symbols only; 77 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **3 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `main()` connect `main` to `run_demo`, `cli.py`?**
  _High betweenness centrality (0.052) - this node is a cross-community bridge._
- **Are the 13 inferred relationships involving `Finding` (e.g. with `_algorithm_finding()` and `audit_permissions()`) actually correct?**
  _`Finding` has 13 INFERRED edges - model-reasoned connections that need verification._
- **What connects `astrael-labs-framework-system` to the rest of the system?**
  _1 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `pipeline.py` be split into smaller, more focused modules?**
  _Cohesion score 0.10384615384615385 - nodes in this community are weakly interconnected._
- **Why does `scan_host()` connect `recon.py` to `run_demo`, `pipeline.py`, `cli.py`, `demo.py`?**
  _High betweenness centrality (0.046) - this node is a cross-community bridge._
- **Should `recon.py` be split into smaller, more focused modules?**
  _Cohesion score 0.0873015873015873 - nodes in this community are weakly interconnected._
- **Why does `run_demo()` connect `run_demo` to `pipeline.py`, `recon.py`, `detect.py`, `web.py`, `models.py`, `main`, `cli.py`, `demo.py`?**
  _High betweenness centrality (0.040) - this node is a cross-community bridge._