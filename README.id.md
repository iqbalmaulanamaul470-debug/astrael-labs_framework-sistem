# astrael-labs_framework-sistem

Astrael Labs Framework System (CLI: `astrael`) adalah framework penilaian
sistem berbasis Python standard library untuk pemindaian jaringan, pemeriksaan
HTTP/HTTPS/TLS, audit konfigurasi SSH dan permission, integritas file, deteksi
pola brute force/enumerasi dari log, normalisasi laporan tool (Nuclei/ZAP/Burp/
JSON/CSV), serta brief red team/blue team dari temuan.

Nama tool: `astrael-labs_framework-sistem`
Lokasi proyek: `/root/workspace/astrael-labs_framework-sistem`
Repository: https://github.com/iqbalmaulanamaul470-debug/astrael-labs_framework-sistem
Package: `astrael`
Python: 3.11+ (uji di 3.13), tanpa dependensi runtime `pip`.

## Cakupan

Ini alat nyata, bukan placeholder dan bukan mock untuk core-nya. Demo dan test
memakai socket TCP lokal, server HTTP/HTTPS lokal, file sungguhan, dan log
sungguhan yang diparse.

Bersisi offensive dan defensive, tetapi sengaja non-destructive:

Offensive/recon:
- TCP connect scan (bukan SYN/raw scan) dengan concurrency, timeout, dan banner probe.
- Deteksi layak sederhana: SSH/FTP/SMTP banner, HTTP HEAD, TLS version/cipher.
- Pemeriksaan HTTP: status, redirect, security headers, cookie flags, CORS,
  directory listing, disclosure banner, OPTIONS method, refleksi input benih,
  CORS origin reflection, CSP unsafe directive, dan jalur sensitif opsional.
- Pemeriksaan TLS: trusted/self-signed, versi protokol, cipher, kedaluwarsa.
- Adapter laporan: Nuclei JSON/JSONL, OWASP ZAP JSON, Burp XML, JSON/JSONL
  generik, dan CSV; hasil dinormalkan ke Finding yang sama.
- Brief red/blue: laporan JSON diubah menjadi hipotesis jalur serangan (bukan
  eksekusi), kontrol/deteksi biru, dan checklist validasi manual berizin.

Defensive:
- Audit `sshd_config`: root login, password auth, empty password, MaxAuthTries,
  forwarding, dan algoritma lemah.
- Audit permission file/directory: world-writable, setuid/setgid, private key,
  shadow/gshadow.
- Baseline/verify SHA-256 untuk integritas file (termasuk file baru di root).
- Deteksi log SSH dan HTTP access log: brute force, password spray, success
  setelah failure, path enumeration, sensitive path probe, scanner UA, upload besar
  (JSONL `upload_bytes`).

Yang tidak disertakan: exploit, payload, ransom, credential cracking, malware,
persistence, DoS, atau autentikasi. Itu batas etika/lingkup hukum, bukan
keterbatasan implementation. "Offensive" di sini adalah recon dan audit
non-destructive untuk sistem yang berwenang.

## Quick start

Dari folder proyek:

```bash
cd /root/workspace/astrael-labs_framework-sistem
python3 -m astrael --version
python3 -m astrael demo --output astrael-demo-report.html
```

`make demo` melakukan hal yang sama. `make test` menjalankan 39 test unit/integration.

Contoh:

```bash
# Port scan lokal
python3 -m astrael scan 127.0.0.1 --ports 22,80,443,8080 --json

# Pindai HTTP/HTTPS + header/TLS/cookie/CORS
python3 -m astrael web https://example.com --json

# Scan + cek endpoint web di port umum
python3 -m astrael assess 192.0.2.10 --ports common --authorized

# Audit config SSH
python3 -m astrael audit-ssh /etc/ssh/sshd_config

# Audit permission path
python3 -m astrael audit-perms /etc/ssh /var/www

# Baseline dan verify integritas
python3 -m astrael baseline create baseline.json /etc/ssh /var/www
python3 -m astrael baseline verify baseline.json

# Deteksi log
python3 -m astrael detect /var/log/auth.log /var/log/nginx/access.log

# Normalisasi laporan tool menjadi temuan Astrael
python3 -m astrael intake nuclei.json zap.json burp.xml findings.csv

# Brief red/blue dari laporan JSON
python3 -m astrael brief report.json --output brief.md
```

Untuk target non-loopback, `scan`/`assess` menuntut `--authorized` sebagai
deklarasi eksplisit. Flag ini tidak membuktikan legalitas; pengguna bertanggung
jawab atas izin dan hukum yang berlaku.

### Framework output dan brief

`intake` membaca laporan lokal dari Nuclei, OWASP ZAP, Burp, JSON/JSONL generik,
dan CSV, lalu menormalkan temuan ke model Astrael. Ini adapter pelaporan/triage,
bukan executor: tool tidak memanggil Metasploit/Nuclei/Burp dan tidak menjalankan
module/exploit apa pun. `brief` membaca laporan JSON dan menghasilkan narasi
red team (hipotesis, bukan eksekusi) plus kontrol/deteksi biru dan checklist
validasi manual berizin.

Output JSON bisa ditulis ke file:

```bash
python3 -m astrael web https://example.com --json --output report.json
python3 -m astrael web https://example.com --output report.html
```

Format output ditentukan dari ekstensi: `.json`, `.md`, `.html`, `.txt`.
`--fail-on high` akan exit 1 jika ada finding minimal high; berguna untuk CI.
Contoh:

```bash
python3 -m astrael assess 192.0.2.10 --authorized --fail-on high
```

## Demo

`make demo` atau:

```bash
python3 -m astrael demo --output astrael-demo-report.html
```

Demo menjalankan:
- server HTTP dan HTTPS self-signed lokal di 127.0.0.1;
- listener SSH lokal dengan banner;
- scan port live;
- pemeriksaan HTTP/TLS/headers/cookie/CORS;
- audit `sshd_config` lemah;
- audit permission world-writable/private key;
- baseline SHA-256 lalu perubahan file;
- log sintetis dengan brute force, spray, success setelah failure, path scan,
  sensitive path probe, dan scanner UA.

Hasil terakhir di lingkungan ini: exit 0, 3 port lokal terbuka, 51 finding
(12 high, 21 medium, 10 low, 8 info), 6 alert deteksi, dan integrity summary
`modified=1`. Angka bisa bergeser sedikit tergantung waktu/kondisi sertifikat,
sedangkan alur dan PASS/FAIL tidak.

Report HTML self-contained tersedia di path `--output`.

## Struktur

```text
astrael/
  cli.py        command line, exit codes, output
  recon.py      TCP connect scan, banner, HTTP HEAD, TLS probe
  web.py        HTTP redirect/headers/cookies/CORS/directory listing/TLS
  audit.py      sshd_config, permission, SHA-256 baseline/verify
  detect.py     parser syslog/APACHE/JSONL dan sliding-window detection
  ingest.py    normalisasi Nuclei/ZAP/Burp/JSON/CSV
  brief.py     narasi red team/blue team dari laporan JSON
  pipeline.py   orkestrasi scan + web
  report.py     renderer text/markdown/HTML/JSON
  demo.py       demo end-to-end lokal
tests/          39 test: socket, HTTP/TLS, audit, deteksi, laporan, brief, CLI, demo
Makefile        test, demo, clean
pyproject.toml package metadata dan entry point `astrael`
```

## Verifikasi

Perintah yang dijalankan:

```bash
make test
make demo
```

Hasil terverifikasi di lingkungan ini:

```text
make test: Ran 39 tests ... OK
make demo: PASS
  open local ports: 3
  findings: 51 (12 high, 21 medium, 10 low, 8 info)
  detection alerts: 6 (parsed_events=38)
  integrity: modified=1
```

Test mencakup:
- scan socket live dan port closed;
- HTTP weak vs secure, HTTPS self-signed, invalid URL, OPTIONS/TRACE/PUT,
  refleksi input benih, CORS origin reflection, CSP unsafe, jalur sensitif opsional;
- SSH config lemah, permission world-writable/private key, baseline modified/added/missing;
- deteksi brute force/spray/success-after-failure/path scan/sensitive probe/scanner UA/large upload, dan log bersih tanpa alert;
- adapter Nuclei/ZAP/Burp/CSV, error format tidak didukung, CLI intake JSON;
- brief red/blue dan CLI `--output`;
- renderer HTML escaping dan write JSON/HTML;
- CLI scan/web/assess/detect/audit-perms/baseline/version, gate
  `--authorized`, `--fail-on high`, flag web baru;
- demo end-to-end.

## Batasan dan keandalan

- TCP connect scan butuh hak network normal; tidak melakukan SYN scan, OS
  fingerprint, atau deteksi service yang akurat penuh. Banner adalah hint, bukan
  versi resmi.
- Web check hanya GET/redirect terbatas; tidak ada crawl otomatis, authenticated
  scan, atau uji kerentanan ter-autentikasi. Hasil bukan laporan DAST penuh.
- Audit SSH tidak meneluri `Include` dan blok `Match`; tool memberi catatan dan
  menyarankan `sshd -T` untuk konfigurasi efektif.
- Permission audit path-scoped, tidak mengikuti symlink, dan bisa berhenti di
  `--max-files`. Simpan baseline di luar root yang di-scan agar file baseline
  tidak melaporkan sebagai "added".
- Integritas membandingkan SHA-256 isi; perubahan metadata/permission tidak
  terdeteksi sebagai modifikasi konten.
- Deteksi adalah heuristik sliding window. Threshold bisa menaikkan/false positive
  pada traffic legitimate; tuning diperlukan. Format log tidak semua dimuat.
- `intake` mendukung Nuclei JSON/JSONL, ZAP JSON, Burp XML, JSON/JSONL generik,
  dan CSV; format/export tool lain tidak semua diparse. Normalisasi bergantung
  pada field yang dikenal; hasil tetap perlu tinjau manual.
- `brief` adalah narasi keputusan, bukan eksekusi exploit atau bukti validasi.
  Brief tidak menjalankan tool eksploit dan tidak menggantikan pentest/DAST.
- Tidak ada panggilan API eksternal dan tidak ada data target dalam repo.
- Demo/test memakai `openssl` untuk membuat sertifikat self-signed. Core tidak
  butuh dependensi pip; jika `openssl` tidak ada, demo bisa melewati HTTPS dan
  test TLS akan perlu penyesuaian.

## Etika dan izin

Gunakan hanya pada sistem yang Anda miliki atau yang Anda punya izin tertulis
untuk diuji. Active scan terhadap host non-loopback memerlukan `--authorized`.
Tool ini tidak melakukan verifikasi izin dan tidak menghapus tanggung jawab
hukum/polytika organisasi. Jangan expose API/demo ke internet tanpa
autentikasi dan kontrol jaringan.

## Dokumen

- `README.id.md` — dokumen utama bahasa Indonesia.
- `README.md` — ringkasan bahasa Inggris.
- `docs/security-model.md` — ancaman, batas, dan kepatuhan.
- `docs/verification.md` — hasil dan cara reproduce.