# Riwayat Perubahan (Changelog)

Seluruh perubahan pada repositori **Rikka** (`ubenwisnu/rikka`) dicatat dalam berkas ini.

Format mengikuti [Keep a Changelog](https://keepachangelog.com/id-ID/1.1.0/) dan penomoran versi mengikuti [Semantic Versioning](https://semver.org/lang/id/).

---

## [1.2.0] - 2026-12-15

### Ditambahkan
- **Sumber Tunggal Token Mutatif (`standards/mutating-tokens.json`)**: Daftar terpusat 35 token aksi destruktif/administratif dan 14 *substring* tergabung yang dibaca secara identik oleh guard PHP, Python, dan TypeScript dengan uji paritas otomatis.
- **Spesifikasi & Skema Skor Postur 6 Domain (`standards/posture-scoring.json` & `schemas/posture.schema.json`)**: Dokumentasi transparan bobot 6 domain (`0–100`, Grade `A+` s.d. `F`) beserta 3 aturan *Hard-Cap* (`HC-KEV-OR-CRITICAL`, `HC-OOB-MGMT-OR-HIGH`, `HC-VENDOR-NEGLIGENCE`).
- **Adaptor TypeScript Penuh (`examples/rikkaGuard.ts`) & *Request Policy Guard* (`validateReadOnlyRequest`)**: Implementasi referensi setara di PHP, Python, dan TypeScript yang mengikat metode HTTP (`GET`/`HEAD`/`OPTIONS`), skema (`http`/`https`), *host allowlist*, blokir IP privat/loopback/cloud metadata (`169.254.169.254`), dan sanitasi jalur baca-saja.
- **Studi Kasus *End-to-End* Teranonimisasi (`examples/case-study-walkthrough.md`)**: Contoh lengkap alur penilaian dari telemetri tersanitasi → `assess` → `challenge` → `finding` → `posture` → `analyst` yang divalidasi langsung terhadap Draft 2020-12 JSON Schema di CI.
- **Tata Kelola Repositori & *Threat Model***: Penambahan `.github/CODEOWNERS` dan perluasan model ancaman operasional, aturan minimalisasi data `/.env`, panduan CSP sisi *render*, serta batasan yang diketahui pada `SECURITY.md`.

### Diperbaiki & Diperkeras
- **Redaksi Kredensial Struktural Pra-JSON (`sanitizeStructure`)**: Memperbaiki celah redaksi pada objek/array JSON (`{"password": "..."}`, `{"api_key": "..."}`, `Cookie`/`Set-Cookie`) dengan meredaksi struktur rekursif berdasarkan nama *key* **sebelum** serialisasi JSON, disertai penambahan pola Stripe (`sk_live_*`/`rk_live_*`), Google (`AIza*`), dan kredensial URL/DSN (`postgres://user:pass@host`), `JSON_THROW_ON_ERROR`, serta batas ukuran *field*/telemetri (`maxFieldLength`, `maxPayloadBytes`).
- **Penutupan Celah Traversal `.rikka-manifest` & *Symlink Containment***: `scripts/sync-to-project.sh` kini memvalidasi setiap baris `.rikka-manifest` terhadap pola ketat `^(souls|rules|skills|styles|workflows|memorys)/<namespace>/[A-Za-z0-9._/-]+\.md$` dan memeriksa *canonical parent path* sebelum menghapus berkas usang; `assembleSystemPrompt()` di ketiga bahasa menolak *symlink* dan memeriksa *canonical containment* di bawah `projectRoot`.
- **Deteksi *camelCase* & Kata Gabungan pada `sanitizeReadOnlyPath()`**: Menutup celah `/deleteUser`, `/api/userdelete`, `/logoff`, `/cache/clear`, `/system/restart`, `/app/shutdown`, `/admin/disable`, dan `/account/deactivate`, serta mendukung parameter *prefix allowlist* opsional.
- **Netralisasi *Beacon* Eksfiltrasi Diperluas**: Menutup `<img ...>`, `![x](<https://...>)`, gambar referensi `![x][1]`, dan definisi tautan referensi di samping kontrol `CSP img-src 'self'` pada sisi penampil laporan.
- **Bukti Kondisional Wajib & Validasi Instans Draft 2020-12 (`schemas/`)**: `challenge.schema.json` kini mewajibkan `evidence_state: "verified"`, `confidence`, dan `evidence_refs` (`minItems: 1`) saat `verdict == "confirmed"`; `finding.schema.json` mendukung objek *evidence provenance* (`sha256`, `tool`, `collected_at`, `redacted`); `analyst-report.schema.json` memperketat tipe properti; `assess.schema.json` memakai *negative lookahead* terhadap `..`, `//`, dan token mutatif.
- **Ketepatan Semantik WSTG, Pengerasan CI & Pemindai *Prompt-Injection* Markdown**: Menghapus pencantuman `WSTG-ATHN-01` dari topik OIDC/Passkey (`RIKKA-IDN-01`), menge-pin SHA commit seluruh GitHub Actions dengan `permissions: contents: read` + `jsonschema==4.23.0` + Node 22 + PHP 8.4 + dukungan `secrets.RIKKA_CUSTOM_LEAK_REGEX`, memperjelas disklaimer sertifikasi persona AI di `SOUL.md`/`README.md`, serta menambahkan pemindaian otomatis seluruh berkas Markdown terhadap sisipan *prompt injection* tersembunyi.

---

## [1.1.0] - 2026-12-15

### Ditambahkan
- **Registri Kontrol Resmi (`standards/owasp-wstg-v42.json`)**, **5 JSON Schema Draft 2020-12 awal (`schemas/`)**, **implementasi awal `RikkaGuard` (PHP & Python)**, serta **rangkaian pengujian unit (`tests/run-tests.py`)**.
- Koreksi ID OWASP WSTG v4.2 (`WSTG-INPV-17`, `WSTG-CONF-05`, `WSTG-CONF-06`/`09`, `RIKKA-*`), rujukan ganda **NIST FIPS 203 + IETF RFC 10024**, pemisahan ambang `CVE-2026-129289`, dan penyeragaman YAML *frontmatter* 26 berkas kognitif.

---

## [1.0.0] - 2026-12-14 *(Digantikan oleh Baseline Bersih v1.1.0+)*

### Catatan Riwayat
- Prototipe perdana arsitektur kognitif 6 lapis (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`) dan taksonomi 32 kelas serangan siber. Riwayat Git prototipe `v1.0.0` telah digantikan oleh repositori *clean baseline* sejak `v1.1.0`.
