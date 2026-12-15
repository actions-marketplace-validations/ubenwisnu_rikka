# Riwayat Perubahan (Changelog)

Seluruh perubahan pada repositori **Rikka** (`ubenwisnu/rikka`) dicatat dalam berkas ini.

Format mengikuti [Keep a Changelog](https://keepachangelog.com/id-ID/1.1.0/) dan penomoran versi mengikuti [Semantic Versioning](https://semver.org/lang/id/).

---

## [1.1.0] - 2026-12-15

### Ditambahkan
- **Registri Kontrol Resmi (`standards/owasp-wstg-v42.json`)**: Katalog terverifikasi seluruh ID uji **OWASP WSTG v4.2** (`WSTG-INFO`, `CONF`, `IDNT`, `ATHN`, `ATHZ`, `SESS`, `INPV`, `ERRH`, `CRYP`, `BUSL`, `CLNT`, `APIT`) beserta kontrol ekstensi non-WSTG yang jujur (`RIKKA-IDN-01`, `RIKKA-DNS-01`, `RIKKA-NET-01`, `RIKKA-CLNT-01`, `RIKKA-CRYP-01`), divalidasi otomatis oleh CI.
- **Kontrak JSON Schema Formal (`schemas/*.schema.json`)**: Skema JSON Draft 2020-12 untuk `assess.schema.json`, `challenge.schema.json`, `finding.schema.json`, `stress-report.schema.json`, dan `analyst-report.schema.json` dengan status bukti eksplisit (`verified`, `potential`, `observed`, `not_affected`, `inconclusive`).
- **Implementasi Referensi *Deterministic Host Guard* (`examples/RikkaGuard.php` & `examples/rikka_guard.py`)**: Loader otak 6 lapis *fail-closed* dengan *allowlist* agen, validator jalur baca-saja `sanitizeReadOnlyPath()` berbasis multi-dekode URL, penyamaran kredensial deterministik `redactSecrets()`, serta pembungkus `<untrusted_target_telemetry>` yang menetralkan penutup tag dan *beacon* gambar Markdown eksternal.
- **Rangkaian Pengujian Otomatis (`tests/run-tests.py`)**: Uji regresi untuk struktur *frontmatter* 26 dokumen kognitif, kecocokan ID WSTG v4.2, validasi JSON Schema, >20 kasus uji *path traversal*/kata kunci mutasi (`%2e%2e`, *double-encoding*, `//`, segmen destruktif), *fixture* penyamaran rahasia, dan ketahanan *indirect prompt injection* (`MITRE ATLAS AML.T0051`).

### Diperbaiki & Diperkeras
- **Presisi Pemetaan OWASP WSTG v4.2 & Standar Kriptografi**:
  - *Host Header / `X-Forwarded-Host` Injection* dipetakan secara akurat ke **`WSTG-INPV-17`** (*Testing for Host Header Injection*).
  - Eksposur antarmuka admin, BMC/Redfish/iDRAC, dan hipervisor dipetakan ke **`WSTG-CONF-05`** (*Enumerate Infrastructure and Application Admin Interfaces*).
  - Pemeriksaan metode tulis direktori unggah & batas eksekusi FastCGI dipetakan ke **`WSTG-CONF-06`** & **`WSTG-CONF-09`**.
  - Domain modern di luar katalog WSTG v4.2 memakai ID ekstensi eksplisit (`RIKKA-IDN-01`, `RIKKA-DNS-01`, `RIKKA-NET-01`, `RIKKA-CLNT-01`, `RIKKA-CRYP-01`) dan pertukaran kunci pasca-kuantum hibrida `X25519MLKEM768` mengacu pada **NIST FIPS 203 (ML-KEM) + IETF RFC 10024**.
- **Pemisahan Ambang CVE PHP & Aturan Umpan Primer Langsung**: Memisahkan ambang `CVE-2026-109618`/`109619` (`< 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12`) dari `CVE-2026-129289` (`< 8.2.36 / 8.3.37 / 8.4.28 / 8.5.13`), menandainya sebagai contoh referensi bertanggal, dan mewajibkan kueri ke sumber primer langsung (`CISA KEV`, `NIST NVD v2.0`, `OSV.dev`).
- **Penyeragaman YAML *Frontmatter* & Netralitas Platform**: Menyeragamkan atribut `layer` dan `agent` di seluruh 26 berkas kognitif Markdown, menambahkan petunjuk perakitan 6 lapis di setiap `skills/{agent}/SKILL.md`, serta membersihkan istilah spesifik platform/yurisdiksi agar 100% netral vendor dan negara.
- **Pengerasan `scripts/validate.sh` & `scripts/sync-to-project.sh`**: Menghapus pola *hardcoded* sensitif dari skrip validator (digantikan pemindai rahasia generik + opsi berkas lokal `.rikka-leak-patterns` yang diabaikan Git), menambahkan validasi `NAMESPACE`, penolakan *symlink*, mode `--dry-run`, dan pembersihan berkas usang berbasis `.rikka-manifest`.

---

## [1.0.0] - 2026-12-14

### Ditambahkan
- **Arsitektur Otak Kognitif 6 Lapis (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`)** untuk 4 agen spesialis pengujian keamanan dan ketahanan sistem (`stress`, `va`, `pentest`, `analyst`).
- **Gerbang Verifikasi Dua Tahap (*Reviewer → Challenger*)**, **Taksonomi 32 Kelas Serangan Siber (`memorys/attack-taxonomy/MEMORY.md`)**, dan isolasi telemetri **`MITRE ATLAS AML.T0051`** (`<untrusted_target_telemetry>`).
- **Perkakas Instalasi & Validasi CI**: Orkestrator `SKILL.md`, `.claude-plugin/plugin.json`, `scripts/sync-to-project.sh`, `scripts/validate.sh`, dan GitHub Actions `.github/workflows/validate.yml`.
