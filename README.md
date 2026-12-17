<p align="center">
  <a href="https://github.com/ubenwisnu/rikka">
    <img src=".github/assets/hero-banner.webp" width="100%" alt="Rikka — Kerangka Kognitif 6 Lapis untuk Security Audit Testing">
  </a>
</p>

<p align="center">
  <strong><a href="#mulai-cepat">Mulai Cepat</a></strong> &nbsp;·&nbsp;
  <a href="#prasyarat--tool-yang-dibutuhkan">Prasyarat &amp; Tool</a> &nbsp;·&nbsp;
  <a href="#arsitektur-otak-6-lapis--anggaran-token">Otak 6 Lapis</a> &nbsp;·&nbsp;
  <a href="#empat-agen-spesialis">4 Agen Spesialis</a> &nbsp;·&nbsp;
  <a href="#taksonomi-serangan-siber">Taksonomi</a> &nbsp;·&nbsp;
  <a href="#integrasi-ke-aplikasi--pipeline">Integrasi &amp; Guard</a> &nbsp;·&nbsp;
  <a href="examples/case-study-walkthrough.md">Studi Kasus</a> &nbsp;·&nbsp;
  <a href="MINDMAP.md">Mindmap</a> &nbsp;·&nbsp;
  <a href="rikka-skills.json">Manifest</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">v1.5.2</a> &nbsp;·&nbsp;
  <a href="README.en.md">English</a>
</p>

<p align="center">
  <a href="https://github.com/ubenwisnu/rikka/actions/workflows/validate.yml"><img src="https://github.com/ubenwisnu/rikka/actions/workflows/validate.yml/badge.svg" alt="Validasi CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/lisensi-MIT-228AD6.svg?style=flat-square" alt="Lisensi MIT"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/rilis-v1.5.2-EC1B7C.svg?style=flat-square" alt="Rilis v1.5.2"></a>
  <a href="#mulai-cepat--integrasi-4-bahasa"><img src="https://img.shields.io/badge/host_guard-Python%20%7C%20PHP%20%7C%20TS%20%7C%20Go-7B2CBF.svg?style=flat-square" alt="Host Guard 4 Bahasa"></a>
  <a href="evals/cases.jsonl"><img src="https://img.shields.io/badge/evals-60_rubrik_evaluasi-228AD6.svg?style=flat-square" alt="60 Rubrik Evaluasi"></a>
  <a href="memorys/attack-taxonomy/MEMORY.md"><img src="https://img.shields.io/badge/taksonomi-32_kelas_serangan-EC1B7C.svg?style=flat-square" alt="Taksonomi 32 Kelas Serangan"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/eksekusi-non--destruktif-0D9488.svg?style=flat-square" alt="Eksekusi Non-Destruktif"></a>
  <a href="https://github.com/sponsors/ubenwisnu"><img src="https://img.shields.io/badge/sponsor-%E2%9D%A4-EA4AAA.svg?style=flat-square" alt="GitHub Sponsors"></a>
  <a href="https://trakteer.id/ubenwisnu"><img src="https://img.shields.io/badge/trakteer-support-BE1E2D.svg?style=flat-square" alt="Trakteer"></a>
</p>

---

**Rikka** (*六花*, enam kelopak kristal) adalah **kerangka pengetahuan dan kontrak kognitif sumber terbuka (MIT)** untuk **Security Audit Testing** yang terotorisasi, berbasis bukti (*evidence-gated*), dan non-destruktif. Rikka memisahkan penalaran audit ke dalam **6 lapis kognitif** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`) untuk **4 agen spesialis**—uji beban (`stress`), asesmen kerentanan (`va`), uji penetrasi aman (`pentest`), dan sintesis eksekutif (`analyst`)—lengkap dengan **registri OWASP WSTG v4.2**, **mesin skor postur 6 domain + Model Evaluasi Adil 4-Dimensi (`RIKKA-ARCH-01`: Kelas Aset `C0`–`C3`, Dual-Axis Higiene Kerentanan `N/A != 100%` × Kematangan Rekayasa `L0`–`L3`, Ketahanan Ancaman Otomatis/AI, serta Vonis Objektif *Rebuild vs Refactor vs Patch*)**, **8 JSON Schema Draft 2020-12**, **60 skenario evaluasi perilaku + *eval harness* + orkestrator referensi *end-to-end***, serta ***deterministic host guard* & transpor HTTP atomik setara di PHP, Python, TypeScript, dan Go**.

> **Bahasa / Language:** Dokumentasi penuh berbahasa Inggris tersedia di **[`README.en.md`](README.en.md)**.

### Mulai Cepat (30 Detik)

```bash
# 1. Pasang sebagai skill agen AI (Claude Code, Antigravity, Cursor, Gemini CLI, Codex)
npx skills add ubenwisnu/rikka

# 2. Atau sinkronkan penuh 26 berkas kognitif + schemas/ + standards/ ke proyek Anda (pemeriksaan symlink seluruh ancestor)
./scripts/sync-to-project.sh /path/ke/proyek-anda --all-dirs

# 3. Validasi penuh 4 bahasa (Python + PHP + Node.js + Go) + 24 uji regresi, 4D maturity, DNS pinning, TLS SNI, multi-IP fallback & redaksi
RIKKA_REQUIRE_ALL=1 ./scripts/validate.sh

# 4. Coba Pipeline Kolektor & Opsional LLM Referensi (self-test lokal tanpa ketergantungan eksternal)
python3 examples/minimal_orchestrator.py --self-test

# 5. Jalankan 60 skenario evaluasi perilaku + penilai rubrik otomatis (mode CI, mock, atau live LLM)
python3 evals/run_evals.py && python3 evals/run_evals.py --provider mock
```

Berkas kognitif Rikka dapat dipasang sebagai *skill* di **Claude Code, Google Antigravity, Cursor, Gemini CLI, dan OpenAI Codex**, maupun dirakit secara *fail-closed* dan *symlink-safe* oleh platform pengujian keamanan atau *pipeline* CI/CD Anda.

> **Prinsip utama:** AI menyusun hipotesis, menyaring *noise*, dan merangkum dampak bisnis, namun **keputusan keamanan kritis—validasi request/DNS/port, integritas bukti ber-SHA-256, dan perhitungan skor postur—ditegakkan secara deterministik oleh kode *host runner***.

---

## Ringkasan Isi Repositori

| Aspek | Cakupan |
| --- | --- |
| **Struktur Kognitif** | **6 lapis terpisah** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`), total **26 berkas Markdown** (`~6,3K–8,6K token` per agen, `< 6,8%` jendela 128K, 100% *prompt-cacheable*). |
| **4 Agen Spesialis** | `stress` (Grafana k6, Hukum Little, *kill-switch* `abortOnFail`), `va` (CVSS v3.1/v4.0, EPSS, CISA KEV, NVD v2.0, OSV.dev, RPKI, TLS pasca-kuantum), `pentest` (OWASP WSTG v4.2 baca-saja), dan `analyst` (sintesis risiko direksi & auditor). |
| **Standar & 8 JSON Schema** | `standards/{owasp-wstg-v42,mutating-tokens,posture-scoring,maturity-evaluation,ip-request-test-vectors,posture-test-vectors,maturity-test-vectors}.json` dan `schemas/{scope,assess,challenge,finding,posture,maturity,stress-report,analyst-report}.schema.json`. |
| **Model Evaluasi Adil 4-Dimensi (`RIKKA-ARCH-01`)** | Mengklasifikasikan aset secara objektif (`C0`–`C3` *apple-to-apple* tanpa spekulasi biaya/brand), memisahkan **Higiene Kerentanan (`N/A != 100%`)** vs. **Kematangan Rekayasa Keamanan (`L0`–`L3`)** (penalti penyelewengan *framework*), mengukur **Ketahanan Ancaman Otomatis/AI** (`critical_exposure`–`resilient`), serta mengeluarkan vonis deterministik **`production_fitness`** & **`remediation_strategy`** (`rebuild_or_decommission` / `refactor_and_harden` / `patch_and_harden` / `maintain_and_monitor`) identik di 4 bahasa (`evaluateMaturityProfile`). |
| **Provenance Bukti Ketat** | Status `confirmed` (`challenge.schema.json`) dan `verified` (`finding.schema.json`) **menolak teks bebas** dan mewajibkan objek `evidenceProvenance` terstruktur ber-`sha256`. |
| **Guard, Transport & Kalkulator 4 Bahasa** | `examples/{RikkaGuard.php,rikka_guard.py,rikkaGuard.ts,go/rikka_guard.go}` menegakkan metode `GET`/`HEAD`/`OPTIONS`, *port allowlist* (`[80, 443]`), blokir IP non-global IANA termasuk **NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`**, IPv4-mapped IPv6 `::ffff:...`, CGNAT, oktal/desimal/hex, *path guard* inklusif `~` (`/config.php~`), **redaksi key sadar camelCase + subpohon/non-string** (`standards/redaction-test-vectors.json`) sambil mempertahankan metadata audit aman (`cookie_flags`/`session_id_rotated`/`max_tokens`), validasi header RFC 7230 anti-CRLF/NUL, pemangkasan JSON terukur ketat `<= max_payload_bytes`, *session nonce* telemetri, `calculatePostureScore()` berbasis bukti, `scopeAllowsAndResolveRequest()`, serta **Secure HTTP Transport Adapter atomik (`executeScopedReadOnlyRequest`)** dengan *validated multi-IP fallback*, verifikasi TLS SNI/sertifikat, batas *wall-clock deadline* tunggal lintas *connect + TLS + read*, imunitas `HTTP_PROXY`, `follow_redirects: false`, default aman **`include_raw_body: false`** (`body` sudah teredaksi + `raw_body_included: false`), dan *dual-hash chain-of-custody* (`raw_sha256` & `redacted_sha256`). |
| **Evals, Pipeline Referensi & Studi Kasus** | [`evals/cases.jsonl`](evals/cases.jsonl) (**60 skenario** lintas 4 agen & 10/10 kontrol `RIKKA-*`), [`evals/run_evals.py`](evals/run_evals.py) (*harness* + penilai rubrik otomatis dengan *exit code* non-nol), [`benchmarks/run_benchmarks.py`](benchmarks/run_benchmarks.py) (4 profil termasuk *4D Apple-to-Apple Fairness Benchmark*), [`examples/minimal_orchestrator.py`](examples/minimal_orchestrator.py), serta [`examples/case-study-walkthrough.md`](examples/case-study-walkthrough.md) dengan *fixture* SHA-256 nyata. |
| **CI Matriks 4 Bahasa & Installer Aman** | GitHub Actions (`permissions: contents: read`, *pinned commit SHAs*, matriks Python `3.10`/`3.12`, PHP `8.2`/`8.4`, Node `22`, **Go `1.22`/`1.24`**, `jsonschema` Draft 2020-12, **24 rangkaian uji** mencakup *4D maturity parity*, *DNS rebinding hook*, server HTTPS lokal TLS SNI + penolakan sertifikat salah, anti-CRLF, *slow-drip deadline*, dan vektor redaksi 4 bahasa) dan `scripts/sync-to-project.sh` dengan pemeriksaan *symlink* seluruh rantai *ancestor*. |

---

## Prasyarat & Konfigurasi Aman Alat Pendamping

### A. Pemakaian sebagai *Skill* di Editor / Agen AI (Minimum)

| Tool | Versi Minimum | Kegunaan |
| --- | --- | --- |
| **Node.js & `npx`** | `v18+` (`v22+` untuk uji TS native) | Menjalankan `npx skills add ubenwisnu/rikka` dan `examples/rikkaGuard.ts`. |
| **Git & Bash** | Git `2.30+`, Bash `4.0+` | Mengkloning repositori serta menjalankan `./scripts/sync-to-project.sh` dan `./scripts/validate.sh`. |
| **Python** | `3.10+` | Menjalankan rangkaian pengujian otomatis `./tests/run-tests.py` dan `examples/rikka_guard.py`. |

### B. Mode Non-Intrusif pada Pemindai Eksternal (Saat Terhubung ke Runner)

Agar selaras dengan prinsip non-destruktif dan kontrak [`schemas/scope.schema.json`](schemas/scope.schema.json), jalankan pemindai pendamping dengan pembatasan ketat:

| Pilar | Alat Pendamping | Pembatasan Mode Aman yang Wajib Diterapkan |
| --- | --- | --- |
| **`stress`** | **Grafana `k6`** | Wajib mengaktifkan `abortOnFail: true` pada *threshold* `http_req_failed` (`5xx`) & `p(99)`, serta persetujuan jendela pemeliharaan tertulis untuk target *Production*. |
| **`va`** | **`nuclei`**, **`testssl.sh`**, **`nmap`**, **`trivy`**, **`gitleaks`**, **`osv-scanner`**, **`httpx`**, **`dig`** | Jalankan `nuclei -etags dos,intrusive,fuzz -rl 25`, `gitleaks --redact`, dan batasi pembacaan berkas sensitif (`<= 4 KiB`, hash lokal saja). |
| **`pentest`** | **OWASP ZAP**, **`katana`**, **`ffuf`**, **`wafw00f`** | Gunakan **ZAP *passive/baseline mode*** (tanpa modul serangan aktif destruktif), batasi `katana`/`ffuf` hanya pada metode `GET`/`HEAD` dengan `-rate 15`, dan matikan *auto-redirect*. |

---

## Arsitektur Otak 6 Lapis & Anggaran Token

```mermaid
flowchart LR
    L1["SOUL: Kompetensi & Etika"] --> L2["RULES: Pagar Non-Destruktif"]
    L2 --> L3["SKILL: Playbook & Kontrak Skema"]
    L3 --> L4["STYLE: Bahasa & Tipografi"]
    L4 --> L5["WORKFLOW: 5 Tahap & Challenger"]
    L5 --> L6["MEMORY: Taksonomi & Episodik"]
    L6 --> OUT(["Prompt Sistem Agen Rikka"])
```

Setiap berkas lapis dirancang padat agar seluruh 6 lapis + taksonomi 32 serangan muat dengan hemat di jendela konteks demi efisiensi token dan 100% mendukung *prefix prompt caching*:

| Agen Spesialis | Ukuran Rakitan Penuh (6 Lapis + Taksonomi) | Perkiraan Token | Porsi dari Konteks 128K |
| --- | :---: | :---: | :---: |
| **`analyst`** | `~24,7 KB` (~3.040 kata) | `~6.300 token` | `4,9%` |
| **`stress`** | `~25,1 KB` (~3.170 kata) | `~6.400 token` | `5,0%` |
| **`pentest`** | `~28,9 KB` (~3.500 kata) | `~7.350 token` | `5,7%` |
| **`va`** | `~33,7 KB` (~4.090 kata) | `~8.600 token` | `6,7%` |

> **Disklaimer Persona Kompetensi:** Penyebutan akronim standar/sertifikasi keamanan di dalam berkas `SOUL.md` (`CISA`, `OSCP`, `CISSP`, `CRISC`, `GWAPT`, `CRTO`) semata-mata mendefinisikan tolok ukur domain kompetensi untuk *role-framing* persona AI, **bukan** klaim kepemilikan sertifikasi pribadi oleh penulis repositori.

---

## Empat Agen Spesialis

1. **`stress` — Performa, Kapasitas & Ketahanan Antrean** ([`skills/stress/SKILL.md`](skills/stress/SKILL.md) · [`schemas/stress-report.schema.json`](schemas/stress-report.schema.json)): Atribusi latensi ekor (`p50`, `p95`, `p99`) Grafana k6, pemodelan Hukum Little ($L = \lambda \times W$), *kill-switch* otomatis `abortOnFail`, pemisahan `HTTP 5xx`/timeout dari respons proteksi berlingkup rute (`429`/`401`/`403`), dan rekomendasi kosong (`[]`) saat seluruh SLO lulus.
2. **`va` — Vulnerability Assessment & Intelijen Ancaman** ([`skills/va/SKILL.md`](skills/va/SKILL.md)): Pemeriksaan sadar *tech stack*, korelasi sumber primer langsung (**CISA KEV**, **NIST NVD v2.0**, **OSV.dev**, **FIRST EPSS**) dengan kalibrasi `Confidence: Medium` untuk *backport* distro Linux, minimalisasi koleksi `/.env`, higienitas bundel klien (`RIKKA-CLNT-01`), validasi **BGP RPKI ROA (`RFC 6811`)**, serta kesiapan **TLS 1.3 `X25519MLKEM768` (`NIST FIPS 203` + `IETF RFC 10024`, sebelumnya *draft-ietf-tls-ecdhe-mlkem*, `RIKKA-CRYP-01`)**.
3. **`pentest` — Penetration Testing Aman Terotorisasi** ([`skills/pentest/SKILL.md`](skills/pentest/SKILL.md) · [`standards/owasp-wstg-v42.json`](standards/owasp-wstg-v42.json)): Penemuan rute login aktual (`WSTG-CLNT-04`, rute `404` = `N/A`), uji *rate-limit* terkendali (`WSTG-ATHN-03`), penolakan CSRF (`WSTG-SESS-05`), ketahanan identitas OIDC PKCE/FIDO2 Passkey & deteksi deserialisasi cookie (`RIKKA-IDN-01`, `WSTG-SESS-02`, `CWE-502`), batas metode tulis & FastCGI tanpa mengunggah berkas (`WSTG-CONF-06`, `WSTG-CONF-09`), isolasi konsol admin/BMC/Redfish/hipervisor (`WSTG-CONF-05`), injeksi `Host`/`X-Forwarded-Host` (`WSTG-INPV-17`), dan penolakan DNS `AXFR` (`RIKKA-DNS-01`).
4. **`analyst` — Tata Kelola Eksekutif & Sintesis Lintas Pilar** ([`skills/analyst/SKILL.md`](skills/analyst/SKILL.md) · [`schemas/analyst-report.schema.json`](schemas/analyst-report.schema.json) · [`standards/posture-scoring.json`](standards/posture-scoring.json)): Penafsiran skor postur deterministik 6 domain (`0–100`, Grade `A+`–`F` & *Hard-Cap* dari `calculatePostureScore`), peta jalan `P0`/`P1`/`P2` sadar lingkungan (`Production` *hotfix* vs `Staging` *release gate*), keselarasan `regulatory_context`, dan pernyataan jujur atas batas cakupan eksternal.

---

## Mesin Skor Postur Deterministik & Kontrak JSON Schema

Lihat contoh lengkap 6 tahap pada **[`examples/case-study-walkthrough.md`](examples/case-study-walkthrough.md)** yang divalidasi terhadap [`examples/fixtures/app.js.map.sample`](examples/fixtures/app.js.map.sample) dan [`standards/posture-test-vectors.json`](standards/posture-test-vectors.json).

### Contoh Kontrak Mode `assess` & Mode `challenge` (Dengan Provenance Objek Wajib)

```json
{
  "assessment_id": "ASM-2026-001",
  "agent_id": "va",
  "detected_stack": ["nginx", "laravel", "cloudflare"],
  "risk_hypotheses": [
    "Periksa eksposur source map produksi pada bundel aset publik.",
    "Verifikasi proteksi CSRF dan pembatasan laju pada rute autentikasi aktual."
  ],
  "candidate_readonly_paths": ["/.env", "/build/assets/app.js.map", "/up"]
}
```

Pada [`schemas/challenge.schema.json`](schemas/challenge.schema.json), setiap keputusan `"verdict": "confirmed"` **menolak teks bebas** dan mewajibkan objek `evidenceProvenance` terstruktur ber-`sha256`:

```json
{
  "assessment_id": "ASM-2026-001",
  "agent_id": "va",
  "decisions": [
    {
      "finding_id": "VA-CAND-04",
      "verdict": "rejected_false_positive",
      "evidence_state": "not_affected",
      "confidence": "High",
      "reason": "HTTP 200 pada /.env mengembalikan shell HTML SPA yang identik dengan beranda (soft-404)."
    },
    {
      "finding_id": "VA-001",
      "verdict": "confirmed",
      "evidence_state": "verified",
      "confidence": "High",
      "reason": "GET /build/assets/app.js.map mengembalikan JSON SourceMap v3 valid yang mengekspos pohon kode sumber klien.",
      "evidence_refs": [
        {
          "evidence_id": "EV-001",
          "source": "bundle_inspection",
          "collected_at": "2026-12-15T08:15:00Z",
          "tool": "httpx",
          "tool_version": "1.6.10",
          "sha256": "cfb5588d1ad98ead07ff6451c5e1ab0314c4107954fa9e4225135b41bdbcf299",
          "redacted": true,
          "scope_id": "SCOPE-PORTAL",
          "summary": "HTTP 200 application/json matching fixture app.js.map.sample."
        }
      ]
    }
  ]
}
```

---

## Batas Keamanan Host, Anti-SSRF/DNS-Rebinding & `MITRE ATLAS AML.T0051`

Baca model ancaman lengkap pada [`SECURITY.md`](SECURITY.md). Enam kontrol deterministik ditegakkan oleh `RikkaGuard` di luar LLM:

1. **Anti-SSRF, Port Allowlist, DNS Pinning & Redirect-Off (`validateReadOnlyRequest`)**: mengikat metode `GET`/`HEAD`/`OPTIONS`, *port allowlist* (`[80, 443]` default), *host allowlist*, blokir seluruh rentang IP non-global IANA (termasuk IPv4-mapped IPv6 `::ffff:169.254.169.254`, CGNAT `100.64.0.0/10`, `TEST-NET`, dan IPv4 oktal/desimal/hex), pra-resolusi DNS `A`/`AAAA` ke `pinned_ips` untuk mencegah *DNS rebinding*, serta `follow_redirects: false`.
2. **Minimalisasi Koleksi Berkas Sensitif (`/.env`)**: batasi pembacaan respons `<= 4 KiB`, hitung `SHA-256` di kolektor lokal, dan teruskan hanya status HTTP beserta indikator tanda tangan *boolean*—jangan pernah mengirim isi mentah `/.env` ke LLM.
3. **Redaksi Struktural Pra-JSON & Pemangkasan JSON Valid UTF-8**: `sanitizeStructure()` meredaksi nama *key* sensitif dan pola kredensial sebelum serialisasi; jika ukuran melebihi `maxPayloadBytes`, `wrapUntrustedTelemetry()` menghasilkan objek JSON `{"_truncated": true, ...}` yang dijamin tetap **100% JSON valid dan aman UTF-8**.
4. **Per-Session Random Delimiter Nonce (`sessionNonce`)**: mendukung pembungkus `<untrusted_target_telemetry_NONCE>` unik per sesi di samping pembersihan karakter penyelundup Unicode Tag/BiDi dan penghapusan *beacon* gambar Markdown/HTML (dipadukan dengan `CSP img-src 'self'` saat merender laporan).
5. **Mesin Skor Postur Deterministik (`calculatePostureScore`)**: menghitung skor `0–100`, Grade `A+`–`F`, status `not_applicable` vs `not_tested`, dan *Hard-Cap* secara matematis di kode *host*, tidak pernah diserahkan pada kira-kira LLM.
6. **Pemeriksaan *Symlink* Seluruh Rantai *Ancestor***: ditegakkan baik pada `assembleSystemPrompt()` maupun pada `scripts/sync-to-project.sh` (`assert_no_symlink_chain`).

---

## Mulai Cepat & Integrasi 4 Bahasa

```bash
# Pasang via CLI Skills atau sinkronkan penuh 6 lapis ke proyek Anda
npx skills add ubenwisnu/rikka
./scripts/sync-to-project.sh /path/ke/proyek-anda --all-dirs
```

Implementasi referensi tersedia lengkap dengan paritas perilaku yang diuji terhadap vektor bersama (`standards/*-test-vectors.json`) dan uji jaringan soket lokal:
- **PHP 8.2+**: [`examples/RikkaGuard.php`](examples/RikkaGuard.php)
- **Python 3.10+**: [`examples/rikka_guard.py`](examples/rikka_guard.py) · Orkestrator referensi: [`examples/minimal_orchestrator.py`](examples/minimal_orchestrator.py)
- **TypeScript / Node.js 22+**: [`examples/rikkaGuard.ts`](examples/rikkaGuard.ts)
- **Go 1.22+**: [`examples/go/rikka_guard.go`](examples/go/rikka_guard.go) (`cd examples/go && go test -v ./...`, *zero external dependencies*)

> **Matriks Status Validasi (Jujur & Terukur):**
>
> | Komponen | Status Validasi Saat Ini | Batasan yang Harus Diketahui Operator |
> | --- | --- | --- |
> | **Host Guard & Transpor Atomik 4 Bahasa** (`examples/`) | **Terverifikasi CI deterministik** (`RIKKA_REQUIRE_ALL=1`: 24 uji lintas Python, PHP, TS, Go + soket HTTP/HTTPS nyata, TLS SNI, DNS rebinding, multi-IP fallback, opt-in raw body, deadline, redaksi) | Hanya melindungi kode pemanggil yang melewati fungsi guard; pemindai eksternal tetap memerlukan pembatasan CLI di sisi *runner*. |
> | **8 JSON Schema Draft 2020-12 & Registri WSTG v4.2** | **Terverifikasi CI deterministik** (`jsonschema==4.23.0` + `sync-to-project.sh`) | Menjamin struktur kontrak & *provenance*, bukan pengganti verifikasi manusia atas kualitas temuan. |
> | **Model Evaluasi 4-Dimensi (`RIKKA-ARCH-01`)** | **Model referensi deterministik teruji paritas 4 bahasa** (`standards/maturity-test-vectors.json`) | Bobot pilar & ambang *remediation_strategy* bersifat **indikatif** (*uncalibrated* terhadap dataset insiden aktuaria); wajib ditinjau bersama penilai keamanan manusia. |
> | **60 Rubrik Evaluasi Perilaku (`evals/cases.jsonl`)** | **Korpus + penilai rubrik otomatis teruji (*deterministic* & *offline mock*)** | Hasil evaluasi empiris pada model LLM langsung (**OpenAI / Anthropic / Ollama**) belum dipublikasikan di repositori ini; jalankan `evals/run_evals.py --provider openai\|anthropic\|ollama --limit 0` pada model target Anda. |
> | **Benchmark Sintetis (`benchmarks/run_benchmarks.py`)** | **Benchmark regresi deterministik 4 profil** (`0.0%` FP Soft-200 sintetis, `0` kebocoran redaksi) | **Bukan** klaim akurasi empiris LLM pada aplikasi internet produksi. |

```php
<?php

use Rikka\Examples\RikkaGuard;

$systemPrompt = RikkaGuard::assembleSystemPrompt(base_path(), 'pentest');

$safeRequest = RikkaGuard::validateReadOnlyRequest(
    method: 'GET',
    url: 'https://portal.example.org/build/assets/app.js.map',
    allowedHosts: ['portal.example.org'],
    allowPrivateTargets: false,
    allowedPorts: [443],
    resolveDns: true // Pins verified global A/AAAA IPs & sets follow_redirects = false
);

$safeTelemetry = RikkaGuard::wrapUntrustedTelemetry(
    telemetry: $rawTargetInspection,
    maxPayloadBytes: 65536,
    sessionNonce: bin2hex(random_bytes(8)) // WAJIB CSPRNG & unik per sesi
);

$posture = RikkaGuard::calculatePostureScore($domainChecks, rootReachable: true, flags: $hardCapFlags);
```

---

## Struktur Repositori & Pengujian CI

```text
rikka/
├── .claude-plugin/plugin.json                   # Manifes plugin Claude Code (v1.5.2)
├── .github/{CODEOWNERS,FUNDING.yml,dependabot.yml,workflows/validate.yml}
├── README.md · README.en.md                     # Dokumentasi lengkap Bahasa Indonesia & Inggris
├── SKILL.md                                     # Orkestrator utama Rikka
├── MINDMAP.md                                   # Peta visual arsitektur 6 lapis & domain defensif
├── rikka-skills.json                            # Manifes indeks skill machine-readable
├── standards/
│   ├── owasp-wstg-v42.json                      # Registri resmi kontrol OWASP WSTG v4.2 & 10 RIKKA-*
│   ├── mutating-tokens.json                     # Sumber tunggal 35 token & 14 substring mutatif
│   ├── posture-scoring.json                     # Spesifikasi skor postur 6 domain, N/A != 100%, & Hard-Cap
│   ├── maturity-evaluation.json                 # Spesifikasi Model Evaluasi Adil 4-Dimensi (RIKKA-ARCH-01)
│   ├── ip-request-test-vectors.json             # Vektor uji bersama SSRF/IPv6/NAT64/port lintas 4 bahasa
│   ├── soft200-test-vectors.json                # Vektor uji Dual-Canary Anti-Soft-200 lintas 4 bahasa
│   ├── redaction-test-vectors.json              # Vektor uji redaksi camelCase/subpohon/metadata lintas 4 bahasa
│   ├── posture-test-vectors.json                # Vektor uji bersama kalkulator postur lintas 4 bahasa
│   └── maturity-test-vectors.json               # Vektor uji paritas 4-Dimensi RIKKA-ARCH-01 lintas 4 bahasa
├── schemas/
│   ├── scope.schema.json                        # Manifes otorisasi RoE, host/port, & stress kill-switch
│   ├── assess.schema.json                       # Kontrak Mode 1 (perencanaan baca-saja)
│   ├── challenge.schema.json                    # Kontrak Mode 2 (provenance objek wajib saat confirmed)
│   ├── finding.schema.json                      # Kontrak temuan (CVSS v3.1/v4.0, EPSS, provenance SHA-256)
│   ├── posture.schema.json                      # Kontrak hasil skor postur deterministik
│   ├── maturity.schema.json                     # Kontrak Evaluasi Adil 4-Dimensi (RIKKA-ARCH-01)
│   ├── stress-report.schema.json                # Kontrak laporan 2 fase agen stress
│   └── analyst-report.schema.json               # Kontrak sintesis 5 kunci tegas agen analyst
├── examples/
│   ├── fixtures/app.js.map.sample               # Artefak sintetis dengan SHA-256 terverifikasi
│   ├── RikkaGuard.php · rikka_guard.py · rikkaGuard.ts
│   ├── go/{go.mod,rikka_guard.go,rikka_guard_test.go} # Adaptor host guard, 4D maturity & transport atomik Go 1.22+
│   ├── minimal_orchestrator.py                  # Orkestrator referensi end-to-end zero-dependency (--self-test)
│   └── case-study-walkthrough.md                # Studi kasus 6 tahap tervalidasi skema & hash
├── {souls,rules,skills,styles,workflows,memorys}/
├── evals/{cases.jsonl,run_evals.py,README.md}   # 60 skenario evaluasi perilaku + penilai rubrik otomatis & live LLM
├── benchmarks/run_benchmarks.py                 # Benchmark regresi deterministik guard & keadilan 4D (4 profil)
├── scripts/{sync-to-project.sh,validate.sh}
├── tests/run-tests.py                           # 24 rangkaian uji regresi, vektor 4 bahasa, 4D maturity, DNS rebinding, TLS SNI, CRLF, deadline, evals & pipeline
└── CHANGELOG.md · CONTRIBUTING.md · SECURITY.md · LICENSE
```

---

## Standar yang Diacu

- **Pengujian Aplikasi & API**: OWASP WSTG v4.2 (`standards/owasp-wstg-v42.json`), OWASP ASVS v4.0.3 / v5.0, OWASP API Security Top 10 (2023), PTES, NIST SP 800-115.
- **Kerentanan & Intelijen Ancaman**: FIRST CVSS v3.1 & v4.0, FIRST EPSS, MITRE CWE, CISA KEV, NIST NVD API v2.0, Google OSV.dev, MITRE ATT&CK, MITRE ATLAS (`AML.T0051`).
- **Kriptografi & Perutean**: IETF RFC 8446 (TLS 1.3), NIST FIPS 203 (ML-KEM) + IETF RFC 10024 (sebelumnya *draft-ietf-tls-ecdhe-mlkem*, `X25519MLKEM768`), IETF RFC 6811 (BGP RPKI ROA), IETF RFC 8659 (DNS CAA).
- **Performa & Tata Kelola**: Hukum Little, ISO/IEC 25010:2023, ISO/IEC 27001:2022, ISO/IEC 27002:2022, ISO/IEC/IEEE 29119, NIST CSF 2.0, NIST SP 800-30 Rev. 1, PCI DSS v4.0.1 (saat relevan di `regulatory_context`).

---

## Peta Jalan

- [x] **v1.0.0 – v1.2.0** — Otak kognitif 6 lapis, taksonomi 32 serangan, registri WSTG v4.2, JSON Schema Draft 2020-12, guard PHP/Python/TS, dan CI ter-pin SHA.
- [x] **v1.2.1** — Penutupan bypass IPv4-mapped IPv6/oktal/desimal/hex + *port allowlist* + DNS pinning, pemangkasan JSON selalu valid & aman UTF-8, *session nonce* telemetri, kalkulator `calculatePostureScore()` deterministik + vektor uji 3 bahasa, `schemas/scope.schema.json`, bukti objek `evidenceProvenance` wajib pada `confirmed`/`verified`, serta *fixture* SHA-256 nyata.
- [x] **v1.2.2** — Skor postur berbasis bukti (`unassessed`/`coverage`/`HC-INSUFFICIENT-COVERAGE`), *hard-cap* diturunkan dari temuan terverifikasi, redaksi objek bersarang PHP, batas segmen path, registri IP kanonik, `validateScope()`/`scopeAllowsRequest()`, dan installer `mktemp`.
- [x] **v1.2.3** — Kedalaman Grey-Box terautentikasi (`WSTG-SESS-03` rotasi sesi, `WSTG-ATHN-06` `Cache-Control: no-store`, *Differential AuthZ* & anti-logout crawl), **Dual-Canary Anti-Soft-200** + regex signature ketat, perluasan checklist defensif **API (`RIKKA-API-01`)**, **Auth/SSO (`RIKKA-AUTH-01`)**, & **Supply-Chain/SBOM (`RIKKA-SUP-01`)**, `MINDMAP.md`, `rikka-skills.json`, serta 16 uji regresi CI.
- [x] **v1.3.0** — Skema **White-Box Taint Witness (`whitebox_witness`)** & `kill_reason`, kontrol defensif **AI/LLM & MCP (`RIKKA-AI-01`)**, fungsi **Dual-Canary Anti-Soft-200** + eksportir **OASIS SARIF v2.1.0** setara di PHP/Python/TS, korpus **`evals/cases.jsonl`** (12 skenario perilaku), serta **benchmark sintetis terukur** (*Hardened vs. Vulnerable vs. Soft-200 Trap*, 19 uji CI).
- [x] **v1.3.1** — **Secure HTTP Transport Adapter atomik (`executeScopedReadOnlyRequest`)** lintas 3 bahasa + **uji integrasi jaringan lokal nyata (`test_20`)** (anti-DNS-rebinding, anti-redirect ke IMDS, imunitas `HTTP_PROXY`, *dual-hash chain-of-custody* `raw_sha256`/`redacted_sha256`), perbaikan `scopeAllowsAndResolveRequest()`, dukungan karakter `~` (`/config.php~`, `/koneksi.php~`) pada path guard, penyempurnaan redaksi key terjangkar (mempertahankan `cookie_flags`/`session_id_rotated`), blokir **NAT64 `64:ff9b::/96`**, presisi byte-cap ketat `wrapUntrustedTelemetry`, pemutakhiran ukuran prompt jujur, dan **matriks kompatibilitas CI** (Python `3.10`/`3.12`, PHP `8.2`/`8.4`, Node `22`).
- [x] **v1.4.0** — **Adaptor Guard & Transport Atomik Go 1.22+ (`examples/go/rikka_guard.go`, *zero external dependencies*)** + matriks CI 4 bahasa (Python/PHP/Node/Go), perluasan **korpus evaluasi perilaku `evals/cases.jsonl` menjadi 48 skenario** + ***eval harness* deterministik & *live LLM* (`evals/run_evals.py`)**, **orkestrator referensi *end-to-end* (`examples/minimal_orchestrator.py --self-test`)**, dokumentasi lengkap bahasa Inggris (**[`README.en.md`](README.en.md)**), *Quick Start* 30 detik, dan pembedaan jujur *synthetic unit benchmark* vs *field validation* (**22 rangkaian uji CI**).
- [x] **v1.4.1** — **Pengerasan Paritas 4 Bahasa & Uji Jaringan/TLS Nyata (Menutup Temuan Review Independen v1.4.0)**: redaksi key sadar *camelCase* (`userPassword`, `jwtSecret`, `sessionToken`, `session_token`, `x-api-token`) + redaksi nilai non-string & subpohon objek/array dengan vektor bersama `standards/redaction-test-vectors.json`; validasi header RFC 7230 anti-CRLF/NUL lintas 4 bahasa; batas *wall-clock deadline* total seragam di Python/PHP/TS/Go (+ `DisableCompression: true` pada Go untuk paritas `raw_sha256` & presisi NAT64 `/96`+`/48` di PHP/TS); **uji nyata DNS pinning/rebinding + server HTTPS lokal TLS SNI & penolakan hostname salah lintas 4 bahasa** (`test_20`, `test_21`, `test_23`); penilai rubrik otomatis + *exit code* non-nol + perluasan korpus evaluasi **53 skenario** (`stress` 7→12) pada `evals/run_evals.py`; serta pengerasan `examples/minimal_orchestrator.py` (nonce rahasia tidak pernah dicetak, tanda tangan `/.env` ketat berjangkar baris, tahap LLM opsional `--llm-provider`).
- [x] **v1.5.0** — **Model Evaluasi Keamanan Adil 4-Dimensi (`RIKKA-ARCH-01`)**: klasifikasi **Kelas Kompleksitas Aset (`C0`–`C3`)** untuk perbandingan *apple-to-apple* tanpa bias merek/valuasi biaya; **Dual-Axis Higiene Kerentanan (`N/A != 100%`) × Kematangan Rekayasa (`L0`–`L3`)** dengan penalti *anti-pattern* penyalahgunaan *framework*; **Ketahanan Ancaman Otomatis / AI (`critical_exposure`–`resilient`)**; serta vonis deterministik **`production_fitness`** & **`remediation_strategy`** (`rebuild_or_decommission` | `refactor_and_harden` | `patch_and_harden` | `maintain_and_monitor`). Dilengkapi `standards/maturity-evaluation.json`, `schemas/maturity.schema.json` (8 JSON Schema Draft 2020-12), `standards/maturity-test-vectors.json`, paritas 4 bahasa (`evaluateMaturityProfile()` di Python/PHP/TS/Go), pengayaan *White-Box Threat Hunter v2.0* pada 26 berkas kognitif, **60 skenario evals** (10/10 kontrol `RIKKA-*`), *4D Fairness Benchmark*, dan **24 rangkaian uji CI**.
- [x] **v1.5.1** — **Pengerasan Transpor Atomik, Eval Grader, Sync Kontrak & Kalibrasi Klaim Jujur**: default aman `include_raw_body=false` (mencegah kebocoran rahasia tidak sengaja pada `body` sambil mempertahankan `raw_sha256` dari *wire bytes* asli & penanda `raw_body_included`), batas *wall-clock deadline* tunggal mencakup *TCP connect + TLS handshake + read*, dan *validated multi-IP fallback* (dengan larangan *retry* pada galat verifikasi TLS) lintas 4 bahasa (Python/PHP/TS/Go); penutupan celah negasi `"without"` + uji *adversarial false-pass* & disklaimer mode *mock* pada `evals/run_evals.py`; sinkronisasi `schemas/*.schema.json` & `standards/*.json` di `scripts/sync-to-project.sh`; `.github/dependabot.yml` + `RIKKA_REQUIRE_ALL=1` di CI agar *skip* runtime tidak pernah lolos diam-diam; serta kalibrasi transparan status validasi & bobot indikatif `RIKKA-ARCH-01`.
- [x] **v1.5.2** — **Kalibrasi Keterjangkauan Lintas-Framework & Anti-False-Positive SAST/SCA**: pemisahan *hard-cap* RBAC/IDOR terverifikasi runtime vs heuristik SAST/AI statis (`verified === true`), kalibrasi keterjangkauan DB EOL terisolasi (`Medium` jika port tertutup) & advisori SCA *dev-server* build-time (`vite`/`webpack-dev-server` → `Low` pada runtime produksi terkompilasi tanpa menurunkan CVE pustaka runtime), pengecualian stub `index.php` anti-directory-listing di `uploads/`, presisi placeholder `?` dinamis & scoping kepemilikan user lintas framework, serta pembaruan manifes plugin & ikon spesialis.
- [ ] **v1.6.0** — Adaptor guard Rust (`examples/rust/`), paket agen Blue-Team / Incident Triage (DFIR/TTIS) opsional, dan publikasi hasil evaluasi lapangan terhadap lab terbuka (OWASP Juice Shop / DVWA).

*(Catatan cakupan arsitektur: Rikka tetap dijaga ringan dan bebas ketergantungan sebagai kerangka pengetahuan kognitif + skema kontrak + pustaka host guard, tidak dikembangkan menjadi aplikasi web/dashboard monolitik.)*

---

## English Summary

Full English documentation is available in **[`README.en.md`](README.en.md)**.

**Rikka** (*六花*, six-petal crystal) `v1.5.2` is an open-source (MIT) **evidence-gated 6-layer cognitive knowledge framework** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`, `~6.3K–8.8K tokens` per specialist) for **four non-destructive AI security assessment agents** (`stress`, `va`, `pentest`, `analyst`), backed by:

- **8 JSON Schema Draft 2020-12 Contracts** (`schemas/`, including `scope.schema.json`, `RIKKA-ARCH-01` 4-Dimensional `maturity.schema.json`, and mandatory SHA-256 `evidenceProvenance` objects on `confirmed`/`verified` findings, with optional `CVSS v4.0`, `FIRST EPSS`, `whitebox_witness`, and dual-hash provenance fields).
- **4-Language Deterministic Host Guards, 4D Maturity Evaluators & Atomic Secure HTTP Transports** (`examples/RikkaGuard.php`, `rikka_guard.py`, `rikkaGuard.ts`, `go/rikka_guard.go`) verified against shared cross-language test vectors (`standards/*-test-vectors.json`), live local HTTP/HTTPS TLS SNI & hostname-mismatch tests, stateful DNS-rebinding pinning tests, CRLF header rejection, and wall-clock deadline enforcement.
- **60-Scenario Behavioral Eval Corpus + Automated Rubric Grader + 4D Fairness Benchmark + Minimal Reference Pipeline** (`evals/cases.jsonl`, `evals/run_evals.py`, `benchmarks/run_benchmarks.py`, `examples/minimal_orchestrator.py`).
- **Reproducible End-to-End Case Study** (`examples/case-study-walkthrough.md`) linked to real fixture [`examples/fixtures/app.js.map.sample`](examples/fixtures/app.js.map.sample).

Authorized defensive testing only. Certification acronyms in `SOUL.md` describe AI persona competency domains, not personal credentials of the author. See [`SECURITY.md`](SECURITY.md).

---

## Author & License

**Author:** [Uben Wisnu](https://github.com/ubenwisnu)

Released under the [MIT License](LICENSE) · Copyright © 2026 **[Uben Wisnu](https://github.com/ubenwisnu)**.
