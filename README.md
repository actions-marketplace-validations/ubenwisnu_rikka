<p align="center">
  <a href="https://github.com/ubenwisnu/rikka">
    <img src=".github/assets/hero-banner.webp" width="100%" alt="Rikka — Kerangka Kognitif 6 Lapis untuk Security Audit Testing">
  </a>
</p>

<p align="center">
  <strong><a href="#mulai-cepat">Mulai Cepat</a></strong> &nbsp;·&nbsp;
  <a href="#prasyarat--tool-yang-dibutuhkan">Prasyarat &amp; Tool</a> &nbsp;·&nbsp;
  <a href="#arsitektur-otak-6-lapis">Otak 6 Lapis</a> &nbsp;·&nbsp;
  <a href="#empat-agen-spesialis">4 Agen Spesialis</a> &nbsp;·&nbsp;
  <a href="#taksonomi-serangan-siber">Taksonomi</a> &nbsp;·&nbsp;
  <a href="#integrasi-ke-aplikasi--pipeline">Integrasi &amp; Guard</a> &nbsp;·&nbsp;
  <a href="examples/case-study-walkthrough.md">Studi Kasus</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">v1.2.0</a> &nbsp;·&nbsp;
  <a href="#english-summary">English</a>
</p>

<p align="center">
  <a href="https://github.com/ubenwisnu/rikka/actions/workflows/validate.yml"><img src="https://github.com/ubenwisnu/rikka/actions/workflows/validate.yml/badge.svg" alt="Validasi CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/lisensi-MIT-228AD6.svg?style=flat-square" alt="Lisensi MIT"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/rilis-v1.2.0-EC1B7C.svg?style=flat-square" alt="Rilis v1.2.0"></a>
  <a href="#arsitektur-otak-6-lapis"><img src="https://img.shields.io/badge/otak_kognitif-6_lapis-7B2CBF.svg?style=flat-square" alt="Otak Kognitif 6 Lapis"></a>
  <a href="#empat-agen-spesialis"><img src="https://img.shields.io/badge/spesialis-4_agen-228AD6.svg?style=flat-square" alt="4 Agen Spesialis"></a>
  <a href="memorys/attack-taxonomy/MEMORY.md"><img src="https://img.shields.io/badge/taksonomi-32_kelas_serangan-EC1B7C.svg?style=flat-square" alt="Taksonomi 32 Kelas Serangan"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/eksekusi-non--destruktif-0D9488.svg?style=flat-square" alt="Eksekusi Non-Destruktif"></a>
  <a href="https://github.com/sponsors/ubenwisnu"><img src="https://img.shields.io/badge/sponsor-%E2%9D%A4-EA4AAA.svg?style=flat-square" alt="GitHub Sponsors"></a>
  <a href="https://trakteer.id/ubenwisnu"><img src="https://img.shields.io/badge/trakteer-support-BE1E2D.svg?style=flat-square" alt="Trakteer"></a>
</p>

---

**Rikka** (*六花*, enam kelopak kristal) adalah **kerangka pengetahuan dan kontrak kognitif sumber terbuka (MIT)** untuk **Security Audit Testing** yang terotorisasi, berbasis bukti (*evidence-gated*), dan non-destruktif. Rikka memisahkan penalaran audit ke dalam **6 lapis kognitif** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`) untuk **4 agen spesialis**—uji beban (`stress`), asesmen kerentanan (`va`), uji penetrasi aman (`pentest`), dan sintesis eksekutif (`analyst`)—lengkap dengan **registri OWASP WSTG v4.2**, **spesifikasi skor postur 6 domain**, **6 JSON Schema Draft 2020-12**, **studi kasus *end-to-end***, serta **implementasi *deterministic host guard* setara di PHP, Python, dan TypeScript**.

Berkas kognitif Rikka dapat dipasang sebagai *skill* di **Claude Code, Google Antigravity, Cursor, Gemini CLI, dan OpenAI Codex**, maupun dirakit secara *fail-closed* dan *symlink-safe* oleh platform pengujian keamanan atau *pipeline* CI/CD Anda.

> **Prinsip utama:** arsitektur keamanan yang matang memperoleh penilaian proporsional, sedangkan kelalaian teknis (kebocoran `.env`/`.js.map`, kredensial di bundel JS, port manajemen terbuka, atau komponen berstatus **CISA KEV**) tidak dapat bersembunyi di balik laporan generik. Setiap temuan wajib menyertakan bukti yang dapat ditelusuri (*evidence provenance*), sementara batas keamanan operasional ditegakkan secara deterministik di kode *host runner*.

---

## Ringkasan Isi Repositori

| Aspek | Cakupan |
| --- | --- |
| **Struktur Kognitif** | **6 lapis terpisah** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`), total **26 berkas Markdown** (`SKILL.md` + 25 berkas lapis) dengan YAML *frontmatter* seragam dan pemindai anti-*prompt-injection*. |
| **4 Agen Spesialis** | `stress` (Grafana k6 & Hukum Little), `va` (CVSS v3.1, CISA KEV, NVD v2.0, OSV.dev, RPKI, TLS pasca-kuantum), `pentest` (OWASP WSTG v4.2 baca-saja), dan `analyst` (sintesis risiko untuk direksi & auditor). |
| **Standar & Skema Formal** | `standards/owasp-wstg-v42.json`, `standards/mutating-tokens.json`, `standards/posture-scoring.json`, serta 6 skema Draft 2020-12 (`assess`, `challenge` dengan bukti kondisional wajib, `finding`, `posture`, `stress-report`, `analyst-report`). |
| **Guard Deterministik 3 Bahasa** | `examples/RikkaGuard.php`, `examples/rikka_guard.py`, dan `examples/rikkaGuard.ts` dengan *request policy guard* (`GET`/`HEAD`/`OPTIONS` + *host allowlist* + blokir IMDS/loopback), *camelCase* + multi-dekode URL, *symlink containment*, batas byte telemetri, dan redaksi struktural pra-JSON. |
| **Studi Kasus *End-to-End*** | [`examples/case-study-walkthrough.md`](examples/case-study-walkthrough.md) mendemonstrasikan alur lengkap dari telemetri tersanitasi → `assess` → `challenge` → `finding` → `posture` → `analyst` yang divalidasi mesin di CI. |
| **Taksonomi & Pasca-Kuantum** | Memuat **32 kelas serangan siber**, **9 prioritas kontrol defensif**, validasi **BGP RPKI ROA (`RFC 6811`)**, serta kesiapan **TLS 1.3 `X25519MLKEM768` (`NIST FIPS 203` + `IETF RFC 10024`)**. |
| **CI Terkunci SHA & Installer Aman** | GitHub Actions (`permissions: contents: read`, *pinned commit SHAs*, `jsonschema` Draft 2020-12, PHP 8.4, Node 22, Python 3.12) dan `scripts/sync-to-project.sh` dengan `--dry-run`, anti-*symlink*, dan validasi ketat `.rikka-manifest`. |

---

## Daftar Isi

1. [Masalah pada Audit AI Tanpa Struktur](#masalah-pada-audit-ai-tanpa-struktur)
2. [Prasyarat & Tool yang Dibutuhkan](#prasyarat--tool-yang-dibutuhkan)
3. [Arsitektur Otak 6 Lapis](#arsitektur-otak-6-lapis)
4. [Empat Agen Spesialis](#empat-agen-spesialis)
5. [Alur Kerja, Skor Postur 6 Domain & Kontrak JSON Schema](#alur-kerja-skor-postur-6-domain--kontrak-json-schema)
6. [Batas Keamanan Host, Minimalisasi `/.env` & `MITRE ATLAS AML.T0051`](#batas-keamanan-host-minimalisasi-env--mitre-atlas-amlt0051)
7. [Taksonomi Serangan Siber](#taksonomi-serangan-siber)
8. [Mulai Cepat](#mulai-cepat)
9. [Integrasi ke Aplikasi & Pipeline](#integrasi-ke-aplikasi--pipeline)
10. [Struktur Repositori & Pengujian CI](#struktur-repositori--pengujian-ci)
11. [Etika & *Rules of Engagement* (RoE)](#etika--rules-of-engagement-roe)
12. [Standar yang Diacu](#standar-yang-diacu)
13. [Pertanyaan Umum (FAQ)](#pertanyaan-umum-faq)
14. [Peta Jalan](#peta-jalan)
15. [Kontribusi](#kontribusi)
16. [English Summary](#english-summary)
17. [Author & License](#author--license)

---

## Masalah pada Audit AI Tanpa Struktur

| Masalah | Dampak di Lapangan | Penanganan di Rikka |
| --- | --- | --- |
| **1. *Noise* *scanner* dicatat sebagai temuan** | Skrip CDN `/cdn-cgi/challenge-platform/*`, cookie `XSRF-TOKEN`, respons `HTTP 405`, atau halaman *soft-404* SPA dilaporkan sebagai kerentanan. | Lapis `RULES` dan tahap *Challenger* membuang artefak normal framework/CDN serta mewajibkan bukti `evidence_refs` terverifikasi (`if verdict == confirmed`). |
| **2. Pertahanan aktif dianggap kegagalan server** | Respons `HTTP 429`, `401/403` dari WAF/ACL, atau `419` penolakan CSRF dianggap *crash* saat uji beban atau kelemahan saat uji penetrasi. | Keempat agen mencatat `429`, `401`, `403`, `419`, dan pengalihan login `302/303` sebagai penegakan kontrol aktif **pada probe yang diuji** (tanpa mengklaim perlindungan menyeluruh atas rute lain yang belum diuji). |
| **3. Skor sama untuk kualitas keamanan yang jauh berbeda** | Sistem *hardened* diberi nilai serupa dengan aplikasi yang membocorkan `.js.map`, kunci API di bundel JS, direktori unggah terbuka, atau runtime berstatus **CISA KEV**. | Spesifikasi transparan [`standards/posture-scoring.json`](standards/posture-scoring.json) menghitung skor 6 domain (`0–100`, Grade `A+`–`F`) dengan 3 aturan *Hard-Cap* objektif. |
| **4. Rasa aman palsu (*false assurance*)** | Laporan *black-box* eksternal menulis "sistem aman", padahal pemindaian dari luar tidak bisa melihat *ransomware* hipervisor, BYOVD, implan UEFI, atau pembajakan SS7. | Agen merujuk matriks *Observable vs Out-of-Band* di berkas Taksonomi dan menyatakan vektor internal sebagai di luar cakupan pengujian eksternal. |
| **5. Agen disetir target & rahasia JSON bocor ke LLM** | Target menanam kalimat instruksi atau *beacon* `<img src=...>`, atau kolektor mengirim objek JSON `{"password": "..."}` / isi mentah `/.env` ke API LLM. | `RikkaGuard` meredaksi struktur objek/JSON berdasarkan nama *key* & pola nilai **sebelum** serialisasi, membatasi byte telemetri, menghapus *beacon* Markdown/HTML, dan mengisolasi data di `<untrusted_target_telemetry>`. |

---

## Prasyarat & Tool yang Dibutuhkan

### A. Pemakaian sebagai *Skill* di Editor / Agen AI (Minimum)

| Tool | Versi Minimum | Kegunaan |
| --- | --- | --- |
| **Node.js & `npx`** | `v18+` (`v22+` untuk uji TS langsung) | Menjalankan `npx skills add ubenwisnu/rikka` dan `examples/rikkaGuard.ts`. |
| **Git & Bash** | Git `2.30+`, Bash `4.0+` | Mengkloning repositori serta menjalankan `./scripts/sync-to-project.sh` dan `./scripts/validate.sh`. |
| **Python** | `3.10+` | Menjalankan rangkaian pengujian otomatis `./tests/run-tests.py` dan `examples/rikka_guard.py`. |
| **Agen / Editor AI** | Terbaru | Claude Code, Google Antigravity, Cursor, Gemini CLI, atau OpenAI Codex. |

> **Catatan Pemuatan di Editor vs Runner Otomatis:** Editor AI membaca `SKILL.md` (atau `.agents/skills/rikka/*/SKILL.md`) yang memuat instruksi eksplisit untuk merakit kelima lapis saudaranya (`SOUL`, `RULES`, `STYLE`, `WORKFLOW`, `MEMORY`). Untuk platform pengujian otomatis, gunakan perakit *fail-closed* dan *symlink-safe* pada [`examples/RikkaGuard.php`](examples/RikkaGuard.php), [`examples/rikka_guard.py`](examples/rikka_guard.py), atau [`examples/rikkaGuard.ts`](examples/rikkaGuard.ts).

### B. Eksekusi Pengujian Nyata di Server Runner / Platform Audit (Opsional per Pilar)

| Pilar Agen | Tool Defensif yang Disarankan | Fungsi Teknis |
| --- | --- | --- |
| **`stress`** | **Grafana `k6`** | Menjalankan skenario *load*, *stress*, *spike*, dan *soak* serta mengeluarkan metrik latensi `p50`/`p95`/`p99` dan RPS. |
| **`va`** | **`nuclei`**, **`testssl.sh`**, **`sslscan`**, **`nmap`**, **`trivy`**, **`gitleaks`**, **`osv-scanner`**, **`subfinder`**, **`httpx`**, **`dnsx`**, **`whois`**, **`dig`** (`dnsutils`) | Pemindaian CVE/templat, audit TLS & *cipher*, pemetaan port & layanan, audit SBOM/dependensi, pemindaian rahasia klien (`--redact`), enumerasi subdomain, serta validasi DNS/RPKI. |
| **`pentest`** | **OWASP ZAP** (*headless*/daemon), **`katana`**, **`ffuf`**, **`wafw00f`**, **`nuclei`** | Perayapan *endpoint* aktif, deteksi WAF, pengujian kontrol OWASP WSTG v4.2 non-destruktif, serta verifikasi batas akses baca-saja. |
| **Orkestrator & Isolasi** | **Docker & Docker Compose**, **Python `3.11+`** / **PHP `8.2+`** / **Node.js `20+`** | Menjalankan *runner* di VM/kontainer terisolasi dengan aturan firewall *egress* ketat dan `RikkaGuard::validateReadOnlyRequest()`. |

---

## Arsitektur Otak 6 Lapis

```mermaid
flowchart LR
    L1["SOUL: Kompetensi & Etika"] --> L2["RULES: Pagar Non-Destruktif"]
    L2 --> L3["SKILL: Playbook & Kontrak Skema"]
    L3 --> L4["STYLE: Bahasa & Tipografi"]
    L4 --> L5["WORKFLOW: 5 Tahap & Challenger"]
    L5 --> L6["MEMORY: Taksonomi & Episodik"]
    L6 --> OUT(["Prompt Sistem Agen Rikka"])
```

| Lapis | Lokasi Berkas | Tanggung Jawab | Tujuan Pemisahan |
| --- | --- | --- | --- |
| **1. `SOUL`** | `souls/{agen}/SOUL.md` | Menetapkan domain kompetensi referensi persona AI, skeptisisme atas bukti mentah, proporsionalitas risiko, dan kejujuran menyatakan *nol temuan* bila sistem bersih. | Mencegah agen mengarang temuan sepele demi memenuhi kuota laporan. |
| **2. `RULES`** | `rules/{agen}/RULES.md` | Aturan penalaran ketat: pola jalur baca-saja mengacu [`standards/mutating-tokens.json`](standards/mutating-tokens.json), penyamaran `[REDACTED]`, pengakuan pertahanan aktif berlingkup probe, dan isolasi `AML.T0051`. | Menjaga konsistensi keputusan agen berdampingan dengan *guard* deterministik di *host runner*. |
| **3. `SKILL`** | `skills/{agen}/SKILL.md` | *Playbook* sesuai *tech stack*, rumus antrean/CVSS, pemetaan `WSTG-*`/`RIKKA-*`/`CWE`, minimalisasi koleksi `/.env`, serta kontrak `schemas/*.schema.json`. | Memudahkan penambahan teknik deteksi baru tanpa menyentuh aturan dasar. |
| **4. `STYLE`** | `styles/{agen}/STYLE.md` | Gaya bahasa laporan (Bahasa Indonesia baku atau Bahasa Inggris mengikuti input), format angka lokal, notasi ASCII portabel, dan larangan membocorkan *key* JSON internal. | Menghasilkan narasi bersih yang siap diekspor ke PDF/Word untuk direksi dan auditor. |
| **5. `WORKFLOW`** | `workflows/{agen}/WORKFLOW.md` | Lima tahapan kerja dari *intake* tersanitasi, perencanaan probe terbatas, eksekusi mesin deterministik, verifikasi tahap kedua (*Challenger*), hingga narasi akhir. | Memastikan kesimpulan baru keluar setelah bukti dan uji sanggah selesai. |
| **6. `MEMORY`** | `memorys/{agen}/MEMORY.md` + `attack-taxonomy/` | Pelajaran dasar tiap spesialis, taksonomi 32 serangan siber lintas agen, dan titik gabung untuk memori episodik tersanitasi dari aplikasi Anda. | Membantu agen mengingat pola *false positive* dan perilaku rute dari pengujian sebelumnya. |

> **Disklaimer Persona Kompetensi:** Penyebutan akronim standar/sertifikasi keamanan di dalam berkas `SOUL.md` (`CISA`, `OSCP`, `CISSP`, `CRISC`, `GWAPT`, `CRTO`) semata-mata mendefinisikan tolok ukur domain kompetensi untuk *role-framing* persona AI, **bukan** klaim kepemilikan sertifikasi pribadi oleh penulis repositori.

---

## Empat Agen Spesialis

```mermaid
flowchart TD
    ORCH["SKILL.md - Orkestrator Rikka"] --> ST["stress - Performa, Kapasitas & Antrean"]
    ORCH --> VA["va - Vulnerability Assessment & Threat Intel"]
    ORCH --> PT["pentest - Safe Active Penetration Testing"]
    ST --> AN["analyst - Sintesis Risiko & Tata Kelola"]
    VA --> AN
    PT --> AN
    TAX[("memorys/attack-taxonomy")] -. Dimuat semua agen .-> ST
    TAX -. Dimuat semua agen .-> VA
    TAX -. Dimuat semua agen .-> PT
    TAX -. Dimuat semua agen .-> AN
```

1. **`stress` — Performa, Kapasitas & Ketahanan Antrean** ([`skills/stress/SKILL.md`](skills/stress/SKILL.md) · [`schemas/stress-report.schema.json`](schemas/stress-report.schema.json)): Atribusi latensi ekor (`p50`, `p95`, `p99`) Grafana k6, pemodelan Hukum Little ($L = \lambda \times W$), pemisahan `HTTP 5xx`/timeout dari respons proteksi berlingkup rute (`429`/`401`/`403`), dan rekomendasi kosong (`[]`) saat seluruh SLO lulus.
2. **`va` — Vulnerability Assessment & Intelijen Ancaman** ([`skills/va/SKILL.md`](skills/va/SKILL.md)): Pemeriksaan sadar *tech stack*, korelasi sumber primer langsung (**CISA KEV**, **NIST NVD v2.0**, **OSV.dev**) dengan kalibrasi `Confidence: Medium` untuk *backport* distro Linux, minimalisasi koleksi berkas sensitif (`/.env`), higienitas bundel klien (`RIKKA-CLNT-01`), validasi **BGP RPKI ROA (`RFC 6811`)**, serta kesiapan **TLS 1.3 `X25519MLKEM768` (`NIST FIPS 203` + `IETF RFC 10024`, `RIKKA-CRYP-01`)**.
3. **`pentest` — Penetration Testing Aman Terotorisasi** ([`skills/pentest/SKILL.md`](skills/pentest/SKILL.md) · [`standards/owasp-wstg-v42.json`](standards/owasp-wstg-v42.json)): Penemuan rute login aktual (`WSTG-CLNT-04`, rute `404` dicatat `N/A`), uji *rate-limit* terkendali (`WSTG-ATHN-03`), penolakan CSRF (`WSTG-SESS-05`), ketahanan identitas OIDC PKCE/FIDO2 Passkey & deteksi deserialisasi cookie (`RIKKA-IDN-01`, `WSTG-SESS-02`, `CWE-502`), batas metode tulis & FastCGI tanpa mengunggah berkas (`WSTG-CONF-06`, `WSTG-CONF-09`), isolasi konsol admin/BMC/Redfish/hipervisor (`WSTG-CONF-05`), injeksi `Host`/`X-Forwarded-Host` (`WSTG-INPV-17`), dan penolakan DNS `AXFR` (`RIKKA-DNS-01`).
4. **`analyst` — Tata Kelola Eksekutif & Sintesis Lintas Pilar** ([`skills/analyst/SKILL.md`](skills/analyst/SKILL.md) · [`schemas/analyst-report.schema.json`](schemas/analyst-report.schema.json) · [`standards/posture-scoring.json`](standards/posture-scoring.json)): Penafsiran transparan skor postur 6 domain (`0–100`, Grade `A+`–`F` & *Hard-Cap*), peta jalan `P0`/`P1`/`P2` sadar lingkungan (`Production` *hotfix* vs `Staging` *release gate*), keselarasan `regulatory_context` yang disuntikkan saat *runtime*, dan pernyataan jujur atas batas cakupan eksternal.

---

## Alur Kerja, Skor Postur 6 Domain & Kontrak JSON Schema

Lihat contoh lengkap yang tervalidasi penuh pada **[`examples/case-study-walkthrough.md`](examples/case-study-walkthrough.md)**.

### Spesifikasi Skor Postur 6 Domain ([`standards/posture-scoring.json`](standards/posture-scoring.json) & [`schemas/posture.schema.json`](schemas/posture.schema.json))

| Domain | Bobot Maks | Sinyal Utama & Penalti |
| --- | :---: | --- |
| **1. `transport_crypto`** | `20` | TLS 1.2/1.3 AEAD (`WSTG-CRYP-01`), HSTS (`WSTG-CONF-07`), DNS SPF/DMARC/CAA, `RIKKA-DNS-01`, RPKI & kesiapan ML-KEM (`RIKKA-CRYP-01`). |
| **2. `http_headers_cookies`** | `15` | Keterjangkauan *root probe* (`0/15` bila koneksi gagal), CSP/`frame-ancestors`, `nosniff`, atribut cookie sesi & anti-`CWE-502` (`WSTG-SESS-02`). |
| **3. `authentication_access`** | `20` | Penolakan *forced browsing* (`WSTG-ATHZ-02`, rute `404` = `N/A`), *throttling* (`WSTG-ATHN-03`), CSRF (`WSTG-SESS-05`), OIDC PKCE & Passkey (`RIKKA-IDN-01`). |
| **4. `exposure_supply_chain`** | `20` | Penutupan `.env`/`.git`/cadangan (`WSTG-CONF-04`), ketiadaan CISA KEV/EOL, penutupan `.js.map`/secret/SRI (`RIKKA-CLNT-01`), batas upload/FastCGI (`WSTG-CONF-06`/`09`). |
| **5. `perimeter_waf_input`** | `15` | Isolasi port database (`RIKKA-NET-01`), konsol admin/BMC/hipervisor (`WSTG-CONF-05`), ketahanan `Host` header (`WSTG-INPV-17`) & kanari injeksi jinak. |
| **6. `capacity_resilience`** | `10` | Latensi ekor `p95`/`p99` Grafana k6 & kejenuhan Hukum Little (dinormalisasi proporsional bila uji beban di luar cakupan). |

**Aturan *Hard-Cap* Transparan:**
- **`HC-KEV-OR-CRITICAL` (Maks `49` / Grade `F`)**: Temuan `Critical` terverifikasi (`Confidence: High`), `.env`/dump DB/kunci privat terbuka, deserialisasi cookie `CWE-502` aktif, atau komponen **CISA KEV** belum ditambal (`Confidence: High`).
- **`HC-OOB-MGMT-OR-HIGH` (Maks `64` / Grade `D`)**: Konsol BMC/Redfish/iDRAC/hipervisor terbuka ke publik (`WSTG-CONF-05`), port database terbuka (`RIKKA-NET-01`), atau $\ge 1$ temuan `High` terverifikasi (`Confidence: High`).
- **`HC-VENDOR-NEGLIGENCE` (Maks `77` / Grade `C`)**: Kebocoran kredensial pada bundel JS klien (`CWE-798`), direktori unggah publik menerima metode tulis (`CWE-434`), atau $\ge 2$ temuan `Medium` terverifikasi.

### Contoh Kontrak Mode `assess` & Mode `challenge` (Dengan Bukti Kondisional Wajib)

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

Pada [`schemas/challenge.schema.json`](schemas/challenge.schema.json), setiap keputusan dengan `"verdict": "confirmed"` **wajib** menyertakan `"evidence_state": "verified"`, `"confidence"`, dan minimal satu item `"evidence_refs"` (string jejak bukti atau objek *provenance* SHA-256):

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
          "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
          "redacted": true,
          "scope_id": "SCOPE-PORTAL",
          "summary": "HTTP 200 application/json SourceMap v3."
        }
      ]
    }
  ]
}
```

---

## Batas Keamanan Host, Minimalisasi `/.env` & `MITRE ATLAS AML.T0051`

Instruksi Markdown di dalam LLM **bukan** *security sandbox*. Rikka menegakkan lima lapis kontrol deterministik di kode *host* ([`examples/RikkaGuard.php`](examples/RikkaGuard.php), [`examples/rikka_guard.py`](examples/rikka_guard.py), [`examples/rikkaGuard.ts`](examples/rikkaGuard.ts)) — baca model ancaman lengkap di [`SECURITY.md`](SECURITY.md):

1. **Minimalisasi Koleksi Berkas Sensitif (`/.env` & Cadangan)**: saat memverifikasi keteraksesan `/.env`, kolektor wajib membatasi pembacaan respons (`<= 4 KiB`), menghitung hash `SHA-256` secara lokal, hanya menyimpan indikator kecocokan tanda tangan (*boolean*) beserta status HTTP, dan **tidak pernah** meneruskan isi mentah berkas konfigurasi ke LLM.
2. **Redaksi Struktural Pra-JSON (`sanitizeStructure`)**: objek/dict dipindai secara rekursif berdasarkan nama *key* (`password`, `secret`, `token`, `api_key`, `cookie`, `set-cookie`, `authorization`, `dsn`) **sebelum** serialisasi JSON, ditambah pola nilai (`Bearer`, JWT, AWS `AKIA*`, GitHub `ghp_*`, Stripe `sk_live_*`, Google `AIza*`, URL `postgres://user:pass@host`, kunci privat PEM) dan batas ukuran `maxFieldLength` / `maxPayloadBytes`.
3. **Request & Path Policy Guard (`validateReadOnlyRequest` & `sanitizeReadOnlyPath`)**: mengikat metode `GET`/`HEAD`/`OPTIONS`, *host allowlist*, blokir IP *loopback*/privat/IMDS (`169.254.169.254`), 3-lapis dekode URL, pemecahan *camelCase* (`/deleteUser`), dan daftar blokir terpusat [`standards/mutating-tokens.json`](standards/mutating-tokens.json).
4. **Symlink Containment & Validasi `.rikka-manifest`**: `assembleSystemPrompt()` menolak *symlink* yang keluar dari `projectRoot`, sementara `scripts/sync-to-project.sh` memvalidasi setiap baris `.rikka-manifest` agar tidak pernah menghapus berkas di luar namespace agen.
5. **Pagar `<untrusted_target_telemetry>` & Kontrol Sisi Render (`CSP`)**: `RikkaGuard` men-*escape* tag penutup serta menghapus gambar Markdown *inline*/referensi dan `<img ...>`. Aplikasi penampil laporan **wajib** merender keluaran melalui *HTML sanitizer* (DOMPurify/bleach) dengan `Content-Security-Policy: default-src 'none'; img-src 'self';` dan menonaktifkan *autolink*.

---

## Taksonomi Serangan Siber

Keempat agen memuat [`memorys/attack-taxonomy/MEMORY.md`](memorys/attack-taxonomy/MEMORY.md) yang memetakan **32 kelas serangan siber** beserta pemisahan tegas antara sinyal eksternal (*observable*) dan audit internal (*out-of-band*):

- **14 Serangan Frekuensi Tinggi (`#1`–`#14`)**: *AiTM Phishing* (`RIKKA-IDN-01`, `WSTG-SESS-02`), *OAuth Consent*, *Infostealer Cookie Replay*, *ClickFix*, *Credential Stuffing* (`WSTG-ATHN-03`), *API BOLA/BFLA* (`WSTG-ATHZ-04`), *Edge VPN/Firewall N-day*, *Cloud IMDS SSRF* (`WSTG-INPV-19`), *RaaS/BYOVD/Hypervisor* (`WSTG-CONF-05`), *EDR Kernel Evasion* (*out-of-band*), *Cloud IAM & JS Secret Leakage* (`RIKKA-CLNT-01`, `WSTG-CONF-04`), *Indirect Prompt Injection* (`AML.T0051`), *Cookie Deserialization* (`CWE-502`), dan *HTTP/2 Rapid Reset* (`CVE-2023-44487`).
- **18 Serangan Dampak Ekstrem (`#15`–`#32`)**: mencakup rantai pasok SBOM/CI (`#15–#16`), konsol manajemen BMC/Redfish/iDRAC (`#18`, `WSTG-CONF-05`), pembajakan BGP/DNS via **RPKI ROA (`RFC 6811`)** (`#22`), kesiapan pasca-kuantum **TLS 1.3 `X25519MLKEM768` (`FIPS 203` + `RFC 10024`, `RIKKA-CRYP-01`)** (`#31`), serta vektor perangkat keras/kernel/telekomunikasi/OT/ML (`#17, #19–#21, #23–#30, #32`) yang wajib dinyatakan di luar cakupan pemindaian jaringan eksternal.

---

## Mulai Cepat

```bash
# 1. Pasang via CLI Skills (Claude Code, Antigravity, Cursor, Gemini CLI, Codex)
npx skills add ubenwisnu/rikka

# 2. Atau kloning & sinkronkan penuh 6 lapis ke proyek Anda
git clone https://github.com/ubenwisnu/rikka.git
cd rikka
./scripts/sync-to-project.sh /path/ke/proyek-anda --dry-run
./scripts/sync-to-project.sh /path/ke/proyek-anda --all-dirs
```

---

## Integrasi ke Aplikasi & Pipeline

Implementasi referensi tersedia lengkap dengan paritas perilaku 3 bahasa:
- **PHP 8.2+**: [`examples/RikkaGuard.php`](examples/RikkaGuard.php)
- **Python 3.10+**: [`examples/rikka_guard.py`](examples/rikka_guard.py)
- **TypeScript / Node.js 20+**: [`examples/rikkaGuard.ts`](examples/rikkaGuard.ts)

```php
<?php

use Rikka\Examples\RikkaGuard;

// 1. Rakit prompt 6 lapis secara fail-closed & symlink-safe
$systemPrompt = RikkaGuard::assembleSystemPrompt(base_path(), 'pentest');

// 2. Redaksi struktur JSON (key + value), batasi byte payload, & bungkus telemetri target
$safeTelemetry = RikkaGuard::wrapUntrustedTelemetry($rawTargetInspection, maxPayloadBytes: 65536);

// 3. Validasi request penuh (metode GET/HEAD/OPTIONS + host allowlist + blokir IMDS + camelCase path guard)
$safeRequest = RikkaGuard::validateReadOnlyRequest(
    method: 'GET',
    url: 'https://portal.example.org/build/assets/app.js.map',
    allowedHosts: ['portal.example.org']
);
```

---

## Struktur Repositori & Pengujian CI

```text
rikka/
├── .claude-plugin/plugin.json                   # Manifes plugin Claude Code (v1.2.0)
├── .github/
│   ├── CODEOWNERS                               # Wajibkan review pemilik sebelum merge
│   ├── FUNDING.yml                              # GitHub Sponsors & Trakteer
│   └── workflows/validate.yml                   # CI ter-pin SHA (Python 3.12 + jsonschema, PHP 8.4, Node 22)
├── SKILL.md                                     # Orkestrator utama Rikka
├── standards/
│   ├── owasp-wstg-v42.json                      # Registri resmi 96 kontrol OWASP WSTG v4.2 & RIKKA-*
│   ├── mutating-tokens.json                     # Sumber tunggal 35 token & 14 substring mutatif terlarang
│   └── posture-scoring.json                     # Spesifikasi skor postur 6 domain (0-100) & Hard-Cap
├── schemas/
│   ├── assess.schema.json                       # JSON Schema Draft 2020-12 Mode 1 (perencanaan baca-saja)
│   ├── challenge.schema.json                    # JSON Schema Mode 2 (bukti kondisional wajib saat confirmed)
│   ├── finding.schema.json                      # JSON Schema temuan kanonis & evidence provenance
│   ├── posture.schema.json                      # JSON Schema skor postur 6 domain
│   ├── stress-report.schema.json                # JSON Schema laporan 2 fase agen stress
│   └── analyst-report.schema.json               # JSON Schema sintesis 5 kunci tegas agen analyst
├── examples/
│   ├── RikkaGuard.php                           # Deterministic Host Guard & Loader (PHP 8.2+)
│   ├── rikka_guard.py                           # Deterministic Host Guard & Loader (Python 3.10+)
│   ├── rikkaGuard.ts                            # Deterministic Host Guard & Loader (TypeScript / Node)
│   └── case-study-walkthrough.md                # Studi kasus end-to-end teranonimisasi (tervalidasi skema)
├── {souls,rules,skills,styles,workflows,memorys}/
├── scripts/{sync-to-project.sh,validate.sh}
├── tests/run-tests.py                           # Rangkaian pengujian regresi, paritas 3 bahasa, & anti-injection
└── CHANGELOG.md · CONTRIBUTING.md · SECURITY.md · LICENSE
```

Jalankan seluruh validasi dan pengujian regresi secara lokal:

```bash
./scripts/validate.sh
```

---

## Etika & *Rules of Engagement* (RoE)

Baca kebijakan keamanan, model ancaman, dan batasan cakupan lengkap pada [`SECURITY.md`](SECURITY.md). Uji hanya aset milik sendiri atau sistem dengan izin tertulis yang sah, terapkan minimalisasi data `/.env`, dan jalankan *guard* deterministik di sisi *host*.

---

## Standar yang Diacu

- **Pengujian Aplikasi & API**: OWASP WSTG v4.2 (`standards/owasp-wstg-v42.json`), OWASP ASVS v4.0, OWASP API Security Top 10 (2023), PTES, NIST SP 800-115.
- **Kerentanan & Intelijen Ancaman**: FIRST CVSS v3.1, MITRE CWE, CISA KEV, NIST NVD API v2.0, Google OSV.dev, MITRE ATT&CK, MITRE ATLAS (`AML.T0051`).
- **Kriptografi & Perutean**: IETF RFC 8446 (TLS 1.3), NIST FIPS 203 (ML-KEM) + IETF RFC 10024 (`X25519MLKEM768`), IETF RFC 6811 (BGP RPKI ROA), IETF RFC 8659 (DNS CAA).
- **Performa & Tata Kelola**: Hukum Little, ISO/IEC 25010:2023, ISO/IEC 27001:2022, ISO/IEC 27002:2022, ISO/IEC/IEEE 29119, NIST CSF 2.0, NIST SP 800-30 Rev. 1.

---

## Pertanyaan Umum (FAQ)

<details>
<summary><strong>1. Apakah Rikka menggantikan Nuclei, OWASP ZAP, k6, atau auditor manusia?</strong></summary>

Tidak. Pemindai teknis tetap mengumpulkan bukti nyata, sedangkan Rikka menyusun perencanaan baca-saja, triase *false positive*, dan sintesis laporan. Untuk audit kepatuhan tersertifikasi (PCI DSS QSA, sertifikasi ISO 27001), tetap gunakan auditor manusia berlisensi.
</details>

<details>
<summary><strong>2. Apakah aturan prompt di Rikka cukup untuk mengamankan model LLM uncensored?</strong></summary>

**Tidak bila hanya mengandalkan prompt.** Keamanan operasional **wajib** ditegakkan di kode *host runner* melalui `RikkaGuard` (`validateReadOnlyRequest`, `sanitizeStructure`, batas byte telemetri, dan `CSP img-src 'self'` pada penampil laporan).
</details>

<details>
<summary><strong>3. Bagaimana Rikka memastikan tahap Challenger tidak sekadar menyetujui klaim tanpa bukti?</strong></summary>

Kontrak `schemas/challenge.schema.json` menerapkan aturan kondisional Draft 2020-12: setiap keputusan `"verdict": "confirmed"` ditolak oleh validator skema kecuali menyertakan `"evidence_state": "verified"`, `"confidence"`, dan minimal satu `"evidence_refs"` yang merujuk artefak bukti nyata. Untuk menekan *confirmation bias*, jalankan Mode 2 pada aturan deterministik + sesi konteks terpisah atau model *verifier* lintas keluarga.
</details>

---

## Peta Jalan

- [x] **v1.0.0** — Konsep awal otak kognitif 6 lapis, 4 agen spesialis, dan taksonomi 32 kelas serangan siber.
- [x] **v1.1.0** — *Clean baseline*, registri `standards/owasp-wstg-v42.json`, skema JSON awal, `RikkaGuard` PHP/Python, dan uji CI otomatis.
- [x] **v1.2.0** — Redaksi struktural pra-JSON, `validateReadOnlyRequest()`, *symlink* & `.rikka-manifest` containment, `standards/mutating-tokens.json`, `standards/posture-scoring.json` + `posture.schema.json`, bukti kondisional `challenge.schema.json`, adaptor penuh TypeScript (`examples/rikkaGuard.ts`), studi kasus *end-to-end*, dan CI ter-pin SHA.
- [ ] **v1.3.0** — Adaptor Go serta paket *benchmark* komparatif terhadap aplikasi uji rentan yang disengaja (OWASP Juice Shop / fixture terisolasi).

---

## Kontribusi

Baca [`CONTRIBUTING.md`](CONTRIBUTING.md) dan pastikan `./scripts/validate.sh` lulus penuh sebelum membuka *Pull Request*. Laporkan celah keamanan secara privat melalui [`SECURITY.md`](SECURITY.md).

---

## English Summary

**Rikka** (*六花*, six-petal crystal) is an open-source (MIT) **evidence-gated 6-layer cognitive knowledge framework** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`) for **four specialized non-destructive AI security assessment agents** (`stress`, `va`, `pentest`, `analyst`), paired with:

- **Machine-Validated Standards Registries**: [`standards/owasp-wstg-v42.json`](standards/owasp-wstg-v42.json), [`standards/mutating-tokens.json`](standards/mutating-tokens.json), and [`standards/posture-scoring.json`](standards/posture-scoring.json).
- **Strict JSON Schema Draft 2020-12 Contracts**: [`schemas/`](schemas/) with conditional verified-evidence enforcement on `confirmed` verdicts and structured SHA-256 evidence provenance.
- **3-Language Deterministic Host Guards**: [`examples/RikkaGuard.php`](examples/RikkaGuard.php), [`examples/rikka_guard.py`](examples/rikka_guard.py), and [`examples/rikkaGuard.ts`](examples/rikkaGuard.ts) enforcing symlink-safe layer containment, `GET`/`HEAD`/`OPTIONS` + host-allowlist request policies, 3-pass URL-decoded & camelCase mutating-token rejection, payload byte caps, and recursive pre-JSON secret redaction.
- **End-to-End Anonymized Case Study**: [`examples/case-study-walkthrough.md`](examples/case-study-walkthrough.md), continuously validated against the schemas in CI.

```bash
npx skills add ubenwisnu/rikka
```

Authorized defensive testing only. Certification acronyms in `SOUL.md` describe AI persona competency domains, not personal credentials of the author. See [`SECURITY.md`](SECURITY.md).

---

## Author & License

**Author:** [Uben Wisnu](https://github.com/ubenwisnu)

Released under the [MIT License](LICENSE) · Copyright © 2026 **[Uben Wisnu](https://github.com/ubenwisnu)**.
