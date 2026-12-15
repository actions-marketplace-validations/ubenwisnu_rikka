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
  <a href="CHANGELOG.md">v1.1.0</a> &nbsp;·&nbsp;
  <a href="#english-summary">English</a>
</p>

<p align="center">
  <a href="https://github.com/ubenwisnu/rikka/actions/workflows/validate.yml"><img src="https://github.com/ubenwisnu/rikka/actions/workflows/validate.yml/badge.svg" alt="Validasi CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/lisensi-MIT-228AD6.svg?style=flat-square" alt="Lisensi MIT"></a>
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/rilis-v1.1.0-EC1B7C.svg?style=flat-square" alt="Rilis v1.1.0"></a>
  <a href="#arsitektur-otak-6-lapis"><img src="https://img.shields.io/badge/otak_kognitif-6_lapis-7B2CBF.svg?style=flat-square" alt="Otak Kognitif 6 Lapis"></a>
  <a href="#empat-agen-spesialis"><img src="https://img.shields.io/badge/spesialis-4_agen-228AD6.svg?style=flat-square" alt="4 Agen Spesialis"></a>
  <a href="memorys/attack-taxonomy/MEMORY.md"><img src="https://img.shields.io/badge/taksonomi-32_kelas_serangan-EC1B7C.svg?style=flat-square" alt="Taksonomi 32 Kelas Serangan"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/eksekusi-non--destruktif-0D9488.svg?style=flat-square" alt="Eksekusi Non-Destruktif"></a>
  <a href="https://github.com/sponsors/ubenwisnu"><img src="https://img.shields.io/badge/sponsor-%E2%9D%A4-EA4AAA.svg?style=flat-square" alt="GitHub Sponsors"></a>
  <a href="https://trakteer.id/ubenwisnu"><img src="https://img.shields.io/badge/trakteer-support-BE1E2D.svg?style=flat-square" alt="Trakteer"></a>
</p>

---

**Rikka** (*六花*, enam kelopak kristal) adalah **kerangka pengetahuan dan kontrak kognitif sumber terbuka (MIT)** untuk **Security Audit Testing** yang terotorisasi, berbasis bukti (*evidence-gated*), dan non-destruktif. Rikka memisahkan penalaran audit ke dalam **6 lapis kognitif** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`) untuk **4 agen spesialis**—uji beban (`stress`), asesmen kerentanan (`va`), uji penetrasi aman (`pentest`), dan sintesis eksekutif (`analyst`)—lengkap dengan **registri kontrol OWASP WSTG v4.2**, **JSON Schema formal**, serta **contoh *deterministic host guard*** di PHP dan Python.

Berkas kognitif Rikka dapat dipasang sebagai *skill* di **Claude Code, Google Antigravity, Cursor, Gemini CLI, dan OpenAI Codex**, maupun dirakit secara *fail-closed* oleh platform pengujian keamanan atau *pipeline* CI/CD Anda.

> **Prinsip utama:** arsitektur keamanan yang matang memperoleh penilaian proporsional, sedangkan kelalaian teknis (kebocoran `.env`/`.js.map`, kredensial di bundel JS, port manajemen terbuka, atau komponen berstatus **CISA KEV**) tidak dapat bersembunyi di balik laporan generik. Setiap temuan wajib ditopang bukti yang dapat diverifikasi ulang, sementara batas keamanan operasional tetap ditegakkan secara deterministik di kode *host runner*.

---

## Ringkasan Isi Repositori

| Aspek | Cakupan |
| --- | --- |
| **Struktur Kognitif** | **6 lapis terpisah** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`), total **26 berkas Markdown** (`SKILL.md` + 25 berkas lapis) dengan YAML *frontmatter* seragam. |
| **4 Agen Spesialis** | `stress` (Grafana k6 & Hukum Little), `va` (CVSS v3.1, CISA KEV, NVD v2.0, OSV.dev, RPKI, TLS pasca-kuantum), `pentest` (OWASP WSTG v4.2 baca-saja), dan `analyst` (sintesis risiko untuk direksi & auditor). |
| **Registri & JSON Schema** | `standards/owasp-wstg-v42.json` memvalidasi seluruh ID `WSTG-*` & `RIKKA-*`; `schemas/*.schema.json` mendefinisikan kontrak Draft 2020-12 untuk `assess`, `challenge`, `finding`, `stress-report`, dan `analyst-report`. |
| **Verifikasi Dua Tahap (*Challenger*)** | Tahap **`Reviewer → Challenger`** menyaring *false positive* dan mengklasifikasikan status bukti secara jujur: `verified` (`confirmed`), `potential` (`needs_validation`), `observed` (`hardening_note`), `not_affected`, atau `inconclusive`. |
| **Kalibrasi Bukti & *Backport* OS** | Memisahkan bukti deterministik (`Confidence: High`) dari *banner* paket distro Linux (`Ubuntu`, `Debian`, `RHEL`, `Alpine`) yang lazim menerima *security backport* (`Confidence: Medium`). |
| **Guard Deterministik & `AML.T0051`** | Referensi `examples/RikkaGuard.php` & `examples/rikka_guard.py` menjalankan multi-dekode URL pada jalur baca-saja, penyamaran rahasia `[REDACTED]` sebelum *prompt*, penghapusan *beacon* gambar eksternal, dan pagar `<untrusted_target_telemetry>`. |
| **Taksonomi & Pasca-Kuantum** | Memuat **32 kelas serangan siber**, **9 prioritas kontrol defensif**, validasi **BGP RPKI ROA (`RFC 6811`)**, serta kesiapan **TLS 1.3 `X25519MLKEM768` (`NIST FIPS 203` + `IETF RFC 10024`)**. |
| **Uji Otomatis & Sinkronisasi** | `tests/run-tests.py` dan `scripts/validate.sh` menguji *path guard*, penyamaran rahasia, *prompt-injection*, skema JSON, dan ID WSTG di GitHub Actions; `scripts/sync-to-project.sh` mendukung `--dry-run` dan `.rikka-manifest`. |

---

## Daftar Isi

1. [Masalah pada Audit AI Tanpa Struktur](#masalah-pada-audit-ai-tanpa-struktur)
2. [Prasyarat & Tool yang Dibutuhkan](#prasyarat--tool-yang-dibutuhkan)
3. [Arsitektur Otak 6 Lapis](#arsitektur-otak-6-lapis)
4. [Empat Agen Spesialis](#empat-agen-spesialis)
5. [Alur Kerja, Status Bukti & Kontrak JSON Schema](#alur-kerja-status-bukti--kontrak-json-schema)
6. [Batas Keamanan Host & Proteksi `MITRE ATLAS AML.T0051`](#batas-keamanan-host--proteksi-mitre-atlas-amlt0051)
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

Audit keamanan memakai LLM dengan satu *prompt* panjang sering menghasilkan lima kesalahan berulang:

| Masalah | Dampak di Lapangan | Penanganan di Rikka |
| --- | --- | --- |
| **1. *Noise* *scanner* dicatat sebagai temuan** | Skrip CDN `/cdn-cgi/challenge-platform/*`, cookie `XSRF-TOKEN`, respons `HTTP 405`, atau halaman *soft-404* SPA dilaporkan sebagai kerentanan. | Lapis `RULES` dan tahap *Challenger* membuang artefak normal framework/CDN serta mewajibkan kecocokan tanda tangan konten asli. |
| **2. Pertahanan aktif dianggap kegagalan server** | Respons `HTTP 429`, `401/403` dari WAF/ACL, atau `419` penolakan CSRF dianggap *crash* saat uji beban atau kelemahan saat uji penetrasi. | Keempat agen mencatat `429`, `401`, `403`, `419`, dan pengalihan login `302/303` sebagai penegakan kontrol aktif **pada probe yang diuji** (tanpa mengklaim perlindungan menyeluruh atas rute lain yang belum diuji). |
| **3. Skor sama untuk kualitas keamanan yang jauh berbeda** | Sistem *hardened* diberi nilai serupa dengan aplikasi yang membocorkan `.js.map`, kunci API di bundel JS, direktori unggah terbuka, atau runtime berstatus **CISA KEV**. | Penilaian postur 6 domain menerapkan *Hard-Cap* transparan pada kebocoran kode/kredensial/CVE aktif sambil mengevaluasi CSP pihak ketiga secara proporsional. |
| **4. Rasa aman palsu (*false assurance*)** | Laporan *black-box* eksternal menulis "sistem aman", padahal pemindaian dari luar tidak bisa melihat *ransomware* hipervisor, BYOVD, implan UEFI, atau pembajakan SS7. | Agen merujuk matriks *Observable vs Out-of-Band* di berkas Taksonomi dan menyatakan vektor internal sebagai di luar cakupan pengujian eksternal. |
| **5. Agen disetir oleh target & bocornya rahasia ke LLM** | Target menanam kalimat instruksi pada `<title>` atau header HTTP, atau pemindai mengirim kredensial mentah dari target ke penyedia LLM pihak ketiga. | `RikkaGuard` menyamarkan rahasia (`[REDACTED]`) secara deterministik sebelum serialisasi, menghapus *beacon* gambar eksternal, dan membungkus data dalam `<untrusted_target_telemetry>` (`AML.T0051`). |

---

## Prasyarat & Tool yang Dibutuhkan

### A. Pemakaian sebagai *Skill* di Editor / Agen AI (Minimum)

| Tool | Versi Minimum | Kegunaan |
| --- | --- | --- |
| **Node.js & `npx`** | `v18+` | Menjalankan perintah `npx skills add ubenwisnu/rikka`. |
| **Git & Bash** | Git `2.30+`, Bash `4.0+` | Mengkloning repositori dan menjalankan `./scripts/sync-to-project.sh` serta `./scripts/validate.sh`. |
| **Python** | `3.10+` | Menjalankan rangkaian pengujian otomatis `./tests/run-tests.py`. |
| **Agen / Editor AI** | Terbaru | Claude Code, Google Antigravity, Cursor, Gemini CLI, atau OpenAI Codex. |

> **Catatan Cara Pemuatan di Editor vs Aplikasi:** Sebagian besar editor AI secara otomatis menemukan `SKILL.md` (atau `.agents/skills/rikka/*/SKILL.md`). Setiap berkas `SKILL.md` di Rikka memuat instruksi eksplisit untuk membaca kelima lapis saudaranya (`SOUL`, `RULES`, `STYLE`, `WORKFLOW`, `MEMORY`). Untuk eksekusi otomatis di platform pengujian, gunakan perakit *fail-closed* seperti `examples/RikkaGuard.php` atau `examples/rikka_guard.py` yang menggabungkan keenam lapis secara deterministik.

### B. Eksekusi Pengujian Nyata di Server Runner / Platform Audit (Opsional per Pilar)

Rikka menyediakan kerangka kognitif, skema kontrak, dan *guard* referensi. Bila disambungkan ke *runner* pemindaian otomatis, pasang *tool* defensif sesuai pilar:

| Pilar Agen | Tool yang Disarankan | Fungsi Teknis |
| --- | --- | --- |
| **`stress`** | **Grafana `k6`** | Menjalankan skenario *load*, *stress*, *spike*, dan *soak* serta mengeluarkan metrik latensi `p50`/`p95`/`p99` dan RPS. |
| **`va`** | **`nuclei`**, **`testssl.sh`**, **`sslscan`**, **`nmap`**, **`trivy`**, **`gitleaks`**, **`osv-scanner`**, **`subfinder`**, **`httpx`**, **`dnsx`**, **`whois`**, **`dig`** (`dnsutils`) | Pemindaian CVE/templat, audit TLS & *cipher*, pemetaan port & layanan, audit SBOM/dependensi, pemindaian rahasia klien (`--redact`), enumerasi subdomain, serta validasi DNS/RPKI. |
| **`pentest`** | **OWASP ZAP** (mode *headless*/daemon), **`katana`**, **`ffuf`**, **`wafw00f`**, **`nuclei`** | Perayapan *endpoint* aktif, deteksi WAF, pengujian kontrol OWASP WSTG v4.2 non-destruktif, serta verifikasi batas akses baca-saja. |
| **Orkestrator & Isolasi** | **Docker & Docker Compose**, **Python `3.11+`** / **PHP `8.2+`** / **Node.js `18+`** | Menjalankan *runner* di VM/kontainer terisolasi dengan aturan firewall *egress* ketat dan *host guard* deterministik. |

---

## Arsitektur Otak 6 Lapis

Setiap agen spesialis dirakit dari enam lapis dokumen yang saling melengkapi:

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
| **1. `SOUL`** | `souls/{agen}/SOUL.md` | Menetapkan domain kompetensi referensi, skeptisisme atas bukti mentah, proporsionalitas risiko, dan kejujuran menyatakan *nol temuan* bila sistem bersih. | Mencegah agen mengarang temuan sepele demi memenuhi kuota laporan. |
| **2. `RULES`** | `rules/{agen}/RULES.md` | Aturan penalaran ketat: pola jalur baca-saja bebas mutasi, penyamaran `[REDACTED]`, pengakuan pertahanan aktif berlingkup probe, dan isolasi `AML.T0051`. | Menjaga konsistensi keputusan agen berdampingan dengan *guard* deterministik di *host runner*. |
| **3. `SKILL`** | `skills/{agen}/SKILL.md` | *Playbook* sesuai *tech stack* (*progressive disclosure*), rumus antrean/CVSS, pemetaan `WSTG-*`/`RIKKA-*`/`CWE`, serta kontrak `schemas/*.schema.json`. | Memudahkan penambahan teknik deteksi baru tanpa menyentuh aturan dasar. |
| **4. `STYLE`** | `styles/{agen}/STYLE.md` | Gaya bahasa laporan (Bahasa Indonesia baku atau Bahasa Inggris mengikuti input), format angka lokal, notasi ASCII portabel, dan larangan membocorkan *key* JSON internal. | Menghasilkan narasi bersih yang siap diekspor ke PDF/Word untuk direksi dan auditor. |
| **5. `WORKFLOW`** | `workflows/{agen}/WORKFLOW.md` | Lima tahapan kerja dari *intake* tersanitasi, perencanaan probe terbatas, eksekusi mesin deterministik, verifikasi tahap kedua (*Challenger*), hingga narasi akhir. | Memastikan kesimpulan baru keluar setelah bukti dan uji sanggah selesai. |
| **6. `MEMORY`** | `memorys/{agen}/MEMORY.md` + `attack-taxonomy/` | Pelajaran dasar tiap spesialis, taksonomi 32 serangan siber lintas agen, dan titik gabung untuk memori episodik tersanitasi dari aplikasi Anda. | Membantu agen mengingat pola *false positive* dan perilaku rute dari pengujian sebelumnya. |

Seluruh 26 berkas kognitif Markdown menggunakan **YAML *frontmatter*** seragam (`name`, `description`, `layer`, `agent`, `version`, `last_updated`):

```yaml
---
name: rikka-va
description: Evidence-based Vulnerability Assessment playbooks, live KEV/NVD correlation, and JSON Schema contracts.
layer: skill
agent: va
version: 1.1.0
last_updated: 2026-12-15
---
```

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

### 1. `stress` — Performa, Kapasitas & Ketahanan Antrean

- **Berkas**: [`souls/stress/SOUL.md`](souls/stress/SOUL.md) · [`rules/stress/RULES.md`](rules/stress/RULES.md) · [`skills/stress/SKILL.md`](skills/stress/SKILL.md) · [`styles/stress/STYLE.md`](styles/stress/STYLE.md) · [`workflows/stress/WORKFLOW.md`](workflows/stress/WORKFLOW.md) · [`memorys/stress/MEMORY.md`](memorys/stress/MEMORY.md) · Skema: [`schemas/stress-report.schema.json`](schemas/stress-report.schema.json)
- **Acuan**: Grafana k6 (*load*, *stress*, *spike*, *soak*), Hukum Little ($L = \lambda \times W$), ISO/IEC 25010:2023, Google SRE Golden Signals.
- **Fokus Teknis**: Atribusi latensi ekor (`p50`, `p95`, `p99`) per *endpoint*, pemodelan kejenuhan antrean *worker*/*connection pool*, pemisahan `HTTP 5xx`/timeout dari respons proteksi berlingkup rute (`429`/`401`/`403`), dan kepatuhan ketat mengosongkan rekomendasi (`[]`) saat seluruh SLO lulus.

### 2. `va` — Vulnerability Assessment & Intelijen Ancaman

- **Berkas**: [`souls/va/SOUL.md`](souls/va/SOUL.md) · [`rules/va/RULES.md`](rules/va/RULES.md) · [`skills/va/SKILL.md`](skills/va/SKILL.md) · [`styles/va/STYLE.md`](styles/va/STYLE.md) · [`workflows/va/WORKFLOW.md`](workflows/va/WORKFLOW.md) · [`memorys/va/MEMORY.md`](memorys/va/MEMORY.md)
- **Acuan**: FIRST CVSS v3.1, OWASP ASVS v4.0, CWE, **CISA KEV**, **NIST NVD API v2.0**, Google OSV.dev, RFC 8446, RFC 6811, **NIST FIPS 203 (ML-KEM) + IETF RFC 10024 (`X25519MLKEM768`)**.
- **Fokus Teknis**:
  - Pemeriksaan sadar *tech stack* (Laravel/PHP, Node/SPA, Nginx/Apache/Caddy/Cloudflare, REST/GraphQL, port manajemen/database `RIKKA-NET-01`).
  - Korelasi sumber primer langsung (**CISA KEV**, **NIST NVD v2.0**, **OSV.dev**) dengan pencatatan waktu verifikasi umpan serta kalibrasi `Confidence: Medium` untuk paket distro Linux (`Ubuntu`, `Debian`, `RHEL`, `Alpine`) yang menerima *security backport*.
  - Higienitas bundel klien (`RIKKA-CLNT-01`: eksposur `.js.map` `CWE-540`, rahasia klien tersamar `[REDACTED]` `CWE-798`, skrip CDN tanpa `SRI` `CWE-829`), evaluasi CSP kontekstual, validasi **BGP RPKI ROA**, dan kesiapan **TLS 1.3 `X25519MLKEM768` (`RIKKA-CRYP-01`)**.

### 3. `pentest` — Penetration Testing Aman Terotorisasi

- **Berkas**: [`souls/pentest/SOUL.md`](souls/pentest/SOUL.md) · [`rules/pentest/RULES.md`](rules/pentest/RULES.md) · [`skills/pentest/SKILL.md`](skills/pentest/SKILL.md) · [`styles/pentest/STYLE.md`](styles/pentest/STYLE.md) · [`workflows/pentest/WORKFLOW.md`](workflows/pentest/WORKFLOW.md) · [`memorys/pentest/MEMORY.md`](memorys/pentest/MEMORY.md) · Registri: [`standards/owasp-wstg-v42.json`](standards/owasp-wstg-v42.json)
- **Acuan**: **OWASP WSTG v4.2**, OWASP ASVS v4.0, OWASP API Security Top 10 (2023), PTES, NIST SP 800-115.
- **Fokus Teknis**:
  - Penemuan rute login aktual (`WSTG-CLNT-04`, rute `404` dicatat `N/A`), uji *rate-limit* terkendali di urutan akhir (`WSTG-ATHN-03`), dan penolakan CSRF (`WSTG-SESS-05`).
  - Ketahanan identitas modern (`WSTG-ATHN-01` & `RIKKA-IDN-01`: OIDC PKCE `S256`, FIDO2/Passkey, dan deteksi deserialisasi objek mentah pada cookie `CWE-502`).
  - Pemeriksaan metode tulis & batas eksekusi FastCGI tanpa mengunggah berkas (`WSTG-CONF-06` & `WSTG-CONF-09`), berkas cadangan terbuka (`WSTG-CONF-04`), isolasi konsol admin/BMC/Redfish/iDRAC/hipervisor (`WSTG-CONF-05`), injeksi `Host`/`X-Forwarded-Host` (`WSTG-INPV-17`), penolakan DNS `AXFR` (`RIKKA-DNS-01`), serta status `potential` (`needs_validation`) yang jujur untuk kandidat BOLA (`WSTG-ATHZ-04`) dan SSRF (`WSTG-INPV-19`).

### 4. `analyst` — Tata Kelola Eksekutif & Sintesis Lintas Pilar

- **Berkas**: [`souls/analyst/SOUL.md`](souls/analyst/SOUL.md) · [`rules/analyst/RULES.md`](rules/analyst/RULES.md) · [`skills/analyst/SKILL.md`](skills/analyst/SKILL.md) · [`styles/analyst/STYLE.md`](styles/analyst/STYLE.md) · [`workflows/analyst/WORKFLOW.md`](workflows/analyst/WORKFLOW.md) · [`memorys/analyst/MEMORY.md`](memorys/analyst/MEMORY.md) · Skema: [`schemas/analyst-report.schema.json`](schemas/analyst-report.schema.json)
- **Acuan**: NIST CSF 2.0, NIST SP 800-30 Rev. 1, ISO/IEC 27001:2022, ISO/IEC 25010:2023, serta kerangka regulasi sektoral/yurisdiksi yang disuntikkan saat *runtime* (`regulatory_context`).
- **Fokus Teknis**: Korelasi dampak bisnis lintas pilar, atribusi akurat per `target_id`/`finding_id`, peta jalan `P0`/`P1`/`P2` sadar lingkungan (`Production` *hotfix* vs `Staging` *release gate*), dan pernyataan transparan atas batas cakupan audit eksternal.

---

## Alur Kerja, Status Bukti & Kontrak JSON Schema

Setiap penilaian memisahkan tahap perencanaan (`assess`), eksekusi mesin deterministik di sisi *host*, uji sanggah tahap kedua (`challenge`), dan sintesis narasi (`narrative`):

```mermaid
sequenceDiagram
    autonumber
    participant T as Telemetri Target
    participant G as Host Guard (Redaksi & AML.T0051)
    participant A as Mode 1 assess
    participant E as Runner Deterministik
    participant C as Mode 2 challenge
    participant N as Mode 3 narrative

    T->>G: Header, HTML, TLS, DNS, Banner
    G->>A: Redaksi rahasia + pagar untrusted_target_telemetry
    A->>E: Usulan jalur sesuai schemas/assess.schema.json
    E->>E: URL-decode guard, GET/HEAD/OPTIONS, cek KEV/NVD/RPKI/PQC
    E->>C: Kandidat temuan + bukti HTTP/TLS nyata
    C->>C: Aturan deterministik / sesi Challenger terpisah
    C->>N: verified / potential / observed (schemas/challenge.schema.json)
    N->>N: Narasi teknis & eksekutif bebas key JSON internal
```

> **Rekomendasi Arsitektur *Challenger*:** Agar uji sanggah benar-benar bebas dari *confirmation bias* satu sesi LLM, jalankan Mode 2 (`challenge`) menggunakan **aturan verifikasi deterministik di host** dikombinasikan dengan **sesi konteks terpisah** (atau model *verifier* lintas keluarga) yang hanya menerima bukti mentah tersanitasi dan kandidat temuan.

### Contoh Keluaran Sesuai `schemas/`

**1. Mode `assess` ([`schemas/assess.schema.json`](schemas/assess.schema.json)):**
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

**2. Mode `challenge` ([`schemas/challenge.schema.json`](schemas/challenge.schema.json)):**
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
      "reason": "HTTP 200 pada /.env mengembalikan shell HTML SPA yang identik dengan beranda (soft-404).",
      "evidence_refs": ["GET /.env -> 200 text/html (sha256 matches /)"]
    },
    {
      "finding_id": "VA-CAND-07",
      "verdict": "confirmed",
      "evidence_state": "verified",
      "confidence": "Medium",
      "reason": "Versi banner OpenSSH masuk rentang CVE, tetapi target memakai paket Ubuntu LTS yang lazim menerima backport keamanan.",
      "evidence_refs": ["TCP/22 banner: OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"]
    }
  ]
}
```

---

## Batas Keamanan Host & Proteksi `MITRE ATLAS AML.T0051`

Instruksi Markdown di dalam LLM **bukan** pengganti kontrol keamanan sistem (*sandbox*). Rikka menerapkan pertahanan berlapis antara **kode *host runner* deterministik** ([`examples/RikkaGuard.php`](examples/RikkaGuard.php), [`examples/rikka_guard.py`](examples/rikka_guard.py)) dan **aturan kognitif agen**:

1. **Penyamaran Rahasia Deterministik Sebelum *Prompt* (`redactSecrets`)**: token `Bearer`/`Basic`, JWT, kunci AWS `AKIA*`, token GitHub `ghp_*`, kunci API `sk-*`, kunci privat PEM, serta pasangan `password`/`secret`/`api_key`/`APP_KEY` disamarkan menjadi `[REDACTED]` oleh kode *host* **sebelum** dikirim ke API LLM atau disimpan ke log/memori.
2. **Validasi Jalur Baca-Saja Multi-Dekode (`sanitizeReadOnlyPath`)**: kode *host* melakukan `rawurldecode` berulang untuk menolak `%2e%2e`, *double-encoding*, karakter kontrol, skema eksternal (`://`), `//`, query/fragmen (`?`, `#`), serta kata kunci segmen destruktif (`delete`, `destroy`, `logout`, `reset`, `wipe`, `exec`, `drop`, `truncate`, `purge`, `revoke`, `kill`).
3. **Pagar `<untrusted_target_telemetry>` & Netralisasi Tag**: setiap kemunculan tag `</untrusted_target_telemetry>` di dalam respons target di-*escape* menjadi `[ESCAPED_TELEMETRY_TAG]` agar penyerang tidak dapat keluar dari pagar data.
4. **Penghapusan *Beacon* Eksfiltrasi Gambar Markdown**: pola `![...](https://...)` dari respons target dihapus di tingkat *host* untuk mencegah eksfiltrasi data (*confused-deputy*) saat laporan dirender di peramban.

---

## Taksonomi Serangan Siber

Keempat agen memuat basis pengetahuan bersama pada [`memorys/attack-taxonomy/MEMORY.md`](memorys/attack-taxonomy/MEMORY.md) yang memetakan **32 kelas serangan siber** beserta batas tegas antara sinyal yang tampak dari luar (*observable*) dan lapisan yang menuntut audit internal (*out-of-band*):

- **14 Kelas Serangan Frekuensi Tinggi (`#1`–`#14`)**: *AiTM Phishing & Session Theft* (`RIKKA-IDN-01`, `WSTG-SESS-02`), *OAuth Device Code/Consent*, *Infostealer Cookie Replay*, *ClickFix*, *Credential Stuffing* (`WSTG-ATHN-03`), *API BOLA/BFLA* (`WSTG-ATHZ-04`), *Edge VPN/Firewall N-day/0-day*, *Cloud Metadata SSRF* (`WSTG-INPV-19`), *RaaS + BYOVD + Hypervisor Exposure* (`WSTG-CONF-05`), *EDR Kernel Evasion* (*out-of-band*), *Cloud IAM & JS/Repo Secret Leakage* (`RIKKA-CLNT-01`, `WSTG-CONF-04`), *Indirect Prompt Injection* (`AML.T0051`), *Framework Cookie Deserialization* (`CWE-502`), dan *HTTP/2 Rapid Reset* (`CVE-2023-44487`).
- **18 Kelas Serangan Dampak Ekstrem (`#15`–`#32`)**: mencakup rantai pasok SBOM/CI (`#15–#16`), konsol manajemen *out-of-band* BMC/Redfish/iDRAC (`#18`, `WSTG-CONF-05`), pembajakan BGP/DNS yang diverifikasi lewat **RPKI ROA (`RFC 6811`)** (`#22`), kesiapan pasca-kuantum **TLS 1.3 `X25519MLKEM768` (`FIPS 203` + `RFC 10024`, `RIKKA-CRYP-01`)** (`#31`), serta vektor perangkat keras/kernel/telekomunikasi/OT/ML (`#17, #19–#21, #23–#30, #32`) yang **wajib** dinyatakan di luar cakupan pemindaian jaringan eksternal.

---

## Mulai Cepat

### 1. Pasang via CLI *Skills* (Claude Code, Antigravity, Cursor, Gemini CLI, Codex)

```bash
npx skills add ubenwisnu/rikka
```

### 2. Sinkronisasi Penuh 6 Lapis ke Proyek Aplikasi

```bash
git clone https://github.com/ubenwisnu/rikka.git
cd rikka

# Pratinjau berkas yang akan disalin (tanpa menulis ke disk)
./scripts/sync-to-project.sh /path/ke/proyek-anda --dry-run

# Pasang ke proyek (otomatis mendeteksi .agents, .claude, .cursor, .gemini & mencatat .rikka-manifest)
./scripts/sync-to-project.sh /path/ke/proyek-anda

# Opsional: buat keempat direktori editor sekaligus atau tentukan namespace kustom (hanya [a-zA-Z0-9_-]+)
./scripts/sync-to-project.sh /path/ke/proyek-anda --all-dirs
./scripts/sync-to-project.sh /path/ke/proyek-anda --namespace=custom-audit
```

### 3. Contoh Instruksi pada Asisten AI

```text
Gunakan Rikka (agen va dan pentest) untuk memeriksa bukti header HTTP, konfigurasi TLS, dan
daftar endpoint berikut secara non-destruktif. Jalankan tahap Challenger agar tidak ada false
positive dari CDN/WAF, tandai bukti dengan evidence_state yang jujur, lalu susun ringkasan
eksekutif melalui agen analyst untuk lingkungan Production.
```

---

## Integrasi ke Aplikasi & Pipeline

Lihat implementasi lengkap siap pakai pada [`examples/RikkaGuard.php`](examples/RikkaGuard.php) (PHP 8.2+) dan [`examples/rikka_guard.py`](examples/rikka_guard.py) (Python 3.10+).

### Contoh Penggunaan `RikkaGuard` di PHP / Laravel

```php
<?php

use Rikka\Examples\RikkaGuard;

// 1. Rakit prompt 6 lapis secara fail-closed (hanya menerima 'stress'|'va'|'pentest'|'analyst')
$systemPrompt = RikkaGuard::assembleSystemPrompt(base_path(), 'pentest');

// 2. Redaksi kredensial, escape tag penutup, hapus beacon gambar, & bungkus telemetri target
$safeTelemetry = RikkaGuard::wrapUntrustedTelemetry($rawTargetInspection);

// 3. Validasi setiap kandidat jalur dari LLM dengan multi-dekode URL sebelum HTTP GET
$safePaths = array_values(array_filter(array_map(
    [RikkaGuard::class, 'sanitizeReadOnlyPath'],
    $assessJson['candidate_readonly_paths'] ?? []
)));
```

### Contoh Guard & Loader *Fail-Closed* di TypeScript / Node.js

```typescript
import { readFileSync } from "node:fs";
import { join } from "node:path";

const ALLOWED_AGENTS = new Set(["stress", "va", "pentest", "analyst"] as const);
type AgentKey = "stress" | "va" | "pentest" | "analyst";

const LAYERS: ReadonlyArray<[string, string]> = [
  ["souls", "SOUL.md"],
  ["rules", "RULES.md"],
  ["skills", "SKILL.md"],
  ["styles", "STYLE.md"],
  ["workflows", "WORKFLOW.md"],
  ["memorys", "MEMORY.md"],
];

const MUTATING = new Set([
  "delete", "destroy", "logout", "signout", "reset", "wipe",
  "exec", "execute", "drop", "remove", "truncate", "purge", "revoke", "kill",
]);

export function loadRikkaPrompt(projectRoot: string, agent: AgentKey): string {
  if (!ALLOWED_AGENTS.has(agent)) throw new Error(`Invalid agent: ${agent}`);
  const strip = (md: string) => md.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n*/, "").trim();

  const chunks = LAYERS.map(([dir, file]) =>
    strip(readFileSync(join(projectRoot, ".agents", dir, "rikka", agent, file), "utf8")),
  );
  chunks.push(
    strip(readFileSync(join(projectRoot, ".agents/memorys/rikka/attack-taxonomy/MEMORY.md"), "utf8")),
  );
  return chunks.join("\n\n---\n\n");
}

export function sanitizeReadOnlyPath(raw: string): string | null {
  let decoded = raw.trim();
  if (!decoded || decoded.length > 160 || /[\x00-\x1f\x7f]/.test(decoded)) return null;
  for (let i = 0; i < 3; i++) {
    const next = decodeURIComponent(decoded);
    if (next === decoded) break;
    decoded = next;
  }
  if (/[%?\\#]|\/\/|:\/\//.test(decoded)) return null;
  if (!decoded.startsWith("/")) decoded = `/${decoded}`;
  if (!/^\/[a-zA-Z0-9._\-/]+$/.test(decoded)) return null;
  for (const seg of decoded.slice(1).split("/")) {
    if (seg === "." || seg === "..") return null;
    if (seg.toLowerCase().split(/[._-]+/).some((t) => MUTATING.has(t))) return null;
  }
  return decoded;
}
```

---

## Struktur Repositori & Pengujian CI

```text
rikka/
├── .claude-plugin/
│   └── plugin.json                              # Manifes plugin Claude Code (v1.1.0)
├── .github/
│   ├── assets/                                  # Banner utama & social preview
│   └── workflows/
│       └── validate.yml                         # CI: frontmatter, WSTG IDs, schemas, PHP/Python tests
├── SKILL.md                                     # Orkestrator utama Rikka
├── standards/
│   └── owasp-wstg-v42.json                      # Registri resmi ID OWASP WSTG v4.2 & ekstensi RIKKA-*
├── schemas/
│   ├── assess.schema.json                       # Kontrak JSON Schema Mode 1 (perencanaan baca-saja)
│   ├── challenge.schema.json                    # Kontrak JSON Schema Mode 2 (keputusan Challenger)
│   ├── finding.schema.json                      # Kontrak JSON Schema rekaman temuan kanonis
│   ├── stress-report.schema.json                # Kontrak JSON Schema laporan 2 fase agen stress
│   └── analyst-report.schema.json               # Kontrak JSON Schema sintesis 5 kunci agen analyst
├── examples/
│   ├── RikkaGuard.php                           # Guard deterministik & loader fail-closed (PHP 8.2+)
│   └── rikka_guard.py                           # Guard deterministik & loader fail-closed (Python 3.10+)
├── souls/{stress,va,pentest,analyst}/SOUL.md
├── rules/{stress,va,pentest,analyst}/RULES.md
├── skills/{stress,va,pentest,analyst}/SKILL.md
├── styles/{stress,va,pentest,analyst}/STYLE.md
├── workflows/{stress,va,pentest,analyst}/WORKFLOW.md
├── memorys/
│   ├── attack-taxonomy/MEMORY.md                # Taksonomi bersama 32 kelas serangan siber
│   └── {stress,va,pentest,analyst}/MEMORY.md
├── scripts/
│   ├── sync-to-project.sh                       # Installer 6 lapis (--dry-run, anti-symlink, manifest)
│   └── validate.sh                              # Validator frontmatter, WSTG ID, skema, & rahasia
├── tests/
│   └── run-tests.py                             # Uji otomatis path guard, redaksi, & prompt-injection
└── CHANGELOG.md · CONTRIBUTING.md · SECURITY.md · LICENSE
```

Jalankan seluruh pemeriksaan dan uji otomatis secara lokal:

```bash
./scripts/validate.sh
```

---

## Etika & *Rules of Engagement* (RoE)

Seluruh materi pada Rikka ditujukan khusus untuk pengujian pertahanan siber yang sah. Baca kebijakan lengkap pada [`SECURITY.md`](SECURITY.md).

- **Wajib izin tertulis**: uji hanya aset milik sendiri atau sistem dengan persetujuan RoE yang sah.
- **Baca-saja dan non-destruktif**: tanpa *payload* eksploitasi, *webshell*, mutasi data, *brute-force*, maupun banjir trafik DoS.
- **Penyamaran data sensitif sebelum LLM**: rahasia pada target wajib diganti `[REDACTED]` di tingkat *host* sebelum dikirim ke model AI atau disimpan ke laporan.
- **Tanggung jawab pengguna**: penulis dan kontributor tidak bertanggung jawab atas pemakaian di luar koridor hukum yang berlaku.

---

## Standar yang Diacu

- **Pengujian Aplikasi & API**: OWASP WSTG v4.2 (`standards/owasp-wstg-v42.json`), OWASP ASVS v4.0, OWASP API Security Top 10 (2023), PTES, NIST SP 800-115.
- **Kerentanan & Intelijen Ancaman**: FIRST CVSS v3.1, MITRE CWE, CISA KEV, NIST NVD API v2.0, Google OSV.dev, MITRE ATT&CK, MITRE ATLAS (`AML.T0051`).
- **Kriptografi & Perutean**: IETF RFC 8446 (TLS 1.3), NIST FIPS 203 (ML-KEM) + IETF RFC 10024 (`X25519MLKEM768`), IETF RFC 6811 (BGP RPKI ROA), IETF RFC 8659 (DNS CAA).
- **Performa & Tata Kelola**: Hukum Little, ISO/IEC 25010:2023, ISO/IEC 27001:2022, ISO/IEC 27002:2022, ISO/IEC/IEEE 29119, NIST CSF 2.0, NIST SP 800-30 Rev. 1, serta kerangka regulasi sektoral yang disuntikkan melalui `regulatory_context`.

---

## Pertanyaan Umum (FAQ)

<details>
<summary><strong>1. Apakah Rikka menggantikan Nuclei, OWASP ZAP, atau k6?</strong></summary>

Tidak. Rikka adalah kerangka pengetahuan kognitif 6 lapis beserta skema kontrak dan *host guard* referensi. *Tool* seperti Grafana k6, Nuclei, OWASP ZAP, Nmap, testssl.sh, Trivy, Gitleaks, dan OSV-Scanner tetap menjalankan pengumpulan telemetri teknis, sedangkan agen Rikka merencanakan fokus pemeriksaan baca-saja, menyaring *false positive*, mengorelasikan temuan, dan menulis laporan.
</details>

<details>
<summary><strong>2. Apakah aturan prompt di Rikka cukup untuk mengamankan model LLM uncensored atau model yang tidak tepercaya?</strong></summary>

**Tidak bila hanya mengandalkan prompt.** Instruksi Markdown (`RULES.md`) bukan *security boundary* terhadap model yang tidak patuh atau terhadap *prompt injection*. Keamanan operasional **wajib** ditegakkan secara deterministik di kode *host runner* di luar LLM: batasi hanya kata kerja `GET`/`HEAD`/`OPTIONS`, validasi jalur dengan multi-dekode URL (`sanitizeReadOnlyPath`), terapkan *allowlist* host & firewall *egress*, batasi laju permintaan (*rate-limit*), dan jalankan penyamaran `redactSecrets()` sebelum data masuk ke *prompt*.
</details>

<details>
<summary><strong>3. Apakah respons HTTP 403 atau 429 berarti seluruh aplikasi sudah aman?</strong></summary>

Tidak. Rikka mencatat `HTTP 401`, `403`, `419`, dan `429` sebagai bukti penegakan kontrol aktif **khusus pada rute, metode, dan identitas probe yang diuji** (sehingga tidak salah dilaporkan sebagai *server crash* atau kerentanan), namun tidak pernah mengklaim bahwa satu respons blokir membuktikan keamanan pada rute lain, peran terautentikasi, atau IP asal (*origin*) yang belum diuji.
</details>

<details>
<summary><strong>4. Bagaimana cara menyesuaikan regulasi dengan negara dan sektor industri saya?</strong></summary>

Seluruh berkas di Rikka bersifat netral organisasi dan netral yurisdiksi. Suntikkan objek `regulatory_context` dari aplikasi Anda saat memanggil agen `analyst` atau `stress` (misalnya `PCI DSS v4.0`, `GDPR`/`DORA`, `HIPAA`, `SOC 2`, atau regulasi pelindungan data dan sektor keuangan setempat).
</details>

<details>
<summary><strong>5. Apakah sync-to-project.sh menimpa memori episodik di database aplikasi saya?</strong></summary>

Tidak. Skrip `scripts/sync-to-project.sh` hanya menyinkronkan berkas Markdown statis yang tercatat di `.rikka-manifest` ke direktori agen (`.agents/`, `.claude/`, `.cursor/`, `.gemini/`). Data memori episodik di basis data aplikasi Anda tidak tersentuh.
</details>

---

## Peta Jalan

- [x] **v1.0.0** — Arsitektur otak kognitif 6 lapis, 4 agen spesialis, gerbang *Challenger*, proteksi `MITRE ATLAS AML.T0051`, taksonomi 32 serangan siber, cek RPKI & TLS pasca-kuantum `X25519MLKEM768`, serta skrip sinkronisasi multi-editor.
- [x] **v1.1.0** — Registri resmi `standards/owasp-wstg-v42.json`, kontrak JSON Schema Draft 2020-12 (`schemas/`), implementasi referensi `examples/RikkaGuard.php` & `examples/rikka_guard.py`, pengerasan *sync installer* (`--dry-run`, `.rikka-manifest`), dan rangkaian uji otomatis `tests/run-tests.py`.
- [ ] **v1.2.0** — Adaptor Node.js/TypeScript & Go dalam paket tersendiri serta korpus *benchmark* triase *false-positive* multi-framework yang diperluas.

---

## Kontribusi

1. Baca panduan pada [`CONTRIBUTING.md`](CONTRIBUTING.md).
2. Pastikan `./scripts/validate.sh` lulus penuh sebelum membuka *Pull Request*.
3. Untuk laporan celah keamanan atau *bypass* *guard*, gunakan jalur privat pada [`SECURITY.md`](SECURITY.md).

---

## English Summary

**Rikka** (*六花*, six-petal crystal) is an open-source (MIT) **evidence-gated 6-layer cognitive knowledge framework** (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`) for **four specialized non-destructive AI security assessment agents**, paired with machine-validated **OWASP WSTG v4.2 control registries** (`standards/owasp-wstg-v42.json`), **JSON Schema Draft 2020-12 contracts** (`schemas/`), and **deterministic host guards** (`examples/RikkaGuard.php`, `examples/rikka_guard.py`):

- **`stress`** — Grafana k6 load/stress/spike/soak analysis, `p95`/`p99` tail-latency attribution, Little's Law ($L = \lambda \times W$) queueing saturation modeling, and probe-scoped separation of `HTTP 5xx` failures from `429`/`401`/`403` protective enforcement.
- **`va`** — Stack-aware Vulnerability Assessment with live primary-source **CISA KEV + NIST NVD v2.0 + OSV.dev + EOL** correlation, honest Linux distro backport confidence grading (`High` vs `Medium`), `.js.map`/redacted-secret/SRI supply-chain hygiene (`RIKKA-CLNT-01`), **BGP RPKI ROA (`RFC 6811`)** validation, and **TLS 1.3 Post-Quantum (`X25519MLKEM768` — NIST FIPS 203 + IETF RFC 10024)** readiness (`RIKKA-CRYP-01`).
- **`pentest`** — Non-destructive, read-only **OWASP WSTG v4.2 & ASVS v4.0** active control checks covering dynamic auth/CSRF/rate-limit discovery (`WSTG-CLNT-04`, `WSTG-SESS-05`, `WSTG-ATHN-03`), OIDC PKCE & FIDO2/Passkey resilience (`WSTG-ATHN-01`, `RIKKA-IDN-01`), raw cookie deserialization detection (`CWE-502`), upload & FastCGI execution boundary verification without uploading files (`WSTG-CONF-06`, `WSTG-CONF-09`), Host-Header injection (`WSTG-INPV-17`), and admin/BMC/Redfish/hypervisor exposure (`WSTG-CONF-05`).
- **`analyst`** — Board- and auditor-ready cross-pillar risk synthesis, weighted 6-domain posture scoring, environment-aware `P0`/`P1`/`P2` remediation roadmaps (`Production` hotfix vs `Staging` release gate), runtime-injected `regulatory_context` alignment, and transparent external-scope disclaimers.

```bash
# Install into Claude Code, Antigravity, Cursor, Gemini CLI, or Codex:
npx skills add ubenwisnu/rikka

# Or sync all 6 cognitive layers into a project workspace:
./scripts/sync-to-project.sh /path/to/your-project
```

Authorized defensive testing only. Prompt layers are not a substitute for host-side sandboxing—always enforce HTTP method, path, egress, rate-limit, and secret-redaction controls deterministically in your runner. See [`SECURITY.md`](SECURITY.md).

---

## Author & License

**Author:** [Uben Wisnu](https://github.com/ubenwisnu)

Released under the [MIT License](LICENSE) · Copyright © 2026 **[Uben Wisnu](https://github.com/ubenwisnu)**.
