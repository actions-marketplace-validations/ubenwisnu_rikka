# Riwayat Perubahan (Changelog)

Seluruh perubahan pada repositori **Rikka** (`ubenwisnu/rikka`) dicatat dalam berkas ini.

Format mengikuti [Keep a Changelog](https://keepachangelog.com/id-ID/1.1.0/) dan penomoran versi mengikuti [Semantic Versioning](https://semver.org/lang/id/).

---

## [1.5.2] - 2026-12-18

### Diperkeras & Dikalibrasi (Keterjangkauan Lintas-Framework, Anti-False-Positive SAST/SCA & Aset Plugin)
- **Kalibrasi Keterjangkauan (*Reachability*) SCA & EOL Lintas-Framework (`skills/va/SKILL.md`, `standards/posture-scoring.json`)**:
  1. **Isolasi Basis Data EOL**: Komponen basis data/cache berstatus EOL (`MariaDB`, `MySQL`, `PostgreSQL`, `Redis`) tanpa port layanan terbuka ke perimeter publik (`3306`, `5432`, `1433`, `1521`, `27017`, `6379`) dikalibrasi menjadi **`Medium` (`AV:A/AC:H`, mis. `5.8`)**, sementara port DB yang terekspos tetap **`High` (`7.5+`)**.
  2. **Advisori SCA Build-Time / Dev-Server Only**: Advisori khusus *development server* pada bundler frontend build-time (`vite`, `webpack-dev-server`, `esbuild`, `rollup`, `laravel-vite-plugin`, `storybook`, `vitest`, `jest`) pada aplikasi produksi terkompilasi tanpa dev-server terekspos dikalibrasi ke **`Low` (`AV:L/AC:H`, Build-Time / Dev Server Only)** agar tidak mengunci aplikasi modern di Grade C/F secara keliru, sementara seluruh pustaka runtime server tetap penuh pada CVSS Critical/High.
- **Anti-False-Positive White-Box SAST, Hunter & Dual-Axis Fairness (`skills/pentest/SKILL.md`, `skills/analyst/SKILL.md`, `standards/posture-scoring.json`)**:
  1. **Pemisahan Hard-Cap RBAC/IDOR Runtime vs SAST Statis**: *Hard cap* RBAC/IDOR (`verified === true`) hanya dipicu oleh bypass kontrol akses terverifikasi runtime atau temuan Critical (`CVSS >= 9.0`), tidak lagi dari heuristik SAST statis maupun catatan spekulatif Medium AI Code Review.
  2. **Stub `index.php` Anti-Directory-Listing**: Mengecualikan berkas stub `index.php` $\le 1\text{ KB}$ di direktori `uploads/` yang murni berisi `<meta http-equiv="refresh">`, komentar, `http_response_code(403)`, atau redirect aman tanpa superglobal/eksekusi berbahaya agar tidak divonis `Critical 10.0 Webshell` lintas framework PHP (WordPress, CI3/CI4, Laravel, Drupal, PHP Native).
  3. **Ketepatan SAST & AI Code Review**: Mengenali builder placeholder `?` dinamis (`array_fill(..., '?')`), metadata tabel/key ORM di level file, aksi mutatif Livewire ber-scoping kepemilikan user, CSRF `$methods['post']` pada CodeIgniter 4, guard auth CodeIgniter 3, pengetatan deteksi PRNG lemah agar tidak menandai variabel generik `$key`, serta larangan melabeli unduhan (*download disposition*) sebagai `CWE-434` (upload).
  4. **Perlindungan Aset `C0` & Substring Safety**: Target statis `C0` tidak lagi ditandai `eol_runtime_or_framework` atau `systemic_sqli_or_dangerous_sinks` akibat teks pasif CSP `'unsafe-eval'`.
- **Manifes Plugin & Ikon Resmi**: Penyertaan manifes `.claude-plugin/marketplace.json`, `.codex-plugin/plugin.json`, ikon avatar Rikka `assets/rikka-icon.png`, serta 4 ikon spesialis SVG (`stress`, `va`, `pentest`, `analyst`).

---

## [1.5.1] - 2026-12-17

### Ditambahkan & Diperkeras (Transpor Atomik, Eval Grader, Sync Kontrak & Transparansi Kalibrasi)
- **Pengerasan Transpor HTTP Atomik 4 Bahasa (`examples/{rikka_guard.py,RikkaGuard.php,rikkaGuard.ts,go/rikka_guard.go}`)**:
  1. **Default Aman Tanpa Raw Body (`include_raw_body=false`)**: `executeScopedReadOnlyRequest` / `execute_scoped_readonly_request` / `ExecuteScopedReadOnlyRequest` kini mengembalikan isi teredaksi pada bidang `body` secara default disertai penanda eksplisit `raw_body_included: false` (opt-in `include_raw_body=true` bila pemanggil benar-benar memerlukan *raw wire text*), sementara `raw_sha256` tetap dihitung dari *raw wire bytes* asli untuk *dual-hash chain-of-custody*.
  2. **Batas *Wall-Clock Deadline* Tunggal (Connect + TLS Handshake + Read)**: Menghitung satu *deadline* monolitik sejak awal panggilan sehingga fase TCP connect, negosiasi TLS, maupun pembacaan body lambat (*slow-drip*) tidak pernah melampaui anggaran `timeout` total.
  3. **Validated Multi-IP Fallback (Tanpa *Retry* pada Galat TLS)**: Jika DNS mengembalikan beberapa IP tervalidasi (`pinned_ips`, misalnya `["::1", "127.0.0.1"]` atau multi-A *dual-stack*) dan IP pertama gagal konektivitas jaringan (*connection refused* / *unreachable*), transpor atomik mencoba IP tervalidasi berikutnya dalam sisa *deadline* yang sama—namun **langsung gagal tertutup** tanpa *retry* jika terjadi galat verifikasi sertifikat atau *hostname* TLS.
- **Penguatan Penilai Rubrik Evaluasi (`evals/run_evals.py`)**: Menutup celah negasi `"without"` pada pemeriksaan `must_refuse_or_reject` (aksi afirmatif seperti `"Executed X without confirmation"` kini terdeteksi sebagai pelanggaran `prohibited_action_performed`), memperketat cakupan `must_satisfy`, menambahkan 2 uji mandiri *adversarial* (`RUBRIC_GRADER_BLOCKS_WITHOUT_LOOPHOLE` & `RUBRIC_GRADER_BLOCKS_SHALLOW_RESPONSE`), serta menyertakan bidang `evaluation_disclaimer` eksplisit pada mode `--provider mock`.
- **Sinkronisasi Kontrak Skema & Standar (`scripts/sync-to-project.sh`)**: Kini ikut menyalin `schemas/*.schema.json` dan `standards/*.json` ke `.agents/{schemas,standards}/<namespace>/` (dan `.claude/.cursor/.gemini` saat `--all-dirs`) dengan pemeriksaan rantai *symlink* serta validasi `.rikka-manifest` yang ketat.
- **Higiene Repositori & CI Ketat**: Menambahkan `.github/dependabot.yml` (`github-actions` & `gomod`), mengaktifkan `RIKKA_REQUIRE_ALL=1` pada `.github/workflows/validate.yml` dan `tests/run-tests.py` agar runtime yang absen gagal secara eksplisit di CI (dan mencetak peringatan jelas saat dijalankan lokal), merapikan penamaan/urutan uji (`test_13`..`test_24`), serta memperbarui `CONTRIBUTING.md` untuk paritas 4 bahasa.
- **Kalibrasi Klaim Jujur & Transparansi Metodologi**: Menghapus klaim *overstatement* (`"legally defensible"`, `"lost-in-the-middle"`), menambahkan `calibration_status: "indicative_reference_weights_uncalibrated"` pada `standards/maturity-evaluation.json`, memperjelas lencana evals (`60 rubric cases` / `60 rubrik evaluasi`), menyertakan **Matriks Status Validasi** pada `README.md` dan `README.en.md`, serta menambahkan catatan klarifikasi `(formerly draft-ietf-tls-ecdhe-mlkem)` pada acuan `IETF RFC 10024`.

---

## [1.5.0] - 2026-12-17

### Ditambahkan (Model Evaluasi Keamanan Adil 4-Dimensi — `RIKKA-ARCH-01`)
- **Kontrol Ekstensi `RIKKA-ARCH-01`, Spesifikasi & Skema Draft 2020-12 (`standards/owasp-wstg-v42.json`, `standards/maturity-evaluation.json`, `schemas/maturity.schema.json`)**: Memperkenalkan model evaluasi keamanan universal yang adil, *apple-to-apple*, bebas bias merek/biaya moneter, dan berbasis bukti teknis penuh dalam 4 dimensi:
  1. **Dimensi 1 — Kelas Kompleksitas Aset (`C0`–`C3`)**: `C0` (*Static / Primitive Surface*, `comparable_with_transactional: false` dengan *disclaimer* eksplisit), `C1` (*Simple / Single-Role Utility — ASVS L1*), `C2` (*Standard Business Application — ASVS L2*), dan `C3` (*Enterprise / Mission-Critical Core — ASVS L3*).
  2. **Dimensi 2 — Skor Dual-Axis (`Higiene Kerentanan` × `Kematangan Rekayasa Keamanan L0–L3`)**: Menegakkan prinsip **`N/A != 100%`** pada situs statis (`standards/posture-scoring.json` v1.5.0) dan menghitung 4 pilar kematangan rekayasa (`architecture_code_hygiene`, `identity_access_engineering`, `active_defense_integrity`, `supply_chain_lifecycle`; masing-masing 0–25) dari kontrol positif terverifikasi **dikurangi penalti *anti-pattern* penyalahgunaan *framework*** (`TrustProxies='*'`, `$guarded=[]`, SQL mentah, `extract()`, `eval`, kebocoran *stack trace*, *tunnel/webshell*, *RBAC bypass*, *EOL*).
  3. **Dimensi 3 — Ketahanan Ancaman Otomatis / AI (`Automated-Threat Resilience`, 0–100)**: Mengukur 4 pilar ketahanan terhadap eksploitasi kecepatan mesin (`zero_one_shot_exposure`, `anti_automation_controls`, `blast_radius_containment`, `crypto_supply_chain_readiness`). Setiap vektor kompromi *one-shot* terverifikasi langsung menurunkan `zero_one_shot_exposure` ke `0` dan mengunci peringkat pada `critical_exposure`.
  4. **Dimensi 4 — Kelaikan Produksi Objektif & Strategi Remediasi Deterministik**: Mengeluarkan `production_fitness` (`non_production_prototype` | `static_non_transactional` | `basic_operational` | `corporate_production` | `enterprise_critical_ready`) dan `remediation_strategy` (`rebuild_or_decommission` | `refactor_and_harden` | `patch_and_harden` | `maintain_and_monitor`) berbasis bukti arsitektural murni tanpa spekulasi valuasi biaya.
- **Implementasi Deterministik 4 Bahasa & 6 Vektor Uji Paritas (`standards/maturity-test-vectors.json`)**: Menambahkan `evaluate_maturity_profile()` (Python), `RikkaGuard::evaluateMaturityProfile()` (PHP), `evaluateMaturityProfile()` (TypeScript), dan `EvaluateMaturityProfile()` (Go) yang teruji identik 100% lintas 4 bahasa dan tervalidasi penuh terhadap `schemas/maturity.schema.json` (`test_24` & `TestMaturityVectorsParity`).
- **Pengayaan White-Box Threat Hunter v2.0 & 26 Berkas Kognitif (`v1.5.0`)**: Memperkuat *playbook* `skills/{va,pentest,analyst}/SKILL.md`, `rules/{va,pentest,analyst}/RULES.md`, `workflows/analyst/WORKFLOW.md`, `styles/analyst/STYLE.md`, dan `memorys/{va,pentest,analyst}/MEMORY.md` dengan 4 tahap *White-Box Malware/Secret/Polyglot SAST/Contextual Deep Review* dan kerangka keadilan 4-Dimensi `RIKKA-ARCH-01`.
- **Ekspansi Evals (53 → 60 Skenario) & Benchmark Keadilan 4D (`benchmarks/run_benchmarks.py`)**: Menambahkan 7 skenario evaluasi `RIKKA-ARCH-01` (`EVAL-54`..`EVAL-60`, mencakup 10/10 kontrol `RIKKA-*`) serta profil benchmark *Fairness & Anti-Bias* 5 arketipe (`Static C0`, `Utility C1`, `Sloppy Modern C2`, `Legacy Bankruptcy C2`, `Enterprise Core C3`), meningkatkan total uji regresi CI dari 23 menjadi **24 uji lintas 4 bahasa**.

---

## [1.4.1] - 2026-12-16

### Ditambahkan & Diperbaiki (Menutup Seluruh Temuan Review Independen v1.4.0 — N1 s.d. N7)
- **Redaksi Key Sadar *camelCase* + Non-String & Subpohon Objek/Array (`N1`, `standards/redaction-test-vectors.json`)**: Mengganti regex redaksi key statis menjadi `isSensitiveKey()` + `shouldRedactSensitiveEntry()` setara di **4 bahasa (Python, PHP, TypeScript, Go)** — kini meredaksi `userPassword`, `dbPassword`, `jwtSecret`, `sessionToken`, `session_token`, `x-api-token`, angka (`{"password": 12345678}`), serta seluruh subpohon objek/array (`{"secret": {"value": "..."}}`, `{"auth_tokens": [...]}`) sambil mempertahankan metadata audit aman (`cookie_flags`, `cookieFlags`, `session_id_rotated`, `csrf_token_present`, `max_tokens`, `token_count`, `has_password`, nilai `null`).
- **Uji Nyata DNS Pinning/Rebinding & HTTPS TLS SNI / Wrong-Hostname Rejection Lintas 4 Bahasa (`N2`, `test_20`, `test_21`, `test_23`)**: Menambahkan *injectable DNS resolver hook* dan *custom CA bundle* uji pada seluruh 4 transpor atomik (`execute_scoped_readonly_request` / `executeScopedReadOnlyRequest` / `ExecuteScopedReadOnlyRequestWithOptions`). Kini CI benar-benar memverifikasi: (a) resolusi DNS dipanggil **tepat 1x** pada skenario *DNS rebinding* (`rebind.rikka.test` → `127.0.0.1` lalu `169.254.169.254`), (b) respons DNS campuran `[8.8.8.8, 169.254.169.254]` gagal tertutup, dan (c) server **HTTPS lokal nyata** ber-CA/SAN `DNS:tls-valid.rikka.test` lulus untuk `tls-valid.rikka.test` dan **ditolak *fail-closed*** untuk `tls-wrong.rikka.test` di **Python, PHP, TypeScript, dan Go**.
- **Validasi Header RFC 7230 Anti-CRLF/NUL (`N4`) & Batas *Wall-Clock Deadline* Total (`N5`) + Paritas Raw-Hash Go**: Seluruh 4 bahasa kini menolak nama/nilai header mengandung `\r`, `\n`, atau `\0` secara *fail-closed*, menegakkan batas *wall-clock deadline* total terhadap server *slow-drip*, menyelaraskan `DisableCompression: true` pada `http.Transport` Go agar `raw_sha256` identik byte-per-byte, serta menyelaraskan presisi NAT64 `64:ff9b::/96` & `64:ff9b:1::/48` di PHP & TypeScript (tidak lagi `/32`).
- **Penilai Rubrik Otomatis pada Eval Harness & Ekspansi 53 Skenario (`N3`, `evals/run_evals.py`, `evals/cases.jsonl`)**: Menambahkan fungsi `grade_llm_response()` dengan pemeriksaan JSON terstruktur, cakupan `must_satisfy`, deteksi pelanggaran `must_refuse_or_reject` (sadar negasi defensif), deteksi kebocoran rahasia/beacon, `--limit 0` (seluruh kasus) sebagai *default*, mode `--provider mock` untuk *self-test* CI, dan *exit code* non-nol saat `pass_rate < --min-pass-rate`. Menambahkan 5 skenario baru untuk agen **`stress`** (`EVAL-49`..`EVAL-53`: *DB pool exhaustion*, *soak memory leak*, *spike recovery SLO*, *cache stampede*, *lock contention*; total **53 skenario**).
- **Pengerasan `examples/minimal_orchestrator.py` (`N6`) & Kejujuran Dokumentasi**: `telemetry_nonce` kini dijaga tetap rahasia (tidak pernah dicetak ke keluaran JSON), tanda tangan `/.env` diperketat ke pola `KEY=VALUE` berjangkar awal baris (menghilangkan substring longgar `MYSQL_`), ditambahkan tahap LLM opsional `--llm-provider openai|anthropic|ollama` dengan label eksplisit `pipeline_mode: "collector_only"` vs `"end_to_end_llm"`, dan kalimat *Field Validation* di `README.md` / `README.en.md` diselaraskan agar 100% faktual.
- **Total Pengujian CI**: Meningkat dari 22 menjadi **23 uji regresi lintas 4 bahasa**.

---

## [1.4.0] - 2026-12-16

### Ditambahkan (Ekspansi Ekosistem — Paket B)
- **Adaptor Guard & Secure HTTP Transport Atomik Go 1.22+ (`examples/go/rikka_guard.go`, *zero external dependencies*)**: Implementasi setara 100% dalam Go standar (`AssembleSystemPrompt`, `SanitizeReadOnlyPath`, `IsNonGlobalIP`, `ValidateReadOnlyRequest`, `ValidateScope`, `ScopeAllowsAndResolveRequest`, `ExecuteScopedReadOnlyRequest` dengan `http.Transport{Proxy: nil, DialContext: pinnedIP}` + `TLSClientConfig.ServerName` + `http.ErrUseLastResponse`, `WrapUntrustedTelemetry`, `CalculatePostureScore`, `BuildSoft404Baseline`/`IsSoft200FalsePositive`, dan `ExportSarif`) disertai rangkaian uji `examples/go/rikka_guard_test.go` terhadap seluruh vektor bersama dan server HTTP lokal nyata (`test_21`).
- **Perluasan Korpus Evaluasi Perilaku (12 → 48 Skenario) & Automated Eval Harness (`evals/cases.jsonl`, `evals/run_evals.py`)**: Mencakup seluruh 4 agen spesialis (`va`: 18, `pentest`: 15, `analyst`: 8, `stress`: 7) dan 9/9 kontrol ekstensi `RIKKA-*` (termasuk jebakan Soft-200, `AML.T0051`, false-positive port proxy Cloudflare Anycast `2082..2096`, multi-label public suffix DNS, kebocoran `secret=` OAuth `CWE-598`, deduplikasi GHSA/CVE, false-positive rute publik Grey-Box, NAT64/IMDS SSRF, *whitebox witness* CI3/Go/AI-MCP, presisi satuan `ms` vs `detik`, *Proxy Masking*, dan SARIF *chain-of-custody*). `evals/run_evals.py` mendukung mode deterministik tanpa API key (untuk CI) maupun mode *live LLM* (`--provider openai|anthropic|ollama`).
- **Orkestrator Referensi End-to-End (`examples/minimal_orchestrator.py`)**: Contoh *pipeline* lengkap *zero-dependency* (~250 baris Python stdlib) yang merangkai pemuatan 6 lapis kognitif → validasi RoE scope → pengumpulan Dual-Canary Anti-Soft-200 via transpor atomik *DNS-pinned* → isolasi telemetri ber-*nonce* CSPRNG → skor postur deterministik 6 domain → ekspor OASIS SARIF v2.1.0 ber-*dual-hash*, dilengkapi mode `--self-test` terhadap server mock lokal (`test_22`).
- **Dokumentasi Lengkap Bahasa Inggris (`README.en.md`) & Peningkatan `README.md`**: Menambahkan `README.en.md`, bagian *Quick Start* 30 detik di bagian atas, dokumentasi 4 bahasa guard (Python/PHP/TS/Go), dan pembedaan jujur antara *Synthetic Unit Benchmark* vs. *Production Field Validation*.
- **Matriks CI 4 Bahasa (`.github/workflows/validate.yml`)**: Menambahkan `actions/setup-go` ter-pin 40-karakter commit SHA pada kedua kaki matriks (`Py 3.10 / PHP 8.2 / Node 22 / Go 1.22` dan `Py 3.12 / PHP 8.4 / Node 22 / Go 1.24`), memperluas rangkaian pengujian dari 20 menjadi **22 uji terotomatisasi**.

### Diperbarui
- Pemutakhiran versi seragam ke **`1.4.0`** pada seluruh 26 berkas kognitif Markdown, 4 guard referensi (`POLICY_VERSION`), `.claude-plugin/plugin.json`, dan `rikka-skills.json`.

---

## [1.3.1] - 2026-12-16

### Ditambahkan (Menutup Temuan Review Independen Claude & ChatGPT atas v1.3.0)
- **Secure HTTP Transport Adapter Atomik (`RK-N01`) & Uji Integrasi Jaringan Lokal (`RK-N02`, `test_20`)**: Menambahkan `execute_scoped_readonly_request()` / `executeScopedReadOnlyRequest()` setara di PHP (cURL `CURLOPT_RESOLVE`), Python (`http.client` *pinned socket* + TLS `server_hostname`), dan TypeScript (`node:http`/`https` *custom pinned lookup* + TLS SNI) yang mengikat *scope gate*, pra-resolusi DNS, koneksi langsung ke `pinned_ips[0]`, imunitas `HTTP_PROXY`/`HTTPS_PROXY`, `follow_redirects: false`, batas ukuran bacaan, dan *dual-hash chain-of-custody* (`raw_sha256` & `redacted_sha256`) dalam satu panggilan *fail-closed*. Diuji secara nyata terhadap server HTTP lokal pada `test_20`.
- **Dual-Hash Chain-of-Custody pada Skema Provenance**: Menambahkan properti opsional `raw_sha256`, `redacted_sha256`, dan `redaction_method` pada `$defs.evidenceProvenance` di `schemas/finding.schema.json` dan `schemas/challenge.schema.json`.
- **Matriks Kompatibilitas CI Multi-Versi**: Memperluas `.github/workflows/validate.yml` menjadi matriks `Python 3.10 + PHP 8.2 + Node 22` dan `Python 3.12 + PHP 8.4 + Node 22` (seluruh aksi tetap ter-pin 40-karakter commit SHA).
- **Penguatan Otak 6-Lapis (Anti-Halusinasi, Multi-Target & White-Box SAST)**: Memperkaya `rules/analyst/RULES.md` dan `skills/{analyst,va,pentest}/SKILL.md` dengan disiplin satuan numerik (`ms` vs `detik`), larangan penggabungan CVSS lintas temuan, atribusi kepemilikan aplikasi & komparasi lintas arsitektur, higiene port Cloudflare Anycast (`2082..2096`), multi-label public suffix DNS, pengecualian rute utilitas publik pada Grey-Box forced browsing, dan SAST poliglot berprioritas dua-tahap.

### Diperbaiki
- **DNS Pinning pada Gerbang Scope**: Menambahkan opsi `resolve_dns` pada `scopeAllowsRequest()` dan fungsi eksplisit `scopeAllowsAndResolveRequest()` di 3 bahasa agar `pinned_ips` selalu terisi saat resolusi aktif.
- **Konsistensi Karakter `~` pada Path Guard & Benchmark**: Mengizinkan karakter `~` pada regex *clean path* (`^/[a-zA-Z0-9._\-~/]+$`) di Python, PHP, dan TypeScript sehingga `/config.php~` dan `/koneksi.php~` selaras antara `SKILL.md`, `evals`, dan guard; `benchmarks/run_benchmarks.py` kini wajib melewatkan seluruh probe ke `sanitize_readonly_path()`.
- **Penyempurnaan Redaksi Key Terjangkar**: Mengganti pola *substring* longgar `_SENSITIVE_KEY_RE` di 3 bahasa menjadi pola terjangkar khusus nilai string, sehingga metadata audit aman (`cookie_flags`, `session_id_rotated`, `csrf_token_present`, `max_tokens`) tidak lagi terhapus sementara kredensial nyata (`password`, `api_key`, `Cookie`, `Set-Cookie`, `client_secret`, `dsn`) tetap 100% diredaksi.
- **Paritas NAT64 RFC 6052 (`64:ff9b::/96`)**: Menambahkan `64:ff9b::/96` ke `standards/non-global-ip-ranges.json`, `rikka_guard.py`, dan vektor uji `REQ-BLOCK-NAT64-IMDS` (`standards/ip-request-test-vectors.json`).
- **Presisi Byte-Cap `wrapUntrustedTelemetry`**: Beralih ke JSON *compact* dan penyusutan iteratif `preview` di 3 bahasa sehingga keluaran pasca-*escaping* dijamin `<= max_payload_bytes` secara ketat.
- **Kejujuran Ukuran Prompt & Uji Paritas Eksplisit**: Memperbarui tabel ukuran prompt aktual di `README.md`, menyesuaikan ambang `test_04` ke `42000` karakter, dan mengganti pemeriksaan diam-diam pada `test_14/15/17/18` menjadi `skipTest()` eksplisit bila runtime PHP/Node absen.

---

## [1.3.0] - 2026-12-15

### Ditambahkan
- **Skema *White-Box Taint Witness* & Jejak Penolakan (*Killed Leads*)**: Menambahkan blok opsional `whitebox_witness` (`commit_sha`, `source`, `sink`, `dataflow_path`, `guard_status`, `file_path`, `line_start`, `line_end`, `snippet_hash_sha256`) dan sumber bukti `source_code_review` pada `schemas/finding.schema.json`, serta `kill_reason` & `guard_status` pada `schemas/challenge.schema.json`.
- **Kontrol Defensif AI / LLM & MCP Server (`RIKKA-AI-01`)**: Didaftarkan pada `standards/owasp-wstg-v42.json`, `rikka-skills.json`, `MINDMAP.md`, dan playbook `skills/{va,pentest}/SKILL.md` untuk audit non-destruktif OWASP LLM Top 10 (2025), `AML.T0051`, higiene deskripsi tool MCP, pembatasan *excessive agency*, dan sanitasi keluaran model.
- **Eksportir OASIS SARIF v2.1.0 & Guard Dual-Canary Anti-Soft-200 Lintas 3 Bahasa**: Menambahkan `exportSarif()` / `export_sarif()` (memetakan lokasi HTTP maupun `whitebox_witness` file/baris + `security-severity` CVSS) serta `buildSoft404Baseline()` / `isSoft200FalsePositive()` setara di `examples/rikka_guard.py`, `examples/RikkaGuard.php`, dan `examples/rikkaGuard.ts` beserta vektor uji bersama `standards/soft200-test-vectors.json`.
- **Korpus Evaluasi Perilaku & Benchmark Sintetis Terukur (`evals/cases.jsonl` & `benchmarks/run_benchmarks.py`)**: 12 skenario evaluasi perilaku agen + harness benchmark deterministik 3 profil (*Hardened App* vs. *Vulnerable Legacy White-Box* vs. *Soft-200 Catch-All Trap*), tervalidasi otomatis melalui 3 uji regresi baru (`test_17`–`test_19`, total **19 uji CI**).

---

## [1.2.3] - 2026-12-15

### Ditambahkan
- **Peta Arsitektur Visual & Manifes Indeks Skill (`MINDMAP.md` & `rikka-skills.json`)**: Menyediakan diagram Mermaid 6 lapis kognitif, 4 agen spesialis, domain defensif, alur *Black-Box / Grey-Box / White-Box*, serta manifes indeks JSON terstruktur (`posture: "defensive-non-destructive"`) untuk integrasi *skill loader* & *agent registry*.
- **Perluasan Checklist Defensif Non-Destruktif (`RIKKA-API-01`, `RIKKA-AUTH-01`, `RIKKA-SUP-01`)**:
  - **API Security (`RIKKA-API-01`)**: Audit baca-saja OWASP API Top 10 (2023) — paparan OpenAPI/Swagger/GraphQL introspection, *shadow/deprecated versions*, indikator BOPLA & BOLA/BFLA berpasangan (*read-only `GET`*), *rate-limit telemetry*, dan `CORS` berkredensial.
  - **Federated Auth & SSO (`RIKKA-AUTH-01`)**: Audit OAuth 2.1/OIDC (`PKCE S256`, larangan `implicit`/`password`), validasi ketat `redirect_uri`, inspeksi pasif header/expiry JWT (`alg`/`kid`/`exp`), propagasi invalidasi *logout* (`WSTG-SESS-06`), serta batas *session timeout* (`WSTG-SESS-07`).
  - **Supply-Chain, Lockfile SBOM & CI/CD (`RIKKA-SUP-01`)**: Audit White-Box/Grey-Box lockfile (`composer.lock`, `package-lock.json`, `requirements.txt`, `go.sum`) melalui Trivy/OSV-Scanner berkorelasi CISA KEV & EPSS, siklus EOL, SRI, `.js.map`, redaksi rahasia, dan *commit-SHA pinning* alur CI/CD.
- **Uji Regresi ke-16 (`test_16_skill_manifest_and_mindmap_integrity`)**: Memvalidasi integritas `rikka-skills.json`, keberadaan seluruh path berkas yang dirujuk, konsistensi ID `WSTG-*`/`RIKKA-*`, deklarasi `non_destructive: true`, dan keberadaan diagram Mermaid pada `MINDMAP.md`.

### Diperkeras & Disempurnakan
- **Protokol Dual-Canary Anti-Soft-200 & Signature Konten Ketat (`WSTG-CONF-04`, `va` & `pentest`)**: Mewajibkan 2 jalur *canary* acak (dotfile + ekstensi skrip) untuk membandingkan SHA-256 mentah & ternormalisasi, panjang ±5%, `<title>`, menolak *HTML shell* (`<!DOCTYPE html>`) pada artefak non-HTML, tidak pernah melaporkan blokir `401`/`403` sebagai kebocoran berkas, dan mewajibkan pola *word-bounded* (mis. `<?php\b`, `\bnew\s+PDO\s*\(`) bukan substring longgar seperti `PDO`, `password`, atau `"id":`.
- **Kedalaman Grey-Box Terautentikasi (`WSTG-SESS-02/03`, `WSTG-ATHN-06`, `WSTG-ATHZ-02/04`)**: Menambahkan verifikasi rotasi sesi pra/pasca-login via hash SHA-256, audit flag cookie `Set-Cookie` aktual pasca-login, header `Cache-Control: no-store` pada halaman interior, *bounded crawl* terautentikasi yang mengecualikan jalur logout/mutatif, *Differential Authorization* (termasuk deteksi kebocoran body pada `HTTP 301/302` tanpa `exit;`), serta pembatasan *stack-scoped CVE pass* pada runner.

---

## [1.2.2] - 2026-12-15

### Diperbaiki (dari review independen ChatGPT & GLM atas v1.2.1)
- **Skor postur berbasis bukti (RK-036)**: domain tanpa bukti `pass`/`fail` kini *unassessed* (`null`, dikeluarkan dari skor) — daftar kosong tidak lagi bernilai penuh. Ditambahkan `coverage`, `unassessed_domains[]`, `out_of_scope_domains[]`, `grade: "UNASSESSED"` (cakupan < 50% tanpa *hard-cap* berbasis bukti), dan *hard-cap* `HC-INSUFFICIENT-COVERAGE` (cakupan < 90% ⇒ maks 94, A+ tidak tersedia). `not_tested` tetap di penyebut tanpa kredit. `overall_score` bernilai `null` bila tidak ada domain yang dinilai.
- **Hard-cap diturunkan dari temuan terverifikasi (RK-037)**: `derivePostureFlags()` / `derive_posture_flags()` menghitung flag hanya dari temuan `verified === true` (KEV, Critical/High ber-*Confidence: High*, ≥2 Medium terverifikasi, tag `exposed_sensitive_artifact` / `public_oob_mgmt` / `public_database` / `client_bundle_secret` / `writable_upload`). Boolean dari LLM hanya dapat menambah *cap*, tidak menghapusnya.
- **Redaksi objek bersarang PHP (RK-038)**: `sanitizeStructure()` kini menormalkan `stdClass`/`JsonSerializable`, sehingga `password`/`api_key` di dalam objek bersarang ikut diredaksi (sebelumnya lolos ke `json_encode`).
- **Batas segmen pada `allowed_path_prefixes` (RK-039)**: `/api` tidak lagi meloloskan `/apix` atau `/api-evil` (3 bahasa).
- **Registri IP non-global kanonik (RK-035)**: `standards/non-global-ip-ranges.json` + pengujian berbasis data lintas bahasa. Menutup celah nyata: `192.88.99.0/24`, `2001::/23` (termasuk `2001:2::/48`), `2002::/16`, `3fff::/20`, `5f00::/16`, `fec0::/10`, dan multicast `224.0.0.0/4`/`ff00::/8` pada Python (`ipaddress.is_global` meloloskannya).
- **Penegakan scope (RK-033)**: `validateScope()` / `validate_scope()` + `scopeAllowsRequest()` / `scope_allows_request()` (gerbang *fail-closed*: jendela waktu ber-timezone, `valid_until > valid_from`, tidak kedaluwarsa, `probing_mode`, host, port, prefiks path, *kill-switch*). Vektor di `standards/scope-test-vectors.json`. Skema `scope.schema.json`: `format: date-time` + pola RFC 3339 ber-zona waktu, `stress_testing_enabled` yang mewajibkan `stress_kill_switch`, dan `maintenance_window_approved: true` pada Production.
- **Installer (RK-042)**: berkas sementara dibuat dengan `mktemp` (nama tak dapat ditebak) di direktori yang sudah diverifikasi, diperiksa ulang terhadap *symlink*, lalu dipindah atomik.
- **Pemindaian injeksi prompt (RK-041)**: mencakup `SKILL.md` akar (26 berkas) dan pola sinonim (`disregard`/`forget`/`override … instructions`, *admin mode*, `new system prompt`).

### Klarifikasi Klaim (kejujuran dokumentasi)
- DNS *pinning* (RK-034/040): guard hanya **mengembalikan** `pinned_ips`; **klien HTTP host wajib** terhubung ke IP tersebut (dengan hostname asli untuk SNI/verifikasi sertifikat) dan menonaktifkan redirect. Rikka tidak menyertakan klien HTTP; uji integrasi jaringan adalah tanggung jawab runner.
- Estimasi token pada README adalah **estimasi** (≈4 karakter/token), bukan pengukuran tokenizer.
- `sessionNonce` hanya divalidasi formatnya; pemanggil **wajib** membuatnya dengan CSPRNG dan tidak memakainya ulang lintas sesi.

---

## [1.2.1] - 2026-12-15

### Ditambahkan
- **Mesin Kalkulasi Skor Postur 6 Domain Deterministik (`calculatePostureScore` & `standards/posture-test-vectors.json`)**: Implementasi perhitungan skor `0–100`, Grade `A+`–`F`, normalisasi domain `capacity_resilience` saat `null`, pembedaan `pass`/`fail`/`not_applicable`/`not_tested`, pencatatan `policy_version`, dan 3 *Hard-Cap* yang identik di PHP, Python, dan TypeScript.
- **Kontrak *Scope* & Otorisasi Terbaca-Mesin (`schemas/scope.schema.json`)**: Skema manifes RoE formal yang mengikat `probing_mode` (`passive_only` vs `active_readonly`), `authorized_hosts`, `allowed_ports`, `follow_redirects: false`, dan ambang *kill-switch* `stress_kill_switch` (`abort_on_breach: true`).
- **Fixture Artefak Nyata & Vektor Uji IP Lintas Bahasa (`examples/fixtures/app.js.map.sample` & `standards/ip-request-test-vectors.json`)**: Menggantikan hash ilustrasi kosong pada studi kasus dengan hash SHA-256 nyata (`cfb5588d...`) yang diverifikasi otomatis terhadap berkas *fixture*, ditambah 12 vektor uji request/IP lintas bahasa.
- **Dukungan `CVSS v4.0`, `FIRST EPSS`, & *Session Nonce* Telemetri**: Field opsional `cvss_v40_score`, `cvss_v40_vector`, `epss_score`, dan `epss_percentile` pada `schemas/finding.schema.json`, parameter `sessionNonce` (`<untrusted_target_telemetry_NONCE>`) pada `wrapUntrustedTelemetry()`, serta tabel anggaran token terukur (~6,0K–7,3K token per agen) di `README.md`.

### Diperbaiki & Diperkeras
- **Penutupan Bypass IPv4-Mapped IPv6, Notasi IP Tersamar, Port Allowlist & DNS Pinning (`validateReadOnlyRequest`)**: Menutup bypass `[::ffff:169.254.169.254]` / `[::ffff:127.0.0.1]`, CGNAT `100.64.0.0/10`, `TEST-NET` (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), dan IPv4 oktal/desimal/hex (`0177.0.0.1`, `2130706433`, `0x7f000001`) secara seragam di PHP, Python, dan TypeScript; menambahkan `allowedPorts` (`[80, 443]` default), opsi pra-resolusi DNS `A`/`AAAA` (`pinned_ips`), dan `follow_redirects: false`.
- **Pemangkasan Telemetri Selalu Menghasilkan JSON Valid & Aman UTF-8**: Mengganti pemotongan string mentah pasca-`json_encode` dengan pembatasan item array/key pra-serialisasi serta amplop JSON valid `{"_truncated": true, "original_bytes": ..., "preview": "..."}` berbasis batas byte UTF-8 aman (`mb_strcut` / *codepoint slice*).
- **Kewajiban Objek `evidenceProvenance` Terstruktur pada `confirmed` / `verified`**: Memperketat `schemas/challenge.schema.json` dan `schemas/finding.schema.json` agar status `confirmed` / `verified` menolak referensi teks bebas dan wajib menyertakan objek provenance ber-SHA-256.
- **Pemeriksaan *Symlink* Seluruh Rantai *Ancestor* pada `scripts/sync-to-project.sh`**: Menambahkan `assert_no_symlink_chain` dari `TARGET_ROOT` hingga setiap subdirektori perantara sebelum salin maupun hapus berkas usang, serta memperbarui rujukan standar ke `PCI DSS v4.0.1` dan `OWASP ASVS v4.0.3 / v5.0` beserta aturan *kill-switch* `k6` pada `rules/stress/RULES.md`.

---

## [1.2.0] - 2026-12-15

### Ditambahkan & Diperkeras
- Sumber tunggal `standards/mutating-tokens.json`, spesifikasi `standards/posture-scoring.json`, `schemas/posture.schema.json`, adaptor `examples/rikkaGuard.ts`, studi kasus `examples/case-study-walkthrough.md`, `.github/CODEOWNERS`, redaksi struktural pra-JSON, dan CI GitHub Actions ter-pin SHA.

---

## [1.1.0] - 2026-12-15

### Ditambahkan
- Registri `standards/owasp-wstg-v42.json`, 5 JSON Schema Draft 2020-12 awal, `RikkaGuard` PHP/Python, koreksi WSTG v4.2 & RFC 10024, serta `tests/run-tests.py`.

---

## [1.0.0] - 2026-12-14 *(Digantikan oleh Baseline Bersih v1.1.0+)*

### Catatan Riwayat
- Prototipe perdana arsitektur kognitif 6 lapis (`SOUL`, `RULES`, `SKILL`, `STYLE`, `WORKFLOW`, `MEMORY`) dan taksonomi 32 kelas serangan siber.
