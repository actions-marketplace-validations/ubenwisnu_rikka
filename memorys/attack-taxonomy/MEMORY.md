---
name: rikka-attack-taxonomy
description: >
  Shared strategic knowledge base mapping 32 modern cyber attack classes (14 high-frequency
  and 18 low-frequency/extreme-impact), 4 cross-category failure modes, 9 prioritized defensive
  controls, and strict Observable vs. Out-of-Band audit scope boundaries.
layer: memory
agent: all
version: 1.2.1
last_updated: 2026-12-15
---

# MEMORY — 32-Class Cyber Attack Taxonomy & 9 Defensive Priorities

> Shared strategic threat-intelligence reference loaded across all four specialist agents (`stress`, `va`, `pentest`, `analyst`) to calibrate detection rigor, scope honesty, and governance recommendations.

---

## 1. Category 1 — High-Frequency Attacks (`#1`–`#14`)

| # | Attack Class | MITRE / Ref | Externally Observable Signals | Out-of-Band / Host-Internal Layer |
|---|---|---|---|---|
| **1** | **AiTM Reverse-Proxy Phishing & Session Token Theft** | `T1557`, `T1539` | `FIDO2/WebAuthn Passkey` support (`RIKKA-IDN-01`), cookie flags (`HttpOnly`, `Secure`, `SameSite`, `WSTG-SESS-02`), session TTL | Device-bound token binding, IdP Conditional Access, impossible-travel ITDR |
| **2** | **OAuth Device Code Phishing & Malicious Consent** | `T1528`, `T1550.001` | `/.well-known/openid-configuration` (`device_authorization_endpoint`, `implicit`/`password` grants, `PKCE S256`) | Tenant admin-consent policies, OAuth app-grant auditing |
| **3** | **Infostealer Logs & Browser Cookie Replay** | `T1555.003`, `T1539` | Long-lived persistent session cookies (`Max-Age`/`Expires > 30 days`) | Unmanaged-device SSO blocks, dark-web stealer-log monitoring, token revocation |
| **4** | **ClickFix / Fake CAPTCHA Clipboard-to-Shell** | `T1204.004`, `T1059.001` | Compromised third-party scripts/malvertising on public pages | Endpoint GPO (`Win+R`), PowerShell Constrained Language Mode, EDR parent-process rules |
| **5** | **Distributed Residential Credential Stuffing** | `T1110.003`, `T1110.004` | Login endpoint throttling (`WSTG-ATHN-03`), MFA/Passkey presence | Cross-IP per-account/ASN failure aggregation, breached-password screening |
| **6** | **API BOLA/BFLA, Mass Assignment & Logic Abuse** | `API1`/`API3`/`API5`, `WSTG-ATHZ-04` | Sequential numeric object IDs (`/api/v1/orders/123`), open GraphQL introspection (`WSTG-APIT-01`)/OpenAPI | Paired multi-account object ownership checks, field allowlists, idempotency locks |
| **7** | **Edge Appliance (VPN/Firewall) N-day/0-day** | `T1190`, `T1133` | Public VPN/firewall portals (`Fortinet`, `Ivanti`, `Citrix`, `Palo Alto`, `MikroTik`), CISA KEV versions | Firmware integrity verification, SIEM log forwarding, credential rotation |
| **8** | **SSRF to Cloud Metadata (`169.254.169.254`)** | `T1552.005`, `WSTG-INPV-19` | URL-fetching query/form parameters (`url`, `webhook`, `callback`, `fetch`, `proxy`) (`potential` / `needs_validation`) | Cloud `IMDSv2` hop-limit `1`, egress IP allowlists, IAM VPC conditions |
| **9** | **RaaS with BYOVD Kernel EDR Kill & Hypervisor Encryption** | `T1068`, `T1486`, `T1490` | Internet-exposed `VMware ESXi` (`/ui/`, `TCP/902`) or `Proxmox` (`TCP/8006`) consoles (`WSTG-CONF-05`) | Windows vulnerable-driver blocklist (`HVCI`/`WDAC`), ESXi lockdown, **immutable offline backups** |
| **10** | **Modern EDR Evasion (Direct Syscalls, Sleep Mask)** | `T1562.001`, `T1055` | *(None — purely host user/kernel memory)* | Kernel ETW Threat-Intelligence callbacks, JA3/JA4 C2 beacon hunting |
| **11** | **Cloud IAM Abuse & Repo/CI/JS Secret Leakage** | `T1552.001`, `T1078.004` | `Gitleaks` client-bundle secret hits (`--redact`, `RIKKA-CLNT-01`), exposed `/.git/HEAD`, `/.env`, CI artifacts (`WSTG-CONF-04`) | Pre-commit secret scanning, short-lived OIDC federation, CIEM least-privilege |
| **12** | **Indirect Prompt Injection on AI Agents & MCP** | `AML.T0051` | Prompt-injection lures embedded in target HTML/headers/banners (neutralized via `<untrusted_target_telemetry>`) | Per-tool least privilege, human-in-the-loop approvals, pinned MCP servers, egress allowlists |
| **13** | **Framework Deserialization (`APP_KEY`) & Debug RCE** | `CWE-502`, `T1190` | Raw PHP/Java serialized cookies (`O:\d+:"`, `rO0AB`), exposed `.env`/`_ignition`/`telescope`/stack traces, PHP KEVs | `APP_DEBUG=false`, `APP_KEY` rotation, file-integrity monitoring, child-process alerts |
| **14** | **HTTP/2 Rapid Reset (`CVE-2023-44487`) & L7 Cycle DDoS** | `T1499.002`, `T1499.003` | HTTP/2 `ALPN h2` negotiation, unpatched proxy versions in CISA KEV/NVD, `k6` spike resilience | Proxy `RST_STREAM` rate caps, upstream L7 DDoS scrubbing, CPU/stream telemetry |

---

## 2. Category 2 — Low-Frequency, Extreme-Impact Attacks (`#15`–`#32`)

- **Software & CI/CD Supply Chain (`#15` XZ-style Maintainer Backdoor `CVE-2024-3094`, `#16` Build Pipeline & Registry Worms)**:
  - *Observable*: White-box lockfile SBOM CVEs (`Trivy` + `Google OSV-Scanner`), unpinned `@latest` CDN scripts lacking `SRI` (`RIKKA-CLNT-01`).
  - *Out-of-Band*: Reproducible builds, tarball-vs-git diffing, `SLSA`/`Sigstore` provenance, pinned GitHub Action SHAs.
- **Firmware, Out-of-Band Management, Microarchitecture & Physical Root-of-Trust (`#17` UEFI Bootkits, `#18` BMC/IPMI/Redfish Implants, `#19` Rowhammer, `#20` Spectre-class Transient Execution, `#21` Confidential-VM TEE Faults, `#32` TPM Bus Sniffing/DMA)**:
  - *Observable*: Publicly reachable **Out-of-Band BMC consoles (`Redfish /redfish/v1/`, `iDRAC`, `iLO`, `IPMI TCP/623`, `WSTG-CONF-05`)**—an immediate `High`/`Critical` perimeter finding.
  - *Out-of-Band*: `#17, #19–#21, #32` operate below the OS/network stack (`UEFI DBX`, `ECC/DDR5 pTRR`, CPU microcode, `TPM+PIN`, `IOMMU DMA` protection) and **must never** be claimed safe from external network scans.
- **Internet Control Plane, Telecom, Domain Identity, Mobile, OT/RF, ML & Post-Quantum (`#22` BGP Hijack/KeyTrap/DNS Poisoning, `#23` SS7/Diameter/SIM-Swap, `#24` Golden SAML/ADCS/Kerberos Forgery, `#25` Zero-Click Mobile Spyware, `#26` ICS/OT Safety PLC/SIS, `#27` GNSS/RF/Satellite Spoofing, `#28` ML Model Poisoning/Pickle RCE, `#29` Model Extraction/Adversarial Evasion, `#30` Long-Term LotL Pre-Positioning, `#31` Harvest-Now-Decrypt-Later Post-Quantum)**:
  - *Observable*: **BGP RPKI ROA validation** (`IETF RFC 6811`, `RIPEstat`), `DNSSEC`, `DNS CAA`, `crt.sh` Certificate Transparency (`#22`), and **TLS 1.3 Post-Quantum Hybrid Key Exchange (`X25519MLKEM768` — NIST FIPS 203 ML-KEM + IETF RFC 10024, `RIKKA-CRYP-01`)** (`#31`).
  - *Out-of-Band*: `#23–#30` require telecom-independent MFA (avoiding SMS OTP), ADCS/HSM tiering, mobile Lockdown/Advanced Protection, IT/OT Purdue segmentation, `safetensors` ML provenance, and long-horizon behavioral threat hunting.

---

## 3. Four Cross-Category Failure Modes & Nine Defensive Priorities

### Why Legacy Scanners Miss Modern Breaches
1. **Identity Over Malware**: Valid stolen session tokens and OAuth grants bypass payload-based AV/WAF.
2. **Below or Outside Sensor Visibility**: Edge appliances, ESXi hypervisors, BMCs, UEFI, BGP, and telecom signaling run no endpoint EDR agent.
3. **Abuse of Legitimate Trust**: Signed vulnerable drivers (`BYOVD`), official maintainer tarballs, and user-initiated clipboard commands (`ClickFix`) ride trusted channels.
4. **Signatureless Logic & Semantic Flaws**: Object-authorization gaps (`BOLA`), race conditions, encrypted `APP_KEY` gadgets, and `AML.T0051` prompt injections carry valid syntax.

### Nine Prioritized Defensive Controls (Strategic Recommendation Anchor)
1. **Phishing-Resistant MFA (`FIDO2/Passkey`) + Device-Bound Sessions + Conditional Access** (`#1, #2, #3, #5, #23`)
2. **Rapid CISA KEV Patch SLA + Zero Public Exposure of Edge/BMC/Hypervisor Management Planes** (`#7, #14, #18`)
3. **Strict Least Privilege + Short-Lived OIDC Credentials (Cloud, CI/CD, AI Agents) + `IMDSv2` Egress Allowlists** (`#8, #11, #12, #16`)
4. **Server-Side Object-Level Authorization (Policy + Non-Sequential IDs + Idempotency Locks) + Framework Hardening** (`#6, #13`)
5. **Immutable Offline Backups, Admin Identity Tiering, and Hypervisor Lockdown** (`#9, #24`)
6. **Identity & Kernel Behavioral Telemetry (ITDR/EDR) + Hypothesis-Driven Threat Hunting** (`#10, #30`)
7. **Software & AI Model Supply-Chain Provenance (`SBOM Trivy/OSV`, `SLSA`, `SRI`, `safetensors`)** (`#15, #16, #28`)
8. **IT/OT Network Segmentation & Passive Industrial Protocol Monitoring** *(where applicable)* (`#26`)
9. **Firmware/Hardware Root-of-Trust Hardening (`UEFI DBX`, `TPM+PIN`) & Post-Quantum Crypto-Agility (`FIPS 203 ML-KEM` + `RFC 10024`)** (`#17, #31, #32`)
