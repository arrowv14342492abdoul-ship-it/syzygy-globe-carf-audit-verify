# `@syzygy-pqc/globe-carf-audit-verify`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fglobe-carf-audit-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/globe-carf-audit-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Runtime Deps: 1 (@noble/post-quantum)](https://img.shields.io/badge/deps-1%20(%40noble%2Fpost--quantum)-0ea5e9.svg)](./package.json)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=globe-carf-audit-verify&cliff=cbcr-carf-dec31&sku=syz-finint-tax-sandbox-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 (`€0 Forever`) Offline CLI & ESM Verifier (`30` Deterministic Rules: `TAX-001`..`TAX-030`) for OECD Pillar Two (FY 2023–2033 Art. 9.2 SBIE + Jan 5, 2026 `SbS`/`SBTI`/`QRTC`), Structural `CARF`/`DAC9` XML Validation (XXE-Safe), Adopted EU `ViDA` (`Dir 2025/516`) MTIC Hodge-Laplacian Cycles, `CBAM 50 t` Shell-Splitting, Exact Neumann Cyclic UBOs, `26 U.S.C. §6103(i)(1)` Federal Docket Verification, `GDPR Art. 22` HITL & Real Dual-PQC Seals.**

Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity) for **Division #20 (`SYZ-FISCAL-AEGIS`)**. Uses **1 audited runtime dependency (`@noble/post-quantum@^0.8.0`)** to execute genuine **FIPS 204 `ML-DSA-87` (`4,627 B`) + FIPS 205 `SLH-DSA-SHAKE-256s` (`29,792 B`)** cryptographic verification offline on Node.js `>= 22`.

## 6 Deterministic Verification Modules (`TAX-001`..`TAX-030` · Fail-Closed on Empty `{}`)

| Module | Rules | Scope & Statutory Ground Truth (`v1.1.0`) |
| :--- | :--- | :--- |
| **Module A** | `TAX-001`..`TAX-005` | OECD Pillar Two (`15%` GloBE): Art. 9.2 **FY 2023 (`10%/8%`) – FY 2026 (`9.4%/7.4%`) – FY 2033+ (`5%/5%`) SBIE**, non-negative `QDMTT+IIR+UTPR` conservation (`<=1e-6 €`), Jan 5, 2026 **`SbS`/`SBTI` (`5.5%` or `1%` asset cap + `QTI` ETR credit)/`QRTC`**, **structural XXE-safe `DAC9` GIR XML** validation, `EU Public CbCR` completeness. |
| **Module B** | `TAX-006`..`TAX-010` | Transfer Pricing & Anti-Hallucination: `IQR` monotonicity & median adjustment, AI-weight `DEMPE`/`HTVI >20%`, `Amount B` tangible-goods-only scope, `MLI Art. 7 PPT` Dijkstra log-retention, **Dead-Directive Veto** (`ATAD 3`, `DEBRA`, `EU TP Dir`, `Amount A`). |
| **Module C** | `TAX-011`..`TAX-015` | EU VAT & WHT: Adopted **`ViDA` (`Dir 2025/516`)** timetable (`2027 / Jul 2028 / Jul 2030 DRR / 2035`), MTIC Kirchhoff + Directed Hodge-Laplacian curl energy with **measured wall-clock `<200 ms` timing**, `CESOP` `>25` threshold + zero payer-name/purpose privacy gate, `FASTER` (`Dir 2025/50`), `DAC6` + ECJ `C-694/20`/`C-623/22` lawyer-only LPP. |
| **Module D** | `TAX-016`..`TAX-020` | Crypto & Customs Fusion: **Structural XXE-safe `DAC8`/`OECD CARF` XML validation** + Jan 1, 2026 customer-residence extraterritoriality, US `Form 1099-DA` custodial-only + **April 10, 2025 `H.J. Res. 25` DeFi CRA repeal**, crypto lot basis conservation, **`CBAM 50 t` shell-splitting** + `H2-DRI`/`LC3`/`FuelEU`/`EUDR` physics, HS unit-value `IQR`. |
| **Module E** | `TAX-021`..`TAX-025` | Cyclic UBO & Constitutional Triage: Exact Neumann $T = W(I - W)^{-1}$ (`<=1e-12` residual, `>=25%` UBO / `>50%` CFC), sham-trust/`IRC §817(h)` PPLI investor-control, `IRC §1259` constructive-sale vs `<2%` lawful-Lombard guard, strict Tripartite classifier, zero warrantless cell-tower tracking. |
| **Module F** | `TAX-026`..`TAX-030` | Tax Secrecy, Due Process & Real Dual-PQC: **`26 U.S.C. §6103(i)(1)`** Division `#19 ↔ #20` air-gap + **structured federal ex parte docket & IRS Pub. 1075 validation**, `OECD MAAC Art. 22` / `EU DAC Art. 16` + `VOLE-PSI`, `GDPR Art. 22` HITL, **REAL `@noble/post-quantum` `ML-DSA-87` + `SLH-DSA-SHAKE-256s` signature verification**, and **`0%` contingent-fee lock (`RRA 98 §1204` / `AICPA ET 1.510.001`)**. |

## Installation & Usage (`yarn` Only · `1` Crypto Dependency: `@noble/post-quantum`, `Node >= 22`)

```bash
yarn add @syzygy-pqc/globe-carf-audit-verify

# Offline self-test across all 30 deterministic rules + real Dual-PQC forgery rejection
yarn globe-carf-audit-verify selftest --quiet

# Audit a fiscal bundle with optional SARIF 2.1.0, CycloneDX 1.6 CBOM & pinned signer keys
yarn globe-carf-audit-verify audit --bundle audit-bundle.json --profile all --sarif out.sarif --cbom out.cdx.json --strict

# List all 30 deterministic rules or print version
yarn globe-carf-audit-verify rules
yarn globe-carf-audit-verify version

# Run local deterministic Node 22 test suite
node --test test/globeCarfAuditVerify.test.mjs
```

### CLI Exit Codes
- `0`: All applicable deterministic rules passed.
- `2`: One or more `CRITICAL` or `HIGH` rule failures (or `WARN` under `--strict`).
- `3`: Advisory warnings only (non-strict mode).
- `1`: Malformed CLI arguments or invalid JSON input.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, real Dual-PQC, structural CARF/GIR XML, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/globe-carf-audit-verify` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €399/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=globe-carf-audit-verify&cliff=cbcr-carf-dec31&sku=syz-finint-tax-sandbox-mo) |
| **Enterprise Suite (`SYZ-PILLAR2-AUDIT / SYZ-CARF-TRACE`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=globe-carf-audit-verify&cliff=cbcr-carf-dec31&sku=syz-finint-tax-sandbox-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/tax-globe-dempe-verify`) | **Micro-metered** | [`tax-globe-dempe-verify`](https://syzygy-pqc.eu/api/x402/invoke/tax-globe-dempe-verify) |

- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
