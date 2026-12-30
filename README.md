# `@syzygy-pqc/globe-carf-audit-verify`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fglobe-carf-audit-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/globe-carf-audit-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=globe-carf-audit-verify&cliff=cbcr-carf-dec31&sku=syz-finint-tax-sandbox-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 (`€0 Forever`) Zero-Dependency Offline CLI & ESM Verifier (`30` Deterministic Rules: `TAX-001`..`TAX-030`) for OECD Pillar Two (FY 2026 `9.4%/7.4%` SBIE + Jan 5, 2026 `SbS`/`SBTI`/`QRTC`), AI-Weight `DEMPE`/`HTVI`, Adopted EU `ViDA` (`Dir 2025/516`) MTIC Kirchhoff Cycles, `DAC8`/`CARF`/`1099-DA` Cost-Basis, `CBAM 50 t` Shell-Splitting, Exact Neumann Cyclic UBOs, `26 U.S.C. §6103(i)(1)` Air-Gaps, `GDPR Art. 22` HITL, `0%` Contingent-Fee Locks & Dual-PQC Seals.**

Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity) for **Division #20 (`SYZ-FISCAL-AEGIS`)**.

## 6 Deterministic Verification Modules (`TAX-001`..`TAX-030`)

| Module | Rules | Scope & 2025–2026 Statutory Ground Truth |
| :--- | :--- | :--- |
| **Module A** | `TAX-001`..`TAX-005` | OECD Pillar Two (`15%` GloBE): Art. 9.2 **FY 2026 `9.4%` payroll / `7.4%` tangible assets SBIE**, `QDMTT+IIR+UTPR` conservation (`<=1e-6 €`), Jan 5, 2026 **`SbS`/`SBTI` (`5.5%` cap)/`QRTC`**, `DAC9` GIR XML, `EU Public CbCR` Dec 31, 2026 completeness. |
| **Module B** | `TAX-006`..`TAX-010` | Transfer Pricing & Anti-Hallucination: `IQR` monotonicity & median adjustment, AI-weight `DEMPE`/`HTVI >20%`, `Amount B` tangible-goods-only scope, `MLI Art. 7 PPT` Dijkstra log-retention, **Dead-Directive Veto** (`ATAD 3`, `DEBRA`, `EU TP Dir`, `Amount A`). |
| **Module C** | `TAX-011`..`TAX-015` | EU VAT & WHT: Adopted **`ViDA` (`Dir 2025/516`)** timetable (`2027 / Jul 2028 / Jul 2030 DRR / 2035`), MTIC Kirchhoff conservation + Directed Hodge-Laplacian curl energy (`<200 ms`), `CESOP` `>25` threshold + zero payer-name/purpose privacy gate, `FASTER` (`Dir 2025/50`), `DAC6` + ECJ `C-694/20`/`C-623/22` lawyer-only LPP. |
| **Module D** | `TAX-016`..`TAX-020` | Crypto & Customs Fusion: `DAC8`/`CARF`/`CRS 2.0` customer-residence extraterritoriality, US `Form 1099-DA` custodial-only + **April 10, 2025 `H.J. Res. 25` DeFi CRA repeal**, crypto lot basis conservation & `€0` fallback alert, **`CBAM 50 t` shell-splitting** + `H2-DRI`/`LC3`/`FuelEU`/`EUDR` physics, HS unit-value `IQR`. |
| **Module E** | `TAX-021`..`TAX-025` | Cyclic UBO & Constitutional Triage: Exact Neumann $T = W(I - W)^{-1}$ (`<=1e-12` residual, `>=25%` UBO / `>50%` CFC), sham-trust/`IRC §817(h)` PPLI investor-control, `IRC §1259` constructive-sale vs `<2%` lawful-Lombard guard, strict Tripartite **`TRACK_0_LAWFUL` / `TRACK_1_CIVIL_GAAR_TP` / `TRACK_2_CRIMINAL_EVASION`** classifier, zero warrantless cell-tower tracking. |
| **Module F** | `TAX-026`..`TAX-030` | Tax Secrecy, Due Process & Dual-PQC: **`26 U.S.C. §6103(i)(1)`** Division `#19 ↔ #20` air-gap + `IRS Pub. 1075`, `OECD MAAC Art. 22` / `EU DAC Art. 16` + `VOLE-PSI` zero non-match PII, `GDPR Art. 22` / `CJEU SCHUFA` / `C-203/22` / *SyRI* HITL, Dual-PQC `ML-DSA-87` (`4,627 B`) + `SLH-DSA-SHAKE-256s` (`29,792 B`) + Goldilocks FRI (`<4.7 ms`), and **`0%` contingent-fee lock (`RRA 98 §1204` / `AICPA ET 1.510.001`)**. |

## Installation & Usage (`yarn` Only — Zero Runtime Dependencies, `Node >= 22`)

```bash
yarn add @syzygy-pqc/globe-carf-audit-verify

# Offline self-test across all 30 deterministic rules
yarn globe-carf-audit-verify selftest

# Audit a fiscal bundle with optional SARIF 2.1.0 & CycloneDX 1.6 CBOM export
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

## Programmatic ESM API

```js
import {
  auditFiscalBundle,
  createGoldenAuditBundle,
  computeGlobe2026,
  solveNeumannUbo,
  verifyMticKirchhoff,
  computeIqrBounds,
  solveDijkstraPpt,
  computeDualDigest,
  buildSarifReport,
  buildCycloneDxCbom,
  buildCourtReceipt,
  RULES,
} from '@syzygy-pqc/globe-carf-audit-verify';

const bundle = createGoldenAuditBundle();
const report = auditFiscalBundle(bundle, { profile: 'all' });
console.log(report.passed, report.summary, report.courtReceipt.dualDigestHex);
```

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/globe-carf-audit-verify` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €399/mo** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=globe-carf-audit-verify&cliff=cbcr-carf-dec31&sku=syz-finint-tax-sandbox-mo) |
| **Enterprise Suite (`SYZ-PILLAR2-AUDIT / SYZ-CARF-TRACE`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=globe-carf-audit-verify&cliff=cbcr-carf-dec31&sku=syz-finint-tax-sandbox-mo) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/tax-globe-dempe-verify`) | **Micro-metered** | [`tax-globe-dempe-verify`](https://syzygy-pqc.eu/api/x402/invoke/tax-globe-dempe-verify) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
