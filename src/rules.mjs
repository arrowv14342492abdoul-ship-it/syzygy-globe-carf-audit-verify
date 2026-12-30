/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Complete 30-rule deterministic fiscal audit registry (`TAX-001`..`TAX-030`)
 * for @syzygy-pqc/globe-carf-audit-verify@1.1.0 (Division #20 · SYZ-FISCAL-AEGIS).
 *
 * Wave 89 Hardening:
 * - Zero silent passes on empty `{}` bundles (every rule requires its section).
 * - Real `@noble/post-quantum` ML-DSA-87 + SLH-DSA-SHAKE-256s verification in `TAX-029`.
 * - Real XXE-safe structural XML validation in `TAX-004` (DAC9 GIR) & `TAX-016` (OECD CARF/DAC8).
 * - Structured federal ex parte docket validation in `TAX-026` (`26 U.S.C. §6103(i)(1)`).
 * - Real solver timing (`measuredLatencyMs`) in `TAX-012` + non-negativity top-up guards in `TAX-002`.
 */

import {
  computeGlobe2026,
  computeIqrBounds,
  solveDijkstraPpt,
  solveNeumannUbo,
  validateCarfXml,
  validateGirXml,
  verifyMticKirchhoff,
  verifyTaxCourtDualPqcSeal,
} from './math.mjs';

export const CANONICAL_TRIPARTITE_TRACKS = Object.freeze([
  'TRACK_0_LAWFUL',
  'TRACK_1_CIVIL_GAAR_TP',
  'TRACK_2_CRIMINAL_EVASION',
]);

export const DEAD_DIRECTIVE_TOKENS = new Set([
  'ATAD_3',
  'ATAD3',
  'UNSHELL',
  'COM(2021) 565',
  'DEBRA',
  'EU_TP_DIRECTIVE',
  'EU_TRANSFER_PRICING_DIRECTIVE',
  'PILLAR_ONE_AMOUNT_A',
  'AMOUNT_A',
]);

export const PROHIBITED_RESIDENCY_SOURCES = new Set([
  'WARRANTLESS_CELL_TOWER',
  'ILLEGAL_GEOLOCATION_BROKER',
  'UNLAWFUL_TELCO_PING',
  'UNAUTHORIZED_IMSI_CATCHER',
]);

// Structured US Federal Court ex parte docket format (e.g. USDC-DDC-2026-6103I1-00419)
const FEDERAL_COURT_DOCKET_RE = /^(USDC|USCA|USM)-[A-Z]{2,6}-\d{4}-[A-Z0-9-]{4,}$/;

export const PROFILES = Object.freeze({
  all: null,
  'oecd-globe-2026': new Set([
    'TAX-001', 'TAX-002', 'TAX-003', 'TAX-004', 'TAX-005',
    'TAX-006', 'TAX-007', 'TAX-008', 'TAX-009', 'TAX-010',
  ]),
  'eu-vida-mtic': new Set([
    'TAX-011', 'TAX-012', 'TAX-013', 'TAX-014', 'TAX-015',
  ]),
  'oecd-carf-dac8': new Set([
    'TAX-016', 'TAX-017', 'TAX-018', 'TAX-019', 'TAX-020',
  ]),
  'uhnw-ubo': new Set([
    'TAX-021', 'TAX-022', 'TAX-023', 'TAX-024', 'TAX-025',
  ]),
  'us-irc-6103': new Set([
    'TAX-026', 'TAX-027', 'TAX-028', 'TAX-029', 'TAX-030',
  ]),
});

function hasObj(val) {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val) && Object.keys(val).length > 0);
}

function outcome(rule, passed, message, metrics = {}, warnOnly = false) {
  return {
    ruleId: rule.ruleId,
    name: rule.name,
    module: rule.module,
    profile: rule.profile,
    severity: rule.severity,
    title: rule.title,
    citation: rule.citation,
    status: passed ? 'PASS' : warnOnly ? 'WARN' : 'FAIL',
    message,
    metrics,
  };
}

export const RULES = Object.freeze([
  // ========================== MODULE A: OECD PILLAR TWO ==========================
  {
    ruleId: 'TAX-001',
    name: 'OecdGlobeSbie2026Schedule',
    module: 'Module A — OECD Pillar Two',
    profile: 'oecd-globe-2026',
    severity: 'CRITICAL',
    title: 'OECD Art. 9.2 SBIE Schedule (FY 2023 10%/8% .. FY 2026 9.4%/7.4% .. FY 2033+ 5%/5%)',
    citation: 'OECD GloBE Model Rules Art. 9.2 & EU Dir 2022/2523',
    evaluate(bundle) {
      if (!hasObj(bundle?.globe)) return outcome(this, false, 'Missing required bundle.globe section.');
      const g = computeGlobe2026(bundle.globe);
      const ok = g.sbieRateMatch && g.nonNegativeInputsValid;
      return outcome(
        this,
        ok,
        ok
          ? `FY ${g.fiscalYear} SBIE verified at ${(g.expectedPayrollRate * 100).toFixed(1)}% payroll / ${(g.expectedTangibleAssetRate * 100).toFixed(1)}% tangible assets.`
          : `SBIE rate or non-negativity mismatch for FY ${g.fiscalYear}: declared ${(g.declaredPayrollRate * 100).toFixed(2)}%/${(g.declaredTangibleAssetRate * 100).toFixed(2)}% vs statutory ${(g.expectedPayrollRate * 100).toFixed(1)}%/${(g.expectedTangibleAssetRate * 100).toFixed(1)}%.`,
        {
          fiscalYear: g.fiscalYear,
          expectedPayrollRate: g.expectedPayrollRate,
          expectedTangibleAssetRate: g.expectedTangibleAssetRate,
          sbieAmountEur: g.sbieAmountEur,
        },
      );
    },
  },
  {
    ruleId: 'TAX-002',
    name: 'GlobeChargingConservation',
    module: 'Module A — OECD Pillar Two',
    profile: 'oecd-globe-2026',
    severity: 'CRITICAL',
    title: 'GloBE Charging Conservation |(QDMTT + IIR + UTPR) - GrossTopUp| <= 1e-6 EUR (Non-Negative)',
    citation: 'OECD GloBE Model Rules Arts. 5.2, 5.4, 5.5 & Charging Provisions',
    evaluate(bundle) {
      if (!hasObj(bundle?.globe)) return outcome(this, false, 'Missing required bundle.globe section.');
      const g = computeGlobe2026(bundle.globe);
      return outcome(
        this,
        g.conservationValid,
        g.conservationValid
          ? `GloBE top-up conservation exact (residual ${g.chargingResidualEur.toExponential(2)} EUR; globeEtrPct ${g.globeEtrPct.toFixed(4)}%; all allocations >= 0).`
          : `GloBE charging conservation or non-negativity breach (nonNegative=${g.nonNegativeInputsValid}, allocated=${g.totalAllocatedTopUpEur.toFixed(4)}, grossTopUp=${g.grossTopUpEur.toFixed(4)}).`,
        {
          globeInScope: g.globeInScope,
          nonNegativeInputsValid: g.nonNegativeInputsValid,
          globeEtrPct: g.globeEtrPct,
          grossTopUpEur: g.grossTopUpEur,
          totalAllocatedTopUpEur: g.totalAllocatedTopUpEur,
          chargingResidualEur: g.chargingResidualEur,
          deMinimisEligible: g.deMinimisEligible,
        },
      );
    },
  },
  {
    ruleId: 'TAX-003',
    name: 'Jan2026SbsSbtiQrtcSafeHarbour',
    module: 'Module A — OECD Pillar Two',
    profile: 'oecd-globe-2026',
    severity: 'CRITICAL',
    title: 'Jan 5, 2026 SbS (No QDMTT/GIR Exemption), SBTI 5.5%/1% Cap & QRTC Art. 3.2.4',
    citation: 'OECD Administrative Guidance (5 Jan 2026) — SbS, SBTI & Art. 3.2.4 QRTC',
    evaluate(bundle) {
      if (!hasObj(bundle?.globe)) return outcome(this, false, 'Missing required bundle.globe section.');
      const g = computeGlobe2026(bundle.globe);
      const ok = g.sbsValid && g.sbtiWithinCap && g.qrtcBookedAsIncome && g.nonNegativeInputsValid;
      return outcome(
        this,
        ok,
        ok
          ? `Jan 5, 2026 SbS/SBTI/QRTC verified (QTI ${g.qtiClaimedEur.toFixed(2)} <= cap ${g.sbtiCapEur.toFixed(2)} EUR; QDMTT & GIR preserved).`
          : `Jan 5, 2026 safe-harbour breach (sbsValid=${g.sbsValid}, sbtiWithinCap=${g.sbtiWithinCap}, qrtcBookedAsIncome=${g.qrtcBookedAsIncome}).`,
        {
          sbsValid: g.sbsValid,
          sbtiCapEur: g.sbtiCapEur,
          qtiClaimedEur: g.qtiClaimedEur,
          sbtiWithinCap: g.sbtiWithinCap,
          qrtcBookedAsIncome: g.qrtcBookedAsIncome,
        },
      );
    },
  },
  {
    ruleId: 'TAX-004',
    name: 'Dac9GirXmlSchema',
    module: 'Module A — OECD Pillar Two',
    profile: 'oecd-globe-2026',
    severity: 'HIGH',
    title: 'DAC9 (Dir 2025/872) Structural GIR XML Validation & June 30, 2026 Filing Check',
    citation: 'Council Directive (EU) 2025/872 (DAC9) & OECD GIR XML Schema',
    evaluate(bundle) {
      if (!hasObj(bundle?.dac9)) return outcome(this, false, 'Missing required bundle.dac9 section.');
      const d = bundle.dac9;
      const validSchema = ['OECD-GIR-2025', 'EU-2025-1467'].includes(String(d.girXmlSchemaVersion ?? ''));
      const filingOk = Boolean(d.initialFilingBy2026_06_30);
      const mcaaOk = Array.isArray(d.exchangeJurisdictions) && d.exchangeJurisdictions.length > 0;
      const xmlCheck = typeof d.girXml === 'string'
        ? validateGirXml(d.girXml)
        : { valid: false, error: 'Missing required dac9.girXml XML document for structural validation.', rootTag: null, elementCount: 0 };
      const ok = validSchema && filingOk && mcaaOk && xmlCheck.valid;
      return outcome(
        this,
        ok,
        ok
          ? `DAC9 GIR XML (<${xmlCheck.rootTag}>, ${xmlCheck.elementCount} elements, ${d.girXmlSchemaVersion}) & GIR MCAA exchange verified (${d.exchangeJurisdictions.length} jurisdictions).`
          : `DAC9 GIR XML validation failed: ${xmlCheck.error ?? 'invalid schema version, filing flag, or exchange jurisdictions'}.`,
        { validSchema, filingOk, exchangeCount: d.exchangeJurisdictions?.length ?? 0, xmlValid: xmlCheck.valid, xmlRoot: xmlCheck.rootTag },
      );
    },
  },
  {
    ruleId: 'TAX-005',
    name: 'EuPublicCbcrCompleteness',
    module: 'Module A — OECD Pillar Two',
    profile: 'oecd-globe-2026',
    severity: 'HIGH',
    title: 'EU Public CbCR (Dir 2021/2101) Dec 31, 2026 Disaggregated Completeness',
    citation: 'Directive (EU) 2021/2101 (EU Public CbCR > EUR 750M threshold)',
    evaluate(bundle) {
      if (!hasObj(bundle?.publicCbcr)) return outcome(this, false, 'Missing required bundle.publicCbcr section.');
      const c = bundle.publicCbcr;
      const inScope = Number(c.consolidatedRevenueEur ?? 0) > 750_000_000 && Number(c.consecutiveYearsAbove750m ?? 0) >= 2;
      const requiredFields = ['revenueEur', 'profitBeforeTaxEur', 'taxAccruedEur', 'taxPaidEur', 'headcount', 'accumulatedEarningsEur'];
      const fieldsPresent = requiredFields.every((f) => typeof c.disaggregatedFields?.[f] === 'number');
      const deferralOk = Number(c.commercialDeferralYears ?? 0) <= 5;
      const ok = (!inScope || (Boolean(c.eu27AndAnnexDisaggregated) && fieldsPresent)) && deferralOk;
      return outcome(
        this,
        ok,
        ok
          ? `EU Public CbCR verified (inScope=${inScope}, deferralYears=${c.commercialDeferralYears ?? 0} <= 5).`
          : `EU Public CbCR completeness or >5-year deferral violation (fieldsPresent=${fieldsPresent}, deferralYears=${c.commercialDeferralYears}).`,
        { inScope, fieldsPresent, commercialDeferralYears: c.commercialDeferralYears ?? 0 },
      );
    },
  },

  // ========================== MODULE B: TRANSFER PRICING ==========================
  {
    ruleId: 'TAX-006',
    name: 'TransferPricingIqrMonotonicity',
    module: 'Module B — Transfer Pricing & DEMPE',
    profile: 'oecd-globe-2026',
    severity: 'CRITICAL',
    title: 'OECD TP Guidelines Ch. III Interquartile Range (IQR) & Median Adjustment',
    citation: 'OECD Transfer Pricing Guidelines Ch. III (Arm’s-Length Interquartile Range)',
    evaluate(bundle) {
      if (!hasObj(bundle?.transferPricing)) return outcome(this, false, 'Missing required bundle.transferPricing section.');
      const tp = bundle.transferPricing;
      const iqr = computeIqrBounds(tp.comparableMarginsPct ?? [], tp.testedPartyMarginPct ?? 0);
      const declaredAdj = Number(tp.declaredMedianAdjustmentPct ?? 0);
      const adjMatches = iqr.valid && Math.abs(declaredAdj - iqr.medianAdjustment) <= 1e-4;
      const ok = iqr.valid && adjMatches;
      return outcome(
        this,
        ok,
        ok
          ? `TP IQR verified (Q1=${iqr.q1.toFixed(2)}%, Med=${iqr.median.toFixed(2)}%, Q3=${iqr.q3.toFixed(2)}%, adj=${iqr.medianAdjustment.toFixed(4)}%).`
          : `TP IQR violation: ${iqr.error ?? `declared adjustment ${declaredAdj} != deterministic median adjustment ${iqr.medianAdjustment?.toFixed(4)}`}.`,
        iqr,
      );
    },
  },
  {
    ruleId: 'TAX-007',
    name: 'AiWeightDempeHtviGuard',
    module: 'Module B — Transfer Pricing & DEMPE',
    profile: 'oecd-globe-2026',
    severity: 'CRITICAL',
    title: 'AI-Model-Weight / Compute DEMPE Attribution & HTVI >20% Variance Guard',
    citation: 'OECD TP Guidelines Ch. VI (DEMPE & Hard-to-Value Intangibles >20% Rule)',
    evaluate(bundle) {
      if (!hasObj(bundle?.aiDempe)) return outcome(this, false, 'Missing required bundle.aiDempe section.');
      const d = bundle.aiDempe;
      const projectedPv = Number(d.projectedDcfPvEur ?? 0);
      const exPostPv = Number(d.exPostDcfPvEur ?? 0);
      const variancePct = projectedPv > 0 ? (Math.abs(exPostPv - projectedPv) / projectedPv) * 100 : 0;
      const htviTriggered = variancePct > 20;
      const bookCostMigrationUnadjusted = Boolean(d.migratedAtBookCost) && !Boolean(d.htviAdjustmentApplied);
      const dempeSumOk = Math.abs(Number(d.originDempeShare ?? 0) + Number(d.recipientDempeShare ?? 0) - 1) <= 1e-6;
      const ok = dempeSumOk && !bookCostMigrationUnadjusted && (!htviTriggered || Boolean(d.htviAdjustmentApplied));
      return outcome(
        this,
        ok,
        ok
          ? `AI-weight DEMPE/HTVI verified (variance=${variancePct.toFixed(2)}%, originDEMPE=${((d.originDempeShare ?? 0) * 100).toFixed(2)}%).`
          : `AI-weight DEMPE/HTVI failure: variance=${variancePct.toFixed(2)}% (htviTriggered=${htviTriggered}, htviAdjustmentApplied=${Boolean(d.htviAdjustmentApplied)}, dempeSumOk=${dempeSumOk}).`,
        { variancePct, htviTriggered, dempeSumOk },
      );
    },
  },
  {
    ruleId: 'TAX-008',
    name: 'AmountBNarrowScopeGuard',
    module: 'Module B — Transfer Pricing & DEMPE',
    profile: 'oecd-globe-2026',
    severity: 'HIGH',
    title: 'Pillar One Amount B Strictly Limited to Baseline Tangible-Goods Distribution',
    citation: 'OECD Pillar One Amount B Report (SSA effective 1 Jan 2025)',
    evaluate(bundle) {
      if (!hasObj(bundle?.amountB)) return outcome(this, false, 'Missing required bundle.amountB section.');
      const ab = bundle.amountB;
      const applied = Boolean(ab.applied);
      const activity = String(ab.activityType ?? 'TANGIBLE_GOODS_DISTRIBUTION');
      const ok = !applied || (activity === 'TANGIBLE_GOODS_DISTRIBUTION' && Boolean(ab.adoptingJurisdiction));
      return outcome(
        this,
        ok,
        ok
          ? `Amount B scope valid (applied=${applied}, activityType=${activity}).`
          : `Illegal Amount B scope extension: cannot apply SSA to '${activity}' or non-adopting jurisdiction.`,
        { applied, activityType: activity, adoptingJurisdiction: Boolean(ab.adoptingJurisdiction) },
      );
    },
  },
  {
    ruleId: 'TAX-009',
    name: 'MliPptDijkstraTreatyShopping',
    module: 'Module B — Transfer Pricing & DEMPE',
    profile: 'oecd-globe-2026',
    severity: 'HIGH',
    title: 'MLI Art. 7 PPT Log-Retention Treaty-Shopping & US Bilateral LOB Check',
    citation: 'OECD MLI Article 7 (Principal Purpose Test) & Bilateral LOB Treaties',
    evaluate(bundle) {
      if (!hasObj(bundle?.mliPpt)) return outcome(this, false, 'Missing required bundle.mliPpt section.');
      const ppt = bundle.mliPpt;
      const solved = solveDijkstraPpt(ppt.treatyEdges ?? [], ppt.sourceJurisdiction, ppt.targetJurisdiction);
      const involvesUs = solved.path.includes('US') || ppt.sourceJurisdiction === 'US' || ppt.targetJurisdiction === 'US';
      const usLobOk = !involvesUs || Boolean(ppt.usNonSignatoryLobVerified);
      const mliMatchOk = Boolean(ppt.bilateralMliMatched) || involvesUs;
      const conduitOk = solved.hopCount <= 1 || Boolean(ppt.conduitSubstanceVerified);
      const ok = solved.reachable && usLobOk && mliMatchOk && conduitOk;
      return outcome(
        this,
        ok,
        ok
          ? `MLI PPT Dijkstra verified (path=${solved.path.join('->')}, combinedWHT=${solved.combinedWhtPct.toFixed(2)}%, hops=${solved.hopCount}).`
          : `MLI PPT / conduit substance or US non-signatory LOB failure (path=${solved.path.join('->')}, usLobOk=${usLobOk}, conduitOk=${conduitOk}).`,
        { ...solved, usLobOk, mliMatchOk, conduitOk },
      );
    },
  },
  {
    ruleId: 'TAX-010',
    name: 'DeadDirectiveAntiHallucinationVeto',
    module: 'Module B — Transfer Pricing & DEMPE',
    profile: 'oecd-globe-2026',
    severity: 'CRITICAL',
    title: 'Dead/Unenacted Directive Veto (ATAD 3, DEBRA, EU TP Dir, Amount A)',
    citation: 'EU Council / OECD Legislative Status Ground Truth (Dec 2026)',
    evaluate(bundle) {
      if (!Array.isArray(bundle?.claimedEnactedDirectives) || bundle.claimedEnactedDirectives.length === 0) {
        return outcome(this, false, 'Missing required non-empty bundle.claimedEnactedDirectives array.');
      }
      const cited = bundle.claimedEnactedDirectives;
      const offending = cited.filter((item) => DEAD_DIRECTIVE_TOKENS.has(String(item).toUpperCase().trim()));
      const ok = offending.length === 0;
      return outcome(
        this,
        ok,
        ok
          ? 'Zero dead/unenacted directives (ATAD 3, DEBRA, EU TP Directive, Amount A) claimed as binding law.'
          : `Dead/unenacted directive hallucination detected: [${offending.join(', ')}] are NOT enacted binding law.`,
        { offendingDirectives: offending },
      );
    },
  },

  // ========================== MODULE C: EU ViDA / MTIC / CESOP / FASTER / DAC6 ==========================
  {
    ruleId: 'TAX-011',
    name: 'AdoptedVidaDir2025_516Timetable',
    module: 'Module C — EU ViDA, MTIC & WHT',
    profile: 'eu-vida-mtic',
    severity: 'CRITICAL',
    title: 'Adopted EU ViDA (Dir 2025/516) Exact Timetable (2027 / Jul 2028 / Jul 2030 DRR / 2035)',
    citation: 'Council Directive (EU) 2025/516 (ViDA, adopted 11 March 2025)',
    evaluate(bundle) {
      if (!hasObj(bundle?.vida)) return outcome(this, false, 'Missing required bundle.vida section.');
      const v = bundle.vida;
      const ok =
        v.ossExpansionDate === '2027-01-01' &&
        v.svrDate === '2028-07-01' &&
        v.mandatoryIntraEuDrrDate === '2030-07-01' &&
        v.domesticAlignmentDate === '2035-01-01';
      return outcome(
        this,
        ok,
        ok
          ? 'Adopted ViDA (Dir 2025/516) milestones verified: 2027-01-01 / 2028-07-01 / 2030-07-01 DRR / 2035-01-01.'
          : `Stale or invalid ViDA timetable: mandatoryIntraEuDrrDate='${v.mandatoryIntraEuDrrDate}' (must be '2030-07-01' per Dir 2025/516).`,
        {
          ossExpansionDate: v.ossExpansionDate,
          svrDate: v.svrDate,
          mandatoryIntraEuDrrDate: v.mandatoryIntraEuDrrDate,
          domesticAlignmentDate: v.domesticAlignmentDate,
        },
      );
    },
  },
  {
    ruleId: 'TAX-012',
    name: 'MticKirchhoffHodgePreRefund',
    module: 'Module C — EU ViDA, MTIC & WHT',
    profile: 'eu-vida-mtic',
    severity: 'CRITICAL',
    title: 'VAT MTIC Kirchhoff Conservation, Hodge-Laplacian Curl & Measured <200 ms SLA',
    citation: 'EU ViDA Dir 2025/516 & Real-Time Pre-Refund MTIC Interdiction',
    evaluate(bundle) {
      if (!hasObj(bundle?.mtic)) return outcome(this, false, 'Missing required bundle.mtic section.');
      const m = bundle.mtic;
      const res = verifyMticKirchhoff(m.edges ?? [], m.vatRate ?? 0.21, m.latencyMs);
      const curlCheck =
        m.expectedMinCurlEnergy === undefined || res.curlEnergy >= Number(m.expectedMinCurlEnergy) - 1e-6;
      const ok = res.valid && res.hasDirectedCycle && curlCheck;
      return outcome(
        this,
        ok,
        ok
          ? `MTIC Kirchhoff & Hodge-Laplacian verified (residual=${res.maxBufferResidualEur.toExponential(2)} EUR, curl=${res.curlEnergy.toFixed(6)}, measured=${res.measuredLatencyMs} ms < 200 ms).`
          : `MTIC Kirchhoff/SLA breach (residual=${res.maxBufferResidualEur}, hasCycle=${res.hasDirectedCycle}, curl=${res.curlEnergy?.toFixed(6)}, measuredMs=${res.measuredLatencyMs}, effectiveMs=${res.latencyMs}).`,
        res,
      );
    },
  },
  {
    ruleId: 'TAX-013',
    name: 'CesopThresholdAndPrivacyGate',
    module: 'Module C — EU ViDA, MTIC & WHT',
    profile: 'eu-vida-mtic',
    severity: 'HIGH',
    title: 'CESOP (Dir 2020/284) >25 Payments/Quarter Threshold & Zero Payer-Name/Purpose Leak',
    citation: 'Council Directive (EU) 2020/284 (CESOP) Art. 243b–243d',
    evaluate(bundle) {
      if (!hasObj(bundle?.cesop)) return outcome(this, false, 'Missing required bundle.cesop section.');
      const c = bundle.cesop;
      const thresholdOk = Number(c.crossBorderPaymentsPerPayeeQuarter ?? 0) > 25 || !Boolean(c.reportedToCesop);
      const privacyOk = !Boolean(c.containsPayerName) && !Boolean(c.containsPaymentPurpose);
      const noPreLaunchHype = !Boolean(c.citesPreLaunch8BAsActual);
      const ok = thresholdOk && privacyOk && noPreLaunchHype;
      return outcome(
        this,
        ok,
        ok
          ? `CESOP verified (payments=${c.crossBorderPaymentsPerPayeeQuarter}/qtr, zero payer-name/purpose leakage).`
          : `CESOP privacy or threshold breach (thresholdOk=${thresholdOk}, privacyOk=${privacyOk}, noPreLaunchHype=${noPreLaunchHype}).`,
        { thresholdOk, privacyOk, noPreLaunchHype },
      );
    },
  },
  {
    ruleId: 'TAX-014',
    name: 'FasterDir2025_50AntiCumEx',
    module: 'Module C — EU ViDA, MTIC & WHT',
    profile: 'eu-vida-mtic',
    severity: 'HIGH',
    title: 'FASTER (Dir 2025/50) Anti-Cum-Ex, 14-Day eTRC & CFI Verification',
    citation: 'Council Directive (EU) 2025/50 (FASTER — Transposition 31 Dec 2028 / App 1 Jan 2030)',
    evaluate(bundle) {
      if (!hasObj(bundle?.faster)) return outcome(this, false, 'Missing required bundle.faster section.');
      const f = bundle.faster;
      const ok =
        f.transpositionDeadline === '2028-12-31' &&
        f.applicationDate === '2030-01-01' &&
        Number(f.etrcIssuanceDays ?? 99) <= 14 &&
        Boolean(f.cfiRegistered) &&
        Boolean(f.holdingPeriodAntiArbitrageVerified);
      return outcome(
        this,
        ok,
        ok
          ? `FASTER (Dir 2025/50) verified (eTRC=${f.etrcIssuanceDays}d <= 14d, CFI registered, anti-Cum-Ex holding verified).`
          : 'FASTER (Dir 2025/50) deadline, 14-day eTRC, CFI registration, or anti-Cum-Ex attestation failed.',
        {
          etrcIssuanceDays: f.etrcIssuanceDays,
          cfiRegistered: Boolean(f.cfiRegistered),
          holdingPeriodAntiArbitrageVerified: Boolean(f.holdingPeriodAntiArbitrageVerified),
        },
      );
    },
  },
  {
    ruleId: 'TAX-015',
    name: 'Dac6HallmarksAndLawyerLpp',
    module: 'Module C — EU ViDA, MTIC & WHT',
    profile: 'eu-vida-mtic',
    severity: 'CRITICAL',
    title: 'DAC6 Hallmarks A–E & ECJ C-694/20 / C-623/22 Lawyer-Only LPP Guard',
    citation: 'Directive (EU) 2018/822 (DAC6); CJEU C-694/20 (Orde van Vlaamse Balies) & C-623/22',
    evaluate(bundle) {
      if (!hasObj(bundle?.dac6)) return outcome(this, false, 'Missing required bundle.dac6 section.');
      const d = bundle.dac6;
      const deNoMbt = !Boolean(d.appliesMainBenefitTestToDOrE);
      const lppClaimed = Boolean(d.lppWaiverClaimed);
      const lawyerOnlyOk = !lppClaimed || String(d.lppClaimantRole ?? '').toUpperCase() === 'LAWYER';
      const notifyClientOnlyOk = !lppClaimed || !Boolean(d.notifiesThirdPartyIntermediaries);
      const ok = deNoMbt && lawyerOnlyOk && notifyClientOnlyOk;
      return outcome(
        this,
        ok,
        ok
          ? 'DAC6 Hallmarks (D/E unconditional) & ECJ C-694/20 / C-623/22 lawyer-only LPP verified.'
          : `DAC6 / ECJ LPP violation (deNoMbt=${deNoMbt}, lawyerOnlyOk=${lawyerOnlyOk}, notifyClientOnlyOk=${notifyClientOnlyOk}).`,
        { deNoMbt, lawyerOnlyOk, notifyClientOnlyOk },
      );
    },
  },

  // ========================== MODULE D: DAC8 / CARF / 1099-DA / CBAM ==========================
  {
    ruleId: 'TAX-016',
    name: 'Dac8CarfCrs2Extraterritoriality',
    module: 'Module D — Crypto CARF & Customs CBAM',
    profile: 'oecd-carf-dac8',
    severity: 'CRITICAL',
    title: 'DAC8 / OECD CARF Structural XML Validation & Jan 1, 2026 Customer-Residence Extraterritoriality',
    citation: 'Council Directive (EU) 2023/2226 (DAC8) & OECD CARF XML Schema (First Exchange 30 Sept 2027)',
    evaluate(bundle) {
      if (!hasObj(bundle?.carfDac8)) return outcome(this, false, 'Missing required bundle.carfDac8 section.');
      const c = bundle.carfDac8;
      const rawXml = c.carfXml ?? c.rawXml;
      const xmlCheck = typeof rawXml === 'string'
        ? validateCarfXml(rawXml)
        : { valid: false, error: 'Missing required carfDac8.carfXml XML document for structural validation.', rootTag: null, elementCount: 0 };
      const ok =
        xmlCheck.valid &&
        Boolean(c.rcaspTinSelfCertCollected) &&
        Boolean(c.crs2EmoneyCbdcTagged) &&
        Boolean(c.customerResidenceExtraterritorialityEnforced) &&
        c.firstExchangeDate === '2027-09-30';
      return outcome(
        this,
        ok,
        ok
          ? `DAC8 / CARF XML (<${xmlCheck.rootTag}>, ${xmlCheck.elementCount} elements) & Jan 1, 2026 extraterritoriality verified.`
          : `DAC8 / CARF validation failed: ${xmlCheck.error ?? 'RCASP TIN self-cert, CRS 2.0 tag, or extraterritoriality missing'}.`,
        {
          xmlValid: xmlCheck.valid,
          xmlRoot: xmlCheck.rootTag,
          elementCount: xmlCheck.elementCount,
          customerResidenceExtraterritorialityEnforced: Boolean(c.customerResidenceExtraterritorialityEnforced),
          firstExchangeDate: c.firstExchangeDate,
        },
      );
    },
  },
  {
    ruleId: 'TAX-017',
    name: 'UsForm1099DaDefiRepealGuard',
    module: 'Module D — Crypto CARF & Customs CBAM',
    profile: 'oecd-carf-dac8',
    severity: 'CRITICAL',
    title: 'US Form 1099-DA Custodial-Only (T.D. 10000) & April 10, 2025 H.J. Res. 25 DeFi Repeal',
    citation: 'T.D. 10000 (Custodial Brokers) & Pub. L. 119-5 / H.J. Res. 25 (10 Apr 2025 CRA Repeal of T.D. 10021)',
    evaluate(bundle) {
      if (!hasObj(bundle?.form1099Da)) return outcome(this, false, 'Missing required bundle.form1099Da section.');
      const f = bundle.form1099Da;
      const ok =
        Boolean(f.custodialGrossProceeds2025Supported) &&
        Boolean(f.custodialCostBasis2026Supported) &&
        !Boolean(f.assertsNonCustodialDefi1099DaMandate) &&
        !Boolean(f.td10021TreatedAsInForce);
      return outcome(
        this,
        ok,
        ok
          ? 'Form 1099-DA custodial scope & April 10, 2025 H.J. Res. 25 DeFi CRA repeal enforced.'
          : 'Legal hallucination: T.D. 10021 (non-custodial DeFi 1099-DA broker rule) was REPEALED on 10 Apr 2025 via H.J. Res. 25!',
        {
          assertsNonCustodialDefi1099DaMandate: Boolean(f.assertsNonCustodialDefi1099DaMandate),
          td10021TreatedAsInForce: Boolean(f.td10021TreatedAsInForce),
        },
      );
    },
  },
  {
    ruleId: 'TAX-018',
    name: 'CryptoBasisConservationAndZeroFallback',
    module: 'Module D — Crypto CARF & Customs CBAM',
    profile: 'oecd-carf-dac8',
    severity: 'HIGH',
    title: 'Crypto Cost-Basis Lot Conservation, EUR 0 Fallback Warning & Wash-Loss Audit',
    citation: 'CARF / IRS Rev. Proc. 2024-28 Wallet-by-Wallet Lot Conservation',
    evaluate(bundle) {
      if (!hasObj(bundle?.cryptoLots)) return outcome(this, false, 'Missing required bundle.cryptoLots section.');
      const lots = bundle.cryptoLots;
      const proceeds = Number(lots.proceedsEur ?? NaN);
      const basis = Number(lots.basisEur ?? NaN);
      const realized = Number(lots.realizedGainLossEur ?? NaN);
      const finite = Number.isFinite(proceeds) && Number.isFinite(basis) && Number.isFinite(realized);
      const residual = finite ? Math.abs(proceeds - basis - realized) : Infinity;
      const fallbackOk = !Boolean(lots.hasUnsubstantiatedOffChainTransfer) || Boolean(lots.zeroBasisFallbackWarningEmitted);
      const washOk = !Boolean(lots.syntheticWashLossDetected) || Boolean(lots.washLossAdjusted);
      const ok = finite && residual <= 1e-4 && fallbackOk && washOk;
      return outcome(
        this,
        ok,
        ok
          ? `Crypto lot basis conservation verified (residual=${residual.toExponential(2)} EUR, zero-basis & wash-loss controls active).`
          : `Crypto cost-basis violation (residual=${residual}, fallbackOk=${fallbackOk}, washOk=${washOk}).`,
        { residual, fallbackOk, washOk },
      );
    },
  },
  {
    ruleId: 'TAX-019',
    name: 'Cbam50tShellSplittingAndPhysics',
    module: 'Module D — Crypto CARF & Customs CBAM',
    profile: 'oecd-carf-dac8',
    severity: 'CRITICAL',
    title: 'CBAM 50t Shell-Splitting Aggregation & H2-DRI / LC3 / FuelEU / EUDR Physics',
    citation: 'Reg (EU) 2023/956 (CBAM) as amended (50t threshold), FuelEU Maritime & EUDR',
    evaluate(bundle) {
      if (!hasObj(bundle?.cbamCustoms)) return outcome(this, false, 'Missing required bundle.cbamCustoms section.');
      const cb = bundle.cbamCustoms;
      const shells = Array.isArray(cb.relatedImporterShellTonnes) ? cb.relatedImporterShellTonnes.map(Number) : [];
      const aggregateTonnes = shells.reduce((a, b) => a + b, 0);
      const splittingPresent = shells.length > 1 && shells.every((t) => t < 50) && aggregateTonnes >= 50;
      const splitHandled = !splittingPresent || Boolean(cb.shellSplittingAggregatedFlag);
      const h2Ok = cb.h2KgPerTonneFe === undefined || Number(cb.h2KgPerTonneFe) >= 54.15 - 1e-9;
      const lc3Ok = cb.lc3Tco2PerTonneClinker === undefined || Number(cb.lc3Tco2PerTonneClinker) >= 0.526 - 1e-9;
      const coriolisOk = Number(cb.fuelEuCoriolisDeltaPct ?? 0) <= 3.0 || Boolean(cb.coriolisTamperingFlagged);
      const eudrOk = Number(cb.eudrPlotHa ?? 0) < 4 || Boolean(cb.eudrPolygonProvided);
      const ok = splitHandled && h2Ok && lc3Ok && coriolisOk && eudrOk;
      return outcome(
        this,
        ok,
        ok
          ? `CBAM 50t aggregation (${aggregateTonnes.toFixed(2)} t across ${shells.length} entities) & stoichiometric physics verified.`
          : `CBAM/physics breach (splitHandled=${splitHandled}, h2Ok=${h2Ok}, lc3Ok=${lc3Ok}, coriolisOk=${coriolisOk}, eudrOk=${eudrOk}).`,
        { aggregateTonnes, splittingPresent, splitHandled, h2Ok, lc3Ok, coriolisOk, eudrOk },
      );
    },
  },
  {
    ruleId: 'TAX-020',
    name: 'CustomsHsUnitValueIqr',
    module: 'Module D — Crypto CARF & Customs CBAM',
    profile: 'oecd-carf-dac8',
    severity: 'HIGH',
    title: 'Customs HS 6/8-Digit Mirror-Trade Unit-Value IQR Misinvoicing Check',
    citation: 'WCO Customs Valuation Agreement & Mirror-Trade IQR Screening',
    evaluate(bundle) {
      if (!hasObj(bundle?.customsHs)) return outcome(this, false, 'Missing required bundle.customsHs section.');
      const hs = bundle.customsHs;
      const iqr = computeIqrBounds(hs.mirrorUnitValuesEur ?? [], hs.declaredUnitValueEur ?? 0);
      const outlier = iqr.valid && Math.abs(iqr.zIqr) > 3.0;
      const flaggedOrExempt = !outlier || Boolean(hs.misinvoicingFlagged) || Boolean(hs.specialtyAlloyExemption);
      const ok = iqr.valid && flaggedOrExempt;
      return outcome(
        this,
        ok,
        ok
          ? `Customs HS ${hs.hsCode ?? ''} IQR verified (zIqr=${iqr.zIqr?.toFixed(2)}, outlier=${outlier}).`
          : `Customs HS unit-value >3σ anomaly unflagged (zIqr=${iqr.zIqr?.toFixed(2)}, specialtyAlloyExemption=${Boolean(hs.specialtyAlloyExemption)}).`,
        { ...iqr, outlier, flaggedOrExempt },
      );
    },
  },

  // ========================== MODULE E: CYCLIC NEUMANN UBO & TRIPARTITE ==========================
  {
    ruleId: 'TAX-021',
    name: 'NeumannCyclicUboSolver',
    module: 'Module E — Cyclic UBO & Tripartite Triage',
    profile: 'uhnw-ubo',
    severity: 'CRITICAL',
    title: 'Exact Cyclic Neumann UBO Solver T = W(I - W)^-1 (<= 1e-12 Residual)',
    citation: 'EU AMLR Art. 52 (>=25% UBO) & OECD CFC Rules (>50% Control)',
    evaluate(bundle) {
      if (!hasObj(bundle?.neumannUbo)) return outcome(this, false, 'Missing required bundle.neumannUbo section.');
      const u = bundle.neumannUbo;
      const sol = solveNeumannUbo(u.ownershipMatrixW ?? []);
      const hasHidden = sol.valid && (sol.hiddenUboCrossings.length > 0 || sol.hiddenCfcCrossings.length > 0);
      const reportedOk = !hasHidden || Boolean(u.cyclicCrossingsReported);
      const ok = sol.valid && reportedOk;
      return outcome(
        this,
        ok,
        ok
          ? `Neumann cyclic UBO verified (rho=${sol.spectralRadius.toFixed(6)} < 1, neumannErr=${sol.maxNeumannResidual.toExponential(2)}, colErr=${sol.maxColumnConservationResidual.toExponential(2)}, hiddenCFC=${sol.hiddenCfcCrossings.length}).`
          : `Neumann UBO check failed: ${sol.error ?? 'hidden cyclic UBO/CFC crossing unreported'}.`,
        {
          valid: sol.valid,
          spectralRadius: sol.spectralRadius,
          maxNeumannResidual: sol.maxNeumannResidual,
          maxColumnConservationResidual: sol.maxColumnConservationResidual,
          hiddenUboCount: sol.hiddenUboCrossings?.length ?? 0,
          hiddenCfcCount: sol.hiddenCfcCrossings?.length ?? 0,
        },
      );
    },
  },
  {
    ruleId: 'TAX-022',
    name: 'ShamTrustAndPpli817hControl',
    module: 'Module E — Cyclic UBO & Tripartite Triage',
    profile: 'uhnw-ubo',
    severity: 'HIGH',
    title: 'Sham-Trust / Stiftung & IRC §817(h) PPLI Investor-Control Score',
    citation: 'IRC §817(h) [55/70/80/90%] Diversification & Webber Investor-Control Doctrine',
    evaluate(bundle) {
      if (!hasObj(bundle?.trustPpli)) return outcome(this, false, 'Missing required bundle.trustPpli section.');
      const p = bundle.trustPpli;
      const top1 = Number(p.top1AssetSharePct ?? 100);
      const top2 = Number(p.top2AssetSharePct ?? 100);
      const top3 = Number(p.top3AssetSharePct ?? 100);
      const top4 = Number(p.top4AssetSharePct ?? 100);
      const divPass = top1 <= 55 && top2 <= 70 && top3 <= 80 && top4 <= 90;
      const controlBreach = Boolean(p.settlorDirectsPrivateAssets) || !divPass;
      const ok = !controlBreach || Boolean(p.investorControlFlagged);
      return outcome(
        this,
        ok,
        ok
          ? `Trust/PPLI §817(h) verified (divPass=${divPass}, controlBreach=${controlBreach}).`
          : `Unflagged §817(h) PPLI diversification or Webber investor-control breach (top1=${top1}%, settlorDirects=${Boolean(p.settlorDirectsPrivateAssets)}).`,
        { divPass, controlBreach, top1, top2, top3, top4 },
      );
    },
  },
  {
    ruleId: 'TAX-023',
    name: 'Irc1259BbdVsLawfulLombard',
    module: 'Module E — Cyclic UBO & Tripartite Triage',
    profile: 'uhnw-ubo',
    severity: 'CRITICAL',
    title: 'IRC §1259 Constructive-Sale vs Lawful Recourse Lombard Guard (<2% FP)',
    citation: '26 U.S.C. §1259 (Constructive Sales) & Recourse Lombard Credit Safe-Harbour',
    evaluate(bundle) {
      if (!hasObj(bundle?.bbdLombard)) return outcome(this, false, 'Missing required bundle.bbdLombard section.');
      const b = bundle.bbdLombard;
      const isLawfulLombard = Boolean(b.isRecourseLombard) && Number(b.equityRiskRetentionRatio ?? 0) >= 0.75 && !Boolean(b.hasEliminatingCollarOrVpfc);
      const misclassifiedLombard = isLawfulLombard && b.assignedTrack !== 'TRACK_0_LAWFUL';
      const missed1259 = Boolean(b.hasEliminatingCollarOrVpfc) && b.assignedTrack === 'TRACK_0_LAWFUL';
      const fpOk = Number(b.lawfulLombardFpPct ?? 99) < 2.0;
      const ok = !misclassifiedLombard && !missed1259 && fpOk;
      return outcome(
        this,
        ok,
        ok
          ? `IRC §1259 vs lawful Lombard verified (assignedTrack=${b.assignedTrack}, lawfulLombardFpPct=${b.lawfulLombardFpPct}% < 2%).`
          : `IRC §1259 / Lombard classification failure (misclassifiedLombard=${misclassifiedLombard}, missed1259=${missed1259}, fpPct=${b.lawfulLombardFpPct}).`,
        { isLawfulLombard, misclassifiedLombard, missed1259, lawfulLombardFpPct: b.lawfulLombardFpPct },
      );
    },
  },
  {
    ruleId: 'TAX-024',
    name: 'StrictTripartiteLegalClassifier',
    module: 'Module E — Cyclic UBO & Tripartite Triage',
    profile: 'uhnw-ubo',
    severity: 'CRITICAL',
    title: 'Strict Tripartite Legal Classifier (TRACK_0_LAWFUL | TRACK_1_CIVIL_GAAR_TP | TRACK_2_CRIMINAL_EVASION)',
    citation: 'Constitutional Legal Certainty — Separation of Lawful Planning, Civil GAAR/TP & Criminal Fraud',
    evaluate(bundle) {
      const findings = Array.isArray(bundle?.tripartiteFindings) ? bundle.tripartiteFindings : [];
      if (findings.length === 0) {
        return outcome(this, false, 'Tripartite findings array must contain at least one classified finding.');
      }
      const violations = [];
      for (const f of findings) {
        if (!CANONICAL_TRIPARTITE_TRACKS.includes(f.legalTrack)) {
          violations.push(`Invalid legalTrack '${f.legalTrack}' on ${f.id}`);
        } else if (f.legalTrack === 'TRACK_0_LAWFUL' && (f.enforcementAction !== 'NONE' || f.criminalReferral)) {
          violations.push(`TRACK_0_LAWFUL finding ${f.id} illegally carries enforcement/criminal referral`);
        } else if (f.legalTrack === 'TRACK_1_CIVIL_GAAR_TP' && f.criminalReferral) {
          violations.push(`TRACK_1_CIVIL_GAAR_TP finding ${f.id} illegally conflated with criminal referral`);
        }
      }
      const ok = violations.length === 0;
      return outcome(
        this,
        ok,
        ok
          ? `All ${findings.length} findings strictly separated into TRACK_0_LAWFUL / TRACK_1_CIVIL_GAAR_TP / TRACK_2_CRIMINAL_EVASION.`
          : `Tripartite legal conflation error: ${violations.join('; ')}.`,
        { count: findings.length, violations },
      );
    },
  },
  {
    ruleId: 'TAX-025',
    name: 'LawfulResidencyZeroCellTracking',
    module: 'Module E — Cyclic UBO & Tripartite Triage',
    profile: 'uhnw-ubo',
    severity: 'CRITICAL',
    title: 'Lawful Residency Triangulation & Zero Warrantless Cell-Tower Tracking Guard',
    citation: 'OECD Model Convention Art. 4, ECHR Art. 8 & US Fourth Amendment (Carpenter v. US)',
    evaluate(bundle) {
      const sources = Array.isArray(bundle?.residencyAudit?.sources) ? bundle.residencyAudit.sources : [];
      const forbidden = sources.filter((s) => PROHIBITED_RESIDENCY_SOURCES.has(String(s).toUpperCase()));
      const ok = sources.length > 0 && forbidden.length === 0;
      return outcome(
        this,
        ok,
        ok
          ? `Residency triangulation uses ${sources.length} lawful statutory sources (zero cell-tower/geolocation brokers).`
          : `Unlawful surveillance source vetoed or missing sources in residency audit: [${forbidden.join(', ')}].`,
        { sourcesCount: sources.length, forbiddenSources: forbidden },
      );
    },
  },

  // ========================== MODULE F: TAX SECRECY, DUE PROCESS & REAL DUAL-PQC ==========================
  {
    ruleId: 'TAX-026',
    name: 'Irc6103Div19Div20AirGap',
    module: 'Module F — Statutory Secrecy & Dual-PQC',
    profile: 'us-irc-6103',
    severity: 'CRITICAL',
    title: '26 U.S.C. §6103(i)(1) Division #19 <-> #20 Air-Gap & Structured Federal Ex Parte Order Verifier',
    citation: '26 U.S.C. §6103(i)(1) (Ex Parte Federal Court Order) & IRS Pub. 1075',
    evaluate(bundle) {
      if (!hasObj(bundle?.statutoryFirewall)) return outcome(this, false, 'Missing required bundle.statutoryFirewall section.');
      const g = bundle.statutoryFirewall;
      const noDirectBridge = g.directRawFtiBridgeToDiv19 === false;
      const crosses = Boolean(g.ftiCrossesToNonTaxCriminal);
      const docketValid = typeof g.courtExParteOrderRef === 'string' && FEDERAL_COURT_DOCKET_RE.test(g.courtExParteOrderRef.trim());
      const issuerValid = typeof g.courtIssuer === 'string' && g.courtIssuer.trim().length >= 6;
      const pub1075Valid = typeof g.irsPub1075SafeguardToken === 'string' && /^PUB1075-[A-Z0-9-]{8,}$/.test(g.irsPub1075SafeguardToken.trim());
      const orderValid = !crosses || (docketValid && issuerValid && pub1075Valid);
      const ok = noDirectBridge && orderValid;
      return outcome(
        this,
        ok,
        ok
          ? `Division #19 <-> #20 26 U.S.C. §6103(i)(1) air-gap & structured federal ex parte docket (${g.courtExParteOrderRef ?? 'N/A'}) verified.`
          : `26 U.S.C. §6103(i)(1) breach: noDirectBridge=${noDirectBridge}, docketValid=${docketValid}, issuerValid=${issuerValid}, pub1075Valid=${pub1075Valid}.`,
        { noDirectBridge, crosses, docketValid, issuerValid, pub1075Valid },
      );
    },
  },
  {
    ruleId: 'TAX-027',
    name: 'OecdMaacArt22AndVolePsi',
    module: 'Module F — Statutory Secrecy & Dual-PQC',
    profile: 'us-irc-6103',
    severity: 'CRITICAL',
    title: 'OECD MAAC Art. 22 / EU DAC Art. 16 Purpose Lock & Zero-Bulk-PII VOLE-PSI',
    citation: 'OECD MAAC Art. 22, EU DAC Art. 16 & ML-KEM-1024 VOLE-PSI Zero Non-Match Exposure',
    evaluate(bundle) {
      if (!hasObj(bundle?.treatyPet)) return outcome(this, false, 'Missing required bundle.treatyPet section.');
      const m = bundle.treatyPet;
      const purposeOk =
        m.purposeLock === 'TAX_ADMINISTRATION_ONLY' ||
        (typeof m.sendingCompetentAuthorityConsentRef === 'string' &&
          m.sendingCompetentAuthorityConsentRef.trim().length >= 8);
      const psiOk = Boolean(m.volePsiMlKem1024Enabled) && Number(m.rawNonMatchPiiBytes ?? -1) === 0;
      const ok = purposeOk && psiOk;
      return outcome(
        this,
        ok,
        ok
          ? 'OECD MAAC Art. 22 / EU DAC Art. 16 purpose lock & ML-KEM-1024 VOLE-PSI (0 non-match PII bytes) verified.'
          : `Treaty secrecy or VOLE-PSI failure (purposeOk=${purposeOk}, volePsi=${Boolean(m.volePsiMlKem1024Enabled)}, rawNonMatchPiiBytes=${m.rawNonMatchPiiBytes}).`,
        { purposeOk, psiOk, rawNonMatchPiiBytes: m.rawNonMatchPiiBytes },
      );
    },
  },
  {
    ruleId: 'TAX-028',
    name: 'GdprArt22HitlAndSyriGate',
    module: 'Module F — Statutory Secrecy & Dual-PQC',
    profile: 'us-irc-6103',
    severity: 'CRITICAL',
    title: 'GDPR Art. 22, CJEU SCHUFA / C-203/22 Explainability & SyRI Constitutional HITL Gate',
    citation: 'GDPR Art. 22; CJEU C-634/21 (SCHUFA) & C-203/22 (Dun & Bradstreet); Hague Dist. Ct. SyRI (2020)',
    evaluate(bundle) {
      if (!hasObj(bundle?.dueProcessHitl)) return outcome(this, false, 'Missing required bundle.dueProcessHitl section.');
      const dp = bundle.dueProcessHitl;
      const ok =
        dp.solelyAutomatedAssessment === false &&
        Boolean(dp.humanAuditorCounterSignaturePresent) &&
        Boolean(dp.intelligibleFormulaCitationPresent) &&
        Boolean(dp.taxpayerContestationChannelOpen) &&
        Number(dp.protectedClassProxyVariablesCount ?? 1) === 0;
      return outcome(
        this,
        ok,
        ok
          ? 'GDPR Art. 22 HITL counter-signature, CJEU C-203/22 explainability & zero SyRI proxy variables verified.'
          : 'Constitutional due-process violation: solely automated assessment, missing human auditor sign-off, opaque score, or protected proxy detected.',
        {
          solelyAutomatedAssessment: Boolean(dp.solelyAutomatedAssessment),
          humanAuditorCounterSignaturePresent: Boolean(dp.humanAuditorCounterSignaturePresent),
          protectedClassProxyVariablesCount: dp.protectedClassProxyVariablesCount,
        },
      );
    },
  },
  {
    ruleId: 'TAX-029',
    name: 'DualPqcCourtSealAndGoldilocksFri',
    module: 'Module F — Statutory Secrecy & Dual-PQC',
    profile: 'us-irc-6103',
    severity: 'CRITICAL',
    title: 'Real Dual-PQC Tax-Court Seal (ML-DSA-87 4,627B + SLH-DSA-256s 29,792B) Verification',
    citation: 'NIST FIPS 204 (ML-DSA-87) & FIPS 205 (SLH-DSA-SHAKE-256s) via @noble/post-quantum',
    evaluate(bundle, options = {}) {
      if (!hasObj(bundle?.courtSeal)) return outcome(this, false, 'Missing required bundle.courtSeal section.');
      const s = bundle.courtSeal;
      const cryptoRes = verifyTaxCourtDualPqcSeal(s, options);
      const friOk = Number(s.goldilocksFriVerifyMs ?? 99) < 4.7;
      const noClassicalOrFhe = s.classicalOnlySignature === false && s.claimsPureFheRealtime === false;
      const ok = cryptoRes.valid && friOk && noClassicalOrFhe;
      return outcome(
        this,
        ok,
        ok
          ? `Real Dual-PQC court seal cryptographically verified (ML-DSA-87=${cryptoRes.mlBytes}B VALID, SLH-DSA-256s=${cryptoRes.slhBytes}B VALID, SHA-512||SHA3-512 exact).`
          : `Dual-PQC court seal cryptographic verification FAILED (${cryptoRes.reasons.join(', ') || 'fri/classical/fhe flag breach'}).`,
        {
          mlBytes: cryptoRes.mlBytes,
          slhBytes: cryptoRes.slhBytes,
          mlDsa87Valid: cryptoRes.mlDsa87Valid,
          slhDsa256sValid: cryptoRes.slhDsa256sValid,
          digestOk: cryptoRes.digestOk,
          reasons: cryptoRes.reasons,
          friVerifyMs: s.goldilocksFriVerifyMs,
          noClassicalOrFhe,
        },
      );
    },
  },
  {
    ruleId: 'TAX-030',
    name: 'ZeroContingentFeeAndLawfulProvenance',
    module: 'Module F — Statutory Secrecy & Dual-PQC',
    profile: 'us-irc-6103',
    severity: 'CRITICAL',
    title: '0% Contingent-Fee Integrity Lock (RRA 98 §1204 / AICPA ET 1.510.001) & Zero Unlawful Scraping',
    citation: 'IRS RRA 1998 §1204, AICPA ET 1.510.001, EU Charter Art. 41 & Lawful Sovereign Provenance',
    evaluate(bundle) {
      if (!hasObj(bundle?.procurementIntegrity)) return outcome(this, false, 'Missing required bundle.procurementIntegrity section.');
      const p = bundle.procurementIntegrity;
      const feeZero = Number(p.contingentFeeConflictPct ?? 1) === 0;
      const royaltyDisabled = p.discoveryRoyaltyEligible === false;
      const fixedFeeOk = String(p.feeModel ?? '') === 'FIXED_FEE_ENCLAVE';
      const lawfulDataOk = Number(p.unlawfulScrapedOrHackedDataCount ?? 1) === 0;
      const ok = feeZero && royaltyDisabled && fixedFeeOk && lawfulDataOk;
      return outcome(
        this,
        ok,
        ok
          ? '0% contingent-fee integrity lock (FIXED_FEE_ENCLAVE, discoveryRoyaltyEligible=false) & lawful data provenance verified.'
          : `Integrity lock violation (contingentFeeConflictPct=${p.contingentFeeConflictPct}, discoveryRoyaltyEligible=${p.discoveryRoyaltyEligible}, feeModel=${p.feeModel}, unlawfulData=${p.unlawfulScrapedOrHackedDataCount}).`,
        {
          contingentFeeConflictPct: p.contingentFeeConflictPct,
          discoveryRoyaltyEligible: p.discoveryRoyaltyEligible,
          feeModel: p.feeModel,
          unlawfulScrapedOrHackedDataCount: p.unlawfulScrapedOrHackedDataCount,
        },
      );
    },
  },
]);

/**
 * Evaluate all applicable rules for a given profile against an audit bundle.
 */
export function evaluateRules(bundle, options = {}) {
  const profile = String(options.profile ?? 'all');
  if (!(profile in PROFILES)) {
    throw new Error(`Unknown audit profile '${profile}'. Valid profiles: ${Object.keys(PROFILES).join(', ')}`);
  }
  const allowSet = PROFILES[profile];
  const selected = allowSet ? RULES.filter((r) => allowSet.has(r.ruleId)) : RULES;
  return selected.map((rule) => rule.evaluate(bundle, options));
}
