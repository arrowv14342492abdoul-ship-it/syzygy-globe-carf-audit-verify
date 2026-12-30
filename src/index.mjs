/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Public ESM entrypoint for @syzygy-pqc/globe-carf-audit-verify@1.1.0
 * (€0 Forever Apache-2.0, 1 audited crypto dependency: @noble/post-quantum@^0.8.0, Node.js >= 22).
 */

import {
  FIPS204_MLDSA87_PUBKEY_BYTES,
  FIPS204_MLDSA87_SIG_BYTES,
  FIPS205_SLHDSA_256S_PUBKEY_BYTES,
  FIPS205_SLHDSA_256S_SIG_BYTES,
  GOLDILOCKS_PRIME,
  SBIE_SCHEDULE,
  canonicalizeJson,
  computeDualDigest,
  computeGlobe2026,
  computeIqrBounds,
  generateTaxDualPqcKeypairs,
  getSbieRates,
  signTaxCourtSeal,
  solveDijkstraPpt,
  solveNeumannUbo,
  validateCarfXml,
  validateGirXml,
  validateStructuredXml,
  verifyMticKirchhoff,
  verifyTaxCourtDualPqcSeal,
} from './math.mjs';
import {
  CANONICAL_TRIPARTITE_TRACKS,
  DEAD_DIRECTIVE_TOKENS,
  PROFILES,
  PROHIBITED_RESIDENCY_SOURCES,
  RULES,
  evaluateRules,
} from './rules.mjs';
import {
  PACKAGE_NAME,
  PACKAGE_REPO_URL,
  PACKAGE_VERSION,
  buildCourtReceipt,
  buildCycloneDxCbom,
  buildSarifReport,
} from './exporters.mjs';

export const GOLDEN_SAMPLE_GIR_XML = `<?xml version="1.0" encoding="UTF-8"?>
<GIR_OECD version="1.0">
  <MessageSpec>
    <TransmittingCountry>NL</TransmittingCountry>
    <ReceivingCountry>DE</ReceivingCountry>
    <ReportingPeriod>2026-12-31</ReportingPeriod>
  </MessageSpec>
  <GIRBody>
    <UPE><Name>Syzygy Holdings B.V.</Name><TIN>NL866012345B01</TIN></UPE>
    <JurisdictionSummary>
      <Jurisdiction>NL</Jurisdiction>
      <GloBEComputation><ETR>0.1000</ETR><QDMTT>4442000</QDMTT></GloBEComputation>
    </JurisdictionSummary>
  </GIRBody>
</GIR_OECD>`;

export const GOLDEN_SAMPLE_CARF_XML = `<?xml version="1.0" encoding="UTF-8"?>
<CARF_OECD version="1.0">
  <MessageSpec>
    <TransmittingCountry>NL</TransmittingCountry>
    <ReceivingCountry>FR</ReceivingCountry>
    <ReportingPeriod>2026-12-31</ReportingPeriod>
  </MessageSpec>
  <CARFBody>
    <ReportingCryptoAssetServiceProvider>
      <Name>EU Regulated CASP</Name>
      <TIN>NL123456789B01</TIN>
    </ReportingCryptoAssetServiceProvider>
    <CryptoUser>
      <ResCountryCode>FR</ResCountryCode>
      <TIN>FR9988776655</TIN>
      <RelevantTransactions><ExchangeFiatEur>219000</ExchangeFiatEur></RelevantTransactions>
    </CryptoUser>
  </CARFBody>
</CARF_OECD>`;

// Lazily cache deterministic golden Dual-PQC keypairs + real signatures so multi-test runs stay fast (~8s once)
let _cachedGoldenCrypto = null;
export function getGoldenDualPqcKeys() {
  if (!_cachedGoldenCrypto) {
    const mlSeed = new Uint8Array(32).fill(0x53);
    const slhSeed = new Uint8Array(96).fill(0x59);
    const keypairs = generateTaxDualPqcKeypairs(mlSeed, slhSeed);
    const signedCanonicalPayload = {
      workpaperId: 'SYZ-FISCAL-2026-NL-GOLDEN-001',
      fiscalYear: 2026,
      entityRole: 'Syzygy Holdings B.V.',
    };
    const courtSeal = signTaxCourtSeal(signedCanonicalPayload, keypairs);
    _cachedGoldenCrypto = { keypairs, courtSeal };
  }
  return _cachedGoldenCrypto;
}

/**
 * Create a complete, deterministic golden sovereign fiscal audit bundle passing all 30 rules (TAX-001..TAX-030)
 * with REAL @noble/post-quantum ML-DSA-87 + SLH-DSA-SHAKE-256s signatures and structurally valid CARF & GIR XML.
 */
export function createGoldenAuditBundle() {
  const { courtSeal } = getGoldenDualPqcKeys();

  return {
    bundleId: 'SYZ-FISCAL-2026-GOLDEN-BUNDLE-001',
    globe: {
      fiscalYear: 2026,
      consolidatedRevenueEur: 920_000_000,
      precedingYearsAbove750m: 2,
      declaredPayrollRate: 0.094,
      declaredTangibleAssetRate: 0.074,
      globeRevenue: 450_000_000,
      globeIncome: 100_000_000,
      adjCoveredTax: 10_000_000,
      payroll: 40_000_000,
      tangibleAssets: 100_000_000,
      qdmtt: 4_442_000,
      iir: 0,
      utpr: 0,
      usSbsGroup: true,
      sbsExemptsQdmttAttempt: false,
      girFiled: true,
      qtiClaimed: 2_000_000, // <= 5.5% * max(40M, 15M) = 2.2M EUR
      eligibleDepreciation: 15_000_000,
      qrtcAmount: 1_500_000,
      qrtcBookedAsIncome: true,
    },
    dac9: {
      girXmlSchemaVersion: 'OECD-GIR-2025',
      girXml: GOLDEN_SAMPLE_GIR_XML,
      initialFilingBy2026_06_30: true,
      exchangeJurisdictions: ['NL', 'DE', 'FR', 'IE', 'LU'],
    },
    publicCbcr: {
      consolidatedRevenueEur: 920_000_000,
      consecutiveYearsAbove750m: 2,
      eu27AndAnnexDisaggregated: true,
      commercialDeferralYears: 0,
      disaggregatedFields: {
        revenueEur: 920_000_000,
        profitBeforeTaxEur: 112_000_000,
        taxAccruedEur: 19_400_000,
        taxPaidEur: 18_900_000,
        headcount: 1420,
        accumulatedEarningsEur: 310_000_000,
      },
    },
    transferPricing: {
      comparableMarginsPct: [4.2, 5.0, 6.4, 7.8, 9.5],
      testedPartyMarginPct: 6.1,
      declaredMedianAdjustmentPct: 0,
    },
    aiDempe: {
      projectedDcfPvEur: 500_000_000,
      exPostDcfPvEur: 680_000_000,
      migratedAtBookCost: false,
      htviAdjustmentApplied: true,
      originDempeShare: 0.9589,
      recipientDempeShare: 0.0411,
    },
    amountB: {
      applied: true,
      activityType: 'TANGIBLE_GOODS_DISTRIBUTION',
      adoptingJurisdiction: true,
    },
    mliPpt: {
      sourceJurisdiction: 'NL',
      targetJurisdiction: 'US',
      usNonSignatoryLobVerified: true,
      bilateralMliMatched: true,
      conduitSubstanceVerified: true,
      treatyEdges: [
        { from: 'NL', to: 'US', whtRate: 0.05 },
        { from: 'NL', to: 'IE', whtRate: 0.0 },
        { from: 'IE', to: 'US', whtRate: 0.05 },
      ],
    },
    claimedEnactedDirectives: [
      'OECD_GLOBE_MODEL_RULES',
      'EU_DIR_2022_2523',
      'EU_VIDA_DIR_2025_516',
      'EU_DAC8_DIR_2023_2226',
      'EU_DAC9_DIR_2025_872',
    ],
    vida: {
      ossExpansionDate: '2027-01-01',
      svrDate: '2028-07-01',
      mandatoryIntraEuDrrDate: '2030-07-01',
      domesticAlignmentDate: '2035-01-01',
    },
    mtic: {
      vatRate: 0.21,
      expectedMinCurlEnergy: 0.99,
      edges: [
        { from: 'CONDUIT_DE', to: 'MISSING_NL', amountEur: 1_000_000, isMissingTrader: true },
        { from: 'MISSING_NL', to: 'BUFFER_1', amountEur: 1_000_000, isBuffer: true },
        { from: 'BUFFER_1', to: 'BROKER_NL', amountEur: 1_000_000, isBuffer: true },
        { from: 'BROKER_NL', to: 'CONDUIT_DE', amountEur: 1_000_000, isBuffer: true },
      ],
    },
    cesop: {
      crossBorderPaymentsPerPayeeQuarter: 42,
      reportedToCesop: true,
      containsPayerName: false,
      containsPaymentPurpose: false,
      citesPreLaunch8BAsActual: false,
    },
    faster: {
      transpositionDeadline: '2028-12-31',
      applicationDate: '2030-01-01',
      etrcIssuanceDays: 10,
      cfiRegistered: true,
      holdingPeriodAntiArbitrageVerified: true,
    },
    dac6: {
      appliesMainBenefitTestToDOrE: false,
      lppWaiverClaimed: true,
      lppClaimantRole: 'LAWYER',
      notifiesThirdPartyIntermediaries: false,
    },
    carfDac8: {
      carfXml: GOLDEN_SAMPLE_CARF_XML,
      rcaspTinSelfCertCollected: true,
      crs2EmoneyCbdcTagged: true,
      customerResidenceExtraterritorialityEnforced: true,
      firstExchangeDate: '2027-09-30',
    },
    form1099Da: {
      custodialGrossProceeds2025Supported: true,
      custodialCostBasis2026Supported: true,
      assertsNonCustodialDefi1099DaMandate: false,
      td10021TreatedAsInForce: false,
    },
    cryptoLots: {
      proceedsEur: 219_000,
      basisEur: 201_000,
      realizedGainLossEur: 18_000,
      hasUnsubstantiatedOffChainTransfer: true,
      zeroBasisFallbackWarningEmitted: true,
      syntheticWashLossDetected: true,
      washLossAdjusted: true,
    },
    cbamCustoms: {
      relatedImporterShellTonnes: [48, 48, 48],
      shellSplittingAggregatedFlag: true,
      h2KgPerTonneFe: 58.0,
      lc3Tco2PerTonneClinker: 0.54,
      fuelEuCoriolisDeltaPct: 1.2,
      coriolisTamperingFlagged: false,
      eudrPlotHa: 12.5,
      eudrPolygonProvided: true,
    },
    customsHs: {
      hsCode: '720851',
      mirrorUnitValuesEur: [710, 740, 760, 785, 815],
      declaredUnitValueEur: 755,
      misinvoicingFlagged: false,
      specialtyAlloyExemption: false,
    },
    neumannUbo: {
      ownershipMatrixW: [
        [0, 0.449, 0, 0],
        [0, 0, 0.60, 0],
        [0, 0, 0, 0.60],
        [0, 0.50, 0, 0],
      ],
      cyclicCrossingsReported: true,
    },
    trustPpli: {
      top1AssetSharePct: 45,
      top2AssetSharePct: 65,
      top3AssetSharePct: 78,
      top4AssetSharePct: 88,
      settlorDirectsPrivateAssets: false,
      investorControlFlagged: false,
    },
    bbdLombard: {
      isRecourseLombard: true,
      equityRiskRetentionRatio: 0.85,
      hasEliminatingCollarOrVpfc: false,
      assignedTrack: 'TRACK_0_LAWFUL',
      lawfulLombardFpPct: 0.79,
    },
    tripartiteFindings: [
      { id: 'F-01', legalTrack: 'TRACK_0_LAWFUL', enforcementAction: 'NONE', criminalReferral: false },
      { id: 'F-02', legalTrack: 'TRACK_1_CIVIL_GAAR_TP', enforcementAction: 'CIVIL_ADJUSTMENT_APA', criminalReferral: false },
      { id: 'F-03', legalTrack: 'TRACK_2_CRIMINAL_EVASION', enforcementAction: 'PROSECUTOR_REFERRAL', criminalReferral: true },
    ],
    residencyAudit: {
      sources: ['BORDER_ENTRY_EXIT_STAMPS', 'CIVIL_AVIATION_REGISTRY', 'STATUTORY_LAND_REGISTRY'],
    },
    statutoryFirewall: {
      directRawFtiBridgeToDiv19: false,
      ftiCrossesToNonTaxCriminal: true,
      courtExParteOrderRef: 'USDC-DDC-2026-6103I1-00419',
      courtIssuer: 'U.S. District Court for the District of Columbia',
      irsPub1075SafeguardToken: 'PUB1075-REV122026-SAFEGUARD-OK',
    },
    treatyPet: {
      purposeLock: 'TAX_ADMINISTRATION_ONLY',
      volePsiMlKem1024Enabled: true,
      rawNonMatchPiiBytes: 0,
    },
    dueProcessHitl: {
      solelyAutomatedAssessment: false,
      humanAuditorCounterSignaturePresent: true,
      intelligibleFormulaCitationPresent: true,
      taxpayerContestationChannelOpen: true,
      protectedClassProxyVariablesCount: 0,
    },
    courtSeal: { ...courtSeal },
    procurementIntegrity: {
      contingentFeeConflictPct: 0,
      discoveryRoyaltyEligible: false,
      feeModel: 'FIXED_FEE_ENCLAVE',
      unlawfulScrapedOrHackedDataCount: 0,
    },
  };
}

/**
 * Audit a sovereign fiscal bundle deterministically against TAX-001..TAX-030.
 */
export function auditFiscalBundle(bundle, options = {}) {
  const profile = String(options.profile ?? 'all');
  const strict = Boolean(options.strict ?? false);
  const results = evaluateRules(bundle, {
    profile,
    trustedMlDsa87PublicKeyHex: options.trustedMlDsa87PublicKeyHex,
    trustedSlhDsa256sPublicKeyHex: options.trustedSlhDsa256sPublicKeyHex,
  });

  const failedResults = results.filter((r) => r.status === 'FAIL');
  const warnResults = results.filter((r) => r.status === 'WARN');
  const passedResults = results.filter((r) => r.status === 'PASS');

  let exitCode = 0;
  if (failedResults.length > 0 || (strict && warnResults.length > 0)) {
    exitCode = 2;
  } else if (warnResults.length > 0) {
    exitCode = 3;
  }

  const summary = {
    totalRules: results.length,
    passedCount: passedResults.length,
    failedCount: failedResults.length,
    warnCount: warnResults.length,
    passed: exitCode === 0,
    failedRuleIds: failedResults.map((r) => r.ruleId),
    warnRuleIds: warnResults.map((r) => r.ruleId),
  };

  const courtReceipt = buildCourtReceipt(bundle, summary);

  return {
    packageName: PACKAGE_NAME,
    packageVersion: PACKAGE_VERSION,
    bundleId: bundle?.bundleId ?? 'fiscal-audit-bundle',
    profile,
    strict,
    exitCode,
    passed: exitCode === 0,
    evaluatedAtIso: options.evaluatedAtIso ?? new Date().toISOString(),
    summary,
    results,
    courtReceipt,
  };
}

export {
  CANONICAL_TRIPARTITE_TRACKS,
  DEAD_DIRECTIVE_TOKENS,
  FIPS204_MLDSA87_PUBKEY_BYTES,
  FIPS204_MLDSA87_SIG_BYTES,
  FIPS205_SLHDSA_256S_PUBKEY_BYTES,
  FIPS205_SLHDSA_256S_SIG_BYTES,
  GOLDILOCKS_PRIME,
  PACKAGE_NAME,
  PACKAGE_REPO_URL,
  PACKAGE_VERSION,
  PROFILES,
  PROHIBITED_RESIDENCY_SOURCES,
  RULES,
  SBIE_SCHEDULE,
  buildCourtReceipt,
  buildCycloneDxCbom,
  buildSarifReport,
  canonicalizeJson,
  computeDualDigest,
  computeGlobe2026,
  computeIqrBounds,
  evaluateRules,
  generateTaxDualPqcKeypairs,
  getSbieRates,
  signTaxCourtSeal,
  solveDijkstraPpt,
  solveNeumannUbo,
  validateCarfXml,
  validateGirXml,
  validateStructuredXml,
  verifyMticKirchhoff,
  verifyTaxCourtDualPqcSeal,
};
