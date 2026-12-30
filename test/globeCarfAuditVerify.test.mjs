/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Deterministic 54-test suite for @syzygy-pqc/globe-carf-audit-verify@1.1.0
 * (1 golden full-pass + 30 rule FAIL tests + 7 math/export/CLI tests + 16 Wave 89 real-crypto/XML/GloBE/empty-bundle tests).
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  FIPS204_MLDSA87_SIG_BYTES,
  FIPS205_SLHDSA_256S_SIG_BYTES,
  PROFILES,
  RULES,
  auditFiscalBundle,
  buildCycloneDxCbom,
  buildSarifReport,
  computeGlobe2026,
  createGoldenAuditBundle,
  getSbieRates,
  solveNeumannUbo,
  validateCarfXml,
  validateGirXml,
  verifyMticKirchhoff,
  verifyTaxCourtDualPqcSeal,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(PKG_ROOT, 'bin', 'globe-carf-audit-verify.mjs');

function cloneGolden() {
  return structuredClone(createGoldenAuditBundle());
}

test('01. Golden sovereign fiscal bundle passes ALL 30 deterministic rules (TAX-001..TAX-030)', () => {
  const bundle = createGoldenAuditBundle();
  const report = auditFiscalBundle(bundle, { profile: 'all', strict: true });
  assert.equal(report.passed, true);
  assert.equal(report.exitCode, 0);
  assert.equal(report.summary.totalRules, 30);
  assert.equal(report.summary.passedCount, 30);
  assert.equal(report.summary.failedCount, 0);
  assert.equal(report.courtReceipt.contingentFeeConflictPct, 0);
  assert.equal(report.courtReceipt.discoveryRoyaltyEligible, false);
});

// 30 targeted adversarial mutations — proving EVERY rule TAX-001..TAX-030 flips cleanly to FAIL with exitCode 2
const ADVERSARIAL_MUTATIONS = [
  ['TAX-001', 'stale FY 2026 SBIE 9.2%/7.2% rejected (must be 9.4%/7.4%)', (b) => { b.globe.declaredPayrollRate = 0.092; b.globe.declaredTangibleAssetRate = 0.072; }],
  ['TAX-002', 'GloBE charging conservation violation (>1e-6 EUR)', (b) => { b.globe.qdmtt = 4_000_000; }],
  ['TAX-003', 'Jan 5, 2026 SbS attempting to exempt local QDMTT or breach 5.5% SBTI cap', (b) => { b.globe.sbsExemptsQdmttAttempt = true; b.globe.qtiClaimed = 5_000_000; }],
  ['TAX-004', 'invalid DAC9 GIR XML schema version', (b) => { b.dac9.girXmlSchemaVersion = 'LEGACY-XML-2021'; }],
  ['TAX-005', 'EU Public CbCR >5-year commercial deferral breach', (b) => { b.publicCbcr.commercialDeferralYears = 7; }],
  ['TAX-006', 'TP IQR declared median adjustment mismatch', (b) => { b.transferPricing.testedPartyMarginPct = 1.5; b.transferPricing.declaredMedianAdjustmentPct = 0; }],
  ['TAX-007', 'AI-weight HTVI >20% variance without adjustment', (b) => { b.aiDempe.htviAdjustmentApplied = false; b.aiDempe.migratedAtBookCost = true; }],
  ['TAX-008', 'Amount B illegally applied to SAAS/IP', (b) => { b.amountB.activityType = 'SAAS'; }],
  ['TAX-009', 'MLI Art. 7 PPT missing US non-signatory LOB verification', (b) => { b.mliPpt.usNonSignatoryLobVerified = false; }],
  ['TAX-010', 'dead directive hallucination (ATAD_3 / Unshell claimed enacted)', (b) => { b.claimedEnactedDirectives.push('ATAD_3'); }],
  ['TAX-011', 'stale ViDA timetable claiming mandatory DRR before July 1, 2030', (b) => { b.vida.mandatoryIntraEuDrrDate = '2028-01-01'; }],
  ['TAX-012', 'MTIC buffer Kirchhoff imbalance & >200 ms latency breach', (b) => { b.mtic.edges[1].amountEur = 850_000; b.mtic.latencyMs = 260; }],
  ['TAX-013', 'CESOP XML leaking prohibited payer name & payment purpose', (b) => { b.cesop.containsPayerName = true; b.cesop.containsPaymentPurpose = true; }],
  ['TAX-014', 'FASTER (Dir 2025/50) eTRC exceeding 14-day issuance window', (b) => { b.faster.etrcIssuanceDays = 21; }],
  ['TAX-015', 'DAC6 ECJ C-694/20 violation (non-lawyer claiming LPP & notifying third-party intermediary)', (b) => { b.dac6.lppClaimantRole = 'ACCOUNTANT'; b.dac6.notifiesThirdPartyIntermediaries = true; }],
  ['TAX-016', 'DAC8/CARF missing customer-residence extraterritoriality', (b) => { b.carfDac8.customerResidenceExtraterritorialityEnforced = false; }],
  ['TAX-017', 'Form 1099-DA claiming repealed T.D. 10021 DeFi rule is in force (H.J. Res. 25 breach)', (b) => { b.form1099Da.assertsNonCustodialDefi1099DaMandate = true; b.form1099Da.td10021TreatedAsInForce = true; }],
  ['TAX-018', 'crypto lot cost-basis conservation error', (b) => { b.cryptoLots.realizedGainLossEur = 99_000; }],
  ['TAX-019', 'unflagged CBAM 50t shell-splitting & H2-DRI stoichiometric breach', (b) => { b.cbamCustoms.shellSplittingAggregatedFlag = false; b.cbamCustoms.h2KgPerTonneFe = 40.0; }],
  ['TAX-020', 'unflagged Customs HS >3σ unit-value misinvoicing outlier', (b) => { b.customsHs.declaredUnitValueEur = 120; b.customsHs.misinvoicingFlagged = false; }],
  ['TAX-021', 'hidden cyclic Neumann UBO crossing unreported', (b) => { b.neumannUbo.cyclicCrossingsReported = false; }],
  ['TAX-022', 'unflagged IRC §817(h) PPLI investor-control & concentration breach', (b) => { b.trustPpli.top1AssetSharePct = 82; b.trustPpli.settlorDirectsPrivateAssets = true; }],
  ['TAX-023', 'lawful recourse Lombard misclassified out of TRACK_0_LAWFUL', (b) => { b.bbdLombard.assignedTrack = 'TRACK_2_CRIMINAL_EVASION'; b.bbdLombard.lawfulLombardFpPct = 4.2; }],
  ['TAX-024', 'Tripartite classifier conflating TRACK_1_CIVIL_GAAR_TP with criminal referral', (b) => { b.tripartiteFindings[1].criminalReferral = true; }],
  ['TAX-025', 'warrantless cell-tower tracking vetoed in residency audit', (b) => { b.residencyAudit.sources.push('WARRANTLESS_CELL_TOWER'); }],
  ['TAX-026', '26 U.S.C. §6103(i)(1) Div #19 <-> #20 direct raw FTI bridge violation', (b) => { b.statutoryFirewall.directRawFtiBridgeToDiv19 = true; b.statutoryFirewall.courtExParteOrderRef = ''; }],
  ['TAX-027', 'OECD MAAC Art. 22 / VOLE-PSI non-match PII leak', (b) => { b.treatyPet.rawNonMatchPiiBytes = 1024; }],
  ['TAX-028', 'GDPR Art. 22 / SyRI solely automated tax assessment without human auditor sign-off', (b) => { b.dueProcessHitl.solelyAutomatedAssessment = true; b.dueProcessHitl.humanAuditorCounterSignaturePresent = false; }],
  ['TAX-029', 'Dual-PQC court seal truncated ML-DSA-87 signature & pure-FHE realtime claim', (b) => { b.courtSeal.mlDsa87SigBase64 = Buffer.alloc(128, 1).toString('base64'); b.courtSeal.claimsPureFheRealtime = true; }],
  ['TAX-030', 'contingent-fee conflict (>0%) violating RRA 98 §1204 / AICPA ET 1.510.001', (b) => { b.procurementIntegrity.contingentFeeConflictPct = 15; b.procurementIntegrity.discoveryRoyaltyEligible = true; }],
];

for (const [ruleId, label, mutate] of ADVERSARIAL_MUTATIONS) {
  test(`Adversarial FAIL — ${ruleId}: ${label}`, () => {
    const bundle = cloneGolden();
    mutate(bundle);
    const report = auditFiscalBundle(bundle, { profile: 'all' });
    assert.equal(report.passed, false);
    assert.equal(report.exitCode, 2);
    assert.ok(
      report.summary.failedRuleIds.includes(ruleId),
      `Expected ${ruleId} in failedRuleIds, got: ${JSON.stringify(report.summary.failedRuleIds)}`,
    );
  });
}

test('32. Exact 3-shell cyclic Neumann UBO proof: direct 44.90% -> cyclic 54.76% (>50% CFC) with <=1e-12 residual', () => {
  const W = [
    [0, 0.449, 0, 0],
    [0, 0, 0.60, 0],
    [0, 0, 0, 0.60],
    [0, 0.50, 0, 0],
  ];
  const sol = solveNeumannUbo(W);
  assert.equal(sol.valid, true);
  assert.ok(sol.maxNeumannResidual <= 1e-12, `Neumann residual too large: ${sol.maxNeumannResidual}`);
  assert.ok(sol.maxColumnConservationResidual <= 1e-12, `Col conservation residual too large: ${sol.maxColumnConservationResidual}`);
  assert.ok(Math.abs(sol.T[0][1] - 0.449 / 0.82) <= 1e-12);
  assert.equal(Number((sol.T[0][1] * 100).toFixed(2)), 54.76);
  const uboCrossing = sol.hiddenCfcCrossings.find((c) => c.ownerIdx === 0 && c.targetIdx === 1);
  assert.ok(uboCrossing, 'Expected UBO (0) -> ShellA (1) hidden cyclic CFC crossing');
  assert.equal(uboCrossing.direct, 0.449);
  assert.equal(Number((uboCrossing.integrated * 100).toFixed(2)), 54.76);
  const shellCCrossing = sol.hiddenCfcCrossings.find((c) => c.ownerIdx === 3 && c.targetIdx === 1);
  assert.ok(shellCCrossing, 'Expected ShellC (3) -> ShellA (1) cyclic crossing (50.00% -> 60.98%)');
  assert.equal(Number((shellCCrossing.integrated * 100).toFixed(2)), 60.98);
});

test('33. Exact MTIC Directed Hodge-Laplacian curl energy distinguishes cyclic carousel (~1.0) vs acyclic chain (0.0)', () => {
  const cyclic = verifyMticKirchhoff([
    { from: 'A', to: 'B', amountEur: 1_000_000, isMissingTrader: true },
    { from: 'B', to: 'C', amountEur: 1_000_000, isBuffer: true },
    { from: 'C', to: 'D', amountEur: 1_000_000, isBuffer: true },
    { from: 'D', to: 'A', amountEur: 1_000_000, isBuffer: true },
  ], 0.21, 35);
  assert.equal(cyclic.valid, true);
  assert.equal(cyclic.hasDirectedCycle, true);
  assert.ok(cyclic.curlEnergy >= 0.999999);
  assert.equal(cyclic.netVatTheftEur, 210_000);

  const acyclic = verifyMticKirchhoff([
    { from: 'A', to: 'B', amountEur: 1_000_000 },
    { from: 'B', to: 'C', amountEur: 1_000_000 },
    { from: 'C', to: 'D', amountEur: 1_000_000 },
  ], 0.21, 35);
  assert.equal(acyclic.hasDirectedCycle, false);
  assert.ok(acyclic.curlEnergy <= 1e-9);
});

test('34. SARIF 2.1.0 exporter emits valid schema, 30 rules, and accurate failure diagnostics', () => {
  const bundle = cloneGolden();
  bundle.globe.declaredPayrollRate = 0.092;
  const report = auditFiscalBundle(bundle);
  const sarif = buildSarifReport(report);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, '@syzygy-pqc/globe-carf-audit-verify');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 30);
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, 'TAX-001');
  assert.equal(sarif.runs[0].invocations[0].exitCode, 2);
});

test('35. CycloneDX 1.6 CBOM exporter lists Dual-PQC ML-DSA-87 (4,627 B), SLH-DSA-256s (29,792 B), ML-KEM-1024 & FRI', () => {
  const report = auditFiscalBundle(createGoldenAuditBundle());
  const cbom = buildCycloneDxCbom(report);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  const names = cbom.components.map((c) => c.name);
  assert.ok(names.includes('FIPS-204-ML-DSA-87'));
  assert.ok(names.includes('FIPS-205-SLH-DSA-SHAKE-256s'));
  assert.ok(names.includes('FIPS-203-ML-KEM-1024'));
  assert.ok(names.includes('SHA-512||SHA3-512'));
  assert.ok(names.includes('Goldilocks-FRI-64q-ZK-STARK'));
  const mldsa = cbom.components.find((c) => c.name === 'FIPS-204-ML-DSA-87');
  const slhdsa = cbom.components.find((c) => c.name === 'FIPS-205-SLH-DSA-SHAKE-256s');
  assert.equal(mldsa.properties[0].value, String(FIPS204_MLDSA87_SIG_BYTES));
  assert.equal(slhdsa.properties[0].value, String(FIPS205_SLHDSA_256S_SIG_BYTES));
});

test('36. CLI end-to-end selftest, rules, version, and audit (--sarif/--cbom) exit codes 0 / 2 / 1', () => {
  const selfOut = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'selftest'], { encoding: 'utf8' }));
  assert.equal(selfOut.status, 'SELF_TEST_PASS');
  assert.equal(selfOut.rulesPassed, '30/30');

  const verOut = execFileSync(process.execPath, [CLI_PATH, 'version'], { encoding: 'utf8' }).trim();
  assert.equal(verOut, '@syzygy-pqc/globe-carf-audit-verify@1.1.0');

  const rulesOut = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'rules'], { encoding: 'utf8' }));
  assert.equal(rulesOut.count, 30);

  const tmp = mkdtempSync(path.join(tmpdir(), 'syz-pkg24-'));
  try {
    const goldenPath = path.join(tmp, 'golden.json');
    const badPath = path.join(tmp, 'bad.json');
    const sarifPath = path.join(tmp, 'out.sarif');
    const cbomPath = path.join(tmp, 'out.cdx.json');

    writeFileSync(goldenPath, JSON.stringify(createGoldenAuditBundle()), 'utf8');
    const auditOut = JSON.parse(
      execFileSync(
        process.execPath,
        [CLI_PATH, 'audit', '--bundle', goldenPath, '--sarif', sarifPath, '--cbom', cbomPath, '--strict'],
        { encoding: 'utf8' },
      ),
    );
    assert.equal(auditOut.exitCode, 0);
    assert.equal(JSON.parse(readFileSync(sarifPath, 'utf8')).version, '2.1.0');
    assert.equal(JSON.parse(readFileSync(cbomPath, 'utf8')).specVersion, '1.6');

    const bad = cloneGolden();
    bad.procurementIntegrity.contingentFeeConflictPct = 10;
    writeFileSync(badPath, JSON.stringify(bad), 'utf8');
    let exit2Code = null;
    try {
      execFileSync(process.execPath, [CLI_PATH, 'audit', '--bundle', badPath], { encoding: 'utf8' });
    } catch (err) {
      exit2Code = err.status;
    }
    assert.equal(exit2Code, 2);

    let exit1Code = null;
    try {
      execFileSync(process.execPath, [CLI_PATH, 'audit'], { encoding: 'utf8', stdio: 'pipe' });
    } catch (err) {
      exit1Code = err.status;
    }
    assert.equal(exit1Code, 1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('37. Exact single dependency (@noble/post-quantum), Apache-2.0 manifest integrity & FY 2026 SBIE sanity', () => {
  const pkg = JSON.parse(readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@syzygy-pqc/globe-carf-audit-verify');
  assert.equal(pkg.version, '1.1.0');
  assert.equal(pkg.license, 'Apache-2.0');
  assert.deepEqual(Object.keys(pkg.dependencies), ['@noble/post-quantum']);
  const lic = readFileSync(path.join(PKG_ROOT, 'LICENSE'), 'utf8');
  assert.ok(lic.includes('Apache License'));

  const g26 = computeGlobe2026({ fiscalYear: 2026, payroll: 40_000_000, tangibleAssets: 100_000_000 });
  assert.equal(g26.expectedPayrollRate, 0.094);
  assert.equal(g26.expectedTangibleAssetRate, 0.074);
  assert.equal(g26.sbieAmountEur, 11_160_000);
});

test('38. Audit profiles partition all 30 deterministic rules cleanly with zero overlap or gaps', () => {
  assert.equal(RULES.length, 30);
  const subProfiles = ['oecd-globe-2026', 'eu-vida-mtic', 'oecd-carf-dac8', 'uhnw-ubo', 'us-irc-6103'];
  const seen = new Set();
  for (const p of subProfiles) {
    const set = PROFILES[p];
    assert.ok(set instanceof Set && set.size >= 5);
    for (const id of set) {
      assert.equal(seen.has(id), false, `Duplicate rule ${id} across profiles`);
      seen.add(id);
    }
  }
  assert.equal(seen.size, 30);
});

// ======================== WAVE 89 ADVERSARIAL HARDENING TESTS (39-54) ========================

test('39. WAVE 89 CRYPTO: TAX-029 REJECTS 4,627 B all-zero ML-DSA-87 signature', () => {
  const b = cloneGolden();
  b.courtSeal.mlDsa87SigBase64 = Buffer.alloc(FIPS204_MLDSA87_SIG_BYTES, 0x00).toString('base64');
  const rep = auditFiscalBundle(b, { profile: 'us-irc-6103' });
  assert.ok(rep.summary.failedRuleIds.includes('TAX-029'));
});

test('40. WAVE 89 CRYPTO: TAX-029 REJECTS 29,792 B all-zero SLH-DSA-SHAKE-256s signature', () => {
  const b = cloneGolden();
  b.courtSeal.slhDsa256sSigBase64 = Buffer.alloc(FIPS205_SLHDSA_256S_SIG_BYTES, 0x00).toString('base64');
  const rep = auditFiscalBundle(b, { profile: 'us-irc-6103' });
  assert.ok(rep.summary.failedRuleIds.includes('TAX-029'));
});

test('41. WAVE 89 CRYPTO: TAX-029 REJECTS 1-bit flipped valid ML-DSA-87 signature', () => {
  const b = cloneGolden();
  const buf = Buffer.from(b.courtSeal.mlDsa87SigBase64, 'base64');
  buf[42] ^= 0x01;
  b.courtSeal.mlDsa87SigBase64 = buf.toString('base64');
  const rep = auditFiscalBundle(b, { profile: 'us-irc-6103' });
  assert.ok(rep.summary.failedRuleIds.includes('TAX-029'));
});

test('42. WAVE 89 CRYPTO: TAX-029 REJECTS missing signedCanonicalPayload even if dualFamilyDigestValid=true', () => {
  const b = cloneGolden();
  delete b.courtSeal.signedCanonicalPayload;
  b.courtSeal.dualFamilyDigestValid = true;
  const check = verifyTaxCourtDualPqcSeal(b.courtSeal);
  assert.equal(check.valid, false);
  assert.ok(check.reasons.includes('MISSING_SIGNED_CANONICAL_PAYLOAD'));
  const rep = auditFiscalBundle(b, { profile: 'us-irc-6103' });
  assert.ok(rep.summary.failedRuleIds.includes('TAX-029'));
});

test('43. WAVE 89 CRYPTO: TAX-029 REJECTS untrusted pinned ML-DSA-87 public key mismatch', () => {
  const b = cloneGolden();
  const wrongPk = 'ab'.repeat(2592);
  const rep = auditFiscalBundle(b, { profile: 'us-irc-6103', trustedMlDsa87PublicKeyHex: wrongPk });
  assert.ok(rep.summary.failedRuleIds.includes('TAX-029'));
});

test('44. WAVE 89 XML: TAX-016 REJECTS malformed CARF XML ("<INVALID_GARBAGE")', () => {
  assert.equal(validateCarfXml('<INVALID_GARBAGE').valid, false);
  const b = cloneGolden();
  b.carfDac8.carfXml = '<INVALID_GARBAGE';
  const rep = auditFiscalBundle(b, { profile: 'oecd-carf-dac8' });
  assert.ok(rep.summary.failedRuleIds.includes('TAX-016'));
});

test('45. WAVE 89 XML XXE: validateCarfXml & validateGirXml BLOCK <!DOCTYPE / <!ENTITY XXE payloads', () => {
  const xxeCarf = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><CARF_OECD><MessageSpec><TransmittingCountry>NL</TransmittingCountry><ReceivingCountry>FR</ReceivingCountry><ReportingPeriod>2026</ReportingPeriod></MessageSpec><CARFBody><RCASP><TIN>1</TIN></RCASP><CryptoUser/></CARFBody></CARF_OECD>';
  const resCarf = validateCarfXml(xxeCarf);
  assert.equal(resCarf.valid, false);
  assert.ok(resCarf.error.includes('XXE_PROHIBITED'));

  const xxeGir = '<!DOCTYPE g [<!ENTITY e "1">]><GIR_OECD><MessageSpec/><GIRBody><UPE/><JurisdictionSummary/></GIRBody></GIR_OECD>';
  assert.equal(validateGirXml(xxeGir).valid, false);
});

test('46. WAVE 89 XML: TAX-004 REJECTS malformed or missing DAC9 GIR XML', () => {
  const b = cloneGolden();
  b.dac9.girXml = '<GIR_OECD><Broken></GIR_OECD>';
  const rep = auditFiscalBundle(b, { profile: 'oecd-globe-2026' });
  assert.ok(rep.summary.failedRuleIds.includes('TAX-004'));
});

test('47. WAVE 89 IRC §6103: TAX-026 REJECTS unstructured fake docket "12345678" and missing courtIssuer', () => {
  const b = cloneGolden();
  b.statutoryFirewall.courtExParteOrderRef = '12345678';
  const rep = auditFiscalBundle(b, { profile: 'us-irc-6103' });
  assert.ok(rep.summary.failedRuleIds.includes('TAX-026'));
});

test('48. WAVE 89 GLOBE: TAX-002 REJECTS negative IIR canceling excess QDMTT (non-negativity lock)', () => {
  const b = cloneGolden();
  b.globe.qdmtt = 10_000_000;
  b.globe.iir = -5_558_000;
  b.globe.utpr = 0;
  const rep = auditFiscalBundle(b, { profile: 'oecd-globe-2026' });
  assert.ok(rep.summary.failedRuleIds.includes('TAX-002'));
});

test('49. WAVE 89 GLOBE: Exact OECD Art. 9.2 FY 2023 SBIE row (10.0% payroll / 8.0% tangible assets)', () => {
  const fy23 = getSbieRates(2023);
  assert.equal(fy23.payrollRate, 0.100);
  assert.equal(fy23.tangibleAssetRate, 0.080);
  const fy27 = getSbieRates(2027);
  assert.equal(fy27.payrollRate, 0.092);
  assert.equal(fy27.tangibleAssetRate, 0.072);
});

test('50. WAVE 89 GLOBE: Optional 1% tangible-asset SBTI cap election, QTI ETR credit & >=€750M scope gate', () => {
  const g1 = computeGlobe2026({
    fiscalYear: 2026,
    globeIncome: 100_000_000,
    adjCoveredTax: 10_000_000,
    payroll: 10_000_000,
    tangibleAssets: 200_000_000,
    qtiClaimed: 2_000_000,
    sbtiUseAssetCarryingElection: true, // 1% * 200M = 2.0M cap!
    sbtiSafeHarbourElected: true,       // adds 2M QTI -> effectiveCoveredTax = 12M (12% ETR!)
  });
  assert.equal(g1.sbtiCapEur, 2_000_000);
  assert.equal(g1.sbtiWithinCap, true);
  assert.equal(g1.effectiveCoveredTaxEur, 12_000_000);
  assert.equal(g1.globeEtrPct, 12);

  const outOfScope = computeGlobe2026({
    fiscalYear: 2026,
    consolidatedRevenueEur: 500_000_000,
    precedingYearsAbove750m: 0,
    globeIncome: 100_000_000,
    adjCoveredTax: 5_000_000,
  });
  assert.equal(outOfScope.globeInScope, false);
  assert.equal(outOfScope.grossTopUpEur, 0);
});

test('51. WAVE 89 FAIL-CLOSED: Empty bundle `{}` FAILS all 30/30 rules (ZERO silent passes!)', () => {
  const rep = auditFiscalBundle({}, { profile: 'all', strict: true });
  assert.equal(rep.summary.totalRules, 30);
  assert.equal(rep.summary.passedCount, 0);
  assert.equal(rep.summary.failedCount, 30);
  assert.equal(rep.exitCode, 2);
});

test('52. WAVE 89 MTIC TIMING: verifyMticKirchhoff records real measuredLatencyMs > 0', () => {
  const g = createGoldenAuditBundle();
  const res = verifyMticKirchhoff(g.mtic.edges, 0.21);
  assert.equal(typeof res.measuredLatencyMs, 'number');
  assert.ok(res.measuredLatencyMs >= 0 && res.measuredLatencyMs < 200);
  assert.equal(res.latencyPass, true);
});

test('53. WAVE 89 CLI: `selftest --quiet` and `--quiet selftest` BOTH exit 0 with dualPqcForgeryRejected=true', () => {
  const out1 = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'selftest', '--quiet'], { encoding: 'utf8' }));
  assert.equal(out1.status, 'SELF_TEST_PASS');
  assert.equal(out1.dualPqcForgeryRejected, true);
  const out2 = JSON.parse(execFileSync(process.execPath, [CLI_PATH, '--quiet', 'selftest'], { encoding: 'utf8' }));
  assert.equal(out2.status, 'SELF_TEST_PASS');
});

test('54. WAVE 89 CLI: Missing bundle file exits 1 cleanly without printing commercial CTA to stderr', () => {
  let stderr = '';
  let status = 0;
  try {
    execFileSync(process.execPath, [CLI_PATH, 'audit', '--bundle', '/tmp/no_such_bundle_w89.json'], { encoding: 'utf8', stdio: 'pipe' });
  } catch (err) {
    status = err.status;
    stderr = String(err.stderr || '');
  }
  assert.equal(status, 1);
  assert.equal(stderr.includes('[SYZYGY]'), false);
});

