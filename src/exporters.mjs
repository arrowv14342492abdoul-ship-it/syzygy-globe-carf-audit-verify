/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * SARIF 2.1.0, CycloneDX 1.6 CBOM & Tax-Court Reproducibility Receipt exporters
 * for @syzygy-pqc/globe-carf-audit-verify@1.1.0 (1 dependency: @noble/post-quantum).
 */

import {
  FIPS204_MLDSA87_SIG_BYTES,
  FIPS205_SLHDSA_256S_SIG_BYTES,
  computeDualDigest,
} from './math.mjs';

export const PACKAGE_NAME = '@syzygy-pqc/globe-carf-audit-verify';
export const PACKAGE_VERSION = '1.1.0';
export const PACKAGE_REPO_URL =
  'https://github.com/arrowv14342492abdoul-ship-it/syzygy-globe-carf-audit-verify';

/**
 * Build an OASIS SARIF 2.1.0 report from audit evaluation output.
 * @param {object} auditResult
 */
export function buildSarifReport(auditResult) {
  const sarifRules = auditResult.results.map((r) => ({
    id: r.ruleId,
    name: r.name,
    shortDescription: { text: r.title },
    fullDescription: { text: `${r.module} — ${r.citation}` },
    defaultConfiguration: {
      level: r.severity === 'CRITICAL' ? 'error' : r.severity === 'HIGH' ? 'error' : 'warning',
    },
    properties: {
      module: r.module,
      severity: r.severity,
      citation: r.citation,
      tags: ['tax-audit', 'sovereign-fiscal', r.profile],
    },
  }));

  const sarifResults = auditResult.results
    .filter((r) => r.status !== 'PASS')
    .map((r) => ({
      ruleId: r.ruleId,
      level: r.status === 'FAIL' ? 'error' : 'warning',
      message: { text: r.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: auditResult.bundleId ?? 'fiscal-audit-bundle.json' },
          },
        },
      ],
      properties: {
        status: r.status,
        severity: r.severity,
        citation: r.citation,
        metrics: r.metrics ?? {},
      },
    }));

  return {
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: PACKAGE_REPO_URL,
            rules: sarifRules,
          },
        },
        invocations: [
          {
            executionSuccessful: auditResult.passed,
            exitCode: auditResult.exitCode,
          },
        ],
        results: sarifResults,
      },
    ],
  };
}

/**
 * Build a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) for tax-court & Ministry of Finance audit trails.
 * @param {object} auditResult
 */
export function buildCycloneDxCbom(auditResult) {
  const timestamp = auditResult.evaluatedAtIso ?? new Date().toISOString();
  const serialDigest = computeDualDigest({
    bundleId: auditResult.bundleId,
    profile: auditResult.profile,
    dualDigestHex: auditResult.courtReceipt?.dualDigestHex ?? '',
  }).sha256Hex;

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${serialDigest.slice(0, 8)}-${serialDigest.slice(8, 12)}-4${serialDigest.slice(13, 16)}-a${serialDigest.slice(17, 20)}-${serialDigest.slice(20, 32)}`,
    version: 1,
    metadata: {
      timestamp,
      tools: {
        components: [
          {
            type: 'application',
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            licenses: [{ license: { id: 'Apache-2.0' } }],
            supplier: { name: 'Syzygy Holdings B.V.' },
          },
        ],
      },
      component: {
        type: 'data',
        name: auditResult.bundleId ?? 'sovereign-fiscal-audit-bundle',
        version: PACKAGE_VERSION,
      },
    },
    components: [
      {
        type: 'cryptographic-asset',
        name: 'FIPS-204-ML-DSA-87',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: 'ML-DSA-87',
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
        },
        properties: [{ name: 'signatureLengthBytes', value: String(FIPS204_MLDSA87_SIG_BYTES) }],
      },
      {
        type: 'cryptographic-asset',
        name: 'FIPS-205-SLH-DSA-SHAKE-256s',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'signature',
            parameterSetIdentifier: 'SLH-DSA-SHAKE-256s',
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
        },
        properties: [{ name: 'signatureLengthBytes', value: String(FIPS205_SLHDSA_256S_SIG_BYTES) }],
      },
      {
        type: 'cryptographic-asset',
        name: 'FIPS-203-ML-KEM-1024',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'kem',
            parameterSetIdentifier: 'ML-KEM-1024',
            classicalSecurityLevel: 256,
            nistQuantumSecurityLevel: 5,
          },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'SHA-512||SHA3-512',
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: {
            primitive: 'hash',
            parameterSetIdentifier: 'SHA-512+SHA3-512',
            classicalSecurityLevel: 512,
            nistQuantumSecurityLevel: 5,
          },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'Goldilocks-FRI-64q-ZK-STARK',
        cryptoProperties: {
          assetType: 'protocol',
          protocolProperties: {
            type: 'other',
            version: 'p=2^64-2^32+1-64q',
          },
        },
      },
    ],
  };
}

/**
 * Build a deterministic Tax-Court Reproducibility Receipt (SHA-512 || SHA3-512).
 * @param {object} bundle
 * @param {object} summary
 */
export function buildCourtReceipt(bundle, summary) {
  const payloadDigest = computeDualDigest(bundle);
  const verdictDigest = computeDualDigest({
    packageName: PACKAGE_NAME,
    packageVersion: PACKAGE_VERSION,
    payloadDualDigest: payloadDigest.dualDigestHex,
    passed: summary.passed,
    failedRuleIds: summary.failedRuleIds,
    warnRuleIds: summary.warnRuleIds,
  });

  return {
    receiptSchema: 'SYZ-TAX-COURT-RECEIPT-V1',
    packageName: PACKAGE_NAME,
    packageVersion: PACKAGE_VERSION,
    payloadSha256Hex: payloadDigest.sha256Hex,
    payloadSha512Hex: payloadDigest.sha512Hex,
    payloadSha3_512Hex: payloadDigest.sha3_512Hex,
    dualDigestHex: payloadDigest.dualDigestHex,
    verdictDualDigestHex: verdictDigest.dualDigestHex,
    requiredDualPqcFloor: {
      inlineSignature: 'FIPS-204-ML-DSA-87',
      inlineSignatureBytes: FIPS204_MLDSA87_SIG_BYTES,
      archivalSignature: 'FIPS-205-SLH-DSA-SHAKE-256s',
      archivalSignatureBytes: FIPS205_SLHDSA_256S_SIG_BYTES,
    },
    contingentFeeConflictPct: 0,
    discoveryRoyaltyEligible: false,
  };
}
