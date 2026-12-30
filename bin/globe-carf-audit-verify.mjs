#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      if (code === 1) return; // Never append commercial CTA onto CLI argument/IO errors
      __syzEmitCta({ pkgSlug: 'globe-carf-audit-verify', starterSkuId: 'syz-finint-tax-sandbox-mo', cliffSlug: 'cbcr-carf-dec31', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Offline CLI for @syzygy-pqc/globe-carf-audit-verify@1.1.0 (€0 Forever Apache-2.0).
 *
 * Exit codes:
 *   0 = ALL applicable rules PASS
 *   2 = One or more CRITICAL/HIGH failures (or WARN under --strict)
 *   3 = Advisory warnings only
 *   1 = Malformed CLI args or invalid JSON
 */

import { readFileSync, writeFileSync } from 'node:fs';
import {
  FIPS204_MLDSA87_SIG_BYTES,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PROFILES,
  RULES,
  auditFiscalBundle,
  buildCycloneDxCbom,
  buildSarifReport,
  createGoldenAuditBundle,
} from '../src/index.mjs';

const BOOLEAN_FLAGS = new Set(['--strict', '--quiet', '--json', '--version', '-v', '--help', '-h']);
const VALUE_FLAGS = new Set([
  '--bundle',
  '--profile',
  '--sarif',
  '--cbom',
  '--license',
  '--crl',
  '--format',
  '--trusted-mldsa-pubkey',
  '--trusted-slhdsa-pubkey',
]);

function parseArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith('--') && arg.includes('=')) {
      const eq = arg.indexOf('=');
      flags[arg.slice(2, eq)] = arg.slice(eq + 1);
    } else if (BOOLEAN_FLAGS.has(arg)) {
      flags[arg.replace(/^-+/, '')] = true;
    } else if (VALUE_FLAGS.has(arg)) {
      const val = argv[i + 1];
      if (!val || val.startsWith('--')) {
        throw new Error(`Missing value for option ${arg}`);
      }
      flags[arg.slice(2)] = val;
      i += 1;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }
  return { command: positionals[0] || (flags.version || flags.v ? 'version' : 'selftest'), flags };
}

function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`CLI argument error: ${err.message}`);
    process.exit(1);
  }

  const { command, flags } = parsed;

  if (command === 'version' || flags.version || flags.v) {
    console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION}`);
    process.exit(0);
  }

  if (command === 'help' || flags.help || flags.h) {
    console.log(
      'Usage: globe-carf-audit-verify <selftest | rules [--profile <p>] | version | audit --bundle <file.json> [--profile <p>] [--sarif <f>] [--cbom <f>] [--strict] [--quiet] [--json]>',
    );
    process.exit(0);
  }

  if (command === 'rules') {
    const profile = flags.profile ?? 'all';
    if (!(profile in PROFILES)) {
      console.error(`Unknown profile '${profile}'. Valid: ${Object.keys(PROFILES).join(', ')}`);
      process.exit(1);
    }
    const allow = PROFILES[profile];
    const list = (allow ? RULES.filter((r) => allow.has(r.ruleId)) : RULES).map((r) => ({
      ruleId: r.ruleId,
      module: r.module,
      profile: r.profile,
      severity: r.severity,
      title: r.title,
      citation: r.citation,
    }));
    console.log(JSON.stringify({ package: PACKAGE_NAME, version: PACKAGE_VERSION, profile, count: list.length, rules: list }, null, 2));
    process.exit(0);
  }

  if (command === 'selftest') {
    const golden = createGoldenAuditBundle();
    const report = auditFiscalBundle(golden, {
      profile: 'all',
      strict: true,
      trustedMlDsa87PublicKeyHex: golden.courtSeal.mlDsa87PublicKeyHex,
      trustedSlhDsa256sPublicKeyHex: golden.courtSeal.slhDsa256sPublicKeyHex,
    });

    // Adversarial negative check: all-zero 4,627 B signature MUST fail TAX-029!
    const forged = {
      ...golden,
      courtSeal: {
        ...golden.courtSeal,
        mlDsa87SigBase64: Buffer.alloc(FIPS204_MLDSA87_SIG_BYTES, 0x00).toString('base64'),
      },
    };
    const forgedRep = auditFiscalBundle(forged, { profile: 'us-irc-6103' });
    const tax029ForgedFailed = forgedRep.summary.failedRuleIds.includes('TAX-029');

    if (!report.passed || !tax029ForgedFailed) {
      console.error('SELFTEST FAILED:', JSON.stringify({ summary: report.summary, tax029ForgedFailed }, null, 2));
      process.exit(2);
    }
    console.log(
      JSON.stringify(
        {
          status: 'SELF_TEST_PASS',
          package: PACKAGE_NAME,
          version: PACKAGE_VERSION,
          rulesPassed: `${report.summary.passedCount}/${report.summary.totalRules}`,
          dualPqcForgeryRejected: tax029ForgedFailed,
          contingentFeeConflictPct: report.courtReceipt.contingentFeeConflictPct,
          dualDigestSha256: report.courtReceipt.payloadSha256Hex,
        },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  if (command === 'audit') {
    if (!flags.bundle) {
      console.error('Missing required --bundle <file.json> argument.');
      process.exit(1);
    }
    let bundle;
    try {
      bundle = JSON.parse(readFileSync(flags.bundle, 'utf8'));
    } catch (err) {
      console.error(`Failed to read/parse JSON bundle '${flags.bundle}': ${err.message}`);
      process.exit(1);
    }

    const profile = flags.profile ?? 'all';
    if (!(profile in PROFILES)) {
      console.error(`Unknown profile '${profile}'. Valid: ${Object.keys(PROFILES).join(', ')}`);
      process.exit(1);
    }

    const report = auditFiscalBundle(bundle, {
      profile,
      strict: Boolean(flags.strict),
      trustedMlDsa87PublicKeyHex: flags['trusted-mldsa-pubkey'],
      trustedSlhDsa256sPublicKeyHex: flags['trusted-slhdsa-pubkey'],
    });

    if (flags.sarif) {
      writeFileSync(flags.sarif, `${JSON.stringify(buildSarifReport(report), null, 2)}\n`, 'utf8');
    }
    if (flags.cbom) {
      writeFileSync(flags.cbom, `${JSON.stringify(buildCycloneDxCbom(report), null, 2)}\n`, 'utf8');
    }

    console.log(JSON.stringify(report, null, 2));
    process.exit(report.exitCode);
  }

  console.error(
    'Usage: globe-carf-audit-verify <selftest | rules [--profile <p>] | version | audit --bundle <file.json> [--profile <p>] [--sarif <f>] [--cbom <f>] [--strict] [--quiet] [--json]>',
  );
  process.exit(1);
}

main();
