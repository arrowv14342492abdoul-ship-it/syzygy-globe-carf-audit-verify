/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact FP64 mathematical & cryptographic primitives for @syzygy-pqc/globe-carf-audit-verify.
 * Zero external runtime dependencies (Node.js >= 22 built-ins only).
 */

import { createHash } from 'node:crypto';

export const FIPS204_MLDSA87_SIG_BYTES = 4627;
export const FIPS205_SLHDSA_256S_SIG_BYTES = 29792;
export const GOLDILOCKS_PRIME = (1n << 64n) - (1n << 32n) + 1n; // 2^64 - 2^32 + 1

/**
 * OECD GloBE Model Rules Article 9.2 exact transitional SBIE schedule.
 * FY 2026 statutory rates: 9.4% eligible payroll / 7.4% eligible tangible assets.
 */
export const SBIE_SCHEDULE = Object.freeze({
  2024: Object.freeze({ payrollRate: 0.098, tangibleAssetRate: 0.078 }),
  2025: Object.freeze({ payrollRate: 0.096, tangibleAssetRate: 0.076 }),
  2026: Object.freeze({ payrollRate: 0.094, tangibleAssetRate: 0.074 }),
  2027: Object.freeze({ payrollRate: 0.092, tangibleAssetRate: 0.072 }),
  2028: Object.freeze({ payrollRate: 0.090, tangibleAssetRate: 0.070 }),
  2029: Object.freeze({ payrollRate: 0.082, tangibleAssetRate: 0.066 }),
  2030: Object.freeze({ payrollRate: 0.074, tangibleAssetRate: 0.062 }),
  2031: Object.freeze({ payrollRate: 0.066, tangibleAssetRate: 0.058 }),
  2032: Object.freeze({ payrollRate: 0.058, tangibleAssetRate: 0.054 }),
  2033: Object.freeze({ payrollRate: 0.050, tangibleAssetRate: 0.050 }),
});

/**
 * Return exact OECD Art. 9.2 SBIE rates for a given fiscal year.
 * @param {number} fiscalYear
 */
export function getSbieRates(fiscalYear) {
  const fy = Math.trunc(Number(fiscalYear));
  if (!Number.isFinite(fy) || fy < 2024) {
    return { payrollRate: 0.098, tangibleAssetRate: 0.078 };
  }
  if (fy >= 2033) {
    return SBIE_SCHEDULE[2033];
  }
  return SBIE_SCHEDULE[fy];
}

/**
 * Canonical deterministic JSON serialization (sorted object keys recursively).
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  const entries = keys
    .filter((k) => value[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`);
  return `{${entries.join(',')}}`;
}

/**
 * Compute dual-family SHA-512 || SHA3-512 digest over canonicalized JSON payload.
 * @param {unknown} payload
 */
export function computeDualDigest(payload) {
  const canonical = typeof payload === 'string' ? payload : canonicalizeJson(payload);
  const bytes = Buffer.from(canonical, 'utf8');
  const sha512Hex = createHash('sha512').update(bytes).digest('hex');
  const sha3_512Hex = createHash('sha3-512').update(bytes).digest('hex');
  const sha256Hex = createHash('sha256').update(bytes).digest('hex');
  return {
    canonicalLengthBytes: bytes.length,
    sha256Hex,
    sha512Hex,
    sha3_512Hex,
    dualDigestHex: `${sha512Hex}||${sha3_512Hex}`,
  };
}

/**
 * Exact OECD Pillar Two (15% GloBE) + FY 2026 Art. 9.2 SBIE + Jan 5, 2026 SbS / SBTI / QRTC computation.
 * Uses `globeEtrPct` naming throughout to align with fiscal secrecy & dual-book sanitizers.
 * @param {object} input
 */
export function computeGlobe2026(input = {}) {
  const fiscalYear = Number(input.fiscalYear ?? 2026);
  const rates = getSbieRates(fiscalYear);
  const globeIncome = Number(input.globeIncome ?? 0);
  const adjCoveredTax = Number(input.adjCoveredTax ?? 0);
  const payroll = Number(input.payroll ?? 0);
  const tangibleAssets = Number(input.tangibleAssets ?? 0);
  const globeRevenue = Number(input.globeRevenue ?? Math.max(globeIncome * 4, 20_000_000));
  const qdmtt = Number(input.qdmtt ?? 0);
  const iir = Number(input.iir ?? 0);
  const utpr = Number(input.utpr ?? 0);
  const usSbsGroup = Boolean(input.usSbsGroup ?? false);
  const girFiled = input.girFiled !== false;
  const qtiClaimed = Number(input.qtiClaimed ?? 0);
  const eligibleDepreciation = Number(input.eligibleDepreciation ?? 0);
  const qrtcAmount = Number(input.qrtcAmount ?? 0);
  const qrtcBookedAsIncome = input.qrtcBookedAsIncome !== false;

  const expectedSbieAmount = payroll * rates.payrollRate + tangibleAssets * rates.tangibleAssetRate;
  const declaredPayrollRate =
    input.declaredPayrollRate !== undefined ? Number(input.declaredPayrollRate) : rates.payrollRate;
  const declaredTangibleAssetRate =
    input.declaredTangibleAssetRate !== undefined
      ? Number(input.declaredTangibleAssetRate)
      : rates.tangibleAssetRate;
  const sbieRateMatch =
    Math.abs(declaredPayrollRate - rates.payrollRate) <= 1e-9 &&
    Math.abs(declaredTangibleAssetRate - rates.tangibleAssetRate) <= 1e-9;

  // Art. 3.2.4: QRTC increases GloBE Income (denominator) rather than reducing Covered Taxes (numerator).
  const adjustedGlobeIncome = qrtcBookedAsIncome ? globeIncome : globeIncome + qrtcAmount;
  const globeEtr = adjustedGlobeIncome > 0 ? adjCoveredTax / adjustedGlobeIncome : 0.15;
  const globeEtrPct = globeEtr * 100;
  const topUpRate = Math.max(0, 0.15 - globeEtr);
  const excessProfit = Math.max(0, adjustedGlobeIncome - expectedSbieAmount);
  const deMinimisEligible = globeRevenue < 10_000_000 && adjustedGlobeIncome < 1_000_000;
  const grossTopUp = deMinimisEligible ? 0 : excessProfit * topUpRate;

  const totalAllocatedTopUp = qdmtt + iir + utpr;
  const chargingResidualEur = Math.abs(totalAllocatedTopUp - grossTopUp);

  // Jan 5, 2026 SBTI Safe Harbour: QTI <= 5.5% * max(eligiblePayroll, eligibleDepreciation)
  const sbtiCapEur = 0.055 * Math.max(payroll, eligibleDepreciation);
  const sbtiWithinCap = qtiClaimed <= sbtiCapEur + 1e-6;

  // Jan 5, 2026 Side-by-Side (SbS): exempts IIR/UTPR for Qualified SbS groups, NEVER exempts local QDMTT or GIR
  const sbsExemptsQdmttAttempt = Boolean(input.sbsExemptsQdmttAttempt ?? false);
  const sbsValid = !usSbsGroup || (!sbsExemptsQdmttAttempt && girFiled);

  return {
    fiscalYear,
    expectedPayrollRate: rates.payrollRate,
    expectedTangibleAssetRate: rates.tangibleAssetRate,
    declaredPayrollRate,
    declaredTangibleAssetRate,
    sbieRateMatch,
    sbieAmountEur: expectedSbieAmount,
    globeEtrPct,
    topUpRatePct: topUpRate * 100,
    excessProfitEur: excessProfit,
    deMinimisEligible,
    grossTopUpEur: grossTopUp,
    totalAllocatedTopUpEur: totalAllocatedTopUp,
    chargingResidualEur,
    conservationValid: chargingResidualEur <= 1e-6,
    sbtiCapEur,
    qtiClaimedEur: qtiClaimed,
    sbtiWithinCap,
    qrtcBookedAsIncome,
    sbsValid,
  };
}

/**
 * Solve linear system A * X = B via partial-pivoting Gauss-Jordan elimination (FP64).
 * @param {number[][]} A
 * @param {number[][]} B
 */
function solveLinearMatrix(A, B) {
  const n = A.length;
  const m = B[0].length;
  const aug = A.map((row, i) => [...row.map(Number), ...B[i].map(Number)]);

  for (let col = 0; col < n; col += 1) {
    let pivotRow = col;
    let maxVal = Math.abs(aug[col][col]);
    for (let r = col + 1; r < n; r += 1) {
      const v = Math.abs(aug[r][col]);
      if (v > maxVal) {
        maxVal = v;
        pivotRow = r;
      }
    }
    if (maxVal < 1e-14) {
      return { singular: true, X: null };
    }
    if (pivotRow !== col) {
      const tmp = aug[col];
      aug[col] = aug[pivotRow];
      aug[pivotRow] = tmp;
    }
    const pivot = aug[col][col];
    for (let j = col; j < n + m; j += 1) {
      aug[col][j] /= pivot;
    }
    for (let r = 0; r < n; r += 1) {
      if (r === col) continue;
      const factor = aug[r][col];
      if (factor === 0) continue;
      for (let j = col; j < n + m; j += 1) {
        aug[r][j] -= factor * aug[col][j];
      }
    }
  }

  const X = aug.map((row) => row.slice(n));
  return { singular: false, X };
}

function matMul(A, B) {
  const rows = A.length;
  const inner = B.length;
  const cols = B[0].length;
  const out = Array.from({ length: rows }, () => new Array(cols).fill(0));
  for (let i = 0; i < rows; i += 1) {
    for (let k = 0; k < inner; k += 1) {
      const aik = A[i][k];
      if (aik === 0) continue;
      for (let j = 0; j < cols; j += 1) {
        out[i][j] += aik * B[k][j];
      }
    }
  }
  return out;
}

/**
 * Estimate spectral radius of non-negative matrix W via power iteration + trace/norm checks.
 * @param {number[][]} W
 */
function estimateSpectralRadius(W) {
  const n = W.length;
  if (n === 0) return 0;
  let v = new Array(n).fill(1 / Math.sqrt(n));
  let lambda = 0;
  for (let iter = 0; iter < 64; iter += 1) {
    const next = new Array(n).fill(0);
    let normSq = 0;
    for (let i = 0; i < n; i += 1) {
      let s = 0;
      for (let j = 0; j < n; j += 1) s += W[i][j] * v[j];
      next[i] = s;
      normSq += s * s;
    }
    const norm = Math.sqrt(normSq);
    if (norm < 1e-15) return 0;
    // Rayleigh quotient
    let rq = 0;
    for (let i = 0; i < n; i += 1) rq += v[i] * next[i];
    lambda = Math.max(0, rq);
    for (let i = 0; i < n; i += 1) v[i] = next[i] / norm;
  }
  return lambda;
}

/**
 * Exact cyclic Neumann UBO ownership solver: T = W (I - W)^-1.
 * Convention: W[owner][owned] >= 0 with column sums sum_i W[i][j] <= 1.0.
 * Optionally validates full external-owner conservation Y = D (I - C)^-1 when `directExternalMatrix` is provided.
 * @param {number[][]} W
 * @param {object} [options]
 */
export function solveNeumannUbo(W, options = {}) {
  if (!Array.isArray(W) || W.length === 0 || !W.every((r) => Array.isArray(r) && r.length === W.length)) {
    return { valid: false, error: 'Ownership matrix W must be a non-empty square matrix.' };
  }
  const n = W.length;
  const colSums = new Array(n).fill(0);
  let hasNegative = false;
  for (let i = 0; i < n; i += 1) {
    for (let j = 0; j < n; j += 1) {
      const val = Number(W[i][j]);
      if (!Number.isFinite(val) || val < -1e-12) hasNegative = true;
      colSums[j] += val;
    }
  }
  const maxColSum = Math.max(...colSums);
  if (hasNegative || maxColSum > 1.000001) {
    return {
      valid: false,
      error: hasNegative
        ? 'Negative ownership entry detected in matrix W.'
        : `Column sum exceeds 100% equity bound (${maxColSum.toFixed(6)}).`,
      maxColSum,
    };
  }

  const spectralRadius = estimateSpectralRadius(W);
  const I = Array.from({ length: n }, (_, i) =>
    Array.from({ length: n }, (_, j) => (i === j ? 1 : 0)),
  );
  const M = Array.from({ length: n }, (_, i) =>
    Array.from({ length: n }, (_, j) => I[i][j] - Number(W[i][j])),
  );

  const solved = solveLinearMatrix(M, I);
  if (solved.singular || spectralRadius >= 1 - 1e-12) {
    return {
      valid: false,
      error: 'Matrix (I - W) is singular or spectral radius >= 1 (100% closed self-owning cycle).',
      spectralRadius,
    };
  }

  const Minv = solved.X;
  const T = matMul(W, Minv);

  // Verify exact Neumann identity: || T - W - T*W ||_inf <= 1e-12
  const TW = matMul(T, W);
  let maxNeumannResidual = 0;
  for (let i = 0; i < n; i += 1) {
    for (let j = 0; j < n; j += 1) {
      const err = Math.abs(T[i][j] - Number(W[i][j]) - TW[i][j]);
      if (err > maxNeumannResidual) maxNeumannResidual = err;
    }
  }

  // Compute external-owner equity conservation: every column has external float d_j = 1 - sum_i W[i][j]
  // For any column j, total ultimate attribution from all non-cyclic external floats + source nodes = 1.0
  // Construct augmented ultimate ownership rows from external residual float + source nodes (nodes with colSum == 0)
  let maxColumnConservationResidual = 0;
  const sourceFlags = colSums.map((s) => s <= 1e-12);
  // External residual share matrix D_ext where row k owns residual (1 - colSums[k]) of node k
  for (let j = 0; j < n; j += 1) {
    if (sourceFlags[j]) continue;
    let attributed = 0;
    for (let k = 0; k < n; k += 1) {
      const freeExternal = Math.max(0, 1 - colSums[k]);
      attributed += freeExternal * Minv[k][j];
    }
    const colErr = Math.abs(attributed - 1.0);
    if (colErr > maxColumnConservationResidual) maxColumnConservationResidual = colErr;
  }

  // Flag hidden cyclic UBO (>=25% EU AMLR Art. 52) & CFC (>50%) crossings where naive 1-hop < threshold <= cyclic T
  const uboThreshold = Number(options.uboThreshold ?? 0.25);
  const cfcThreshold = Number(options.cfcThreshold ?? 0.50);
  const hiddenUboCrossings = [];
  const hiddenCfcCrossings = [];
  for (let i = 0; i < n; i += 1) {
    for (let j = 0; j < n; j += 1) {
      if (i === j) continue;
      const direct = Number(W[i][j]);
      const integrated = T[i][j];
      if (direct < uboThreshold && integrated >= uboThreshold - 1e-12) {
        hiddenUboCrossings.push({ ownerIdx: i, targetIdx: j, direct, integrated });
      }
      if (direct <= cfcThreshold && integrated > cfcThreshold + 1e-12) {
        hiddenCfcCrossings.push({ ownerIdx: i, targetIdx: j, direct, integrated });
      }
    }
  }

  return {
    valid: maxNeumannResidual <= 1e-12 && maxColumnConservationResidual <= 1e-12 && spectralRadius < 1,
    n,
    spectralRadius,
    maxColSum,
    maxNeumannResidual,
    maxColumnConservationResidual,
    T,
    Minv,
    hiddenUboCrossings,
    hiddenCfcCrossings,
  };
}

/**
 * Exact Tarjan SCC + Kirchhoff buffer conservation + Directed Hodge-Laplacian curl energy verifier for EU ViDA MTIC.
 * @param {Array<{from: string, to: string, amountEur: number, isBuffer?: boolean, isMissingTrader?: boolean}>} edges
 * @param {number} [vatRate=0.21]
 * @param {number} [latencyMs=45]
 */
export function verifyMticKirchhoff(edges = [], vatRate = 0.21, latencyMs = 45) {
  if (!Array.isArray(edges) || edges.length === 0) {
    return { valid: false, error: 'MTIC edge list cannot be empty.' };
  }
  const nodeSet = new Set();
  for (const e of edges) {
    nodeSet.add(String(e.from));
    nodeSet.add(String(e.to));
  }
  const nodes = [...nodeSet].sort();
  const nodeIdx = new Map(nodes.map((id, i) => [id, i]));
  const n = nodes.length;
  const m = edges.length;

  // 1. Tarjan Strongly Connected Components
  const adj = Array.from({ length: n }, () => []);
  for (const e of edges) {
    adj[nodeIdx.get(String(e.from))].push(nodeIdx.get(String(e.to)));
  }
  let indexCounter = 0;
  const indices = new Array(n).fill(-1);
  const lowlink = new Array(n).fill(0);
  const onStack = new Array(n).fill(false);
  const stack = [];
  const sccs = [];

  function strongConnect(v) {
    indices[v] = indexCounter;
    lowlink[v] = indexCounter;
    indexCounter += 1;
    stack.push(v);
    onStack[v] = true;

    for (const w of adj[v]) {
      if (indices[w] === -1) {
        strongConnect(w);
        lowlink[v] = Math.min(lowlink[v], lowlink[w]);
      } else if (onStack[w]) {
        lowlink[v] = Math.min(lowlink[v], indices[w]);
      }
    }
    if (lowlink[v] === indices[v]) {
      const comp = [];
      let w;
      do {
        w = stack.pop();
        onStack[w] = false;
        comp.push(nodes[w]);
      } while (w !== v);
      if (comp.length >= 2) sccs.push(comp);
    }
  }
  for (let i = 0; i < n; i += 1) {
    if (indices[i] === -1) strongConnect(i);
  }

  // 2. Buffer-node Kirchhoff flow conservation & VAT theft calculation
  const inFlow = new Array(n).fill(0);
  const outFlow = new Array(n).fill(0);
  const bufferNodes = new Set();
  let missingTraderVolumeEur = 0;

  for (const e of edges) {
    const u = nodeIdx.get(String(e.from));
    const v = nodeIdx.get(String(e.to));
    const amt = Number(e.amountEur ?? 0);
    outFlow[u] += amt;
    inFlow[v] += amt;
    if (e.isBuffer) bufferNodes.add(u);
    if (e.isMissingTrader) missingTraderVolumeEur += amt;
  }

  let maxBufferResidualEur = 0;
  for (const idx of bufferNodes) {
    const diff = Math.abs(inFlow[idx] - outFlow[idx]);
    if (diff > maxBufferResidualEur) maxBufferResidualEur = diff;
  }
  // If no explicit isBuffer flags were tagged, check all interior cycle nodes with both in and out edges
  if (bufferNodes.size === 0) {
    for (let i = 0; i < n; i += 1) {
      if (inFlow[i] > 0 && outFlow[i] > 0) {
        const diff = Math.abs(inFlow[i] - outFlow[i]);
        if (diff > maxBufferResidualEur) maxBufferResidualEur = diff;
      }
    }
  }

  // 3. Exact Directed Hodge-Laplacian decomposition: (B1 B1^T) phi = B1 f, curl energy = ||f - B1^T phi||^2 / ||f||^2
  // B1 is n x m incidence matrix: B1[from, e] = -1, B1[to, e] = +1
  const f = edges.map((e) => Number(e.amountEur ?? 0));
  const fNormSq = f.reduce((acc, x) => acc + x * x, 0);
  const div = new Array(n).fill(0);
  const L = Array.from({ length: n }, () => new Array(n).fill(0));
  for (let k = 0; k < m; k += 1) {
    const u = nodeIdx.get(String(edges[k].from));
    const v = nodeIdx.get(String(edges[k].to));
    div[u] -= f[k];
    div[v] += f[k];
    L[u][u] += 1;
    L[v][v] += 1;
    L[u][v] -= 1;
    L[v][u] -= 1;
  }

  // Ground node 0 (phi[0] = 0) and solve (n-1)x(n-1) reduced Laplacian (handle disconnected components via small Tikhonov anchor on isolated roots)
  const phi = new Array(n).fill(0);
  if (n > 1) {
    const redL = Array.from({ length: n - 1 }, (_, i) =>
      Array.from({ length: n - 1 }, (_, j) => L[i + 1][j + 1] + (i === j ? 1e-12 : 0)),
    );
    const redB = Array.from({ length: n - 1 }, (_, i) => [div[i + 1]]);
    const sol = solveLinearMatrix(redL, redB);
    if (!sol.singular) {
      for (let i = 1; i < n; i += 1) phi[i] = sol.X[i - 1][0];
    }
  }

  let cycNormSq = 0;
  for (let k = 0; k < m; k += 1) {
    const u = nodeIdx.get(String(edges[k].from));
    const v = nodeIdx.get(String(edges[k].to));
    const grad = phi[v] - phi[u];
    const cyc = f[k] - grad;
    cycNormSq += cyc * cyc;
  }
  const curlEnergy = fNormSq > 0 ? Math.min(1, Math.max(0, cycNormSq / fNormSq)) : 0;
  const netVatTheftEur = missingTraderVolumeEur * Number(vatRate);
  const latencyPass = Number(latencyMs) < 200;

  return {
    valid: maxBufferResidualEur <= 1e-6 && latencyPass,
    nodeCount: n,
    edgeCount: m,
    sccCount: sccs.length,
    sccs,
    hasDirectedCycle: sccs.length > 0,
    maxBufferResidualEur,
    curlEnergy,
    missingTraderVolumeEur,
    netVatTheftEur,
    latencyMs: Number(latencyMs),
    latencyPass,
  };
}

/**
 * Exact sorted interquartile range (IQR) calculation for OECD TP (TAX-006) and Customs HS valuation (TAX-020).
 * @param {number[]} values
 * @param {number} testedValue
 */
export function computeIqrBounds(values = [], testedValue = 0) {
  const sorted = [...values].map(Number).filter(Number.isFinite).sort((a, b) => a - b);
  if (sorted.length < 4) {
    return { valid: false, error: 'IQR requires at least 4 comparable observations.' };
  }
  function percentile(arr, p) {
    const pos = (arr.length - 1) * p;
    const lo = Math.floor(pos);
    const hi = Math.ceil(pos);
    if (lo === hi) return arr[lo];
    return arr[lo] + (arr[hi] - arr[lo]) * (pos - lo);
  }
  const q1 = percentile(sorted, 0.25);
  const median = percentile(sorted, 0.5);
  const q3 = percentile(sorted, 0.75);
  const iqr = q3 - q1;
  const monotonic = q1 <= median && median <= q3;
  const tv = Number(testedValue);
  const withinIqr = tv >= q1 - 1e-12 && tv <= q3 + 1e-12;
  const zIqr = iqr > 1e-12 ? (tv - median) / iqr : 0;
  const medianAdjustment = withinIqr ? 0 : median - tv;
  return {
    valid: monotonic,
    count: sorted.length,
    q1,
    median,
    q3,
    iqr,
    monotonic,
    testedValue: tv,
    withinIqr,
    zIqr,
    medianAdjustment,
  };
}

/**
 * Exact Dijkstra shortest-path treaty-shopping withholding compression solver: w = -ln(1 - tau).
 * @param {Array<{from: string, to: string, whtRate: number}>} edges
 * @param {string} source
 * @param {string} target
 */
export function solveDijkstraPpt(edges = [], source, target) {
  const adj = new Map();
  const nodes = new Set([source, target]);
  for (const e of edges) {
    const tau = Number(e.whtRate);
    if (!Number.isFinite(tau) || tau < 0 || tau >= 1) continue;
    const weight = -Math.log(1 - tau);
    nodes.add(e.from);
    nodes.add(e.to);
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from).push({ to: e.to, weight, whtRate: tau });
  }
  const dist = new Map([...nodes].map((u) => [u, Infinity]));
  const prev = new Map();
  const visited = new Set();
  dist.set(source, 0);

  while (visited.size < nodes.size) {
    let u = null;
    let best = Infinity;
    for (const [node, d] of dist.entries()) {
      if (!visited.has(node) && d < best) {
        best = d;
        u = node;
      }
    }
    if (u === null || best === Infinity) break;
    visited.add(u);
    if (u === target) break;
    for (const edge of adj.get(u) ?? []) {
      const alt = best + edge.weight;
      if (alt < (dist.get(edge.to) ?? Infinity)) {
        dist.set(edge.to, alt);
        prev.set(edge.to, u);
      }
    }
  }

  const totalLogWeight = dist.get(target) ?? Infinity;
  if (!Number.isFinite(totalLogWeight)) {
    return { reachable: false, path: [], hopCount: 0, retentionFactor: 0, combinedWhtPct: 100 };
  }
  const path = [];
  let cur = target;
  while (cur !== undefined) {
    path.unshift(cur);
    cur = prev.get(cur);
  }
  const retentionFactor = Math.exp(-totalLogWeight);
  const combinedWhtPct = (1 - retentionFactor) * 100;
  return {
    reachable: true,
    path,
    hopCount: Math.max(0, path.length - 1),
    totalLogWeight,
    retentionFactor,
    combinedWhtPct,
  };
}
