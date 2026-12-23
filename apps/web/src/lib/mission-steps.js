/**
 * Protocol 30 verification steps (5 chapters, 15 sequential checks) and
 * allowlist-projected report builder.
 *
 * Zero browser/DOM imports so Node unit tests exercise this module directly.
 */

export const REPORT_SCHEMA = "mux204.verification-report.v1";

export const NEGATIVE_SECURITY_STEP_IDS = Object.freeze([
  "S03",
  "S07",
  "S08",
  "S11",
  "S12",
  "S14",
]);

const NEGATIVE_SECURITY_SET = new Set(NEGATIVE_SECURITY_STEP_IDS);

export const MISSION_CHAPTERS = [
  {
    id: "act-1",
    phase: 1,
    shortLabel: "Setup & Deposits",
    title: "Vault Deployment & W-address Deposits",
    why: "Classic Stellar accounts lock per-user XLM reserves. One 39,753-byte contract accepts deposits across unlimited W-address sub-accounts while enforcing a 1:1 balance invariant.",
  },
  {
    id: "act-2",
    phase: 2,
    shortLabel: "PQ-Only Transition",
    title: "Post-Quantum-Only Mode & Auth Guards",
    why: "Start with Hybrid AND authorization (Ed25519 + ML-DSA-65), then permanently disable all classical Ed25519 signers inside __check_auth in one transaction.",
  },
  {
    id: "act-3",
    phase: 3,
    shortLabel: "Payouts & Spend Caps",
    title: "ML-DSA Payouts & Spend Limits",
    why: "Send sovereign ML-DSA-65 payouts (~0.002 XLM steady-state fee) and capped ML-DSA-44 daily operator payouts with independent per-asset limits.",
  },
  {
    id: "act-4",
    phase: 4,
    shortLabel: "Upgrades & Clawback",
    title: "Upgrade Timelock & Issuer Clawback",
    why: "Require a 7-day delay before contract upgrades (SEP-0049) and reconcile regulated-asset issuer clawbacks without breaking balances for other sub-accounts.",
  },
  {
    id: "act-5",
    phase: 5,
    shortLabel: "Recovery & StrKey",
    title: "ML-DSA-87 Cold Recovery & W-address Codec",
    why: "Store a 32-byte SHA-256 hash on-chain instead of a 2,592-byte ML-DSA-87 public key, rotating signer epochs in O(1) on recovery, plus an offline W-address encoder and decoder.",
  },
];

export const MISSION_STEPS = [
  {
    id: "S01",
    number: 1,
    chapterId: "act-1",
    phase: 1,
    railLabel: "Deploy vault",
    title: "Deploy Testnet Vault and Verify WASM Hash",
    why: "Deploys a fresh contract instance from the pinned 39,753-byte wasm32v1-none build using temporary keys in browser RAM and Friendbot Testnet XLM. No wallet extension is required.",
    verifyCue: "Confirm on-chain bytecode SHA-256 matches pinned 0e1d3689…42e5.",
    ctaLabel: "Deploy Testnet Vault",
    spec: {
      cap: "CAP-0058 Constructor / CAP-0087",
      method: "constructor(ed_sov, MlDsa65, pq_pk, cold_hash, None)",
      auth: "Deployer SourceAccount (installs Hybrid AND Ed25519 + ML-DSA-65)",
      expected: "Transaction confirmed; on-chain WASM SHA-256 matches 0e1d3689…42e5",
    },
    kind: "positive",
    exhibitType: "genesis",
    prereqs: [],
    mustPrecede: [],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: null,
    expectedErrorName: null,
  },
  {
    id: "S02",
    number: 2,
    chapterId: "act-1",
    phase: 1,
    railLabel: "W-address deposit & reconcile",
    title: "Deposit 50 XLM and 25 TUSD to W-address Sub-Account #1042",
    why: "A W-address packs a vault contract ID and a 64-bit customer ID (mux_id) at 0 XLM per-user reserve. This step sends XLM and TUSD via token contract (SAC) transfers/mints and credits #1042 from allowlisted CAP-0067 events.",
    verifyCue: "Confirm balance dial reads 1:1 with delta 0 (SAC holdings equal allocated totals).",
    ctaLabel: "Deposit & Attribute #1042",
    spec: {
      cap: "CAP-0084 / CAP-0067 / CAP-0088",
      method: "SAC.transfer / mint -> W-address -> attribute_unallocated()",
      auth: "Hybrid AND (Ed25519 + ML-DSA-65)",
      expected: "Transaction confirmed; sac.balance - total_allocated = 0",
    },
    kind: "positive",
    exhibitType: "keycard-solvency",
    prereqs: ["S01"],
    mustPrecede: [],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: null,
    expectedErrorName: null,
  },
  {
    id: "S03",
    number: 3,
    chapterId: "act-1",
    phase: 1,
    railLabel: "Untrusted SAC filter",
    title: "Reject Forged Token Event via CAP-0067 Allowlist",
    why: "Passes a synthetic transfer event from an untrusted token contract (SAC) ID to the client reconciler and confirms it fails closed before any attribution transaction is built.",
    verifyCue: "Expected rejection: accepted = false (UNTRUSTED_CONTRACT_ID).",
    ctaLabel: "Test Untrusted SAC Filter",
    spec: {
      cap: "CAP-0067",
      method: "classifyCap67DepositEvent(forgedEvent)",
      auth: "Fail-Closed Client Allowlist",
      expected: "Rejected locally: accepted = false (UNTRUSTED_CONTRACT_ID)",
    },
    kind: "defense",
    exhibitType: "spoof-filter",
    prereqs: ["S02"],
    mustPrecede: [],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: null,
    expectedErrorName: "UNTRUSTED_CONTRACT_ID",
  },
  {
    id: "S04",
    number: 4,
    chapterId: "act-1",
    phase: 1,
    railLabel: "Ed25519 baseline",
    title: "Measure Classical Ed25519 Operator Payout",
    why: "Runs a 2 XLM payout signed by a classical Ed25519 operator before switching to PQ-only mode, recording baseline CPU instructions, transaction size, and XLM fee for comparison with Step 10.",
    verifyCue: "Confirm transaction settles and records the classical CPU/byte/fee baseline.",
    ctaLabel: "Run 2 XLM Ed25519 Payout",
    spec: {
      cap: "Custom Account __check_auth · CAP-0088-safe Caps",
      method: "withdraw_from_sub(1042, XLM, recipient, 2 XLM)",
      auth: "OperatorEd25519 (Pre-PQ-Only Mode)",
      expected: "Transaction confirmed; records baseline CPU, bytes, and stroops",
    },
    kind: "positive",
    exhibitType: "baseline",
    prereqs: ["S02"],
    mustPrecede: ["S06"],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: null,
    expectedErrorName: null,
  },
  {
    id: "S05",
    number: 5,
    chapterId: "act-1",
    phase: 1,
    railLabel: "Internal transfer",
    title: "Transfer 5 XLM Internally (#1042 to #2001)",
    why: "Reassigns 5 XLM between sub-accounts inside contract storage without calling the external token contract (SAC), leaving total vault balances unchanged.",
    verifyCue: "Confirm #1042 drops 5 XLM, #2001 gains 5 XLM, and delta stays 0.",
    ctaLabel: "Transfer 5 XLM (#1042 → #2001)",
    spec: {
      cap: "Omnibus Sub-Account Ledger (u64 mux_id)",
      method: "transfer_sub(1042, 2001, XLM, 5 XLM)",
      auth: "Hybrid AND (Ed25519 + ML-DSA-65)",
      expected: "Transaction confirmed; #1042 -5 XLM, #2001 +5 XLM, no SAC transfer",
    },
    kind: "positive",
    exhibitType: "internal-move",
    prereqs: ["S02"],
    mustPrecede: [],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: null,
    expectedErrorName: null,
  },
  {
    id: "S06",
    number: 6,
    chapterId: "act-2",
    phase: 2,
    railLabel: "Enable PQ-only mode",
    title: "Activate Post-Quantum-Only Mode (One-Way Switch)",
    why: "Calls activate_pq_only_mode() under Hybrid AND authorization (Ed25519 + ML-DSA-65) to permanently disable classical Ed25519 signers inside __check_auth (outer Stellar L1 fee-payer envelopes remain classical Ed25519).",
    verifyCue: "Confirm auth mode switches from Hybrid to PQ-only in one transaction.",
    ctaLabel: "Enable Post-Quantum-Only Mode",
    spec: {
      cap: "CAP-0087",
      method: "activate_pq_only_mode()",
      auth: "Hybrid AND (Ed25519 + ML-DSA-65)",
      expected: "Transaction confirmed; pq_only_mode = true (irreversible)",
    },
    kind: "positive",
    exhibitType: "lockdown-seal",
    prereqs: ["S04", "S05"],
    mustPrecede: [],
    irreversible: true,
    peakDwell: false,
    dangerCta: true,
    expectedErrorCode: null,
    expectedErrorName: null,
  },
  {
    id: "S07",
    number: 7,
    chapterId: "act-2",
    phase: 2,
    railLabel: "Test: Ed25519 rejected",
    title: "Confirm Classical Ed25519 Signer Is Rejected",
    why: "Submits a withdrawal signed with the previously valid Ed25519 operator key and decodes the generic Soroban host error from DiagnosticEvent XDR into the exact contract error code.",
    verifyCue: "Expected rejection: Error(Contract, #8) PqOnlyModeActive (0 XLM fee spent).",
    ctaLabel: "Test Ed25519 Rejection",
    spec: {
      cap: "CAP-0087 / DiagnosticEvent XDR",
      method: "withdraw_from_sub(1042, XLM, recipient, 1 XLM)",
      auth: "OperatorEd25519 (Disabled by PQ-Only Mode)",
      expected: "Rejected in Pass-2 enforce: Error(Contract, #8) PqOnlyModeActive",
    },
    kind: "defense",
    exhibitType: "lockdown-diff",
    prereqs: ["S06"],
    mustPrecede: [],
    irreversible: false,
    peakDwell: true,
    dangerCta: false,
    expectedErrorCode: 8,
    expectedErrorName: "PqOnlyModeActive",
  },
  {
    id: "S08",
    number: 8,
    chapterId: "act-2",
    phase: 2,
    railLabel: "Test: SAC bypass",
    title: "Confirm Direct External SAC.transfer Is Blocked",
    why: "Attempts to authorize XLM_SAC.transfer(vault, ...) directly with a valid ML-DSA-65 sovereign signature, confirming __check_auth rejects calls that bypass vault accounting.",
    verifyCue: "Expected rejection: Error(Contract, #4) DirectExternalCallForbidden (0 XLM fee spent).",
    ctaLabel: "Test Direct SAC Rejection",
    spec: {
      cap: "CAP-0087 __check_auth Guard",
      method: "XLM_SAC.transfer(vault, recipient, 1 XLM)",
      auth: "SovereignMlDsa(ML-DSA-65)",
      expected: "Rejected in Pass-2 enforce: Error(Contract, #4) DirectExternalCallForbidden",
    },
    kind: "defense",
    exhibitType: "lockdown-diff",
    prereqs: ["S06"],
    mustPrecede: [],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: 4,
    expectedErrorName: "DirectExternalCallForbidden",
  },
  {
    id: "S09",
    number: 9,
    chapterId: "act-3",
    phase: 3,
    railLabel: "ML-DSA-65 payout",
    title: "Sovereign ML-DSA-65 Payout (10 XLM)",
    why: "Signs a 10 XLM withdrawal with a 3,309-byte NIST FIPS 204 ML-DSA-65 signature in browser RAM, runs enforcing auth simulation, and submits via Draft SEP-43 submitOperations.",
    verifyCue: "Confirm settlement (~1.30% CPU, ~0.0022 XLM fee) and inspect the signature hex.",
    ctaLabel: "Send 10 XLM (ML-DSA-65)",
    spec: {
      cap: "CAP-0087 / Draft SEP-43",
      method: "submitOperations([withdraw_from_sub(1042, XLM, 10)])",
      auth: "Pure SovereignMlDsa (ML-DSA-65, 3,309 B signature)",
      expected: "Transaction confirmed; ~1.30% of CPU limit, ~0.0022 XLM fee",
    },
    kind: "positive",
    exhibitType: "witness-monolith",
    prereqs: ["S06"],
    mustPrecede: [],
    irreversible: false,
    peakDwell: true,
    dangerCta: false,
    expectedErrorCode: null,
    expectedErrorName: null,
  },
  {
    id: "S10",
    number: 10,
    chapterId: "act-3",
    phase: 3,
    railLabel: "ML-DSA-44 operator",
    title: "Capped ML-DSA-44 Operator Payouts & Cost Comparison",
    why: "Sends 5 XLM (6 XLM limit) and 8 TUSD (10 TUSD limit) with an ML-DSA-44 operator key (2,420 B signature) and compares live CPU, transaction bytes, and XLM fee against the Step 04 Ed25519 baseline.",
    verifyCue: "Compare live +CPU, +bytes, and +XLM fee delta in the chart below.",
    ctaLabel: "Send 5 XLM + 8 TUSD (ML-DSA-44)",
    spec: {
      cap: "CAP-0087 / CAP-0088-safe Caps",
      method: "withdraw_from_sub (XLM 5 + TUSD 8)",
      auth: "OperatorMlDsa44 (2,420 B signature, per-asset limits)",
      expected: "2 transactions confirmed; independent XLM and TUSD rolling limits updated",
    },
    kind: "positive",
    exhibitType: "cost-caliper",
    prereqs: ["S06"],
    mustPrecede: ["S14"],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: null,
    expectedErrorName: null,
  },
  {
    id: "S11",
    number: 11,
    chapterId: "act-3",
    phase: 3,
    railLabel: "Test: spend limit",
    title: "Reject Operator Payout Above Per-Tx Limit",
    why: "Signs a valid ML-DSA-44 withdrawal for 6.0000001 XLM (one stroop above the 6 XLM per-transaction limit) to verify that valid signatures cannot bypass spend policy.",
    verifyCue: "Expected rejection: Error(Contract, #13) PerTxCapExceeded (1 stroop over limit).",
    ctaLabel: "Test Over-Limit Payout (6.0000001 XLM)",
    spec: {
      cap: "CAP-0087 / CAP-0088-safe Caps",
      method: "withdraw_from_sub(1042, XLM, recipient, 6.0000001 XLM)",
      auth: "Authentic OperatorMlDsa44",
      expected: "Rejected in Pass-2 enforce: Error(Contract, #13) PerTxCapExceeded",
    },
    kind: "defense",
    exhibitType: "cap-stop",
    prereqs: ["S06"],
    mustPrecede: ["S14"],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: 13,
    expectedErrorName: "PerTxCapExceeded",
  },
  {
    id: "S12",
    number: 12,
    chapterId: "act-4",
    phase: 4,
    railLabel: "Upgrade timelock",
    title: "Propose Upgrade and Reject Early Execution (7-Day Delay)",
    why: "Submits an upgrade proposal with a 604,800-second (7-day) waiting period, then calls execute_upgrade() immediately to confirm the contract rejects premature execution.",
    verifyCue: "Confirm proposal settles and early execution is rejected (#37 UpgradeTimelocked).",
    ctaLabel: "Propose Upgrade & Test Timelock",
    spec: {
      cap: "SEP-0049 Timelocked Upgrade",
      method: "propose_upgrade(hash) + execute_upgrade()",
      auth: "SovereignMlDsa (ML-DSA-65)",
      expected: "Proposal confirmed; immediate execute rejected (#37 UpgradeTimelocked)",
    },
    kind: "hybrid-defense",
    exhibitType: "timelock-dial",
    prereqs: ["S06"],
    mustPrecede: ["S14"],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: 37,
    expectedErrorName: "UpgradeTimelocked",
  },
  {
    id: "S13",
    number: 13,
    chapterId: "act-4",
    phase: 4,
    railLabel: "Issuer clawback",
    title: "Reconcile Regulated-Asset Issuer Clawback (5 TUSD)",
    why: "Runs a 5 TUSD issuer clawback on Testnet, reads the resulting -5 TUSD accounting deficit on-chain, and calls reconcile_clawback() on the affected sub-account to restore a 0 deficit.",
    verifyCue: "Confirm deficit moves from -5.0000000 TUSD back to 0.0000000 TUSD.",
    ctaLabel: "Run 5 TUSD Clawback & Reconcile",
    spec: {
      cap: "AUTH_REVOCABLE | AUTH_CLAWBACK_ENABLED",
      method: "TUSD_SAC.clawback(vault, 5) + reconcile_clawback()",
      auth: "Issuer + SovereignMlDsa (ML-DSA-65)",
      expected: "2 transactions confirmed; deficit goes from -5 TUSD back to 0",
    },
    kind: "positive",
    exhibitType: "clawback-dial",
    prereqs: ["S02", "S10"],
    mustPrecede: [],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: null,
    expectedErrorName: null,
  },
  {
    id: "S14",
    number: 14,
    chapterId: "act-5",
    phase: 5,
    railLabel: "ML-DSA-87 recovery",
    title: "Cold Recovery with Hash-Committed ML-DSA-87 Key",
    why: "Reveals the 2,592-byte ML-DSA-87 recovery public key against its 32-byte on-chain SHA-256 hash (81× smaller at rest), increments SignerEpoch from 0 to 1 (invalidating prior hot keys, operators, and pending upgrades), and verifies Epoch-0 keys are rejected.",
    verifyCue: "Confirm recovery increments Epoch 0 → 1 and the Epoch-0 key is rejected (#6 InvalidSigner).",
    ctaLabel: "Run Cold Recovery & Test Old Key",
    spec: {
      cap: "CAP-0087 Cold Recovery",
      method: "execute_cold_recovery(MlDsa87) + old-epoch test",
      auth: "ColdRecovery ML-DSA-87 (4,627 B signature)",
      expected: "Transaction confirmed (Epoch 0 → 1); Epoch-0 signer rejected (#6 InvalidSigner)",
    },
    kind: "positive",
    exhibitType: "scale-81x",
    prereqs: ["S10", "S11", "S12"],
    mustPrecede: [],
    irreversible: true,
    peakDwell: true,
    dangerCta: false,
    expectedErrorCode: 6,
    expectedErrorName: "InvalidSigner",
  },
  {
    id: "S15",
    number: 15,
    chapterId: "act-5",
    phase: 5,
    railLabel: "W-address StrKey codec",
    title: "Offline CAP-0084 W-address Encoder & Decoder",
    why: "Encodes and decodes any 69-character W-address locally in the browser, inspecting its 0xB0 version byte, 32-byte contract hash, big-endian u64 mux_id, and CRC16 checksum.",
    verifyCue: "Confirm C-address + mux_id encodes to W-address and decodes back identically.",
    ctaLabel: "Verify Encode/Decode Round-Trip",
    spec: {
      cap: "CAP-0084 StrKey",
      method: "encodeMuxedContractAddress / decodeMuxedContractAddress",
      auth: "Client-Side Offline Verification",
      expected: "C-address + u64 encodes to W-address and decodes back to identical values",
    },
    kind: "offline",
    exhibitType: "w-codec",
    prereqs: [],
    mustPrecede: [],
    irreversible: false,
    peakDwell: false,
    dangerCta: false,
    expectedErrorCode: null,
    expectedErrorName: null,
  },
];

export const MISSION_STEP_MAP = new Map(MISSION_STEPS.map((s) => [s.id, s]));

export function isStepCompleted(stepResults, stepId) {
  const r = stepResults?.[stepId];
  return r?.status === "passed" || r?.status === "verified-blocked";
}

export function getCompletedCount(stepResults) {
  let count = 0;
  for (const step of MISSION_STEPS) {
    if (isStepCompleted(stepResults, step.id)) count += 1;
  }
  return count;
}

export function getFailedCount(stepResults) {
  let count = 0;
  for (const step of MISSION_STEPS) {
    if (stepResults?.[step.id]?.status === "failed") count += 1;
  }
  return count;
}

export function getStepLockReason(step, stepResults, session) {
  if (!step) return "Unknown step.";
  if (step.kind === "offline") return null;

  for (const preId of step.prereqs) {
    if (!isStepCompleted(stepResults, preId)) {
      const pre = MISSION_STEP_MAP.get(preId);
      return `Complete Step ${String(pre?.number ?? preId).padStart(2, "0")} (${pre?.railLabel ?? preId}) first.`;
    }
  }

  // Irreversible phase-boundary protection.
  if (step.mustPrecede?.includes("S06") && session?.state?.pqOnlyMode) {
    if (!isStepCompleted(stepResults, step.id)) {
      return "Vault is already in PQ-only mode; the Ed25519 baseline must run before Step 06.";
    }
  }
  if (step.mustPrecede?.includes("S14") && Number(session?.state?.signerEpoch ?? 0) >= 1) {
    if (!isStepCompleted(stepResults, step.id)) {
      return "Epoch-0 operators and pending upgrades were cleared by Step 14 cold recovery.";
    }
  }

  return null;
}

export function getActiveRecommendedStepId(stepResults, session) {
  for (const step of MISSION_STEPS) {
    if (isStepCompleted(stepResults, step.id)) continue;
    if (getStepLockReason(step, stepResults, session) === null) {
      return step.id;
    }
  }
  return MISSION_STEPS[MISSION_STEPS.length - 1].id;
}

export function getStepStatus(step, stepResults, session) {
  const res = stepResults?.[step.id];
  if (res?.status) return res.status;
  if (getStepLockReason(step, stepResults, session) !== null) return "locked";
  return "ready";
}

export function computeBaselineDelta(baselineResult, targetResult) {
  if (
    !baselineResult?.cpuInstructions ||
    !targetResult?.cpuInstructions ||
    baselineResult?.feeChargedStroops == null ||
    targetResult?.feeChargedStroops == null
  ) {
    return null;
  }
  return {
    cpuDelta: Number(targetResult.cpuInstructions) - Number(baselineResult.cpuInstructions),
    bytesDelta:
      targetResult.txBytes != null && baselineResult.txBytes != null
        ? Number(targetResult.txBytes) - Number(baselineResult.txBytes)
        : null,
    feeStroopsDelta:
      Number(targetResult.feeChargedStroops) - Number(baselineResult.feeChargedStroops),
  };
}

const FORBIDDEN_SECRET_KEYS = new Set([
  "secretKey",
  "_secretSeed",
  "_secretKey",
  "secret",
  "seed",
  "passphrase",
  "prfOutputBytes",
  "deployerKp",
  "recipientKp",
  "edSovKp",
  "edOpKp",
  "keys",
  "pq65",
  "pq44",
  "cold87",
  "pq65New",
  "suite",
  "privateKey",
]);

function sanitizePublicText(val) {
  if (typeof val !== "string") return null;
  return val.replace(/\bS[A-Z2-7]{55}\b/g, "[REDACTED_SEED]");
}

function pickPublicWitness(sigCapture) {
  if (!sigCapture || typeof sigCapture !== "object") return null;
  return {
    schemeLabel: typeof sigCapture.schemeLabel === "string" ? sigCapture.schemeLabel : null,
    contextLabel: typeof sigCapture.contextLabel === "string" ? sigCapture.contextLabel : null,
    pkBytes: Number.isFinite(sigCapture.pkBytes) ? sigCapture.pkBytes : null,
    sigBytes: Number.isFinite(sigCapture.sigBytes) ? sigCapture.sigBytes : null,
    signMs: Number.isFinite(sigCapture.signMs) ? sigCapture.signMs : null,
    payloadSha256Hex: typeof sigCapture.payloadHex === "string" ? sigCapture.payloadHex : null,
  };
}

function pickSecondaryMetrics(metrics) {
  if (!metrics || typeof metrics !== "object") return null;
  const cpuInstructions = Number.isFinite(metrics.cpuInstructions) ? metrics.cpuInstructions : null;
  const txBytes = Number.isFinite(metrics.txBytes) ? metrics.txBytes : null;
  const feeChargedStroops = Number.isFinite(metrics.feeChargedStroops) ? metrics.feeChargedStroops : null;
  if (cpuInstructions == null && txBytes == null && feeChargedStroops == null) return null;
  return { cpuInstructions, txBytes, feeChargedStroops };
}

function classifyOutcomeCategory(step, status) {
  if (status === "verified-blocked") return "expected_security_block";
  if (status === "failed") return "runtime_error";
  if (status === "passed") {
    return step.kind === "offline" ? "offline_verified" : "onchain_confirmed";
  }
  return "not_run";
}

function explorerTxUrlSafe(hash, network) {
  if (!hash || typeof hash !== "string") return null;
  const slug = network === "mainnet" ? "public" : "testnet";
  return `https://stellar.expert/explorer/${slug}/tx/${encodeURIComponent(hash)}`;
}

export function buildVerificationReport({
  network = "testnet",
  wasmSha256,
  wasmBytes = 39753,
  session = null,
  stepResults = {},
  pinnedTestnetVault = null,
  pinnedMainnetCanary = null,
  nowIso = new Date().toISOString(),
} = {}) {
  const s04 = stepResults?.S04 ?? null;
  const s10 = stepResults?.S10 ?? null;
  const pqDelta = computeBaselineDelta(s04, s10);
  const completedCount = getCompletedCount(stepResults);
  const failedCount = getFailedCount(stepResults);
  const negativeSecurityTestsVerified = NEGATIVE_SECURITY_STEP_IDS.filter((id) =>
    isStepCompleted(stepResults, id),
  ).length;
  const st = session?.state ?? null;

  const steps = MISSION_STEPS.map((step) => {
    const r = stepResults?.[step.id] ?? null;
    const status = r?.status ?? (getStepLockReason(step, stepResults, session) ? "locked" : "ready");
    const txHash = typeof r?.txHash === "string" ? r.txHash : null;
    const secondaryTxHash = typeof r?.secondaryTxHash === "string" ? r.secondaryTxHash : null;
    const verified = status === "passed" || status === "verified-blocked";
    const isNegativeSecurityTest = NEGATIVE_SECURITY_SET.has(step.id);
    return {
      id: step.id,
      number: step.number,
      phase: step.phase,
      title: step.title,
      kind: step.kind,
      status,
      verified,
      isNegativeSecurityTest,
      outcomeCategory: classifyOutcomeCategory(step, status),
      humanSummary: sanitizePublicText(r?.summary),
      failureMessage: status === "failed" ? sanitizePublicText(r?.failureMessage ?? r?.summary) : null,
      protocolProof: {
        cap: step.spec.cap,
        method: step.spec.method,
        auth: step.spec.auth,
        simulationPass: Number.isFinite(r?.diffData?.simulationPass) ? r.diffData.simulationPass : null,
        diagnosticEventsCount: Number.isFinite(r?.diffData?.diagnosticEventsCount)
          ? r.diffData.diagnosticEventsCount
          : null,
      },
      txHash,
      explorerUrl: explorerTxUrlSafe(txHash, network),
      secondaryTxHash,
      secondaryExplorerUrl: explorerTxUrlSafe(secondaryTxHash, network),
      secondaryMetrics: pickSecondaryMetrics(r?.secondaryMetrics),
      ledger: Number.isFinite(r?.ledger) ? r.ledger : null,
      closeTimeMs: r?.closeTimeMs != null ? String(r.closeTimeMs) : null,
      cpuInstructions: Number.isFinite(r?.cpuInstructions) ? r.cpuInstructions : null,
      txBytes: Number.isFinite(r?.txBytes) ? r.txBytes : null,
      feeChargedStroops: Number.isFinite(r?.feeChargedStroops) ? r.feeChargedStroops : null,
      signMs: Number.isFinite(r?.signMs) ? r.signMs : null,
      expectedErrorCode: step.expectedErrorCode,
      expectedErrorName: step.expectedErrorName,
      observedErrorCode: r?.observedErrorCode ?? null,
      observedErrorName: typeof r?.observedErrorName === "string" ? r.observedErrorName : null,
      witness: pickPublicWitness(r?.sigCapture),
      deltaVsEd25519: step.id === "S10" ? pqDelta : null,
    };
  });

  const report = {
    schema: REPORT_SCHEMA,
    generatedAt: nowIso,
    network,
    wasmSha256: typeof wasmSha256 === "string" ? wasmSha256 : null,
    wasmBytes,
    vaultContractId: typeof session?.vaultContractId === "string" ? session.vaultContractId : null,
    w1042: typeof session?.w1042 === "string" ? session.w1042 : null,
    wasmVerifiedOnChain: st ? st.matchesPinnedWasm === true : null,
    posture: st
      ? {
          pqOnlyMode: Boolean(st.pqOnlyMode),
          signerEpoch: Number(st.signerEpoch ?? 0),
          sovereignCount: Number(st.sovereignCount ?? 0),
          subXlm1042: st.subXlm1042 != null ? st.subXlm1042.toString() : null,
          subXlm2001: st.subXlm2001 != null ? st.subXlm2001.toString() : null,
          subTusd1042: st.subTusd1042 != null ? st.subTusd1042.toString() : null,
          solvencyXlmDelta: st.xlmDelta != null ? st.xlmDelta.toString() : null,
          solvencyTusdDelta: st.tusdDelta != null ? st.tusdDelta.toString() : null,
          solvencyExact: st.xlmDelta === 0n && st.tusdDelta === 0n,
          latestLedgerSeq: Number(st.latestLedgerSeq ?? 0),
          closeTimeMs: st.closeTimeMs != null ? String(st.closeTimeMs) : null,
        }
      : null,
    summary: {
      totalSteps: MISSION_STEPS.length,
      completedSteps: completedCount,
      failedSteps: failedCount,
      negativeSecurityTestsTotal: NEGATIVE_SECURITY_STEP_IDS.length,
      negativeSecurityTestsVerified,
      allVerified: completedCount === MISSION_STEPS.length,
      livePqOperatorDelta: pqDelta,
    },
    pinnedReferences: {
      testnetVaultId: typeof pinnedTestnetVault === "string" ? pinnedTestnetVault : null,
      mainnetCanaryVaultId:
        typeof pinnedMainnetCanary?.vaultId === "string" ? pinnedMainnetCanary.vaultId : null,
      mainnetCanaryDeployTx:
        typeof pinnedMainnetCanary?.deployTx === "string" ? pinnedMainnetCanary.deployTx : null,
    },
    steps,
  };

  return report;
}

export function assertReportHasNoSecrets(jsonString) {
  if (typeof jsonString !== "string") {
    throw new Error("Verification report must be serialized to a JSON string.");
  }
  if (/\bS[A-Z2-7]{55}\b/.test(jsonString)) {
    throw new Error("Blocked report export: detected a Stellar secret seed pattern.");
  }
  const parsed = JSON.parse(jsonString);
  const stack = [parsed];
  while (stack.length > 0) {
    const cur = stack.pop();
    if (!cur || typeof cur !== "object") continue;
    if (Array.isArray(cur)) {
      for (const item of cur) stack.push(item);
      continue;
    }
    for (const [k, v] of Object.entries(cur)) {
      if (FORBIDDEN_SECRET_KEYS.has(k)) {
        throw new Error(`Blocked report export: forbidden field "${k}" present.`);
      }
      if (v && typeof v === "object") stack.push(v);
    }
  }
  return true;
}

export function serializeSafeVerificationReport(params) {
  const report = buildVerificationReport(params);
  const json = JSON.stringify(report, null, 2);
  assertReportHasNoSecrets(json);
  return { report, json };
}
