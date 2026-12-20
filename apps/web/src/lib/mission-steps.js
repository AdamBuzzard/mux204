/**
 * Pure Protocol 30 Mission DAG (5 Acts, 15 sequential capabilities) and
 * allowlist-projected cryptographic verification report builder.
 *
 * Strictly zero browser/DOM imports so Node unit tests exercise this module directly.
 */

export const REPORT_SCHEMA = "mux204.verification-report.v1";

export const MISSION_CHAPTERS = [
  {
    id: "act-1",
    phase: 1,
    roman: "I",
    shortLabel: "GENESIS & OMNIBUS",
    title: "Genesis & Zero-Rent Omnibus",
    why: "Classic Stellar accounts lock per-user XLM reserves; one 39.7 KB vault receives unlimited W... addresses with 1:1 verified solvency.",
  },
  {
    id: "act-2",
    phase: 2,
    roman: "II",
    shortLabel: "Q-DAY LOCKDOWN",
    title: "1-Tx Q-Day Lockdown & Defenses",
    why: "Operate under Hybrid AND dual-key auth today, then permanently seal classical Ed25519 keys across the vault in one transaction.",
  },
  {
    id: "act-3",
    phase: 3,
    roman: "III",
    shortLabel: "PQ PAYOUTS & CAPS",
    title: "Post-Quantum Payouts & Spend Caps",
    why: "Execute pure ML-DSA-65 sovereign payouts and capped ML-DSA-44 daily operations at ~0.002 XLM steady-state fees.",
  },
  {
    id: "act-4",
    phase: 4,
    roman: "IV",
    shortLabel: "GOVERNANCE & CLAWBACK",
    title: "Governance & Regulated Assets",
    why: "Enforce 7-day upgrade delays and deterministic clawback accounting without under-collateralizing unaffected sub-accounts.",
  },
  {
    id: "act-5",
    phase: 5,
    roman: "V",
    shortLabel: "COLD RECOVERY & CODEC",
    title: "81x Cold Recovery & W... Caliper",
    why: "Store a 32 B hash commitment instead of a 2,592 B ML-DSA-87 root key, rotating epochs in O(1) when recovery is invoked.",
  },
];

export const MISSION_STEPS = [
  {
    id: "S01",
    number: 1,
    chapterId: "act-1",
    phase: 1,
    railLabel: "Deploy Vault",
    title: "Deploy Isolated Vault & Verify Bytecode",
    why: "Instantiates a fresh Protocol 30 treasury from cached 39,753 B wasm32v1-none bytecode using RAM-only keys and Testnet Friendbot gas — no wallet extension required.",
    ctaLabel: "Deploy Ephemeral Vault",
    spec: {
      cap: "CAP-0087 / CAP-0088",
      method: "constructor(ed_sov, MlDsa65, pq_pk, cold_hash, None)",
      auth: "Hybrid AND (Ed25519 + ML-DSA-65)",
      expected: "TX Confirmed • SHA-256 matches 0e1d3689…42e5",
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
    railLabel: "W... Deposit & Reconcile",
    title: "Deposit 50 XLM + 25 TUSD Into Zero-Rent W... #1042",
    why: "Receives passive multi-asset transfers onto a deterministic 69-char W... address at 0 XLM per-user reserve, then attributes them via allowlisted CAP-0067 events to 1:1 solvency.",
    ctaLabel: "Deposit & Reconcile #1042",
    spec: {
      cap: "CAP-0084 / CAP-0067 / CAP-0088",
      method: "SAC.transfer -> W... + attribute_unallocated()",
      auth: "Hybrid AND (Ed25519 + ML-DSA-65)",
      expected: "TX Confirmed • sac.balance - total_allocated = 0",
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
    railLabel: "Fake-SAC Spoof Filter",
    title: "Deflect Forged Token Event (CAP-0067 Allowlist)",
    why: "Verifies the deposit reconciler rejects forged transfer events emitted by untrusted token contracts before they can inflate any sub-account balance.",
    ctaLabel: "Test Fake-SAC Spoof Filter",
    spec: {
      cap: "CAP-0067",
      method: "classifyCap67DepositEvent(forgedEvent)",
      auth: "Fail-Closed Client Allowlist",
      expected: "Rejected • accepted: false (UNTRUSTED_CONTRACT_ID)",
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
    railLabel: "Ed25519 Baseline",
    title: "Record Classical Ed25519 Operator Baseline",
    why: "Executes a 2 XLM payout with a classical Ed25519 operator key before lockdown to capture the live CPU, envelope-byte, and fee ruler for post-quantum comparison.",
    ctaLabel: "Run 2 XLM Ed25519 Baseline",
    spec: {
      cap: "CAP-0088",
      method: "withdraw_from_sub(1042, XLM, recipient, 2 XLM)",
      auth: "OperatorEd25519 (Pre-Lockdown Only)",
      expected: "TX Confirmed • Pins live CPU / bytes / stroops ruler",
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
    railLabel: "Zero-SAC Transfer",
    title: "Internal Sub-Account Transfer (#1042 to #2001)",
    why: "Moves 5 XLM between sub-accounts purely inside vault accounting with zero external token-contract calls, zero dust reserves, and unchanged 1:1 solvency.",
    ctaLabel: "Transfer 5 XLM (#1042 → #2001)",
    spec: {
      cap: "CAP-0084 Omnibus Ledger",
      method: "transfer_sub(1042, 2001, XLM, 5 XLM)",
      auth: "Hybrid AND (Ed25519 + ML-DSA-65)",
      expected: "TX Confirmed • #1042 -5 XLM, #2001 +5 XLM, 0 SAC move",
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
    railLabel: "1-Tx Q-Day Lockdown",
    title: "One Transaction Retires Classical Vault Keys",
    why: "Flips the vault monotonically into post-quantum-only mode via Hybrid AND authorization, irreversibly sealing every classical Ed25519 sovereign and operator.",
    ctaLabel: "Seal Vault (1-Tx Q-Day Lockdown)",
    spec: {
      cap: "CAP-0087",
      method: "activate_pq_only_mode()",
      auth: "Hybrid AND (Ed25519 + ML-DSA-65)",
      expected: "TX Confirmed • pq_only_mode = true (monotonic)",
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
    railLabel: "Attack: Classical Key",
    title: "Classical Ed25519 Rejected After Lockdown",
    why: "Fires the previously valid classical Ed25519 operator key against the sealed vault and unwraps the generic Soroban host trap into the exact inner contract rejection.",
    ctaLabel: "Fire Classical Ed25519 Attack",
    spec: {
      cap: "CAP-0087 / DiagnosticEvent XDR",
      method: "withdraw_from_sub(1042, XLM, recipient, 1 XLM)",
      auth: "OperatorEd25519 (Revoked by Lockdown)",
      expected: "Blocked in Pass-2 Enforce • Error(Contract, #8) PqOnlyModeActive",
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
    railLabel: "Attack: SAC Bypass",
    title: "Direct External SAC.transfer Bypass Blocked",
    why: "Attempts to invoke XLM_SAC.transfer(vault, ...) directly even with a valid sovereign signature, confirming sub-account accounting cannot be bypassed.",
    ctaLabel: "Fire Direct SAC Bypass Attack",
    spec: {
      cap: "CAP-0087 __check_auth Guard",
      method: "XLM_SAC.transfer(vault, recipient, 1 XLM)",
      auth: "SovereignMlDsa(ML-DSA-65)",
      expected: "Blocked in Pass-2 Enforce • Error(Contract, #4) DirectExternalCallForbidden",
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
    railLabel: "Sovereign ML-DSA-65",
    title: "3,309 Bytes of Lattice Math. Pure ML-DSA-65 Payout.",
    why: "Signs a 10 XLM payout strictly with NIST FIPS 204 ML-DSA-65 in browser RAM and settles via Draft SEP-43 submitOperations and two-pass enforcing simulation.",
    ctaLabel: "Execute 10 XLM ML-DSA-65 Payout",
    spec: {
      cap: "CAP-0087 / Draft SEP-43",
      method: "submitOperations([withdraw_from_sub(1042, XLM, 10)])",
      auth: "Pure SovereignMlDsa (ML-DSA-65, 3,309 B sig)",
      expected: "TX Confirmed • ~1.30% CPU • ~0.0022 XLM fee",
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
    railLabel: "Operator ML-DSA-44",
    title: "Bounded ML-DSA-44 Daily Payouts & Cost Delta",
    why: "Disburses 5 XLM (≤ 6 cap) and 8 TUSD (≤ 10 cap) through a fast post-quantum operator key, computing live CPU, byte, and fee delta against your S04 Ed25519 baseline.",
    ctaLabel: "Run 5 XLM + 8 TUSD PQ Payouts",
    spec: {
      cap: "CAP-0087 / CAP-0088",
      method: "withdraw_from_sub (XLM 5 + TUSD 8)",
      auth: "OperatorMlDsa44 (2,420 B sig, per-asset caps)",
      expected: "2 TXs Confirmed • Independent XLM & TUSD rolling caps",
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
    railLabel: "Attack: Over Cap",
    title: "Operator Over Per-Tx Spend Cap Rejected",
    why: "Signs a valid ML-DSA-44 request for 6.0000001 XLM (one stroop over the 6 XLM cap), confirming cryptographic validity never overrides treasury policy.",
    ctaLabel: "Fire Over-Cap Attack (6.0000001 XLM)",
    spec: {
      cap: "CAP-0087 / CAP-0088",
      method: "withdraw_from_sub(1042, XLM, recipient, 6.0000001 XLM)",
      auth: "Authentic OperatorMlDsa44",
      expected: "Blocked in Pass-2 Enforce • Error(Contract, #13) PerTxCapExceeded",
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
    railLabel: "7-Day Upgrade Timelock",
    title: "7-Day Upgrade Timelock & Premature Execute Defense",
    why: "Submits an on-chain upgrade proposal requiring a 604,800-second waiting window, then proves immediate execution is blocked inside the contract.",
    ctaLabel: "Propose Upgrade & Test Early Execute",
    spec: {
      cap: "Protocol 30 Governance",
      method: "propose_upgrade(hash) + execute_upgrade()",
      auth: "SovereignMlDsa (ML-DSA-65)",
      expected: "Proposal Confirmed • Immediate execute blocked (#37 UpgradeTimelocked)",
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
    railLabel: "Issuer Clawback",
    title: "Regulated Asset Clawback & Solvency Restoration",
    why: "Executes a real 5 TUSD issuer clawback on Testnet, measures the exact -5 TUSD deficit on-chain, and reconciles the sub-account back to Δ = 0.",
    ctaLabel: "Execute 5 TUSD Clawback & Reconcile",
    spec: {
      cap: "AUTH_REVOCABLE | AUTH_CLAWBACK_ENABLED",
      method: "TUSD_SAC.clawback(vault, 5) + reconcile_clawback()",
      auth: "Issuer + SovereignMlDsa (ML-DSA-65)",
      expected: "2 TXs Confirmed • Deficit -5 TUSD → Δ 0.0000000 exact",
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
    railLabel: "81x Cold Recovery",
    title: "32 Bytes On-Chain. Total Recovery on Demand.",
    why: "Reveals the 2,592 B ML-DSA-87 root key against its 32 B SHA-256 hash to bump SignerEpoch 0 → 1 (wiping hot keys, operators & pending upgrades), then proves the old Epoch-0 key is dead.",
    ctaLabel: "Execute 81x Recovery & Verify Old Key Denied",
    spec: {
      cap: "CAP-0087 Cold Recovery",
      method: "execute_cold_recovery(MlDsa87) + old-epoch test",
      auth: "ColdRecovery ML-DSA-87 (4,627 B sig)",
      expected: "TX Confirmed (Epoch 0 → 1) • Old Epoch-0 blocked (#6 InvalidSigner)",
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
    railLabel: "W... StrKey Caliper",
    title: "Offline CAP-0084 W... StrKey Caliper",
    why: "Encodes and decodes any 69-character W... StrKey completely client-side into its 0xB0 version byte, 32 B contract hash, big-endian u64 mux_id, and CRC16 checksum.",
    ctaLabel: "Verify Round-Trip Codec",
    spec: {
      cap: "CAP-0084 StrKey",
      method: "encodeMuxedContractAddress / decodeMuxedContractAddress",
      auth: "100% Client-Side Offline Verification",
      expected: "Round-trip C... + u64 → W... → C... + u64 exact match",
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

export function getStepLockReason(step, stepResults, session) {
  if (!step) return "Unknown exhibit.";
  if (step.kind === "offline") return null;

  for (const preId of step.prereqs) {
    if (!isStepCompleted(stepResults, preId)) {
      const pre = MISSION_STEP_MAP.get(preId);
      return `Complete Exhibit ${String(pre?.number ?? preId).padStart(2, "0")} (${pre?.railLabel ?? preId}) first.`;
    }
  }

  // Irreversible phase-boundary protection.
  if (step.mustPrecede?.includes("S06") && session?.state?.pqOnlyMode) {
    if (!isStepCompleted(stepResults, step.id)) {
      return "Vault is already sealed in PQ-Only mode; classical baseline runs prior to Exhibit 06.";
    }
  }
  if (step.mustPrecede?.includes("S14") && Number(session?.state?.signerEpoch ?? 0) >= 1) {
    if (!isStepCompleted(stepResults, step.id)) {
      return "Epoch 0 operators and pending upgrades were wiped by Exhibit 14 Cold Recovery.";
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
  const st = session?.state ?? null;

  const steps = MISSION_STEPS.map((step) => {
    const r = stepResults?.[step.id] ?? null;
    const txHash = typeof r?.txHash === "string" ? r.txHash : null;
    const secondaryTxHash = typeof r?.secondaryTxHash === "string" ? r.secondaryTxHash : null;
    return {
      id: step.id,
      number: step.number,
      phase: step.phase,
      title: step.title,
      kind: step.kind,
      status: r?.status ?? (getStepLockReason(step, stepResults, session) ? "locked" : "ready"),
      txHash,
      explorerUrl: explorerTxUrlSafe(txHash, network),
      secondaryTxHash,
      secondaryExplorerUrl: explorerTxUrlSafe(secondaryTxHash, network),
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
