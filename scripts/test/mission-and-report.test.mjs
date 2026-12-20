import assert from "node:assert/strict";
import test from "node:test";
import {
  MISSION_CHAPTERS,
  MISSION_STEPS,
  MISSION_STEP_MAP,
  REPORT_SCHEMA,
  assertReportHasNoSecrets,
  buildVerificationReport,
  computeBaselineDelta,
  getActiveRecommendedStepId,
  getCompletedCount,
  getStepLockReason,
  serializeSafeVerificationReport,
} from "../../apps/web/src/lib/mission-steps.js";

test("mission DAG contains exactly 15 sequential steps across 5 valid chapters", () => {
  assert.equal(MISSION_CHAPTERS.length, 5);
  assert.equal(MISSION_STEPS.length, 15);

  const chapterIds = new Set(MISSION_CHAPTERS.map((c) => c.id));
  const ids = MISSION_STEPS.map((s) => s.id);
  assert.deepEqual(
    ids,
    Array.from({ length: 15 }, (_, i) => `S${String(i + 1).padStart(2, "0")}`),
  );

  for (const step of MISSION_STEPS) {
    assert.ok(chapterIds.has(step.chapterId), `${step.id} references valid chapter`);
    for (const pre of step.prereqs) {
      assert.ok(MISSION_STEP_MAP.has(pre), `${step.id} prereq ${pre} exists`);
    }
    for (const next of step.mustPrecede) {
      assert.ok(MISSION_STEP_MAP.has(next), `${step.id} mustPrecede ${next} exists`);
    }
  }
});

test("mission DAG is acyclic and enforces irreversible phase boundaries", () => {
  const visited = new Set();
  const visiting = new Set();
  function dfs(id) {
    if (visited.has(id)) return;
    assert.ok(!visiting.has(id), `Cycle detected at ${id}`);
    visiting.add(id);
    for (const pre of MISSION_STEP_MAP.get(id).prereqs) dfs(pre);
    visiting.delete(id);
    visited.add(id);
  }
  for (const s of MISSION_STEPS) dfs(s.id);

  assert.ok(MISSION_STEP_MAP.get("S06").prereqs.includes("S04"));
  assert.ok(MISSION_STEP_MAP.get("S06").prereqs.includes("S05"));
  assert.ok(MISSION_STEP_MAP.get("S14").prereqs.includes("S10"));
  assert.ok(MISSION_STEP_MAP.get("S14").prereqs.includes("S11"));
  assert.ok(MISSION_STEP_MAP.get("S14").prereqs.includes("S12"));
});

test("prerequisite locking and active recommendation advance cleanly", () => {
  const empty = {};
  assert.equal(getActiveRecommendedStepId(empty, null), "S01");
  assert.equal(getStepLockReason(MISSION_STEP_MAP.get("S01"), empty, null), null);
  assert.equal(getStepLockReason(MISSION_STEP_MAP.get("S15"), empty, null), null);
  assert.match(getStepLockReason(MISSION_STEP_MAP.get("S06"), empty, null), /Step 04/);

  const afterS01 = { S01: { status: "passed" } };
  assert.equal(getActiveRecommendedStepId(afterS01, null), "S02");
  assert.equal(getStepLockReason(MISSION_STEP_MAP.get("S02"), afterS01, null), null);

  // If vault already flipped to PQ-Only, S04 warns superseded when unrun.
  const lockedSession = { state: { pqOnlyMode: true, signerEpoch: 0 } };
  const afterS02 = { S01: { status: "passed" }, S02: { status: "passed" } };
  assert.match(
    getStepLockReason(MISSION_STEP_MAP.get("S04"), afterS02, lockedSession),
    /PQ-only/,
  );

  // If vault already reached Epoch 1, S10/S11/S12 warn superseded when unrun.
  const recoveredSession = { state: { pqOnlyMode: true, signerEpoch: 1 } };
  const afterS06 = {
    ...afterS02,
    S03: { status: "verified-blocked" },
    S04: { status: "passed" },
    S05: { status: "passed" },
    S06: { status: "passed" },
  };
  assert.match(
    getStepLockReason(MISSION_STEP_MAP.get("S10"), afterS06, recoveredSession),
    /Epoch-0/,
  );
  assert.equal(getCompletedCount(afterS06), 6);
});

test("verification report strictly allowlists public fields and strips injected secrets", () => {
  const fakeSeed = "S" + "A".repeat(55);
  const poisonedSession = {
    vaultContractId: "CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS",
    w1042: "WBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEAAAAAAAAAAECKWYY",
    keys: {
      deployerKp: { _secretSeed: fakeSeed },
      pq65: { secretKey: new Uint8Array(64).fill(9) },
    },
    passphrase: "super-secret-passphrase",
    prfOutputBytes: new Uint8Array(32).fill(7),
    state: {
      matchesPinnedWasm: true,
      pqOnlyMode: true,
      signerEpoch: 1,
      sovereignCount: 1,
      subXlm1042: 280_000_000n,
      subXlm2001: 50_000_000n,
      subTusd1042: 120_000_000n,
      xlmDelta: 0n,
      tusdDelta: 0n,
      latestLedgerSeq: 6354100,
      closeTimeMs: "1797795000000",
    },
  };

  const stepResults = {
    S04: {
      status: "passed",
      txHash: "a".repeat(64),
      cpuInstructions: 3_476_270,
      txBytes: 1_976,
      feeChargedStroops: 888_487,
    },
    S10: {
      status: "passed",
      txHash: "b".repeat(64),
      cpuInstructions: 4_468_208,
      txBytes: 4_332,
      feeChargedStroops: 893_921,
      sigCapture: {
        schemeLabel: "OperatorMlDsa44",
        contextLabel: "mux204:v1:operator",
        pkBytes: 1312,
        sigBytes: 2420,
        signMs: 3.1,
        payloadHex: "c".repeat(64),
        secretKey: fakeSeed,
      },
    },
  };

  const { report, json } = serializeSafeVerificationReport({
    network: "testnet",
    wasmSha256: "0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5",
    session: poisonedSession,
    stepResults,
    pinnedTestnetVault: "CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS",
    pinnedMainnetCanary: { vaultId: "CDBZIZTRQHT4BGSKD6A3UQPKHGHAZTKBSPCAK3NHDDJT4OVAGTEAO3PB" },
    nowIso: "2026-12-20T20:00:00.000Z",
  });

  assert.equal(report.schema, REPORT_SCHEMA);
  assert.equal(report.summary.completedSteps, 2);
  assert.equal(report.summary.failedSteps, 0);
  assert.equal(report.summary.negativeSecurityTestsTotal, 6);
  assert.equal(report.summary.negativeSecurityTestsVerified, 0);
  assert.equal(report.summary.totalSteps, 15);
  assert.deepEqual(report.summary.livePqOperatorDelta, {
    cpuDelta: 991_938,
    bytesDelta: 2_356,
    feeStroopsDelta: 5_434,
  });
  const s10Report = report.steps.find((s) => s.id === "S10");
  assert.equal(s10Report.verified, true);
  assert.equal(s10Report.isNegativeSecurityTest, false);
  assert.equal(s10Report.outcomeCategory, "onchain_confirmed");
  assert.ok(s10Report.protocolProof.method.includes("withdraw_from_sub"));
  assert.ok(!json.includes(fakeSeed));
  assert.ok(!json.includes("super-secret-passphrase"));
  assert.ok(!json.includes("secretKey"));
  assert.ok(assertReportHasNoSecrets(json));

  // Verify dual-layer negative-test fields and failureMessage seed redaction.
  const mixed = buildVerificationReport({
    wasmSha256: "0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5",
    stepResults: {
      S07: {
        status: "verified-blocked",
        observedErrorCode: 8,
        observedErrorName: "PqOnlyModeActive",
        summary: "Rejected with #8 PqOnlyModeActive.",
        diffData: { simulationPass: 2, diagnosticEventsCount: 6 },
      },
      S10: {
        status: "passed",
        secondaryMetrics: { cpuInstructions: 4_507_235, txBytes: 4_376, feeChargedStroops: 931_111 },
      },
      S01: {
        status: "failed",
        failureMessage: `RPC error near ${fakeSeed}`,
        summary: `Failed near ${fakeSeed}`,
      },
    },
  });
  assert.equal(mixed.summary.failedSteps, 1);
  assert.equal(mixed.summary.negativeSecurityTestsVerified, 1);
  const s07 = mixed.steps.find((s) => s.id === "S07");
  assert.equal(s07.verified, true);
  assert.equal(s07.isNegativeSecurityTest, true);
  assert.equal(s07.outcomeCategory, "expected_security_block");
  assert.equal(s07.protocolProof.simulationPass, 2);
  assert.equal(s07.protocolProof.diagnosticEventsCount, 6);
  const s01 = mixed.steps.find((s) => s.id === "S01");
  assert.equal(s01.outcomeCategory, "runtime_error");
  assert.ok(!s01.failureMessage.includes(fakeSeed));
  assert.ok(s01.failureMessage.includes("[REDACTED_SEED]"));
  assert.deepEqual(mixed.steps.find((s) => s.id === "S10").secondaryMetrics, {
    cpuInstructions: 4_507_235,
    txBytes: 4_376,
    feeChargedStroops: 931_111,
  });
  assert.ok(assertReportHasNoSecrets(JSON.stringify(mixed)));

  assert.deepEqual(computeBaselineDelta(stepResults.S04, stepResults.S10), {
    cpuDelta: 991_938,
    bytesDelta: 2_356,
    feeStroopsDelta: 5_434,
  });
});

test("assertReportHasNoSecrets fails closed on leaked seeds and secret keys", () => {
  const fakeSeed = "S" + "B".repeat(55);
  assert.throws(() => assertReportHasNoSecrets(JSON.stringify({ note: fakeSeed })), /seed pattern/);
  assert.throws(() => assertReportHasNoSecrets(JSON.stringify({ secretKey: "abc" })), /forbidden field/);
  assert.throws(() => assertReportHasNoSecrets(JSON.stringify({ prfOutputBytes: [] })), /forbidden field/);
  assert.ok(
    assertReportHasNoSecrets(
      JSON.stringify(
        buildVerificationReport({
          wasmSha256: "0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5",
        }),
      ),
    ),
  );
});
