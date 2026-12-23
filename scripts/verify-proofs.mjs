import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  Networks,
  StrKey,
  TransactionBuilder,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  bytesToHex,
  createFailoverRpcServer,
  decodeMuxedContractAddress,
  encodeMuxedContractAddress,
  extractCloseTimeMs,
  sha256Bytes,
} from "../packages/sdk/src/index.js";

const RPC_URLS = (
  process.env.STELLAR_RPC_URLS ??
  process.env.STELLAR_RPC_URL ??
  "https://soroban-testnet.stellar.org"
)
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
const HORIZON_URL = (process.env.HORIZON_URL ?? "https://horizon-testnet.stellar.org").replace(
  /\/+$/,
  "",
);
const FORCE_HORIZON =
  process.argv.includes("--horizon") || process.env.VERIFY_FORCE_HORIZON === "1";

const VAULT_ID = "CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS";
const XLM_SAC_ID = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const TUSD_SAC_ID = "CBWYGDDKPT6AN4GHYWU574QSWCBIXHXWX5KYRIWF2MKSYK55FWRHDATZ";
const EXPECTED_W_1042 =
  "WBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEAAAAAAAAAAECKWYY";
const EXPECTED_WASM_BYTES = 39753;
const EXPECTED_WASM_SHA256 = "0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5";
const MAX_CONTRACT_BYTES = 131072;

const PROOF_TRANSACTIONS = [
  {
    id: "deploy",
    label: "Deploy verified mux204.wasm",
    hash: "7716f879f8ebf453eeddab18e5a9590e3290d983019226396a38bf8e0b7ef17d",
  },
  {
    id: "1a",
    label: "Passive XLM SAC transfer -> W-address",
    hash: "235cfeef76f553c9a0d267c4b1072a0505740e9c292fe51f00d2993ba4b46bee",
  },
  {
    id: "1b",
    label: "Classic TUSD issuer mint -> W-address",
    hash: "202bf9a6f3fc495489f0c21c45d5db54ea3bb881e8f7c21c2a8bbe057601d1ac",
  },
  {
    id: "1c-xlm",
    label: "attribute_unallocated (XLM)",
    hash: "001b3dc988884e73a602188e6c443aaeb86281dbd2c730ab458c738c7a7e38e4",
  },
  {
    id: "1c-tusd",
    label: "attribute_unallocated (TUSD)",
    hash: "6a1613217ce9e5e683cac0e8e547819a64ebe48fcb7b4d3bf36ac71a25799e29",
  },
  {
    id: "2",
    label: "Hybrid AND withdraw_from_sub (submitOperations)",
    hash: "fff627c0d69fb532b5f38eab484236951539cf3ee63867ad2b4dff4927fbf4a6",
    expectedFeeStroops: 23130,
  },
  {
    id: "4a",
    label: "Classical OperatorEd25519 baseline",
    hash: "a266f663e995e91072e1f1708a34188358b3ec27c92c0f57100527c8657730e4",
    expectedFeeStroops: 888487,
  },
  {
    id: "4b",
    label: "One-way PQ-only mode (activate_pq_only_mode)",
    hash: "49f5e133f62e4118886ce4d17f33528fd67d888d5df28ca9e9152f4738be35a7",
    expectedFeeStroops: 16218,
  },
  {
    id: "6a",
    label: "PQ-only OperatorMlDsa44 XLM",
    hash: "d4af289839c7262334ceba26c4825f6acac9bcf510cf31dfe38312d3c971a020",
    expectedFeeStroops: 893921,
  },
  {
    id: "6b",
    label: "PQ-only OperatorMlDsa44 TUSD",
    hash: "ae4cffcb285f68f63bc49c7302bc8962bdd776dbcdb20d012b58fc8b5c83b93a",
    expectedFeeStroops: 894145,
  },
  {
    id: "6d",
    label: "Pure SovereignMlDsa (ML-DSA-65)",
    hash: "c7ca13e4622d1d0b05437e69fb128960a1df476a0ccbd4a9cb9c06e311c97a88",
    expectedFeeStroops: 22326,
  },
  {
    id: "6e",
    label: "7-day timelocked propose_upgrade",
    hash: "d9a812aebc8bcf59af1fad00c7c029065f81b615c698ec7971c0bf39d06fa2da",
  },
  {
    id: "7",
    label: "81x compressed ML-DSA-87 execute_cold_recovery",
    hash: "6ce8686565ceb014b3e0073c96f77f48f152ee8b593e32d9097adc6d7f0ea94a",
    expectedFeeStroops: 5425108,
  },
];

const scU64 = (n) => xdr.ScVal.scvU64(xdr.Uint64.fromString(String(n)));
const scAddr = (s) => Address.fromString(s).toScVal();

async function verifyWasmArtifacts(server) {
  const instanceRes = await server.getLedgerEntries(new Contract(VAULT_ID).getFootprint());
  const exec = instanceRes?.entries?.[0]?.val?.contractData?.val?.instance?.executable;
  assert.ok(exec?.wasmHash, "Live vault ContractData executable.wasmHash missing on Testnet");
  const liveWasmHashHex = bytesToHex(Uint8Array.from(exec.wasmHash.value));
  assert.equal(
    liveWasmHashHex,
    EXPECTED_WASM_SHA256,
    `Live on-chain wasmHash mismatch: expected ${EXPECTED_WASM_SHA256}, got ${liveWasmHashHex}`,
  );
  console.log(`[1/4] On-Chain WASM OK: ${VAULT_ID} executable.wasmHash=${liveWasmHashHex}`);

  const staticWasmPath = path.resolve("apps/web/public/mux204.wasm");
  if (!fs.existsSync(staticWasmPath)) {
    throw new Error(`Required static WASM missing: ${staticWasmPath}`);
  }
  const staticBytes = fs.readFileSync(staticWasmPath);
  assert.ok(staticBytes.length < MAX_CONTRACT_BYTES, `${staticWasmPath} exceeds ${MAX_CONTRACT_BYTES} B`);
  assert.equal(
    staticBytes.length,
    EXPECTED_WASM_BYTES,
    `${staticWasmPath} byte length mismatch: expected ${EXPECTED_WASM_BYTES}, got ${staticBytes.length}`,
  );
  const staticShaHex = bytesToHex(await sha256Bytes(staticBytes));
  assert.equal(staticShaHex, EXPECTED_WASM_SHA256, `${staticWasmPath} SHA-256 mismatch`);
  console.log(
    `      Pinned WASM OK: ${path.relative(process.cwd(), staticWasmPath)} (${staticBytes.length} B, sha256=${staticShaHex})`,
  );

  const localBuildPath = path.resolve("target/wasm32v1-none/release/mux204.wasm");
  if (!fs.existsSync(localBuildPath)) {
    console.log(
      `      Tip: run 'stellar contract build --package mux204 --meta source_repo=github:AdamBuzzard/mux204' (Stellar CLI 30.0.1 + Rust 1.93.0) to verify byte-exact SEP-0055 reproduction.`,
    );
  } else {
    const localBytes = fs.readFileSync(localBuildPath);
    assert.ok(localBytes.length < MAX_CONTRACT_BYTES, `${localBuildPath} exceeds ${MAX_CONTRACT_BYTES} B`);
    const localShaHex = bytesToHex(await sha256Bytes(localBytes));
    const relLocalPath = path.relative(process.cwd(), localBuildPath);
    if (localShaHex === EXPECTED_WASM_SHA256 && localBytes.length === EXPECTED_WASM_BYTES) {
      console.log(
        `      Local WASM Exact Match OK: ${relLocalPath} (${localBytes.length} B, sha256=${localShaHex})`,
      );
    } else {
      console.log(
        `      Local WASM Build OK (under ${MAX_CONTRACT_BYTES} B cap): ${relLocalPath} (${localBytes.length} B, sha256=${localShaHex})`,
      );
      console.log(
        `      Note: pass '--meta source_repo=github:AdamBuzzard/mux204' with Stellar CLI 30.0.1 and Rust 1.93.0 (matching .github/workflows/release.yml) for byte-exact SEP-0055 reproduction of ${EXPECTED_WASM_SHA256}.`,
      );
    }
  }
}

function verifyCap84MuxedRoundTrip() {
  const encoded = encodeMuxedContractAddress(VAULT_ID, 1042n);
  assert.equal(encoded, EXPECTED_W_1042);
  const decoded = decodeMuxedContractAddress(encoded);
  assert.equal(decoded.contractId, VAULT_ID);
  assert.equal(decoded.muxId, 1042n);
  assert.equal(decoded.versionByte, 0xb0);
  assert.equal(decoded.crc16Hex, "ad8c");
  console.log(
    `[2/4] CAP-0084 W-address Round-Trip OK: ${encoded} -> version=0x${decoded.versionByte.toString(
      16,
    )}, muxId=${decoded.muxId}, crc16=0x${decoded.crc16Hex}`,
  );
}

async function queryReadOnly(server, dummyAccount, contractId, method, args = []) {
  const contract = new Contract(contractId);
  const caller = new Account(dummyAccount, "0");
  const tx = new TransactionBuilder(caller, {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Read-only ${contractId}.${method} failed: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

async function verifyLiveContractAndClock(server) {
  const dummyAddr = StrKey.encodeEd25519PublicKey(new Uint8Array(32));
  const [
    pqOnlyMode,
    signerEpoch,
    sovereignCount,
    upgradesFrozen,
    subXlm,
    subTusd,
    allocXlm,
    allocTusd,
    sacXlm,
    sacTusd,
    latestLedger,
  ] = await Promise.all([
    queryReadOnly(server, dummyAddr, VAULT_ID, "pq_only_mode"),
    queryReadOnly(server, dummyAddr, VAULT_ID, "signer_epoch"),
    queryReadOnly(server, dummyAddr, VAULT_ID, "sovereign_count"),
    queryReadOnly(server, dummyAddr, VAULT_ID, "upgrades_frozen"),
    queryReadOnly(server, dummyAddr, VAULT_ID, "sub_balance", [scU64(1042n), scAddr(XLM_SAC_ID)]),
    queryReadOnly(server, dummyAddr, VAULT_ID, "sub_balance", [scU64(1042n), scAddr(TUSD_SAC_ID)]),
    queryReadOnly(server, dummyAddr, VAULT_ID, "total_allocated", [scAddr(XLM_SAC_ID)]),
    queryReadOnly(server, dummyAddr, VAULT_ID, "total_allocated", [scAddr(TUSD_SAC_ID)]),
    queryReadOnly(server, dummyAddr, XLM_SAC_ID, "balance", [scAddr(VAULT_ID)]),
    queryReadOnly(server, dummyAddr, TUSD_SAC_ID, "balance", [scAddr(VAULT_ID)]),
    server.getLatestLedger(),
  ]);

  assert.equal(pqOnlyMode, true, "Expected PqOnlyMode == true");
  assert.equal(BigInt(signerEpoch), 1n, "Expected SignerEpoch == 1");
  assert.equal(Number(sovereignCount), 1, "Expected SovereignCount == 1");
  assert.equal(upgradesFrozen, false, "Expected UpgradesFrozen == false");
  assert.ok(BigInt(subXlm) >= 23_000_000n, "Expected sub_balance(1042, XLM) >= 23000000");
  assert.ok(BigInt(subTusd) >= 17_000_000n, "Expected sub_balance(1042, TUSD) >= 17000000");

  const unallocatedXlm = BigInt(sacXlm) - BigInt(allocXlm);
  const unallocatedTusd = BigInt(sacTusd) - BigInt(allocTusd);
  assert.ok(unallocatedXlm >= 0n, `XLM pool insolvent: delta=${unallocatedXlm}`);
  assert.ok(unallocatedTusd >= 0n, `TUSD pool insolvent: delta=${unallocatedTusd}`);

  let headerEntry;
  let cap88 = null;
  if (latestLedger?.headerXdr) {
    try {
      cap88 = extractCloseTimeMs(latestLedger.headerXdr);
    } catch {
      cap88 = null;
    }
  }
  if (!cap88) {
    try {
      const ledgersRes = await server.getLedgers({
        startLedger: latestLedger.sequence,
        pagination: { limit: 1 },
      });
      headerEntry = ledgersRes?.ledgers?.[0];
    } catch {
      const fallbackRes = await server.getLedgers({
        startLedger: latestLedger.sequence - 1,
        pagination: { limit: 1 },
      });
      headerEntry = fallbackRes?.ledgers?.[0];
    }
    assert.ok(headerEntry?.headerXdr, "Expected live ledger headerXdr");
    cap88 = extractCloseTimeMs(headerEntry.headerXdr);
  }
  assert.equal(cap88.hasMillisecondPrecision, true, "Expected Protocol 30 CAP-0088 ms precision");
  assert.ok(cap88.closeTimeMs.toString().length >= 13, "Expected 13-digit closeTimeMs");

  console.log(
    `[3/4] Live Testnet Contract OK (${VAULT_ID}): pq_only_mode=${pqOnlyMode}, epoch=${signerEpoch}, sub_xlm=${subXlm}, sub_tusd=${subTusd}, unalloc_xlm=${unallocatedXlm}, unalloc_tusd=${unallocatedTusd}, ledger=${latestLedger.sequence}, closeTimeMs=${cap88.closeTimeMs}`,
  );
}

async function fetchHorizonTxWithRetry(hash) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(`${HORIZON_URL}/transactions/${hash}`, {
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) {
        return res.json();
      }
      if ((res.status === 429 || res.status >= 500) && attempt < 3) {
        await new Promise((resolve) => setTimeout(resolve, 1000 * attempt));
        continue;
      }
      const httpErr = new Error(`Horizon lookup failed for ${hash}: HTTP ${res.status}`);
      httpErr.nonRetryable = true;
      throw httpErr;
    } catch (err) {
      if (err?.nonRetryable || attempt === 3) {
        throw err;
      }
      await new Promise((resolve) => setTimeout(resolve, 1000 * attempt));
    }
  }
  throw new Error(`Horizon retries exhausted for ${hash}`);
}

async function verifyOneProofTx(server, proof) {
  let source = "rpc";
  let feeCharged = null;
  let ledger = null;

  let rpcRes = null;
  if (!FORCE_HORIZON) {
    try {
      rpcRes = await server.getTransaction(proof.hash);
    } catch {
      // Fall back cleanly to Horizon historical archive when RPC fails or ages past retention.
    }
  }

  if (rpcRes?.status === rpc.Api.GetTransactionStatus.SUCCESS) {
    feeCharged = Number(rpcRes.resultXdr.feeCharged);
    ledger = Number(rpcRes.ledger);
  } else if (rpcRes?.status === rpc.Api.GetTransactionStatus.FAILED) {
    throw new Error(`Proof #${proof.id} failed on-chain (${proof.hash})`);
  } else {
    source = "horizon";
    const body = await fetchHorizonTxWithRetry(proof.hash);
    assert.equal(body.successful, true, `Horizon reports tx failed for #${proof.id}`);
    feeCharged = Number(body.fee_charged);
    ledger = Number(body.ledger);
  }

  if (proof.expectedFeeStroops !== undefined) {
    assert.equal(
      feeCharged,
      proof.expectedFeeStroops,
      `Fee mismatch on #${proof.id}: expected ${proof.expectedFeeStroops}, got ${feeCharged}`,
    );
  }

  return { ...proof, source, feeCharged, ledger };
}

async function verifyProofTransactions(server) {
  const verified = [];
  for (let i = 0; i < PROOF_TRANSACTIONS.length; i += 2) {
    const batch = PROOF_TRANSACTIONS.slice(i, i + 2);
    const results = await Promise.all(batch.map((p) => verifyOneProofTx(server, p)));
    verified.push(...results);
  }

  const byId = new Map(verified.map((v) => [v.id, v]));
  const edFee = byId.get("4a").feeCharged;
  const pq44Fee = byId.get("6a").feeCharged;
  const feeDelta = pq44Fee - edFee;

  console.log(`[4/4] Historical Proof Transactions OK (${verified.length}/13 verified):`);
  for (const row of verified) {
    console.log(
      `      #${row.id.padEnd(7)} ledger=${String(row.ledger).padEnd(8)} src=${row.source.padEnd(
        7,
      )} fee=${String(row.feeCharged).padStart(7)} stroops  ${row.hash.slice(0, 12)}…  (${row.label})`,
    );
  }
  console.log(
    `      Delta (OperatorEd25519 #4a -> OperatorMlDsa44 #6a): +${feeDelta} stroops (+${(
      feeDelta / 10_000_000
    ).toFixed(7)} XLM)`,
  );
}

async function main() {
  const server = createFailoverRpcServer(RPC_URLS);
  await verifyWasmArtifacts(server);
  verifyCap84MuxedRoundTrip();
  await verifyLiveContractAndClock(server);
  await verifyProofTransactions(server);
  console.log("\nALL MUX204 LIVE TESTNET PROOFS VERIFIED SUCCESSFULLY.");
}

main().catch((err) => {
  console.error("Proof verification failed:", err);
  process.exit(1);
});
