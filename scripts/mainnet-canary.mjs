import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  Account,
  Address,
  Asset,
  BASE_FEE,
  Contract,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";

import {
  CTX_OPERATOR,
  CTX_SOVEREIGN,
  OPERATOR_SCHEME,
  PQ_SCHEME,
  RestoreRequiredError,
  buildCap67DepositFilters,
  bytesToHex,
  createFailoverRpcServer,
  encodeHybridSig,
  encodeMuxedContractAddress,
  encodeOperatorMlDsa44Sig,
  encodeSovereignMlDsaSig,
  extractCloseTimeMs,
  keygenMlDsa,
  parseCap67DepositEvents,
  prepareAndSignPqTransaction,
  sha256Bytes,
  signMlDsa,
  submitOperations,
} from "../packages/sdk/src/index.js";
import {
  KEYSTORE_ROLES,
  decryptKeystore,
  encryptKeystore,
  isEncryptedKeystore,
  resolvePassphrase,
  shredFileSync,
  writeMode600Json,
  writeMode644Json,
} from "./lib/keystore.mjs";

function hexToBytesLocal(hex, label = "hex") {
  const clean = String(hex ?? "").trim().replace(/^0x/i, "");
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Invalid ${label} hex string`);
  }
  return Uint8Array.from(Buffer.from(clean, "hex"));
}

const FRIENDBOT_URL = "https://friendbot.stellar.org";
const DEFAULT_TESTNET_RPC = "https://soroban-testnet.stellar.org";
const EXPECTED_PINNED_WASM_SHA256 =
  "0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5";

const scU64 = (n) => xdr.ScVal.scvU64(xdr.Uint64.fromString(String(n)));
const scI128 = (n) => nativeToScVal(BigInt(n), { type: "i128" });
const scBytes = (u8) => xdr.ScVal.scvBytes(u8);
const scU32 = (n) => xdr.ScVal.scvU32(Number(n));
const scAddr = (s) => Address.fromString(s).toScVal();

function parseArgs(argv) {
  const opts = {
    network: "testnet",
    mode: "canary",
    rpcUrl: "",
    wasmPath: "",
    asset: "",
    xlmAmount: null,
    usdcAmount: null,
    xlmCap: 500_000_000n,
    usdcCap: 500_000_000n,
    keyfileOut: "",
    outDir: "",
    coldRecoveryHash: "",
    externalEd25519Pubkey: "",
    payerKeyfile: "",
    recoveryKeyfile: "",
    preflightOnly: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for flag ${arg}`);
      }
      i += 1;
      return argv[i];
    };
    switch (arg) {
      case "--network":
        opts.network = next().toLowerCase();
        break;
      case "--mode":
        opts.mode = next().toLowerCase();
        break;
      case "--rpc-url":
        opts.rpcUrl = next();
        break;
      case "--wasm":
        opts.wasmPath = next();
        break;
      case "--asset":
        opts.asset = next();
        break;
      case "--xlm-amount":
        opts.xlmAmount = BigInt(next());
        break;
      case "--usdc-amount":
        opts.usdcAmount = BigInt(next());
        break;
      case "--xlm-cap":
        opts.xlmCap = BigInt(next());
        break;
      case "--usdc-cap":
        opts.usdcCap = BigInt(next());
        break;
      case "--keyfile-out":
        opts.keyfileOut = next();
        break;
      case "--out-dir":
        opts.outDir = next();
        break;
      case "--cold-recovery-hash":
        opts.coldRecoveryHash = next().trim();
        break;
      case "--external-ed25519-pubkey":
        opts.externalEd25519Pubkey = next().trim();
        break;
      case "--payer-keyfile":
        opts.payerKeyfile = next();
        break;
      case "--recovery-keyfile":
        opts.recoveryKeyfile = next();
        break;
      case "--preflight-only":
        opts.preflightOnly = true;
        break;
      case "--help":
      case "-h":
        printUsage();
        process.exit(0);
        break;
      default:
        throw new Error(`Unknown flag: ${arg}`);
    }
  }

  if (opts.network !== "testnet" && opts.network !== "mainnet") {
    throw new Error(`Invalid --network "${opts.network}" (expected testnet or mainnet)`);
  }
  if (opts.mode !== "canary" && opts.mode !== "deploy-treasury") {
    throw new Error(`Invalid --mode "${opts.mode}" (expected canary or deploy-treasury)`);
  }
  if (opts.xlmAmount === null) {
    opts.xlmAmount = opts.network === "mainnet" ? 5_000_000n : 50_000_000n;
  }
  if (opts.usdcAmount === null) {
    opts.usdcAmount = opts.network === "mainnet" ? 1_000_000n : 20_000_000n;
  }
  if (opts.xlmAmount < 4n) {
    throw new Error("--xlm-amount must be at least 4 stroops");
  }
  if (opts.usdcAmount < 0n || (opts.usdcAmount > 0n && opts.usdcAmount < 4n)) {
    throw new Error("--usdc-amount must be 0 or at least 4 stroops");
  }
  if (opts.xlmCap <= 0n || opts.usdcCap <= 0n) {
    throw new Error("--xlm-cap and --usdc-cap must be positive stroops");
  }

  return opts;
}

function parseCustomAsset(spec) {
  const raw = (spec ?? "").trim();
  if (!raw) return null;
  const idx = raw.indexOf(":");
  if (idx <= 0 || idx === raw.length - 1) {
    throw new Error(`Invalid --asset "${raw}" (expected CODE:ISSUER_G_ADDRESS)`);
  }
  const code = raw.slice(0, idx).trim();
  const issuer = raw.slice(idx + 1).trim();
  if (!StrKey.isValidEd25519PublicKey(issuer)) {
    throw new Error(`Invalid asset issuer address in --asset "${raw}"`);
  }
  return new Asset(code, issuer);
}

function printUsage() {
  console.log(`Usage: node scripts/mainnet-canary.mjs [options]

Options:
  --network <testnet|mainnet>     Target network (default: testnet)
  --mode <canary|deploy-treasury> Run zero-TVL proof or deploy persistent Hybrid vault (default: canary)
  --rpc-url <url>                 Override Soroban RPC URL (or STELLAR_MAINNET_RPC_URL / STELLAR_RPC_URL)
  --wasm <path>                   Contract WASM path (default: apps/web/public/mux204.wasm)
  --asset <CODE:ISSUER>           Optional second SAC asset for Mainnet (or STELLAR_CANARY_ASSET)
  --xlm-amount <stroops>          Canary XLM deposit amount (default: 5000000 mainnet, 50000000 testnet)
  --usdc-amount <stroops>         Canary secondary asset amount; 0 disables (default: 1000000 mainnet, 20000000 testnet)
  --xlm-cap <stroops>             deploy-treasury per-tx ML-DSA-44 XLM cap (default: 500000000 = 50 XLM)
  --usdc-cap <stroops>            deploy-treasury per-tx ML-DSA-44 secondary asset cap (default: 500000000)
  --keyfile-out <abs-path>        Single-file output for deploy-treasury (outside repo; auto-encrypts if .enc.json)
  --out-dir <abs-path>            Role-separated output dir for deploy-treasury (outside repo, encrypted .enc.json)
  --cold-recovery-hash <64-hex>   Pre-generated offline ML-DSA-87 root SHA-256 hash (no cold key generated on host)
  --external-ed25519-pubkey <G..> Hardware/off-box Ed25519 sovereign pubkey (skips local Ed25519 secret & setup)
  --payer-keyfile <abs-path>      Mainnet payer keystore (.enc.json or legacy plaintext JSON) outside repo
  --recovery-keyfile <abs-path>   Optional temp canary keyfile (mode 0600), auto-deleted at 0 TVL
  --preflight-only                Verify RPC health, CAP-0088 headerXdr, feeStats, and WASM hash only
`);
}

function assertOutsideRepo(targetPath) {
  const repoRoot = path.resolve(process.cwd());
  const resolved = path.resolve(targetPath);
  const rel = path.relative(repoRoot, resolved);
  if (!rel || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
    throw new Error(
      `Refusing to write keyfile inside repository (${resolved}). Specify a path outside ${repoRoot}.`,
    );
  }
  return resolved;
}

function resolveWasmPath(overridePath) {
  if (overridePath) {
    return path.resolve(overridePath);
  }
  const pinned = path.resolve("apps/web/public/mux204.wasm");
  if (fs.existsSync(pinned)) return pinned;
  return path.resolve("target/wasm32v1-none/release/mux204.wasm");
}

function zeroizeKeys({ edKeypairs = [], pqKeypairs = [] }) {
  for (const kp of edKeypairs) {
    if (kp?._secretSeed instanceof Uint8Array) kp._secretSeed.fill(0);
    if (kp?._secretKey instanceof Uint8Array) kp._secretKey.fill(0);
  }
  for (const pq of pqKeypairs) {
    if (pq?.secretKey instanceof Uint8Array) pq.secretKey.fill(0);
  }
}

async function fundTestnetAccount(publicKey) {
  for (let attempt = 1; attempt <= 5; attempt++) {
    const res = await fetch(`${FRIENDBOT_URL}/?addr=${encodeURIComponent(publicKey)}`, {
      signal: AbortSignal.timeout(20_000),
    });
    if (res.ok) return;
    if (attempt === 5) {
      throw new Error(`Friendbot funding failed for ${publicKey} (HTTP ${res.status})`);
    }
    await new Promise((r) => setTimeout(r, 1500 * attempt));
  }
}

function selectDynamicFeeStroops(feeStats) {
  const raw =
    feeStats?.sorobanInclusionFee?.p90 ??
    feeStats?.sorobanInclusionFee?.p50 ??
    feeStats?.inclusionFee?.p90 ??
    feeStats?.inclusionFee?.p50 ??
    "1000";
  const parsed = Number(raw);
  const candidate = Number.isFinite(parsed) && parsed > 0 ? Math.ceil(parsed) : 1_000;
  return Math.min(Math.max(candidate, 1_000), 500_000);
}

async function preflightRpc(server) {
  const health = await server.getHealth();
  if (health?.status !== "healthy") {
    throw new Error(`RPC health check failed: ${JSON.stringify(health)}`);
  }

  const latest = await server.getLatestLedger();
  const ledgersRes = await server.getLedgers({ startLedger: latest.sequence, limit: 1 });
  const ledgerHeader = ledgersRes?.ledgers?.[0]?.headerXdr ?? latest.headerXdr;
  if (!ledgerHeader) {
    throw new Error("RPC does not expose headerXdr on getLedgers/getLatestLedger");
  }
  const closeTime = extractCloseTimeMs(ledgerHeader);

  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);

  return {
    healthStatus: health.status,
    latestLedger: Number(latest.sequence),
    protocolVersion: Number(latest.protocolVersion),
    closeTimeMs: closeTime.closeTimeMs.toString(),
    hasMillisecondPrecision: closeTime.hasMillisecondPrecision,
    inclusionFeeStroops,
    sorobanP50: feeStats?.sorobanInclusionFee?.p50 ?? null,
    sorobanP90: feeStats?.sorobanInclusionFee?.p90 ?? null,
  };
}

async function loadSyncedAccount(server, publicKey, seqMap) {
  const fetched = await server.getAccount(publicKey);
  const fetchedSeq = BigInt(fetched.sequenceNumber());
  const tracked = seqMap.get(publicKey) ?? 0n;
  const seq = tracked > fetchedSeq ? tracked : fetchedSeq;
  return new Account(publicKey, seq.toString());
}

function recordSubmittedSeq(tx, publicKey, seqMap) {
  const nextSeq = BigInt(tx.sequence);
  const prev = seqMap.get(publicKey) ?? 0n;
  if (nextSeq > prev) {
    seqMap.set(publicKey, nextSeq);
  }
}

async function sendAndConfirm(server, tx, signers = [], seqMap = null, { settleMs = 0 } = {}) {
  for (const kp of signers) {
    tx.sign(kp);
  }
  const txHash = bytesToHex(tx.hash());
  const txBytes = tx.toEnvelope().toXdr().length;
  for (let sendAttempt = 1; sendAttempt <= 4; sendAttempt++) {
    const sent = await server.sendTransaction(tx);
    if (sent.status === "ERROR") {
      throw new Error(`sendTransaction ERROR (${txHash}): ${JSON.stringify(sent.errorResult ?? sent)}`);
    }
    if (sent.status === "PENDING" || sent.status === "DUPLICATE") {
      break;
    }
    if (sent.status === "TRY_AGAIN_LATER") {
      if (sendAttempt === 4) {
        throw new Error(`RPC congestion TRY_AGAIN_LATER after 4 attempts for ${txHash}`);
      }
      await new Promise((r) => setTimeout(r, 1500 * sendAttempt));
      continue;
    }
    throw new Error(`Unexpected sendTransaction status "${sent.status}" (${txHash})`);
  }
  if (seqMap && tx.source) {
    recordSubmittedSeq(tx, tx.source, seqMap);
  }

  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    const polled = await server.getTransaction(txHash);
    if (polled.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      if (settleMs > 0) {
        await new Promise((r) => setTimeout(r, settleMs));
      }
      return {
        txHash,
        txBytes,
        ledger: Number(polled.ledger),
        feeChargedStroops: Number(polled.resultXdr.feeCharged),
        returnValue: polled.returnValue,
      };
    }
    if (polled.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction FAILED on-chain (${txHash}) at ledger ${polled.ledger}`);
    }
    await new Promise((r) => setTimeout(r, 1200));
  }
  throw new Error(`Timed out confirming tx ${txHash}`);
}

async function submitStandardOp(
  server,
  sourceKp,
  op,
  signers,
  { networkPassphrase, inclusionFeeStroops, prepare = true, seqMap, settleMs = 0 },
) {
  const account = await loadSyncedAccount(server, sourceKp.publicKey(), seqMap);
  const built = new TransactionBuilder(account, {
    fee: String(inclusionFeeStroops),
    networkPassphrase,
  })
    .addOperation(op)
    .setTimeout(60)
    .build();
  const tx = prepare ? await server.prepareTransaction(built) : built;
  return sendAndConfirm(server, tx, signers, seqMap, { settleMs });
}

async function queryReadOnly(server, contractId, callerPublicKey, method, args, networkPassphrase) {
  const contract = new Contract(contractId);
  const dummy = new Account(callerPublicKey, "0");
  const tx = new TransactionBuilder(dummy, {
    fee: BASE_FEE,
    networkPassphrase,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Read-only ${method} failed: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

async function restoreFootprint(server, feePayerKp, restorePreamble, networkPassphrase, fee, seqMap) {
  const account = await loadSyncedAccount(server, feePayerKp.publicKey(), seqMap);
  const tx = new TransactionBuilder(account, {
    fee: String(fee),
    networkPassphrase,
  })
    .addOperation(Operation.restoreFootprint({}))
    .setSorobanData(restorePreamble.transactionData.build())
    .setTimeout(60)
    .build();
  await sendAndConfirm(server, tx, [feePayerKp], seqMap);
}

async function invokeWithVaultAuth(
  server,
  {
    vaultContractId,
    feePayerKp,
    method,
    args,
    signPayload,
    networkPassphrase,
    inclusionFeeStroops,
    seqMap,
    settleMs = 0,
  },
) {
  for (let attempt = 1; attempt <= 2; attempt++) {
    const sourceAccount = await loadSyncedAccount(server, feePayerKp.publicKey(), seqMap);
    const tx = new TransactionBuilder(sourceAccount, {
      fee: String(inclusionFeeStroops),
      networkPassphrase,
    })
      .addOperation(new Contract(vaultContractId).call(method, ...args))
      .setTimeout(60)
      .build();

    try {
      const prepared = await prepareAndSignPqTransaction({
        server,
        tx,
        vaultContractId,
        signPayload,
        feePayerKeypair: feePayerKp,
        networkPassphrase,
      });

      const confirmed = await sendAndConfirm(server, prepared.tx, [], seqMap, { settleMs });
      assert.equal(confirmed.txBytes, prepared.txBytes);
      return {
        ...confirmed,
        cpuInstructions: prepared.cpuInstructions,
        minResourceFee: prepared.minResourceFee,
        totalFeeStroops: prepared.totalFeeStroops,
      };
    } catch (err) {
      if (err instanceof RestoreRequiredError && attempt === 1) {
        await restoreFootprint(
          server,
          feePayerKp,
          err.restorePreamble,
          networkPassphrase,
          inclusionFeeStroops,
          seqMap,
        );
        continue;
      }
      throw err;
    }
  }
}

async function isWasmCachedOnChain(server, wasmHash) {
  const codeKey = xdr.LedgerKey.contractCode(
    new xdr.LedgerKeyContractCode({ hash: wasmHash }),
  );
  try {
    const res = await server.getLedgerEntries(codeKey);
    return (res?.entries?.length ?? 0) > 0;
  } catch {
    return false;
  }
}

async function querySacBalanceSafe(server, sacId, holderAddr, networkPassphrase) {
  try {
    const raw = await queryReadOnly(
      server,
      sacId,
      holderAddr,
      "balance",
      [scAddr(holderAddr)],
      networkPassphrase,
    );
    return BigInt(raw);
  } catch {
    return 0n;
  }
}

async function pollCap67Deposits(server, { startLedger, vaultContractId, allowedSacIds }) {
  for (let attempt = 1; attempt <= 8; attempt++) {
    try {
      const eventsRes = await server.getEvents({
        startLedger,
        filters: buildCap67DepositFilters({ vaultContractId, allowedSacIds }),
        limit: 50,
      });
      const parsed = await parseCap67DepositEvents(eventsRes.events ?? [], {
        vaultContractId,
        allowedSacIds,
      });
      if (allowedSacIds.every((id) => parsed.some((d) => d.sacContractId === id))) {
        return parsed;
      }
    } catch (err) {
      if (attempt === 8) throw err;
    }
    await new Promise((r) => setTimeout(r, 1500));
  }
  throw new Error(`Timed out indexing CAP-0067 events for ${vaultContractId}`);
}

function makeHybridSigner({ edSovKp, pq65, pq65Hash }) {
  return (payload32) => {
    const edSig = Uint8Array.from(edSovKp.sign(payload32));
    const pqSig = signMlDsa(PQ_SCHEME.MlDsa65, payload32, pq65.secretKey, CTX_SOVEREIGN);
    return encodeHybridSig(Uint8Array.from(edSovKp.rawPublicKey()), edSig, pq65Hash, pqSig);
  };
}

function makeSovereignPqSigner({ pq65, pq65Hash }) {
  return (payload32) => {
    const pqSig = signMlDsa(PQ_SCHEME.MlDsa65, payload32, pq65.secretKey, CTX_SOVEREIGN);
    return encodeSovereignMlDsaSig(pq65Hash, pqSig);
  };
}

function makeOpMlDsa44Signer({ pq44, opPq44Id }) {
  return (payload32) => {
    const pqSig = signMlDsa(PQ_SCHEME.MlDsa44, payload32, pq44.secretKey, CTX_OPERATOR);
    return encodeOperatorMlDsa44Sig(opPq44Id, pqSig);
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const isMainnet = opts.network === "mainnet";
  const networkPassphrase = isMainnet ? Networks.PUBLIC : Networks.TESTNET;

  let rawRpcUrls;
  if (opts.rpcUrl) {
    rawRpcUrls = opts.rpcUrl;
  } else if (isMainnet) {
    rawRpcUrls = process.env.STELLAR_MAINNET_RPC_URL ?? "";
    if (!rawRpcUrls) {
      throw new Error(
        "Mainnet requires --rpc-url <url> or STELLAR_MAINNET_RPC_URL environment variable",
      );
    }
  } else {
    rawRpcUrls = process.env.STELLAR_RPC_URLS ?? process.env.STELLAR_RPC_URL ?? DEFAULT_TESTNET_RPC;
  }
  const rpcUrls = rawRpcUrls
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const wasmPath = resolveWasmPath(opts.wasmPath);
  if (!fs.existsSync(wasmPath)) {
    throw new Error(`WASM file not found: ${wasmPath}`);
  }
  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmHash = await sha256Bytes(wasmBytes);
  const wasmHashHex = bytesToHex(wasmHash);

  let resolvedKeyfileOut = "";
  let resolvedOutDir = "";
  let resolvedPayerKeyfile = "";
  let resolvedRecoveryKeyfile = "";
  let externalColdHash = null;
  let externalEdPubkeyBytes = null;
  const customAsset = parseCustomAsset(opts.asset || process.env.STELLAR_CANARY_ASSET || "");
  if (opts.coldRecoveryHash) {
    externalColdHash = hexToBytesLocal(opts.coldRecoveryHash, "--cold-recovery-hash");
    if (externalColdHash.length !== 32) {
      throw new Error("--cold-recovery-hash must be a 32-byte (64-character) hex SHA-256 digest");
    }
  }
  if (opts.externalEd25519Pubkey) {
    if (!StrKey.isValidEd25519PublicKey(opts.externalEd25519Pubkey)) {
      throw new Error("--external-ed25519-pubkey must be a valid G-address Ed25519 public key");
    }
    externalEdPubkeyBytes = Uint8Array.from(StrKey.decodeEd25519PublicKey(opts.externalEd25519Pubkey));
  }
  if (opts.mode === "deploy-treasury") {
    if (!opts.outDir && !opts.keyfileOut) {
      throw new Error("deploy-treasury requires --out-dir <abs-path> or --keyfile-out <abs-path> outside this repository");
    }
    if (opts.outDir) resolvedOutDir = assertOutsideRepo(opts.outDir);
    if (opts.keyfileOut) resolvedKeyfileOut = assertOutsideRepo(opts.keyfileOut);
  }
  if (opts.payerKeyfile) {
    resolvedPayerKeyfile = assertOutsideRepo(opts.payerKeyfile);
  }
  if (opts.recoveryKeyfile) {
    resolvedRecoveryKeyfile = assertOutsideRepo(opts.recoveryKeyfile);
  }

  const server = createFailoverRpcServer(rpcUrls);
  console.log(`[preflight] Checking ${opts.network} RPC (${rpcUrls.length} endpoint(s))...`);
  const preflight = await preflightRpc(server);
  const wasmAlreadyCached = await isWasmCachedOnChain(server, wasmHash);
  console.log(
    `[preflight] OK: status=${preflight.healthStatus} protocol=${preflight.protocolVersion} ledger=${preflight.latestLedger} cap88Ms=${preflight.hasMillisecondPrecision} fee=${preflight.inclusionFeeStroops} stroops (p50=${preflight.sorobanP50}, p90=${preflight.sorobanP90}) wasmBytes=${wasmBytes.length} wasmHash=${wasmHashHex.slice(0, 12)}… pinnedMatch=${wasmHashHex === EXPECTED_PINNED_WASM_SHA256} cachedOnChain=${wasmAlreadyCached}`,
  );

  if (opts.preflightOnly) {
    console.log(JSON.stringify({ preflight, wasmBytes: wasmBytes.length, wasmHashHex, wasmAlreadyCached }, null, 2));
    return;
  }

  const edKeypairs = [];
  const pqKeypairs = [];
  const seqMap = new Map();

  try {
    let deployerKp;
    let returnAddr;
    if (isMainnet) {
      let secret = "";
      if (resolvedPayerKeyfile) {
        if (!fs.existsSync(resolvedPayerKeyfile)) {
          throw new Error(`Payer keyfile not found: ${resolvedPayerKeyfile}`);
        }
        const stat = fs.statSync(resolvedPayerKeyfile);
        if ((stat.mode & 0o077) !== 0) {
          console.error(
            `[warn] Payer keyfile ${resolvedPayerKeyfile} permissions (${(stat.mode & 0o777).toString(
              8,
            )}) are looser than 0600. Run: chmod 600 "${resolvedPayerKeyfile}"`,
          );
        }
        let parsed = JSON.parse(fs.readFileSync(resolvedPayerKeyfile, "utf8"));
        if (isEncryptedKeystore(parsed)) {
          const payerPass = await resolvePassphrase({
            envVar: "MUX204_PAYER_PASSPHRASE",
            promptLabel: `Enter passphrase for payer keystore (${path.basename(resolvedPayerKeyfile)}): `,
          });
          parsed = decryptKeystore(parsed, payerPass);
        } else {
          console.error(
            `[warn] Legacy plaintext payer keyfile detected (${resolvedPayerKeyfile}). Seal & shred with: npm run vault:ops -- seal --payer --in "${resolvedPayerKeyfile}" --out "$HOME/.config/mux204/mainnet-payer.enc.json" --shred-source`,
          );
        }
        secret = typeof parsed?.secretKey === "string" ? parsed.secretKey.trim() : "";
        if (!secret) {
          throw new Error(`Payer keyfile missing secretKey field: ${resolvedPayerKeyfile}`);
        }
      } else {
        secret = (process.env.STELLAR_MAINNET_SECRET_KEY ?? "").trim();
      }
      if (!secret) {
        throw new Error(
          "Mainnet execution requires --payer-keyfile <abs-path-outside-repo> or STELLAR_MAINNET_SECRET_KEY environment variable",
        );
      }
      deployerKp = Keypair.fromSecret(secret);
      edKeypairs.push(deployerKp);
      returnAddr = deployerKp.publicKey();
    } else {
      deployerKp = Keypair.random();
      const recipientKp = Keypair.random();
      edKeypairs.push(deployerKp, recipientKp);
      console.log("[testnet] Funding ephemeral deployer & return accounts via Friendbot...");
      await Promise.all([
        fundTestnetAccount(deployerKp.publicKey()),
        fundTestnetAccount(recipientKp.publicKey()),
      ]);
      returnAddr = recipientKp.publicKey();
    }

    const edSovKp = externalEdPubkeyBytes ? null : Keypair.random();
    if (edSovKp) edKeypairs.push(edSovKp);
    const edSovRawPub = externalEdPubkeyBytes || Uint8Array.from(edSovKp.rawPublicKey());
    const edSovPubStr = externalEdPubkeyBytes
      ? opts.externalEd25519Pubkey
      : edSovKp.publicKey();
    const pq65 = keygenMlDsa(PQ_SCHEME.MlDsa65);
    const pq44 = keygenMlDsa(PQ_SCHEME.MlDsa44);
    const cold87 = externalColdHash ? null : keygenMlDsa(PQ_SCHEME.MlDsa87);
    pqKeypairs.push(pq65, pq44);
    if (cold87) pqKeypairs.push(cold87);

    const pq65Hash = await sha256Bytes(pq65.publicKey);
    const cold87Hash = externalColdHash || (await sha256Bytes(cold87.publicKey));
    const xlmSacId = Asset.native().contractId(networkPassphrase);
    const txOpts = {
      networkPassphrase,
      inclusionFeeStroops: preflight.inclusionFeeStroops,
      seqMap,
      settleMs: isMainnet ? 2500 : 0,
    };

    let uploadTx = null;
    if (!wasmAlreadyCached) {
      console.log("[deploy] Uploading mux204.wasm bytecode...");
      uploadTx = await submitStandardOp(
        server,
        deployerKp,
        Operation.uploadContractWasm({ wasm: wasmBytes }),
        [deployerKp],
        txOpts,
      );
    } else {
      console.log("[deploy] Reusing already-uploaded mux204.wasm on-chain (0 upload gas).");
    }

    console.log("[deploy] Instantiating mux204 vault (Hybrid AND default)...");
    const salt = globalThis.crypto.getRandomValues(new Uint8Array(32));
    const deployTx = await submitStandardOp(
      server,
      deployerKp,
      Operation.createCustomContract({
        address: Address.fromString(deployerKp.publicKey()),
        wasmHash,
        salt,
        constructorArgs: [
          scBytes(edSovRawPub),
          scU32(PQ_SCHEME.MlDsa65),
          scBytes(pq65.publicKey),
          scBytes(cold87Hash),
          xdr.ScVal.scvVoid(),
        ],
      }),
      [deployerKp],
      txOpts,
    );
    const vaultContractId = Address.fromScVal(deployTx.returnValue).toString();
    assert.equal(StrKey.isValidContract(vaultContractId), true);
    const w1042 = encodeMuxedContractAddress(vaultContractId, 1042n);
    console.log(`[deploy] Vault Contract ID: ${vaultContractId}`);
    console.log(`[deploy] Sample W-address (#1042): ${w1042}`);

    const hybridSign = edSovKp ? makeHybridSigner({ edSovKp, pq65, pq65Hash }) : null;
    const sovPqSign = makeSovereignPqSigner({ pq65, pq65Hash });
    const validUntilTs = BigInt(Math.floor(Date.now() / 1000) + 86_400 * 90);
    const expectedOpPq44Id = await sha256Bytes(pq44.publicKey);

    if (opts.mode === "deploy-treasury") {
      const publicManifest = {
        network: opts.network,
        vaultContractId,
        sampleW1042: w1042,
        wasmHashHex,
        deployTxHash: deployTx.txHash,
        pqOnlyMode: false,
        edSovPublicKey: edSovPubStr,
        pq65HashHex: bytesToHex(pq65Hash),
        opPq44IdHex: bytesToHex(expectedOpPq44Id),
        cold87HashHex: bytesToHex(cold87Hash),
      };

      const writtenFiles = [];
      if (resolvedOutDir) {
        const opPass = await resolvePassphrase({
          envVar: "MUX204_OPERATOR_PASSPHRASE",
          promptLabel: "New passphrase for operator-ml-dsa-44.enc.json: ",
          confirm: true,
        });
        const sovPass = await resolvePassphrase({
          envVar: "MUX204_SOVEREIGN_PASSPHRASE",
          promptLabel: "New passphrase for sovereign-hybrid.enc.json: ",
          confirm: true,
        });
        const coldPass = cold87
          ? await resolvePassphrase({
              envVar: "MUX204_COLD_PASSPHRASE",
              promptLabel: "New passphrase for cold-recovery-ml-dsa-87.enc.json: ",
              confirm: true,
            })
          : "";

        const pubPath = path.join(resolvedOutDir, "vault-public.json");
        const opPath = path.join(resolvedOutDir, "operator-ml-dsa-44.enc.json");
        const sovPath = path.join(resolvedOutDir, "sovereign-hybrid.enc.json");
        writeMode644Json(pubPath, publicManifest);
        writeMode600Json(
          opPath,
          encryptKeystore({
            role: KEYSTORE_ROLES.OPERATOR,
            network: opts.network,
            vaultContractId,
            publicMeta: { opPq44IdHex: bytesToHex(expectedOpPq44Id), pq44PublicKeyHex: bytesToHex(pq44.publicKey) },
            secretPayload: {
              pq44PublicKeyHex: bytesToHex(pq44.publicKey),
              pq44SecretKeyHex: bytesToHex(pq44.secretKey),
              opPq44IdHex: bytesToHex(expectedOpPq44Id),
            },
            passphrase: opPass,
          }),
        );
        writeMode600Json(
          sovPath,
          encryptKeystore({
            role: KEYSTORE_ROLES.SOVEREIGN,
            network: opts.network,
            vaultContractId,
            publicMeta: {
              edSovPublicKey: edSovPubStr,
              pq65HashHex: bytesToHex(pq65Hash),
              externalEd25519: Boolean(externalEdPubkeyBytes),
            },
            secretPayload: {
              ...(edSovKp ? { edSovPublicKey: edSovKp.publicKey(), edSovSecretKey: edSovKp.secret() } : { edSovPublicKey: edSovPubStr }),
              pq65PublicKeyHex: bytesToHex(pq65.publicKey),
              pq65SecretKeyHex: bytesToHex(pq65.secretKey),
              pq65HashHex: bytesToHex(pq65Hash),
            },
            passphrase: sovPass,
          }),
        );
        writtenFiles.push(pubPath, opPath, sovPath);
        if (cold87) {
          const coldPath = path.join(resolvedOutDir, "cold-recovery-ml-dsa-87.enc.json");
          writeMode600Json(
            coldPath,
            encryptKeystore({
              role: KEYSTORE_ROLES.COLD,
              network: opts.network,
              vaultContractId,
              publicMeta: { cold87HashHex: bytesToHex(cold87Hash), cold87PublicKeyHex: bytesToHex(cold87.publicKey) },
              secretPayload: {
                cold87PublicKeyHex: bytesToHex(cold87.publicKey),
                cold87SecretKeyHex: bytesToHex(cold87.secretKey),
                cold87HashHex: bytesToHex(cold87Hash),
              },
              passphrase: coldPass,
            }),
          );
          writtenFiles.push(coldPath);
        }
        console.log(`[setup] Persisted role-separated encrypted keystores in ${resolvedOutDir}`);
      } else {
        const shouldEncrypt =
          resolvedKeyfileOut.endsWith(".enc.json") || Boolean(process.env.MUX204_KEYSTORE_PASSPHRASE);
        const secretPayload = {
          ...(edSovKp ? { edSovPublicKey: edSovKp.publicKey(), edSovSecretKey: edSovKp.secret() } : { edSovPublicKey: edSovPubStr }),
          pq65PublicKeyHex: bytesToHex(pq65.publicKey),
          pq65SecretKeyHex: bytesToHex(pq65.secretKey),
          pq65HashHex: bytesToHex(pq65Hash),
          pq44PublicKeyHex: bytesToHex(pq44.publicKey),
          pq44SecretKeyHex: bytesToHex(pq44.secretKey),
          opPq44IdHex: bytesToHex(expectedOpPq44Id),
          ...(cold87
            ? {
                cold87PublicKeyHex: bytesToHex(cold87.publicKey),
                cold87SecretKeyHex: bytesToHex(cold87.secretKey),
                cold87HashHex: bytesToHex(cold87Hash),
              }
            : { cold87HashHex: bytesToHex(cold87Hash) }),
        };
        if (shouldEncrypt) {
          const pass = await resolvePassphrase({
            envVar: "MUX204_KEYSTORE_PASSPHRASE",
            promptLabel: `New passphrase for ${path.basename(resolvedKeyfileOut)}: `,
            confirm: true,
          });
          writeMode600Json(
            resolvedKeyfileOut,
            encryptKeystore({
              role: KEYSTORE_ROLES.BUNDLE,
              network: opts.network,
              vaultContractId,
              publicMeta: publicManifest,
              secretPayload,
              passphrase: pass,
            }),
          );
          console.log(`[setup] Persisted encrypted keystore (mode 0600) before operator registration: ${resolvedKeyfileOut}`);
        } else {
          console.error(
            `[warn] Writing legacy plaintext keyfile (${resolvedKeyfileOut}). Prefer --out-dir or .enc.json, or run: npm run vault:ops -- seal`,
          );
          writeMode600Json(resolvedKeyfileOut, { ...publicManifest, ...secretPayload });
          console.log(`[setup] Persisted keyfile (mode 0600) before operator registration: ${resolvedKeyfileOut}`);
        }
        writtenFiles.push(resolvedKeyfileOut);
      }

      if (!hybridSign) {
        console.log(
          JSON.stringify(
            {
              mode: "deploy-treasury",
              network: opts.network,
              vaultContractId,
              sampleW1042: w1042,
              wasmHashHex,
              deployTxHash: deployTx.txHash,
              setOperatorTxHash: null,
              note: "External Ed25519 sovereign pubkey supplied; complete set_operator / set_operator_policy with hardware Hybrid AND signature.",
              pqOnlyMode: false,
              pq65HashHex: bytesToHex(pq65Hash),
              opPq44IdHex: bytesToHex(expectedOpPq44Id),
              cold87HashHex: bytesToHex(cold87Hash),
              filesWritten: writtenFiles,
            },
            null,
            2,
          ),
        );
        return;
      }

      console.log("[setup] Registering OperatorMlDsa44...");
      const setOpTx = await invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "set_operator",
        args: [scU32(OPERATOR_SCHEME.MlDsa44), scBytes(pq44.publicKey)],
        signPayload: hybridSign,
        ...txOpts,
      });
      const opPq44Id = Uint8Array.from(scValToNative(setOpTx.returnValue));

      await invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "set_operator_policy",
        args: [
          scBytes(opPq44Id),
          scAddr(xlmSacId),
          scI128(opts.xlmCap),
          scI128(opts.xlmCap * 4n),
          scU64(validUntilTs),
        ],
        signPayload: hybridSign,
        ...txOpts,
      });
      if (customAsset) {
        const assetSacId = customAsset.contractId(networkPassphrase);
        await invokeWithVaultAuth(server, {
          vaultContractId,
          feePayerKp: deployerKp,
          method: "set_operator_policy",
          args: [
            scBytes(opPq44Id),
            scAddr(assetSacId),
            scI128(opts.usdcCap),
            scI128(opts.usdcCap * 4n),
            scU64(validUntilTs),
          ],
          signPayload: hybridSign,
          ...txOpts,
        });
      }

      console.log(
        JSON.stringify(
          {
            mode: "deploy-treasury",
            network: opts.network,
            vaultContractId,
            sampleW1042: w1042,
            wasmHashHex,
            deployTxHash: deployTx.txHash,
            setOperatorTxHash: setOpTx.txHash,
            pqOnlyMode: false,
            pq65HashHex: bytesToHex(pq65Hash),
            opPq44IdHex: bytesToHex(opPq44Id),
            cold87HashHex: bytesToHex(cold87Hash),
            filesWritten: writtenFiles,
          },
          null,
          2,
        ),
      );
      return;
    }

    console.log("[setup] Registering OperatorMlDsa44...");
    const setOpTx = await invokeWithVaultAuth(server, {
      vaultContractId,
      feePayerKp: deployerKp,
      method: "set_operator",
      args: [scU32(OPERATOR_SCHEME.MlDsa44), scBytes(pq44.publicKey)],
      signPayload: hybridSign,
      ...txOpts,
    });
    const opPq44Id = Uint8Array.from(scValToNative(setOpTx.returnValue));
    const opSign = makeOpMlDsa44Signer({ pq44, opPq44Id });

    // ── Canary Mode: Disposable Multi-Asset Zero-TVL Proof ──
    if (resolvedRecoveryKeyfile) {
      const recoveryPayload = {
        network: opts.network,
        vaultContractId,
        edSovPublicKey: edSovKp.publicKey(),
        edSovSecretKey: edSovKp.secret(),
        pq65PublicKeyHex: bytesToHex(pq65.publicKey),
        pq65SecretKeyHex: bytesToHex(pq65.secretKey),
        pq65HashHex: bytesToHex(pq65Hash),
        pq44PublicKeyHex: bytesToHex(pq44.publicKey),
        pq44SecretKeyHex: bytesToHex(pq44.secretKey),
        opPq44IdHex: bytesToHex(opPq44Id),
      };
      fs.mkdirSync(path.dirname(resolvedRecoveryKeyfile), { recursive: true, mode: 0o700 });
      writeMode600Json(resolvedRecoveryKeyfile, recoveryPayload);
      console.log(`[canary] Saved temp recovery keyfile (mode 0600, auto-shredded at 0 TVL).`);
    }

    const assets = [{ symbol: "XLM", sacId: xlmSacId, amount: opts.xlmAmount, senderKp: deployerKp }];

    if (opts.usdcAmount > 0n) {
      if (isMainnet) {
        if (customAsset) {
          const assetSacId = customAsset.contractId(Networks.PUBLIC);
          const assetBal = await querySacBalanceSafe(
            server,
            assetSacId,
            deployerKp.publicKey(),
            networkPassphrase,
          );
          if (assetBal >= opts.usdcAmount) {
            assets.push({
              symbol: customAsset.getCode(),
              sacId: assetSacId,
              amount: opts.usdcAmount,
              senderKp: deployerKp,
            });
            console.log(
              `[canary] Mainnet ${customAsset.getCode()} leg enabled (${opts.usdcAmount} stroops).`,
            );
          } else {
            console.log(
              `[canary] Skipping Mainnet ${customAsset.getCode()} leg (caller balance ${assetBal} < ${opts.usdcAmount}).`,
            );
          }
        } else {
          console.log(
            "[canary] No --asset CODE:ISSUER provided; running single-asset XLM canary on Mainnet.",
          );
        }
      } else {
        const issuerKp = Keypair.random();
        edKeypairs.push(issuerKp);
        await fundTestnetAccount(issuerKp.publicKey());
        const tusdAsset = new Asset("TUSD", issuerKp.publicKey());
        const tusdSacId = tusdAsset.contractId(networkPassphrase);
        const recipientKp = edKeypairs[1];
        await submitStandardOp(
          server,
          recipientKp,
          Operation.changeTrust({ asset: tusdAsset }),
          [recipientKp],
          { ...txOpts, prepare: false },
        );
        await submitStandardOp(
          server,
          deployerKp,
          Operation.createStellarAssetContract({ asset: tusdAsset }),
          [deployerKp],
          txOpts,
        );
        assets.push({
          symbol: "TUSD",
          sacId: tusdSacId,
          amount: opts.usdcAmount,
          senderKp: issuerKp,
        });
        console.log(`[canary] Testnet TUSD leg enabled (${opts.usdcAmount} stroops).`);
      }
    }

    const proof = {
      mode: "canary",
      network: opts.network,
      vaultContractId,
      sampleW1042: w1042,
      wasmHashHex,
      deployTxHash: deployTx.txHash,
      preflight,
      assets: assets.map((a) => ({ symbol: a.symbol, sacId: a.sacId, amount: a.amount.toString() })),
      txs: {
        uploadWasm: uploadTx,
        deploy: deployTx,
        setOperator: setOpTx,
      },
    };

    for (const a of assets) {
      const toBucket2 = a.amount / 2n;
      const opWithdraw = toBucket2 / 2n;
      await invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "set_operator_policy",
        args: [
          scBytes(opPq44Id),
          scAddr(a.sacId),
          scI128(opWithdraw),
          scI128(opWithdraw * 2n),
          scU64(validUntilTs),
        ],
        signPayload: hybridSign,
        ...txOpts,
      });
    }

    // Step 1: Passive W-address deposits + CAP-0067 attribution
    console.log("[step 1] Sending passive W-address deposits & reconciling via CAP-0067...");
    let minLedger = Infinity;
    let maxLedger = 0;
    for (const a of assets) {
      const depTx = await submitStandardOp(
        server,
        a.senderKp,
        new Contract(a.sacId).call(
          "transfer",
          scAddr(a.senderKp.publicKey()),
          scAddr(w1042),
          scI128(a.amount),
        ),
        [a.senderKp],
        txOpts,
      );
      minLedger = Math.min(minLedger, depTx.ledger);
      maxLedger = Math.max(maxLedger, depTx.ledger);
      proof.txs[`deposit_${a.symbol}`] = depTx;
    }

    const parsedDeposits = await pollCap67Deposits(server, {
      startLedger: minLedger,
      endLedger: maxLedger,
      vaultContractId,
      allowedSacIds: assets.map((a) => a.sacId),
    });

    for (const a of assets) {
      const evt = parsedDeposits.find(
        (d) => d.sacContractId === a.sacId && d.muxId === 1042n && d.amount === a.amount,
      );
      assert.ok(evt, `Missing CAP-0067 event for ${a.symbol}`);
      const attrTx = await invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "attribute_unallocated",
        args: [scAddr(a.sacId), scU64(1042n), scI128(evt.amount), scBytes(evt.refHash)],
        signPayload: hybridSign,
        ...txOpts,
      });
      proof.txs[`attribute_${a.symbol}`] = attrTx;
    }

    // Step 2: Zero-SAC internal sub-account split (1042 -> 2001)
    console.log("[step 2] Splitting sub-accounts internally (1042 -> 2001, zero SAC transfer)...");
    for (const a of assets) {
      const toBucket2 = a.amount / 2n;
      const trTx = await invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "transfer_sub",
        args: [scU64(1042n), scU64(2001n), scAddr(a.sacId), scI128(toBucket2)],
        signPayload: hybridSign,
        ...txOpts,
      });
      proof.txs[`transferSub_${a.symbol}`] = trTx;
      const unalloc = BigInt(
        await queryReadOnly(
          server,
          vaultContractId,
          deployerKp.publicKey(),
          "unallocated_balance",
          [scAddr(a.sacId)],
          networkPassphrase,
        ),
      );
      assert.equal(unalloc, 0n);
    }

    // Step 3: Hybrid AND payout from #1042 via Draft SEP-43 submitOperations
    console.log("[step 3] Executing Hybrid AND payout from #1042 via submitOperations...");
    for (const a of assets) {
      const remain1042 = a.amount - a.amount / 2n;
      const op = new Contract(vaultContractId).call(
        "withdraw_from_sub",
        scU64(1042n),
        scAddr(a.sacId),
        scAddr(returnAddr),
        scI128(remain1042),
      );
      let confirmedRes = null;
      for (let attempt = 1; attempt <= 5; attempt++) {
        const feeAcc = await loadSyncedAccount(server, deployerKp.publicKey(), seqMap);
        const bumpedFee =
          attempt === 1
            ? preflight.inclusionFeeStroops
            : Math.min(500_000, preflight.inclusionFeeStroops * Math.max(2, attempt * 2));
        const res = await submitOperations([op.toXdr("base64")], {
          server,
          sourceAccount: feeAcc,
          vaultContractId,
          signPayload: hybridSign,
          feePayerKeypair: deployerKp,
          networkPassphrase,
          baseFee: String(bumpedFee),
        });
        if (res.status === "confirmed") {
          confirmedRes = res;
          break;
        }
        if (res.status === "unknown") {
          const pollDeadline = Date.now() + 30_000;
          while (Date.now() < pollDeadline) {
            try {
              const polled = await server.getTransaction(res.txHash);
              if (polled.status === rpc.Api.GetTransactionStatus.SUCCESS) {
                confirmedRes = {
                  ...res,
                  status: "confirmed",
                  ledger: Number(polled.ledger),
                  result: polled,
                };
                break;
              }
              if (polled.status === rpc.Api.GetTransactionStatus.FAILED) {
                throw new Error(`submitOperations tx FAILED on-chain (${res.txHash}) at ledger ${polled.ledger}`);
              }
            } catch (pollErr) {
              if (pollErr instanceof Error && pollErr.message.includes("FAILED on-chain")) {
                throw pollErr;
              }
            }
            await new Promise((r) => setTimeout(r, 1500));
          }
          if (confirmedRes) break;
          throw new Error(`Hybrid withdraw status remained unknown for ${a.symbol} (${res.txHash})`);
        }
        if (res.status === "retryable" && attempt < 5) {
          console.log(`[step 3] RPC returned retryable for ${a.symbol} (attempt ${attempt}/5); retrying with bumped fee...`);
          await new Promise((r) => setTimeout(r, 2500 * attempt));
          continue;
        }
        assert.equal(res.status, "confirmed", `Hybrid withdraw failed for ${a.symbol}: ${res.status}`);
      }
      assert.ok(confirmedRes, `Hybrid withdraw did not confirm for ${a.symbol}`);
      recordSubmittedSeq(confirmedRes.prepared.tx, deployerKp.publicKey(), seqMap);
      proof.txs[`hybridWithdraw_${a.symbol}`] = {
        txHash: confirmedRes.txHash,
        ledger: confirmedRes.ledger,
        cpuInstructions: confirmedRes.prepared.cpuInstructions,
        txBytes: confirmedRes.prepared.txBytes,
        feeChargedStroops: Number(confirmedRes.result.resultXdr.feeCharged),
      };
    }

    // Step 4: Bounded OperatorMlDsa44 payout from #2001
    console.log("[step 4] Executing bounded OperatorMlDsa44 payout from #2001...");
    for (const a of assets) {
      const opWithdraw = (a.amount / 2n) / 2n;
      const opTx = await invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "withdraw_from_sub",
        args: [scU64(2001n), scAddr(a.sacId), scAddr(returnAddr), scI128(opWithdraw)],
        signPayload: opSign,
        ...txOpts,
      });
      proof.txs[`operatorMlDsa44_${a.symbol}`] = opTx;
    }

    // Step 5: 1-Tx Q-Day Lockdown + Pure ML-DSA-65 sweep to 0 TVL
    console.log("[step 5] Triggering 1-Tx Q-Day Lockdown & pure ML-DSA-65 sweep to 0 TVL...");
    proof.txs.lockdown = await invokeWithVaultAuth(server, {
      vaultContractId,
      feePayerKp: deployerKp,
      method: "activate_pq_only_mode",
      args: [],
      signPayload: hybridSign,
      ...txOpts,
    });
    const pqOnly = await queryReadOnly(
      server,
      vaultContractId,
      deployerKp.publicKey(),
      "pq_only_mode",
      [],
      networkPassphrase,
    );
    assert.equal(pqOnly, true);

    for (const a of assets) {
      const toBucket2 = a.amount / 2n;
      const opWithdraw = toBucket2 / 2n;
      const finalSweep = toBucket2 - opWithdraw;
      const sweepTx = await invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "withdraw_from_sub",
        args: [scU64(2001n), scAddr(a.sacId), scAddr(returnAddr), scI128(finalSweep)],
        signPayload: sovPqSign,
        ...txOpts,
      });
      proof.txs[`sovereignMlDsa65Sweep_${a.symbol}`] = sweepTx;
    }

    // Verify 0 TVL across every asset and sub-account
    for (const a of assets) {
      for (const [fnName, args] of [
        ["sub_balance", [scU64(1042n), scAddr(a.sacId)]],
        ["sub_balance", [scU64(2001n), scAddr(a.sacId)]],
        ["total_allocated", [scAddr(a.sacId)]],
        ["unallocated_balance", [scAddr(a.sacId)]],
      ]) {
        const val = BigInt(
          await queryReadOnly(
            server,
            vaultContractId,
            deployerKp.publicKey(),
            fnName,
            args,
            networkPassphrase,
          ),
        );
        assert.equal(val, 0n, `Expected ${fnName} == 0 for ${a.symbol}, got ${val}`);
      }
    }

    if (resolvedRecoveryKeyfile && fs.existsSync(resolvedRecoveryKeyfile)) {
      shredFileSync(resolvedRecoveryKeyfile);
      console.log("[canary] Auto-shredded temp recovery keyfile after 0 TVL check.");
    }

    console.log("[canary] ALL STEPS CONFIRMED • FINAL TVL = 0 EXACT");
    console.log(JSON.stringify(proof, null, 2));
  } catch (err) {
    if (resolvedRecoveryKeyfile && fs.existsSync(resolvedRecoveryKeyfile)) {
      console.error(
        `[canary][warn] Recovery keyfile retained because 0 TVL was not yet confirmed: ${resolvedRecoveryKeyfile}`,
      );
    }
    throw err;
  } finally {
    zeroizeKeys({ edKeypairs, pqKeypairs });
  }
}

main().catch((err) => {
  console.error(err?.stack ?? err?.message ?? String(err));
  process.exit(1);
});
