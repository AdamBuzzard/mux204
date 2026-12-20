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
  PQ_SCHEME,
  RestoreRequiredError,
  buildCap67DepositFilters,
  bytesToHex,
  createFailoverRpcServer,
  decodeMuxedContractAddress,
  encodeHybridSig,
  encodeMuxedContractAddress,
  encodeOperatorMlDsa44Sig,
  encodeSovereignMlDsaSig,
  extractCloseTimeMs,
  parseCap67DepositEvents,
  prepareAndSignPqTransaction,
  signMlDsa,
  submitOperations,
} from "../packages/sdk/src/index.js";

const FRIENDBOT_URL = "https://friendbot.stellar.org";
const DEFAULT_TESTNET_RPC = "https://soroban-testnet.stellar.org";
const DEFAULT_MAINNET_RPCS = [
  "https://mainnet.sorobanrpc.com",
  "https://rpc.lightsail.network",
  "https://stellar.api.onfinality.io/public",
];
const EXPECTED_PINNED_WASM_SHA256 =
  "0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5";
const CANONICAL_SACS = {
  mainnet: {
    XLM: "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA",
    USDC: "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
  },
  testnet: {
    XLM: "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
    USDC: "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
  },
};
const MAX_U64 = 18_446_744_073_709_551_615n;
const READONLY_DUMMY_ACCOUNT = StrKey.encodeEd25519PublicKey(new Uint8Array(32));

const scU64 = (n) => xdr.ScVal.scvU64(xdr.Uint64.fromString(String(n)));
const scI128 = (n) => nativeToScVal(BigInt(n), { type: "i128" });
const scBytes = (u8) => xdr.ScVal.scvBytes(u8);
const scAddr = (s) => Address.fromString(s).toScVal();
const scVec = (items) => xdr.ScVal.scvVec(items);

function hexToBytes(hex, label = "hex") {
  const clean = String(hex ?? "").trim().replace(/^0x/i, "");
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Invalid ${label} hex string`);
  }
  return Uint8Array.from(Buffer.from(clean, "hex"));
}

function printUsage() {
  console.log(`Usage: npm run vault:ops -- <command> [options]

Commands:
  status        Read-only live posture, WASM hash, TTL, solvency, unallocated & bucket balances
  w-address     Offline CAP-0084 W... deposit address encoder
  reconcile     Scan CAP-0067 W... deposit events and call attribute_unallocated
  transfer-sub  Internal zero-SAC sub-account transfer (transfer_sub)
  withdraw      External payout from sub-account (withdraw_from_sub)
  set-operator  Configure or update OperatorMlDsa44 asset spend policy
  extend-ttl    Permissionlessly extend instance, sovereign, token, and optional sub-account TTLs
  lockdown      Irreversible 1-tx Q-Day Lockdown (activate_pq_only_mode)

Common options:
  --network <mainnet|testnet>      Target network (inferred from --keyfile when omitted)
  --rpc-url <url[,url2]>           Override RPC URL(s)
  --keyfile <abs-path>             Outside-repo mode 0600 keyfile (e.g. $HOME/.config/mux204/vault.json)
  --vault <C...>                   Vault contract ID (for read-only status / w-address / extend-ttl)
  --mux <id[,id2]>                 Sub-account mux_id(s) (default: 1042,2001 for status)
  --asset <XLM|USDC|C...|CODE:G..> Repeatable asset selector (defaults to XLM,USDC for status)
  --signer <auto|hybrid|sovereign|operator44>
                                   Override signer mode (auto selects Hybrid pre-lockdown, Sovereign post-lockdown)
  --fee-payer-env <VAR>            Env var holding fee-payer secret (defaults: STELLAR_MAINNET_SECRET_KEY / STELLAR_TESTNET_SECRET_KEY)
  --ephemeral-fee-payer            Testnet ONLY: generate & Friendbot-fund a disposable fee-payer
  --dry-run                        Simulate / plan without broadcasting

Subcommand options:
  reconcile:    --start-ledger <n> --lookback-ledgers <n> (default: 20000)
                --manual --mux <id> --asset <spec> --amount <stroops> --ref-hex <64-hex>
  transfer-sub: --from-mux <id> --to-mux <id> --asset <spec> --amount <stroops>
  withdraw:     --mux <id> --asset <spec> --to <G|M|C|W> --amount <stroops> [--use-submit-ops]
  set-operator: --asset <spec> --per-tx-cap <stroops> --daily-cap <stroops> [--valid-days <n>] (default: 365)
  lockdown:     --confirm-irreversible-lockdown (required safety gate)

Security rules:
  - Never pass raw secret keys via CLI flags.
  - Mainnet signing requires an outside-repo keyfile and fee-payer secret in an environment variable.
  - Secret buffers are zeroized in RAM inside finally blocks and never printed to stdout.`);
}

function parseArgs(argv) {
  const command = argv[0] && !argv[0].startsWith("-") ? argv[0].toLowerCase() : "";
  const startIdx = command ? 1 : 0;
  const opts = {
    command,
    network: "",
    rpcUrl: "",
    keyfile: "",
    vault: "",
    muxRaw: [],
    assets: [],
    signer: "auto",
    feePayerEnv: "",
    ephemeralFeePayer: false,
    dryRun: false,
    startLedger: null,
    lookbackLedgers: 20_000,
    manual: false,
    amount: null,
    refHex: "",
    fromMux: null,
    toMux: null,
    to: "",
    useSubmitOps: false,
    perTxCap: null,
    dailyCap: null,
    validDays: 365,
    confirmLockdown: false,
    help: false,
  };

  for (let i = startIdx; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for flag ${arg}`);
      }
      i += 1;
      return argv[i];
    };
    switch (arg) {
      case "--help":
      case "-h":
        opts.help = true;
        break;
      case "--network":
        opts.network = next().toLowerCase();
        break;
      case "--rpc-url":
        opts.rpcUrl = next();
        break;
      case "--keyfile":
        opts.keyfile = next();
        break;
      case "--vault":
        opts.vault = next().trim();
        break;
      case "--mux":
        opts.muxRaw.push(next());
        break;
      case "--asset":
        opts.assets.push(next());
        break;
      case "--signer":
        opts.signer = next().toLowerCase();
        break;
      case "--fee-payer-env":
        opts.feePayerEnv = next();
        break;
      case "--ephemeral-fee-payer":
        opts.ephemeralFeePayer = true;
        break;
      case "--dry-run":
        opts.dryRun = true;
        break;
      case "--start-ledger":
        opts.startLedger = Number(next());
        break;
      case "--lookback-ledgers":
        opts.lookbackLedgers = Number(next());
        break;
      case "--manual":
        opts.manual = true;
        break;
      case "--amount":
        opts.amount = BigInt(next());
        break;
      case "--ref-hex":
        opts.refHex = next().trim();
        break;
      case "--from-mux":
        opts.fromMux = parseSingleMuxId(next(), "--from-mux");
        break;
      case "--to-mux":
        opts.toMux = parseSingleMuxId(next(), "--to-mux");
        break;
      case "--to":
        opts.to = next().trim();
        break;
      case "--use-submit-ops":
        opts.useSubmitOps = true;
        break;
      case "--per-tx-cap":
        opts.perTxCap = BigInt(next());
        break;
      case "--daily-cap":
        opts.dailyCap = BigInt(next());
        break;
      case "--valid-days":
        opts.validDays = Number(next());
        break;
      case "--confirm-irreversible-lockdown":
        opts.confirmLockdown = true;
        break;
      default:
        throw new Error(`Unknown flag: ${arg}`);
    }
  }
  return opts;
}

function parseSingleMuxId(raw, label = "mux_id") {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid ${label} "${s}" (expected unsigned integer)`);
  }
  const val = BigInt(s);
  if (val > MAX_U64) {
    throw new Error(`${label} "${s}" exceeds u64 max`);
  }
  return val;
}

function parseMuxIds(rawValues, fallback = []) {
  const tokens = rawValues.flatMap((v) =>
    String(v ?? "")
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean),
  );
  if (tokens.length === 0) return fallback;
  const seen = new Set();
  const out = [];
  for (const t of tokens) {
    const id = parseSingleMuxId(t);
    const key = id.toString();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(id);
    }
  }
  return out;
}

function assertOutsideRepo(targetPath) {
  const repoRoot = path.resolve(process.cwd());
  const resolved = path.resolve(targetPath);
  const rel = path.relative(repoRoot, resolved);
  if (!rel || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
    throw new Error(
      `Refusing keyfile inside repository (${resolved}). Move it outside ${repoRoot} with mode 0600.`,
    );
  }
  return resolved;
}

function loadVaultKeyfile(filePath, secretTracker) {
  const resolved = assertOutsideRepo(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Keyfile not found: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if ((stat.mode & 0o077) !== 0) {
    console.error(
      `[warn] Keyfile ${resolved} permissions (${(stat.mode & 0o777).toString(
        8,
      )}) are looser than 0600. Run: chmod 600 "${resolved}"`,
    );
  }
  const raw = JSON.parse(fs.readFileSync(resolved, "utf8"));
  if (!StrKey.isValidContract(raw.vaultContractId || "")) {
    throw new Error("Keyfile missing valid vaultContractId (C...)");
  }
  const edSovKp = raw.edSovSecretKey ? Keypair.fromSecret(raw.edSovSecretKey) : null;
  if (edSovKp) secretTracker.edKeypairs.push(edSovKp);

  const pq65 =
    raw.pq65PublicKeyHex && raw.pq65SecretKeyHex
      ? {
          publicKey: hexToBytes(raw.pq65PublicKeyHex, "pq65PublicKeyHex"),
          secretKey: hexToBytes(raw.pq65SecretKeyHex, "pq65SecretKeyHex"),
        }
      : null;
  if (pq65) secretTracker.buffers.push(pq65.secretKey);

  const pq44 =
    raw.pq44PublicKeyHex && raw.pq44SecretKeyHex
      ? {
          publicKey: hexToBytes(raw.pq44PublicKeyHex, "pq44PublicKeyHex"),
          secretKey: hexToBytes(raw.pq44SecretKeyHex, "pq44SecretKeyHex"),
        }
      : null;
  if (pq44) secretTracker.buffers.push(pq44.secretKey);

  const pq65Hash = raw.pq65HashHex ? hexToBytes(raw.pq65HashHex, "pq65HashHex") : null;
  const opPq44Id = raw.opPq44IdHex ? hexToBytes(raw.opPq44IdHex, "opPq44IdHex") : null;

  return {
    network: raw.network === "mainnet" ? "mainnet" : "testnet",
    vaultContractId: raw.vaultContractId,
    edSovKp,
    pq65,
    pq44,
    pq65Hash,
    opPq44Id,
  };
}

function zeroizeSecrets(tracker) {
  for (const kp of tracker.edKeypairs) {
    if (kp?._secretSeed instanceof Uint8Array) kp._secretSeed.fill(0);
    if (kp?._secretKey instanceof Uint8Array) kp._secretKey.fill(0);
  }
  for (const buf of tracker.buffers) {
    if (buf instanceof Uint8Array) buf.fill(0);
  }
}

function resolveNetwork(opts, keyfileData) {
  const net = opts.network || keyfileData?.network || "testnet";
  if (net !== "mainnet" && net !== "testnet") {
    throw new Error(`Invalid --network "${net}" (expected mainnet or testnet)`);
  }
  return net;
}

function resolveRpcUrls(opts, network) {
  const raw =
    opts.rpcUrl ||
    (network === "mainnet"
      ? process.env.STELLAR_MAINNET_RPC_URL || DEFAULT_MAINNET_RPCS.join(",")
      : process.env.STELLAR_RPC_URLS || process.env.STELLAR_RPC_URL || DEFAULT_TESTNET_RPC);
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function resolveAssetSpec(spec, network) {
  const raw = String(spec ?? "").trim();
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const upper = raw.toUpperCase();
  if (upper === "XLM" || upper === "NATIVE") {
    return { symbol: "XLM", sacId: CANONICAL_SACS[network].XLM };
  }
  if (upper === "USDC") {
    return { symbol: "USDC", sacId: CANONICAL_SACS[network].USDC };
  }
  if (StrKey.isValidContract(raw)) {
    return { symbol: `SAC_${raw.slice(1, 5)}`, sacId: raw };
  }
  const colonIdx = raw.indexOf(":");
  if (colonIdx > 0 && colonIdx < raw.length - 1) {
    const code = raw.slice(0, colonIdx).trim();
    const issuer = raw.slice(colonIdx + 1).trim();
    if (!StrKey.isValidEd25519PublicKey(issuer)) {
      throw new Error(`Invalid issuer G-address in --asset "${raw}"`);
    }
    const sacId = new Asset(code, issuer).contractId(networkPassphrase);
    return { symbol: code, sacId };
  }
  throw new Error(`Invalid --asset "${raw}" (expected XLM, USDC, C... SAC ID, or CODE:ISSUER_G)`);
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

async function fundTestnetAccount(publicKey) {
  for (let attempt = 1; attempt <= 5; attempt++) {
    const res = await fetch(`${FRIENDBOT_URL}/?addr=${encodeURIComponent(publicKey)}`, {
      signal: AbortSignal.timeout(20_000),
    });
    if (res.ok) return;
    if (res.status === 400) {
      const text = await res.text().catch(() => "");
      if (/createAccountAlreadyExist|already exist/i.test(text)) return;
    }
    if (attempt === 5) {
      throw new Error(`Friendbot funding failed for ${publicKey} (HTTP ${res.status})`);
    }
    await new Promise((r) => setTimeout(r, 1500 * attempt));
  }
}

async function resolveFeePayerKeypair(network, opts, secretTracker) {
  if (opts.ephemeralFeePayer) {
    if (network === "mainnet") {
      throw new Error("--ephemeral-fee-payer is forbidden on Mainnet");
    }
    const kp = Keypair.random();
    secretTracker.edKeypairs.push(kp);
    console.error(`[fee-payer] Funding disposable Testnet fee-payer ${kp.publicKey()}...`);
    await fundTestnetAccount(kp.publicKey());
    return kp;
  }
  const envName =
    opts.feePayerEnv ||
    (network === "mainnet" ? "STELLAR_MAINNET_SECRET_KEY" : "STELLAR_TESTNET_SECRET_KEY");
  const secret = (process.env[envName] ?? "").trim();
  if (!secret) {
    throw new Error(
      `Missing fee-payer secret in env var ${envName}${
        network === "testnet" ? " (or pass --ephemeral-fee-payer on Testnet)" : ""
      }`,
    );
  }
  const kp = Keypair.fromSecret(secret);
  secretTracker.edKeypairs.push(kp);
  return kp;
}

async function loadSyncedAccount(server, publicKey, seqMap) {
  const fetched = await server.getAccount(publicKey);
  const fetchedSeq = BigInt(fetched.sequenceNumber());
  const tracked = seqMap.get(publicKey) ?? 0n;
  const seq = tracked > fetchedSeq ? tracked : fetchedSeq;
  return new Account(publicKey, seq.toString());
}

function recordSubmittedSeq(tx, seqMap) {
  try {
    const nextSeq = BigInt(tx.sequence);
    const prev = seqMap.get(tx.source) ?? 0n;
    if (nextSeq > prev) seqMap.set(tx.source, nextSeq);
  } catch {
    // Ignore non-standard sources.
  }
}

async function queryReadOnly(server, contractId, method, args, networkPassphrase) {
  const contract = new Contract(contractId);
  const dummy = new Account(READONLY_DUMMY_ACCOUNT, "0");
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

async function sendAndConfirm(server, tx, signers, seqMap) {
  for (const kp of signers) {
    tx.sign(kp);
  }
  const txHash = bytesToHex(tx.hash());
  const txBytes = tx.toEnvelope().toXdr().length;
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") {
    throw new Error(`sendTransaction ERROR (${txHash}): ${JSON.stringify(sent.errorResult ?? sent)}`);
  }
  if (sent.status === "TRY_AGAIN_LATER") {
    throw new Error(`RPC congestion TRY_AGAIN_LATER for ${txHash}; retry shortly`);
  }
  if (sent.status !== "PENDING" && sent.status !== "DUPLICATE") {
    throw new Error(`Unexpected sendTransaction status "${sent.status}" (${txHash})`);
  }
  recordSubmittedSeq(tx, seqMap);

  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    const polled = await server.getTransaction(txHash);
    if (polled.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      return {
        txHash,
        txBytes,
        ledger: Number(polled.ledger),
        feeChargedStroops: Number(polled.resultXdr.feeCharged),
      };
    }
    if (polled.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction FAILED on-chain (${txHash}) at ledger ${polled.ledger}`);
    }
    await new Promise((r) => setTimeout(r, 1200));
  }
  throw new Error(`Timed out confirming tx ${txHash}`);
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

async function submitStandardOp(
  server,
  feePayerKp,
  op,
  { networkPassphrase, inclusionFeeStroops, seqMap },
) {
  const account = await loadSyncedAccount(server, feePayerKp.publicKey(), seqMap);
  const built = new TransactionBuilder(account, {
    fee: String(inclusionFeeStroops),
    networkPassphrase,
  })
    .addOperation(op)
    .setTimeout(60)
    .build();
  const sim = await server.simulateTransaction(built);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Simulation failed: ${sim.error}`);
  }
  if (rpc.Api.isSimulationRestore(sim)) {
    await restoreFootprint(
      server,
      feePayerKp,
      sim.restorePreamble,
      networkPassphrase,
      inclusionFeeStroops,
      seqMap,
    );
    const refreshed = await loadSyncedAccount(server, feePayerKp.publicKey(), seqMap);
    const rebuilt = new TransactionBuilder(refreshed, {
      fee: String(inclusionFeeStroops),
      networkPassphrase,
    })
      .addOperation(op)
      .setTimeout(60)
      .build();
    const simAfter = await server.simulateTransaction(rebuilt);
    if (rpc.Api.isSimulationError(simAfter)) {
      throw new Error(`Simulation failed after restore: ${simAfter.error}`);
    }
    const prepared = rpc.assembleTransaction(rebuilt, simAfter).build();
    return sendAndConfirm(server, prepared, [feePayerKp], seqMap);
  }
  const prepared = rpc.assembleTransaction(built, sim).build();
  return sendAndConfirm(server, prepared, [feePayerKp], seqMap);
}

function selectSigner(mode, pqOnlyMode, keyfileData, { allowOperator = false } = {}) {
  let effective = mode || "auto";
  if (effective === "auto") {
    effective = pqOnlyMode ? "sovereign" : "hybrid";
  }
  if (effective === "hybrid") {
    if (!keyfileData.edSovKp || !keyfileData.pq65 || !keyfileData.pq65Hash) {
      throw new Error("Keyfile missing Ed25519 or ML-DSA-65 sovereign material for hybrid signer");
    }
    return {
      scheme: "Hybrid AND (Ed25519 + ML-DSA-65)",
      signPayload: (payload32) => {
        const edSig = Uint8Array.from(keyfileData.edSovKp.sign(payload32));
        const pqSig = signMlDsa(
          PQ_SCHEME.MlDsa65,
          payload32,
          keyfileData.pq65.secretKey,
          CTX_SOVEREIGN,
        );
        return encodeHybridSig(
          Uint8Array.from(keyfileData.edSovKp.rawPublicKey()),
          edSig,
          keyfileData.pq65Hash,
          pqSig,
        );
      },
    };
  }
  if (effective === "sovereign") {
    if (!keyfileData.pq65 || !keyfileData.pq65Hash) {
      throw new Error("Keyfile missing ML-DSA-65 sovereign material");
    }
    return {
      scheme: "SovereignMlDsa (ML-DSA-65)",
      signPayload: (payload32) => {
        const pqSig = signMlDsa(
          PQ_SCHEME.MlDsa65,
          payload32,
          keyfileData.pq65.secretKey,
          CTX_SOVEREIGN,
        );
        return encodeSovereignMlDsaSig(keyfileData.pq65Hash, pqSig);
      },
    };
  }
  if (effective === "operator44") {
    if (!allowOperator) {
      throw new Error("--signer operator44 is only supported on withdraw");
    }
    if (!keyfileData.pq44 || !keyfileData.opPq44Id) {
      throw new Error("Keyfile missing ML-DSA-44 operator material");
    }
    return {
      scheme: "OperatorMlDsa44",
      signPayload: (payload32) => {
        const pqSig = signMlDsa(
          PQ_SCHEME.MlDsa44,
          payload32,
          keyfileData.pq44.secretKey,
          CTX_OPERATOR,
        );
        return encodeOperatorMlDsa44Sig(keyfileData.opPq44Id, pqSig);
      },
    };
  }
  throw new Error(
    `Invalid --signer "${mode}" (expected auto, hybrid, sovereign${
      allowOperator ? ", or operator44" : ""
    })`,
  );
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
    useSubmitOps = false,
  },
) {
  for (let attempt = 1; attempt <= 2; attempt++) {
    const sourceAccount = await loadSyncedAccount(server, feePayerKp.publicKey(), seqMap);
    const op = new Contract(vaultContractId).call(method, ...args);

    try {
      if (useSubmitOps) {
        const res = await submitOperations([op.toXdr("base64")], {
          server,
          sourceAccount,
          vaultContractId,
          signPayload,
          feePayerKeypair: feePayerKp,
          networkPassphrase,
          baseFee: String(inclusionFeeStroops),
        });
        recordSubmittedSeq(res.prepared.tx, seqMap);
        if (res.status !== "confirmed") {
          throw new Error(`submitOperations returned status "${res.status}" (txHash=${res.txHash})`);
        }
        return {
          txHash: res.txHash,
          ledger: res.ledger,
          cpuInstructions: res.prepared.cpuInstructions,
          txBytes: res.prepared.txBytes,
          feeChargedStroops: Number(res.result.resultXdr.feeCharged),
        };
      }

      const tx = new TransactionBuilder(sourceAccount, {
        fee: String(inclusionFeeStroops),
        networkPassphrase,
      })
        .addOperation(op)
        .setTimeout(60)
        .build();

      const prepared = await prepareAndSignPqTransaction({
        server,
        tx,
        vaultContractId,
        signPayload,
        feePayerKeypair: feePayerKp,
        networkPassphrase,
      });
      const confirmed = await sendAndConfirm(server, prepared.tx, [], seqMap);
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

async function readInstanceMeta(server, vaultId, latestLedgerSeq) {
  try {
    const res = await server.getLedgerEntries(new Contract(vaultId).getFootprint());
    const entry = res?.entries?.[0];
    const exec = entry?.val?.contractData?.val?.instance?.executable;
    const wasmHashHex = exec?.wasmHash ? bytesToHex(Uint8Array.from(exec.wasmHash.value)) : null;
    const liveUntilLedgerSeq =
      entry?.liveUntilLedgerSeq != null ? Number(entry.liveUntilLedgerSeq) : null;
    const ttlLedgers =
      liveUntilLedgerSeq != null ? Math.max(0, liveUntilLedgerSeq - Number(latestLedgerSeq)) : null;
    return { wasmHashHex, liveUntilLedgerSeq, ttlLedgers };
  } catch {
    return { wasmHashHex: null, liveUntilLedgerSeq: null, ttlLedgers: null };
  }
}

async function handleStatus(opts, keyfileData) {
  const network = resolveNetwork(opts, keyfileData);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const vaultId = opts.vault || keyfileData?.vaultContractId || "";
  if (!StrKey.isValidContract(vaultId)) {
    throw new Error("status requires --vault <C...> or --keyfile <path>");
  }
  const muxIds = parseMuxIds(opts.muxRaw, [1042n, 2001n]);
  const assetSpecs = opts.assets.length > 0 ? opts.assets : ["XLM", "USDC"];
  const assets = assetSpecs.map((s) => resolveAssetSpec(s, network));
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });

  const [pqOnlyMode, signerEpoch, sovereignCount, upgradesFrozen, latest] = await Promise.all([
    queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
    queryReadOnly(server, vaultId, "signer_epoch", [], networkPassphrase),
    queryReadOnly(server, vaultId, "sovereign_count", [], networkPassphrase),
    queryReadOnly(server, vaultId, "upgrades_frozen", [], networkPassphrase),
    server.getLatestLedger(),
  ]);

  const meta = await readInstanceMeta(server, vaultId, latest.sequence);
  let cap88 = null;
  if (latest?.headerXdr) {
    try {
      cap88 = extractCloseTimeMs(latest.headerXdr);
    } catch {
      cap88 = null;
    }
  }

  const assetRows = [];
  for (const a of assets) {
    try {
      const [alloc, unalloc, bal] = await Promise.all([
        queryReadOnly(server, vaultId, "total_allocated", [scAddr(a.sacId)], networkPassphrase),
        queryReadOnly(server, vaultId, "unallocated_balance", [scAddr(a.sacId)], networkPassphrase),
        queryReadOnly(server, a.sacId, "balance", [scAddr(vaultId)], networkPassphrase),
      ]);
      const sacBalance = BigInt(bal ?? 0);
      const totalAllocated = BigInt(alloc ?? 0);
      const unallocated = BigInt(unalloc ?? 0);
      assetRows.push({
        symbol: a.symbol,
        sacId: a.sacId,
        sacBalance: sacBalance.toString(),
        totalAllocated: totalAllocated.toString(),
        unallocated: unallocated.toString(),
        delta: (sacBalance - totalAllocated).toString(),
      });
    } catch (err) {
      assetRows.push({
        symbol: a.symbol,
        sacId: a.sacId,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const bucketRows = [];
  for (const muxId of muxIds) {
    const balances = {};
    for (const a of assets) {
      try {
        const val = await queryReadOnly(
          server,
          vaultId,
          "sub_balance",
          [scU64(muxId), scAddr(a.sacId)],
          networkPassphrase,
        );
        balances[a.symbol] = BigInt(val ?? 0).toString();
      } catch {
        balances[a.symbol] = null;
      }
    }
    bucketRows.push({
      muxId: muxId.toString(),
      wAddress: encodeMuxedContractAddress(vaultId, muxId),
      balances,
    });
  }

  console.log(
    JSON.stringify(
      {
        command: "status",
        network,
        vaultContractId: vaultId,
        latestLedger: Number(latest.sequence),
        protocolVersion: Number(latest.protocolVersion ?? 0),
        closeTimeMs: cap88 ? cap88.closeTimeMs.toString() : null,
        pqOnlyMode: Boolean(pqOnlyMode),
        signerEpoch: Number(signerEpoch ?? 0),
        sovereignCount: Number(sovereignCount ?? 0),
        upgradesFrozen: Boolean(upgradesFrozen),
        wasmHashHex: meta.wasmHashHex,
        matchesPinnedWasm:
          meta.wasmHashHex != null ? meta.wasmHashHex === EXPECTED_PINNED_WASM_SHA256 : null,
        liveUntilLedgerSeq: meta.liveUntilLedgerSeq,
        ttlLedgers: meta.ttlLedgers,
        assets: assetRows,
        buckets: bucketRows,
      },
      null,
      2,
    ),
  );
}

function handleWAddress(opts, keyfileData) {
  const vaultId = opts.vault || keyfileData?.vaultContractId || "";
  if (!StrKey.isValidContract(vaultId)) {
    throw new Error("w-address requires --vault <C...> or --keyfile <path>");
  }
  const muxIds = parseMuxIds(opts.muxRaw, [1042n]);
  const entries = muxIds.map((muxId) => {
    const wAddress = encodeMuxedContractAddress(vaultId, muxId);
    const decoded = decodeMuxedContractAddress(wAddress);
    return {
      muxId: muxId.toString(),
      wAddress,
      contractId: decoded.contractId,
      versionByte: `0x${decoded.versionByte.toString(16)}`,
      crc16Hex: `0x${decoded.crc16Hex}`,
    };
  });
  console.log(JSON.stringify(entries.length === 1 ? entries[0] : entries, null, 2));
}

async function handleReconcile(opts, keyfileData, secretTracker) {
  if (!keyfileData) throw new Error("reconcile requires --keyfile <abs-path-outside-repo>");
  const network = resolveNetwork(opts, keyfileData);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const vaultId = keyfileData.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  const signer = selectSigner(opts.signer, pqOnlyMode, keyfileData);

  let pending = [];
  if (opts.manual) {
    const muxIds = parseMuxIds(opts.muxRaw);
    if (muxIds.length !== 1) throw new Error("--manual requires exactly one --mux <id>");
    if (opts.assets.length !== 1) throw new Error("--manual requires exactly one --asset <spec>");
    if (opts.amount === null || opts.amount <= 0n) {
      throw new Error("--manual requires positive --amount <stroops>");
    }
    const refBytes = hexToBytes(opts.refHex, "--ref-hex");
    if (refBytes.length !== 32) {
      throw new Error("--ref-hex must be a 32-byte (64-character) hex string");
    }
    const asset = resolveAssetSpec(opts.assets[0], network);
    pending = [
      {
        symbol: asset.symbol,
        sacContractId: asset.sacId,
        muxId: muxIds[0],
        amount: opts.amount,
        refHash: refBytes,
      },
    ];
  } else {
    const assetSpecs = opts.assets.length > 0 ? opts.assets : ["XLM", "USDC"];
    const assets = assetSpecs.map((s) => resolveAssetSpec(s, network));
    const sacToSymbol = new Map(assets.map((a) => [a.sacId, a.symbol]));
    const allowedSacIds = assets.map((a) => a.sacId);

    const health = await server.getHealth();
    const latestLedger = Number(health.latestLedger);
    const oldestLedger = Number(health.oldestLedger ?? Math.max(1, latestLedger - 10_000));
    const requestedStart =
      opts.startLedger != null && Number.isFinite(opts.startLedger)
        ? Math.floor(opts.startLedger)
        : latestLedger - Math.max(1, Math.floor(opts.lookbackLedgers));
    const clampedStart = Math.max(oldestLedger, Math.min(requestedStart, latestLedger));

    const eventsRes = await server.getEvents({
      startLedger: clampedStart,
      filters: buildCap67DepositFilters({ vaultContractId: vaultId, allowedSacIds }),
      limit: 100,
    });
    const parsed = await parseCap67DepositEvents(eventsRes.events ?? [], {
      vaultContractId: vaultId,
      allowedSacIds,
    });

    for (const evt of parsed) {
      const already = Boolean(
        await queryReadOnly(
          server,
          vaultId,
          "is_attributed",
          [scBytes(evt.refHash)],
          networkPassphrase,
        ),
      );
      if (!already) {
        pending.push({
          symbol: sacToSymbol.get(evt.sacContractId) || "TOKEN",
          sacContractId: evt.sacContractId,
          muxId: evt.muxId,
          amount: evt.amount,
          refHash: evt.refHash,
        });
      }
    }
  }

  if (opts.dryRun || pending.length === 0) {
    console.log(
      JSON.stringify(
        {
          command: "reconcile",
          network,
          vaultContractId: vaultId,
          signer: signer.scheme,
          dryRun: opts.dryRun,
          pendingCount: pending.length,
          pending: pending.map((p) => ({
            symbol: p.symbol,
            sacId: p.sacContractId,
            muxId: p.muxId.toString(),
            amount: p.amount.toString(),
            refHashHex: bytesToHex(p.refHash),
          })),
        },
        null,
        2,
      ),
    );
    return;
  }

  const feePayerKp = await resolveFeePayerKeypair(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const seqMap = new Map();
  const results = [];

  for (const p of pending) {
    const txRes = await invokeWithVaultAuth(server, {
      vaultContractId: vaultId,
      feePayerKp,
      method: "attribute_unallocated",
      args: [scAddr(p.sacContractId), scU64(p.muxId), scI128(p.amount), scBytes(p.refHash)],
      signPayload: signer.signPayload,
      networkPassphrase,
      inclusionFeeStroops,
      seqMap,
    });
    results.push({
      symbol: p.symbol,
      muxId: p.muxId.toString(),
      amount: p.amount.toString(),
      refHashHex: bytesToHex(p.refHash),
      ...txRes,
    });
  }

  console.log(
    JSON.stringify(
      {
        command: "reconcile",
        network,
        vaultContractId: vaultId,
        signer: signer.scheme,
        attributedCount: results.length,
        results,
      },
      null,
      2,
    ),
  );
}

async function handleTransferSub(opts, keyfileData, secretTracker) {
  if (!keyfileData) throw new Error("transfer-sub requires --keyfile <abs-path-outside-repo>");
  if (opts.fromMux === null || opts.toMux === null) {
    throw new Error("transfer-sub requires --from-mux <id> and --to-mux <id>");
  }
  if (opts.assets.length !== 1) {
    throw new Error("transfer-sub requires exactly one --asset <spec>");
  }
  if (opts.amount === null || opts.amount <= 0n) {
    throw new Error("transfer-sub requires positive --amount <stroops>");
  }
  const network = resolveNetwork(opts, keyfileData);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const asset = resolveAssetSpec(opts.assets[0], network);
  const vaultId = keyfileData.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  const signer = selectSigner(opts.signer, pqOnlyMode, keyfileData);

  if (opts.dryRun) {
    console.log(
      JSON.stringify(
        {
          command: "transfer-sub",
          dryRun: true,
          network,
          vaultContractId: vaultId,
          signer: signer.scheme,
          fromMux: opts.fromMux.toString(),
          toMux: opts.toMux.toString(),
          asset,
          amount: opts.amount.toString(),
        },
        null,
        2,
      ),
    );
    return;
  }

  const feePayerKp = await resolveFeePayerKeypair(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txRes = await invokeWithVaultAuth(server, {
    vaultContractId: vaultId,
    feePayerKp,
    method: "transfer_sub",
    args: [scU64(opts.fromMux), scU64(opts.toMux), scAddr(asset.sacId), scI128(opts.amount)],
    signPayload: signer.signPayload,
    networkPassphrase,
    inclusionFeeStroops,
    seqMap: new Map(),
  });
  console.log(
    JSON.stringify(
      {
        command: "transfer-sub",
        network,
        vaultContractId: vaultId,
        signer: signer.scheme,
        fromMux: opts.fromMux.toString(),
        toMux: opts.toMux.toString(),
        asset: asset.symbol,
        amount: opts.amount.toString(),
        ...txRes,
      },
      null,
      2,
    ),
  );
}

async function handleWithdraw(opts, keyfileData, secretTracker) {
  if (!keyfileData) throw new Error("withdraw requires --keyfile <abs-path-outside-repo>");
  const muxIds = parseMuxIds(opts.muxRaw);
  if (muxIds.length !== 1) throw new Error("withdraw requires exactly one --mux <id>");
  if (opts.assets.length !== 1) throw new Error("withdraw requires exactly one --asset <spec>");
  if (!opts.to) throw new Error("withdraw requires --to <G|M|C|W address>");
  if (opts.amount === null || opts.amount <= 0n) {
    throw new Error("withdraw requires positive --amount <stroops>");
  }
  const network = resolveNetwork(opts, keyfileData);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const asset = resolveAssetSpec(opts.assets[0], network);
  const vaultId = keyfileData.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  const signer = selectSigner(opts.signer, pqOnlyMode, keyfileData, { allowOperator: true });

  if (opts.dryRun) {
    console.log(
      JSON.stringify(
        {
          command: "withdraw",
          dryRun: true,
          network,
          vaultContractId: vaultId,
          signer: signer.scheme,
          useSubmitOps: opts.useSubmitOps,
          muxId: muxIds[0].toString(),
          asset,
          to: opts.to,
          amount: opts.amount.toString(),
        },
        null,
        2,
      ),
    );
    return;
  }

  const feePayerKp = await resolveFeePayerKeypair(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txRes = await invokeWithVaultAuth(server, {
    vaultContractId: vaultId,
    feePayerKp,
    method: "withdraw_from_sub",
    args: [scU64(muxIds[0]), scAddr(asset.sacId), scAddr(opts.to), scI128(opts.amount)],
    signPayload: signer.signPayload,
    networkPassphrase,
    inclusionFeeStroops,
    seqMap: new Map(),
    useSubmitOps: opts.useSubmitOps,
  });
  console.log(
    JSON.stringify(
      {
        command: "withdraw",
        network,
        vaultContractId: vaultId,
        signer: signer.scheme,
        useSubmitOps: opts.useSubmitOps,
        muxId: muxIds[0].toString(),
        asset: asset.symbol,
        to: opts.to,
        amount: opts.amount.toString(),
        ...txRes,
      },
      null,
      2,
    ),
  );
}

async function handleSetOperator(opts, keyfileData, secretTracker) {
  if (!keyfileData) throw new Error("set-operator requires --keyfile <abs-path-outside-repo>");
  if (!keyfileData.opPq44Id) throw new Error("Keyfile missing opPq44IdHex");
  if (opts.assets.length !== 1) throw new Error("set-operator requires exactly one --asset <spec>");
  if (opts.perTxCap === null || opts.perTxCap <= 0n) {
    throw new Error("set-operator requires positive --per-tx-cap <stroops>");
  }
  if (opts.dailyCap === null || opts.dailyCap < opts.perTxCap) {
    throw new Error("set-operator requires --daily-cap >= --per-tx-cap");
  }
  if (!Number.isFinite(opts.validDays) || opts.validDays <= 0) {
    throw new Error("--valid-days must be a positive number");
  }

  const network = resolveNetwork(opts, keyfileData);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const asset = resolveAssetSpec(opts.assets[0], network);
  const vaultId = keyfileData.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  const signer = selectSigner(opts.signer, pqOnlyMode, keyfileData);
  const validUntilTs = BigInt(Math.floor(Date.now() / 1000) + Math.floor(opts.validDays * 86_400));

  if (opts.dryRun) {
    console.log(
      JSON.stringify(
        {
          command: "set-operator",
          dryRun: true,
          network,
          vaultContractId: vaultId,
          signer: signer.scheme,
          opPq44IdHex: bytesToHex(keyfileData.opPq44Id),
          asset,
          perTxCap: opts.perTxCap.toString(),
          dailyCap: opts.dailyCap.toString(),
          validUntilTs: validUntilTs.toString(),
        },
        null,
        2,
      ),
    );
    return;
  }

  const feePayerKp = await resolveFeePayerKeypair(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txRes = await invokeWithVaultAuth(server, {
    vaultContractId: vaultId,
    feePayerKp,
    method: "set_operator_policy",
    args: [
      scBytes(keyfileData.opPq44Id),
      scAddr(asset.sacId),
      scI128(opts.perTxCap),
      scI128(opts.dailyCap),
      scU64(validUntilTs),
    ],
    signPayload: signer.signPayload,
    networkPassphrase,
    inclusionFeeStroops,
    seqMap: new Map(),
  });
  console.log(
    JSON.stringify(
      {
        command: "set-operator",
        network,
        vaultContractId: vaultId,
        signer: signer.scheme,
        asset: asset.symbol,
        perTxCap: opts.perTxCap.toString(),
        dailyCap: opts.dailyCap.toString(),
        validUntilTs: validUntilTs.toString(),
        ...txRes,
      },
      null,
      2,
    ),
  );
}

async function handleExtendTtl(opts, keyfileData, secretTracker) {
  const network = resolveNetwork(opts, keyfileData);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const vaultId = opts.vault || keyfileData?.vaultContractId || "";
  if (!StrKey.isValidContract(vaultId)) {
    throw new Error("extend-ttl requires --vault <C...> or --keyfile <path>");
  }
  const assets = (opts.assets.length > 0 ? opts.assets : ["XLM", "USDC"]).map((s) =>
    resolveAssetSpec(s, network),
  );
  const muxIds = parseMuxIds(opts.muxRaw, []);
  const pqKeys = keyfileData?.pq65Hash ? [scBytes(keyfileData.pq65Hash)] : [];
  const edKeys = keyfileData?.edSovKp
    ? [scBytes(Uint8Array.from(keyfileData.edSovKp.rawPublicKey()))]
    : [];
  const tokenVals = assets.map((a) => scAddr(a.sacId));

  if (opts.dryRun) {
    console.log(
      JSON.stringify(
        {
          command: "extend-ttl",
          dryRun: true,
          network,
          vaultContractId: vaultId,
          pqKeysCount: pqKeys.length,
          edKeysCount: edKeys.length,
          assets: assets.map((a) => a.symbol),
          muxIds: muxIds.map((m) => m.toString()),
        },
        null,
        2,
      ),
    );
    return;
  }

  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const feePayerKp = await resolveFeePayerKeypair(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txOpts = { networkPassphrase, inclusionFeeStroops, seqMap: new Map() };
  const results = {};

  results.extendTtl = await submitStandardOp(
    server,
    feePayerKp,
    new Contract(vaultId).call("extend_ttl", scVec(pqKeys), scVec(edKeys), scVec(tokenVals)),
    txOpts,
  );
  if (keyfileData?.opPq44Id) {
    results.extendOperatorTtl = await submitStandardOp(
      server,
      feePayerKp,
      new Contract(vaultId).call("extend_operator_ttl", scBytes(keyfileData.opPq44Id), scVec(tokenVals)),
      txOpts,
    );
  }
  if (muxIds.length > 0 && assets.length > 0) {
    results.extendSubTtl = [];
    for (const muxId of muxIds) {
      const subRes = await submitStandardOp(
        server,
        feePayerKp,
        new Contract(vaultId).call("extend_sub_ttl", scU64(muxId), scVec(tokenVals)),
        txOpts,
      );
      results.extendSubTtl.push({ muxId: muxId.toString(), ...subRes });
    }
  }
  console.log(JSON.stringify({ command: "extend-ttl", network, vaultContractId: vaultId, results }, null, 2));
}

async function handleLockdown(opts, keyfileData, secretTracker) {
  if (!opts.confirmLockdown) {
    throw new Error(
      "Refusing irreversible Q-Day Lockdown without --confirm-irreversible-lockdown flag. This permanently disables all classical Ed25519 sovereigns and operators on this vault.",
    );
  }
  if (!keyfileData) throw new Error("lockdown requires --keyfile <abs-path-outside-repo>");
  const network = resolveNetwork(opts, keyfileData);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const vaultId = keyfileData.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  if (pqOnlyMode) {
    throw new Error(`Vault ${vaultId} is already in PQ-only mode.`);
  }
  const signer = selectSigner(opts.signer === "auto" ? "hybrid" : opts.signer, false, keyfileData);

  if (opts.dryRun) {
    console.log(
      JSON.stringify(
        {
          command: "lockdown",
          dryRun: true,
          network,
          vaultContractId: vaultId,
          signer: signer.scheme,
        },
        null,
        2,
      ),
    );
    return;
  }

  const feePayerKp = await resolveFeePayerKeypair(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txRes = await invokeWithVaultAuth(server, {
    vaultContractId: vaultId,
    feePayerKp,
    method: "activate_pq_only_mode",
    args: [],
    signPayload: signer.signPayload,
    networkPassphrase,
    inclusionFeeStroops,
    seqMap: new Map(),
  });
  console.log(
    JSON.stringify(
      {
        command: "lockdown",
        network,
        vaultContractId: vaultId,
        signer: signer.scheme,
        pqOnlyMode: true,
        ...txRes,
      },
      null,
      2,
    ),
  );
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || !opts.command) {
    printUsage();
    process.exit(opts.help ? 0 : 1);
  }

  const secretTracker = { edKeypairs: [], buffers: [] };
  try {
    const keyfileData = opts.keyfile ? loadVaultKeyfile(opts.keyfile, secretTracker) : null;
    switch (opts.command) {
      case "status":
        await handleStatus(opts, keyfileData);
        break;
      case "w-address":
        handleWAddress(opts, keyfileData);
        break;
      case "reconcile":
        await handleReconcile(opts, keyfileData, secretTracker);
        break;
      case "transfer-sub":
        await handleTransferSub(opts, keyfileData, secretTracker);
        break;
      case "withdraw":
        await handleWithdraw(opts, keyfileData, secretTracker);
        break;
      case "set-operator":
        await handleSetOperator(opts, keyfileData, secretTracker);
        break;
      case "extend-ttl":
        await handleExtendTtl(opts, keyfileData, secretTracker);
        break;
      case "lockdown":
        await handleLockdown(opts, keyfileData, secretTracker);
        break;
      default:
        throw new Error(`Unknown command "${opts.command}". Run with --help for usage.`);
    }
  } finally {
    zeroizeSecrets(secretTracker);
  }
}

main().catch((err) => {
  console.error(err?.message ?? String(err));
  process.exit(1);
});
