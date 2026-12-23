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
  readPublicKeystoreMeta,
  resolvePassphrase,
  shredFileSync,
  writeMode600Json,
  writeMode644Json,
} from "./lib/keystore.mjs";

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
  status        Read-only live posture, WASM hash, TTL, solvency, unallocated & bucket balances (no passphrase)
  w-address     Offline CAP-0084 W-address encoder (no passphrase)
  reconcile     Scan CAP-0067 W-address deposit events and call attribute_unallocated (sovereign)
  transfer-sub  Internal zero-SAC sub-account transfer (transfer_sub, sovereign)
  withdraw      External payout from sub-account (operator44 or sovereign)
  set-operator  Configure or update OperatorMlDsa44 asset spend policy (sovereign)
  extend-ttl    Permissionlessly extend instance, sovereign, token, and optional sub-account TTLs (no vault passphrase)
  lockdown      Irreversible 1-tx Q-Day Lockdown (activate_pq_only_mode, sovereign)
  keygen-cold   Generate an offline encrypted ML-DSA-87 cold recovery keystore (prints SHA-256 hash only)
  seal          Encrypt & role-split a legacy plaintext vault or payer JSON file (--shred-source optional)

Common options:
  --network <mainnet|testnet>      Target network (inferred from --keyfile when omitted)
  --rpc-url <url[,url2]>           Override RPC URL(s)
  --keyfile <abs-path>             Outside-repo manifest, encrypted .enc.json keystore, or legacy plaintext JSON
  --vault <C-address>                   Vault contract ID (for read-only status / w-address / extend-ttl)
  --mux <id[,id2]>                 Sub-account mux_id(s) (default: 1042,2001 for status)
  --asset <XLM|USDC|C-address|CODE:G-address> Repeatable asset selector (defaults to XLM,USDC for status)
  --signer <auto|hybrid|sovereign|operator44>
                                   Override signer mode (auto selects Hybrid pre-lockdown, Sovereign post-lockdown)
  --payer-keyfile <abs-path>       Outside-repo payer keystore (.enc.json or legacy JSON) for L1 gas fees
  --relayer-url <url>              Stateless gas relayer base URL (uses MUX204_RELAYER_TOKEN if set)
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
  keygen-cold:  --out <abs-path.enc.json> [--network mainnet|testnet] [--vault C-address]
  seal:         Vault: --in <plain.json> --out-dir <outside-repo-dir> [--shred-source]
                Payer: --payer --in <plain.json> --out <payer.enc.json> [--shred-source]

Passphrase env vars (non-interactive fallback; omit for hidden TTY prompt):
  MUX204_KEYSTORE_PASSPHRASE, MUX204_OPERATOR_PASSPHRASE, MUX204_SOVEREIGN_PASSPHRASE,
  MUX204_COLD_PASSPHRASE, MUX204_PAYER_PASSPHRASE

Security rules:
  - Never pass raw secret keys or passphrases via CLI flags.
  - Read-only commands never prompt for a passphrase.
  - Operator keystores cannot authorize sovereign actions (reconcile, transfer-sub, set-operator, lockdown).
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
    payerKeyfile: "",
    relayerUrl: "",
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
    inPath: "",
    outPath: "",
    outDir: "",
    payerMode: false,
    shredSource: false,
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
      case "--payer-keyfile":
        opts.payerKeyfile = next();
        break;
      case "--relayer-url":
        opts.relayerUrl = next().replace(/\/+$/, "");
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
      case "--in":
        opts.inPath = next();
        break;
      case "--out":
        opts.outPath = next();
        break;
      case "--out-dir":
        opts.outDir = next();
        break;
      case "--payer":
        opts.payerMode = true;
        break;
      case "--shred-source":
        opts.shredSource = true;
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

function assertOutsideRepo(targetPath, label = "keyfile") {
  const repoRoot = path.resolve(process.cwd());
  const resolved = path.resolve(targetPath);
  const rel = path.relative(repoRoot, resolved);
  if (!rel || (!rel.startsWith("..") && !path.isAbsolute(rel))) {
    throw new Error(
      `Refusing ${label} inside repository (${resolved}). Store it outside ${repoRoot} with mode 0600.`,
    );
  }
  return resolved;
}

function warnIfLoosePermissions(resolvedPath) {
  const stat = fs.statSync(resolvedPath);
  if ((stat.mode & 0o077) !== 0) {
    console.error(
      `[warn] Keystore ${resolvedPath} permissions (${(stat.mode & 0o777).toString(
        8,
      )}) are looser than 0600. Run: chmod 600 "${resolvedPath}"`,
    );
  }
}

function loadPublicMetaFromKeyfile(filePath) {
  const resolved = assertOutsideRepo(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Keyfile not found: ${resolved}`);
  }
  const meta = readPublicKeystoreMeta(resolved);
  return { ...meta, resolvedPath: resolved };
}

function hydrateVaultSecrets(rawPayload, meta, secretTracker) {
  const edSovKp = rawPayload.edSovSecretKey ? Keypair.fromSecret(rawPayload.edSovSecretKey) : null;
  if (edSovKp) secretTracker.edKeypairs.push(edSovKp);

  const pq65 =
    rawPayload.pq65PublicKeyHex && rawPayload.pq65SecretKeyHex
      ? {
          publicKey: hexToBytes(rawPayload.pq65PublicKeyHex, "pq65PublicKeyHex"),
          secretKey: hexToBytes(rawPayload.pq65SecretKeyHex, "pq65SecretKeyHex"),
        }
      : null;
  if (pq65) secretTracker.buffers.push(pq65.secretKey);

  const pq44 =
    rawPayload.pq44PublicKeyHex && rawPayload.pq44SecretKeyHex
      ? {
          publicKey: hexToBytes(rawPayload.pq44PublicKeyHex, "pq44PublicKeyHex"),
          secretKey: hexToBytes(rawPayload.pq44SecretKeyHex, "pq44SecretKeyHex"),
        }
      : null;
  if (pq44) secretTracker.buffers.push(pq44.secretKey);

  const pq65HashHex = rawPayload.pq65HashHex || meta.public?.pq65HashHex || "";
  const opPq44IdHex = rawPayload.opPq44IdHex || meta.public?.opPq44IdHex || "";

  return {
    network: meta.network,
    vaultContractId: meta.vaultContractId || rawPayload.vaultContractId || "",
    role: meta.role,
    edSovKp,
    pq65,
    pq44,
    pq65Hash: pq65HashHex ? hexToBytes(pq65HashHex, "pq65HashHex") : null,
    opPq44Id: opPq44IdHex ? hexToBytes(opPq44IdHex, "opPq44IdHex") : null,
  };
}

async function loadVaultSecretsForRole(filePath, secretTracker, { action, requiredRole = "any" }) {
  const meta = loadPublicMetaFromKeyfile(filePath);
  if (meta.isPublicManifest) {
    throw new Error(
      `Public manifest (${meta.resolvedPath}) contains no signing keys. Pass an encrypted keystore (.enc.json) for "${action}".`,
    );
  }
  if (!StrKey.isValidContract(meta.vaultContractId)) {
    throw new Error(`Keystore missing valid vaultContractId (C-address): ${meta.resolvedPath}`);
  }
  if (meta.role === KEYSTORE_ROLES.COLD) {
    throw new Error(
      `Cold recovery keystore (${meta.role}) cannot be used for online action "${action}".`,
    );
  }
  if (meta.role === KEYSTORE_ROLES.PAYER) {
    throw new Error(`Payer keystore (${meta.role}) cannot sign vault actions; pass --payer-keyfile instead.`);
  }
  if (requiredRole === "sovereign" && meta.role === KEYSTORE_ROLES.OPERATOR) {
    throw new Error(
      `Operator keystore cannot authorize sovereign action "${action}". Use sovereign-hybrid.enc.json.`,
    );
  }

  let secretPayload;
  if (meta.isEncrypted) {
    warnIfLoosePermissions(meta.resolvedPath);
    const envVar =
      meta.role === KEYSTORE_ROLES.OPERATOR
        ? "MUX204_OPERATOR_PASSPHRASE"
        : meta.role === KEYSTORE_ROLES.SOVEREIGN
          ? "MUX204_SOVEREIGN_PASSPHRASE"
          : "MUX204_KEYSTORE_PASSPHRASE";
    const pass = await resolvePassphrase({
      envVar,
      promptLabel: `Enter passphrase for ${path.basename(meta.resolvedPath)} (${meta.role}): `,
    });
    secretPayload = decryptKeystore(meta.raw, pass);
  } else {
    warnIfLoosePermissions(meta.resolvedPath);
    console.error(
      `[warn] Legacy plaintext vault keyfile detected (${meta.resolvedPath}). Seal & split with: npm run vault:ops -- seal --in "${meta.resolvedPath}" --out-dir "$HOME/.config/mux204/sealed" --shred-source`,
    );
    secretPayload = meta.raw;
  }

  return hydrateVaultSecrets(secretPayload, meta, secretTracker);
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

function resolveNetwork(opts, meta) {
  const net = opts.network || meta?.network || "testnet";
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
  throw new Error(`Invalid --asset "${raw}" (expected XLM, USDC, C-address SAC ID, or CODE:ISSUER_G)`);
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

async function resolveFeePayer(network, opts, secretTracker, { allowRelayer = true } = {}) {
  if (opts.relayerUrl) {
    if (!allowRelayer) {
      throw new Error("--relayer-url is only supported on vault-authorized actions");
    }
    if (opts.payerKeyfile || opts.ephemeralFeePayer) {
      throw new Error("Do not combine --relayer-url with --payer-keyfile or --ephemeral-fee-payer");
    }
    const healthRes = await fetch(`${opts.relayerUrl}/health`, {
      signal: AbortSignal.timeout(15_000),
    });
    if (!healthRes.ok) {
      throw new Error(`Gas relayer /health returned HTTP ${healthRes.status}`);
    }
    const health = await healthRes.json();
    if (!health?.ok || !StrKey.isValidEd25519PublicKey(health?.relayerPublicKey || "")) {
      throw new Error("Gas relayer /health did not return a valid relayerPublicKey");
    }
    return { mode: "relayer", relayerUrl: opts.relayerUrl, relayerPublicKey: health.relayerPublicKey };
  }

  if (opts.payerKeyfile) {
    const resolved = assertOutsideRepo(opts.payerKeyfile, "payer keyfile");
    if (!fs.existsSync(resolved)) {
      throw new Error(`Payer keyfile not found: ${resolved}`);
    }
    warnIfLoosePermissions(resolved);
    let parsed = JSON.parse(fs.readFileSync(resolved, "utf8"));
    if (isEncryptedKeystore(parsed)) {
      const pass = await resolvePassphrase({
        envVar: "MUX204_PAYER_PASSPHRASE",
        promptLabel: `Enter passphrase for payer keystore (${path.basename(resolved)}): `,
      });
      parsed = decryptKeystore(parsed, pass);
    } else {
      console.error(
        `[warn] Legacy plaintext payer keyfile detected (${resolved}). Seal & shred with: npm run vault:ops -- seal --payer --in "${resolved}" --out "$HOME/.config/mux204/mainnet-payer.enc.json" --shred-source`,
      );
    }
    const secret = String(parsed?.secretKey ?? "").trim();
    if (!secret) throw new Error(`Payer keyfile missing secretKey field: ${resolved}`);
    const kp = Keypair.fromSecret(secret);
    secretTracker.edKeypairs.push(kp);
    return { mode: "local", feePayerKp: kp };
  }

  if (opts.ephemeralFeePayer) {
    if (network === "mainnet") {
      throw new Error("--ephemeral-fee-payer is forbidden on Mainnet");
    }
    const kp = Keypair.random();
    secretTracker.edKeypairs.push(kp);
    console.error(`[fee-payer] Funding disposable Testnet fee-payer ${kp.publicKey()}...`);
    await fundTestnetAccount(kp.publicKey());
    return { mode: "local", feePayerKp: kp };
  }

  const envName =
    opts.feePayerEnv ||
    (network === "mainnet" ? "STELLAR_MAINNET_SECRET_KEY" : "STELLAR_TESTNET_SECRET_KEY");
  const secret = (process.env[envName] ?? "").trim();
  if (!secret) {
    throw new Error(
      `Missing fee-payer: pass --relayer-url, --payer-keyfile, or env var ${envName}${
        network === "testnet" ? " (or --ephemeral-fee-payer on Testnet)" : ""
      }`,
    );
  }
  const kp = Keypair.fromSecret(secret);
  secretTracker.edKeypairs.push(kp);
  return { mode: "local", feePayerKp: kp };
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

async function pollUntilConfirmed(server, txHash, txBytes) {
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
  return pollUntilConfirmed(server, txHash, txBytes);
}

async function submitViaRelayer(server, relayer, prepared, seqMap) {
  const token = (process.env.MUX204_RELAYER_TOKEN ?? "").trim();
  const headers = { "content-type": "application/json" };
  if (token) {
    headers.authorization = `Bearer ${token}`;
  }
  const res = await fetch(`${relayer.relayerUrl}/relay`, {
    method: "POST",
    headers,
    body: JSON.stringify({ txXdr: prepared.xdrBase64 }),
    signal: AbortSignal.timeout(30_000),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`Relayer rejected tx (HTTP ${res.status}): ${body?.error || "unknown error"}`);
  }
  if (body.status === "ERROR") {
    throw new Error(`Relayer upstream ERROR (${body.txHash}): ${body.errorResult || "unknown"}`);
  }
  if (body.status === "TRY_AGAIN_LATER") {
    throw new Error(`Relayer RPC congestion TRY_AGAIN_LATER (${body.txHash}); retry shortly`);
  }
  recordSubmittedSeq(prepared.tx, seqMap);
  return pollUntilConfirmed(server, body.txHash || prepared.txHash, prepared.txBytes);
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

function selectSigner(mode, pqOnlyMode, vaultSecrets, { allowOperator = false } = {}) {
  let effective = mode || "auto";
  if (effective === "auto") {
    if (vaultSecrets.role === KEYSTORE_ROLES.OPERATOR && allowOperator) {
      effective = "operator44";
    } else {
      effective = pqOnlyMode ? "sovereign" : "hybrid";
    }
  }
  if (effective === "hybrid") {
    if (!vaultSecrets.edSovKp || !vaultSecrets.pq65 || !vaultSecrets.pq65Hash) {
      throw new Error("Keystore missing Ed25519 or ML-DSA-65 sovereign material for hybrid signer");
    }
    return {
      scheme: "Hybrid AND (Ed25519 + ML-DSA-65)",
      signPayload: (payload32) => {
        const edSig = Uint8Array.from(vaultSecrets.edSovKp.sign(payload32));
        const pqSig = signMlDsa(
          PQ_SCHEME.MlDsa65,
          payload32,
          vaultSecrets.pq65.secretKey,
          CTX_SOVEREIGN,
        );
        return encodeHybridSig(
          Uint8Array.from(vaultSecrets.edSovKp.rawPublicKey()),
          edSig,
          vaultSecrets.pq65Hash,
          pqSig,
        );
      },
    };
  }
  if (effective === "sovereign") {
    if (!vaultSecrets.pq65 || !vaultSecrets.pq65Hash) {
      throw new Error("Keystore missing ML-DSA-65 sovereign material");
    }
    return {
      scheme: "SovereignMlDsa (ML-DSA-65)",
      signPayload: (payload32) => {
        const pqSig = signMlDsa(
          PQ_SCHEME.MlDsa65,
          payload32,
          vaultSecrets.pq65.secretKey,
          CTX_SOVEREIGN,
        );
        return encodeSovereignMlDsaSig(vaultSecrets.pq65Hash, pqSig);
      },
    };
  }
  if (effective === "operator44") {
    if (!allowOperator) {
      throw new Error("--signer operator44 is only supported on withdraw");
    }
    if (!vaultSecrets.pq44 || !vaultSecrets.opPq44Id) {
      throw new Error("Keystore missing ML-DSA-44 operator material");
    }
    return {
      scheme: "OperatorMlDsa44",
      signPayload: (payload32) => {
        const pqSig = signMlDsa(
          PQ_SCHEME.MlDsa44,
          payload32,
          vaultSecrets.pq44.secretKey,
          CTX_OPERATOR,
        );
        return encodeOperatorMlDsa44Sig(vaultSecrets.opPq44Id, pqSig);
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
    payer,
    method,
    args,
    signPayload,
    networkPassphrase,
    inclusionFeeStroops,
    seqMap,
    useSubmitOps = false,
  },
) {
  const sourcePubKey =
    payer.mode === "relayer" ? payer.relayerPublicKey : payer.feePayerKp.publicKey();
  const feePayerKeypair = payer.mode === "local" ? payer.feePayerKp : undefined;

  for (let attempt = 1; attempt <= 2; attempt++) {
    const sourceAccount = await loadSyncedAccount(server, sourcePubKey, seqMap);
    const op = new Contract(vaultContractId).call(method, ...args);

    try {
      if (useSubmitOps && payer.mode === "local") {
        const res = await submitOperations([op.toXdr("base64")], {
          server,
          sourceAccount,
          vaultContractId,
          signPayload,
          feePayerKeypair,
          networkPassphrase,
          baseFee: String(inclusionFeeStroops),
        });
        if (res.status !== "confirmed") {
          throw new Error(`submitOperations returned status "${res.status}" (txHash=${res.txHash})`);
        }
        recordSubmittedSeq(res.prepared.tx, seqMap);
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
        feePayerKeypair,
        networkPassphrase,
      });

      const confirmed =
        payer.mode === "relayer"
          ? await submitViaRelayer(server, payer, prepared, seqMap)
          : await sendAndConfirm(server, prepared.tx, [], seqMap);
      return {
        ...confirmed,
        cpuInstructions: prepared.cpuInstructions,
        minResourceFee: prepared.minResourceFee,
        totalFeeStroops: prepared.totalFeeStroops,
      };
    } catch (err) {
      if (err instanceof RestoreRequiredError && attempt === 1 && payer.mode === "local") {
        await restoreFootprint(
          server,
          payer.feePayerKp,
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

async function handleStatus(opts, publicMeta) {
  const network = resolveNetwork(opts, publicMeta);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const vaultId = opts.vault || publicMeta?.vaultContractId || "";
  if (!StrKey.isValidContract(vaultId)) {
    throw new Error("status requires --vault <C-address> or --keyfile <path>");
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

function handleWAddress(opts, publicMeta) {
  const vaultId = opts.vault || publicMeta?.vaultContractId || "";
  if (!StrKey.isValidContract(vaultId)) {
    throw new Error("w-address requires --vault <C-address> or --keyfile <path>");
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

async function handleKeygenCold(opts, secretTracker) {
  if (!opts.outPath) {
    throw new Error("keygen-cold requires --out <abs-path-outside-repo.enc.json>");
  }
  const outPath = assertOutsideRepo(opts.outPath, "cold keystore");
  const network = opts.network || "mainnet";
  if (network !== "mainnet" && network !== "testnet") {
    throw new Error(`Invalid --network "${network}" (expected mainnet or testnet)`);
  }
  if (opts.vault && !StrKey.isValidContract(opts.vault)) {
    throw new Error("--vault must be a valid C-address contract ID");
  }

  const cold87 = keygenMlDsa(PQ_SCHEME.MlDsa87);
  secretTracker.buffers.push(cold87.secretKey);
  const cold87HashHex = bytesToHex(await sha256Bytes(cold87.publicKey));
  const pass = await resolvePassphrase({
    envVar: "MUX204_COLD_PASSPHRASE",
    promptLabel: "New passphrase for offline ML-DSA-87 cold recovery keystore: ",
    confirm: true,
  });

  const ks = encryptKeystore({
    role: KEYSTORE_ROLES.COLD,
    network,
    vaultContractId: opts.vault || "",
    publicMeta: {
      cold87HashHex,
      cold87PublicKeyHex: bytesToHex(cold87.publicKey),
    },
    secretPayload: {
      cold87PublicKeyHex: bytesToHex(cold87.publicKey),
      cold87SecretKeyHex: bytesToHex(cold87.secretKey),
      cold87HashHex,
    },
    passphrase: pass,
  });
  writeMode600Json(outPath, ks);
  // Verify decrypt round-trip immediately
  const check = decryptKeystore(JSON.parse(fs.readFileSync(outPath, "utf8")), pass);
  if (check.cold87HashHex !== cold87HashHex) {
    throw new Error("Cold keystore verification round-trip failed");
  }

  console.log(
    JSON.stringify(
      {
        command: "keygen-cold",
        role: KEYSTORE_ROLES.COLD,
        network,
        vaultContractId: opts.vault || "",
        outPath,
        cold87HashHex,
      },
      null,
      2,
    ),
  );
}

async function handleSeal(opts) {
  if (!opts.inPath) {
    throw new Error("seal requires --in <plaintext-json-path>");
  }
  const inResolved = assertOutsideRepo(opts.inPath, "input keyfile");
  if (!fs.existsSync(inResolved)) {
    throw new Error(`Input file not found: ${inResolved}`);
  }
  const raw = JSON.parse(fs.readFileSync(inResolved, "utf8"));
  if (isEncryptedKeystore(raw)) {
    throw new Error(`Input file ${inResolved} is already an encrypted mux204 keystore`);
  }

  if (opts.payerMode) {
    if (!opts.outPath) {
      throw new Error("seal --payer requires --out <abs-path-outside-repo.enc.json>");
    }
    const outResolved = assertOutsideRepo(opts.outPath, "output payer keystore");
    if (!raw.secretKey) {
      throw new Error("Input payer JSON is missing secretKey field");
    }
    const network = opts.network || (raw.network === "testnet" ? "testnet" : "mainnet");
    const pass = await resolvePassphrase({
      envVar: "MUX204_PAYER_PASSPHRASE",
      promptLabel: `New passphrase for ${path.basename(outResolved)}: `,
      confirm: true,
    });
    const ks = encryptKeystore({
      role: KEYSTORE_ROLES.PAYER,
      network,
      vaultContractId: "",
      publicMeta: { publicKey: raw.publicKey || "" },
      secretPayload: {
        publicKey: raw.publicKey || "",
        secretKey: raw.secretKey,
      },
      passphrase: pass,
    });
    writeMode600Json(outResolved, ks);
    const verified = decryptKeystore(JSON.parse(fs.readFileSync(outResolved, "utf8")), pass);
    if (verified.secretKey !== raw.secretKey) {
      throw new Error("Payer keystore round-trip verification failed");
    }
    if (opts.shredSource) {
      shredFileSync(inResolved);
    }
    console.log(
      JSON.stringify(
        {
          command: "seal",
          mode: "payer",
          network,
          publicKey: raw.publicKey || "",
          outPath: outResolved,
          shreddedSource: opts.shredSource,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (!opts.outDir) {
    throw new Error("seal requires --out-dir <abs-path-outside-repo> (or --payer --out <file>)");
  }
  const outDir = assertOutsideRepo(opts.outDir, "output directory");
  if (!StrKey.isValidContract(raw.vaultContractId || "")) {
    throw new Error("Input vault JSON is missing a valid vaultContractId (C-address)");
  }
  if (!raw.pq44SecretKeyHex || !raw.opPq44IdHex) {
    throw new Error("Input vault JSON is missing required operator secret fields (pq44SecretKeyHex / opPq44IdHex)");
  }
  if (!raw.pq65SecretKeyHex || !raw.pq65HashHex) {
    throw new Error("Input vault JSON is missing required sovereign secret fields (pq65SecretKeyHex / pq65HashHex)");
  }
  if (raw.edSovSecretKey) {
    // Validate classical Ed25519 co-signer seed before writing or shredding.
    const checkEd = Keypair.fromSecret(raw.edSovSecretKey);
    if (checkEd._secretSeed instanceof Uint8Array) checkEd._secretSeed.fill(0);
    if (checkEd._secretKey instanceof Uint8Array) checkEd._secretKey.fill(0);
  }
  const network = opts.network || (raw.network === "testnet" ? "testnet" : "mainnet");
  const vaultContractId = raw.vaultContractId;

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
  const hasColdSecret = Boolean(raw.cold87SecretKeyHex);
  const coldPass = hasColdSecret
    ? await resolvePassphrase({
        envVar: "MUX204_COLD_PASSPHRASE",
        promptLabel: "New passphrase for cold-recovery-ml-dsa-87.enc.json: ",
        confirm: true,
      })
    : "";

  const publicManifest = {
    network,
    vaultContractId,
    sampleW1042: raw.sampleW1042 || "",
    wasmHashHex: raw.wasmHashHex || "",
    deployTxHash: raw.deployTxHash || "",
    pqOnlyMode: Boolean(raw.pqOnlyMode),
    edSovPublicKey: raw.edSovPublicKey || "",
    pq65HashHex: raw.pq65HashHex || "",
    opPq44IdHex: raw.opPq44IdHex || "",
    cold87HashHex: raw.cold87HashHex || "",
  };

  const pubPath = path.join(outDir, "vault-public.json");
  const opPath = path.join(outDir, "operator-ml-dsa-44.enc.json");
  const sovPath = path.join(outDir, "sovereign-hybrid.enc.json");

  writeMode644Json(pubPath, publicManifest);
  writeMode600Json(
    opPath,
    encryptKeystore({
      role: KEYSTORE_ROLES.OPERATOR,
      network,
      vaultContractId,
      publicMeta: { opPq44IdHex: raw.opPq44IdHex || "", pq44PublicKeyHex: raw.pq44PublicKeyHex || "" },
      secretPayload: {
        pq44PublicKeyHex: raw.pq44PublicKeyHex || "",
        pq44SecretKeyHex: raw.pq44SecretKeyHex || "",
        opPq44IdHex: raw.opPq44IdHex || "",
      },
      passphrase: opPass,
    }),
  );
  writeMode600Json(
    sovPath,
    encryptKeystore({
      role: KEYSTORE_ROLES.SOVEREIGN,
      network,
      vaultContractId,
      publicMeta: { edSovPublicKey: raw.edSovPublicKey || "", pq65HashHex: raw.pq65HashHex || "" },
      secretPayload: {
        edSovPublicKey: raw.edSovPublicKey || "",
        edSovSecretKey: raw.edSovSecretKey || "",
        pq65PublicKeyHex: raw.pq65PublicKeyHex || "",
        pq65SecretKeyHex: raw.pq65SecretKeyHex || "",
        pq65HashHex: raw.pq65HashHex || "",
      },
      passphrase: sovPass,
    }),
  );

  // Verify decrypt round-trips byte-for-byte BEFORE ever shredding source
  const opCheck = decryptKeystore(JSON.parse(fs.readFileSync(opPath, "utf8")), opPass);
  if (opCheck.opPq44IdHex !== raw.opPq44IdHex || opCheck.pq44SecretKeyHex !== raw.pq44SecretKeyHex) {
    throw new Error("Operator keystore verification round-trip failed");
  }
  const sovCheck = decryptKeystore(JSON.parse(fs.readFileSync(sovPath, "utf8")), sovPass);
  if (
    sovCheck.pq65HashHex !== raw.pq65HashHex ||
    sovCheck.pq65SecretKeyHex !== raw.pq65SecretKeyHex ||
    sovCheck.edSovSecretKey !== (raw.edSovSecretKey || "")
  ) {
    throw new Error("Sovereign keystore verification round-trip failed");
  }

  const filesWritten = [pubPath, opPath, sovPath];
  if (hasColdSecret) {
    const coldPath = path.join(outDir, "cold-recovery-ml-dsa-87.enc.json");
    writeMode600Json(
      coldPath,
      encryptKeystore({
        role: KEYSTORE_ROLES.COLD,
        network,
        vaultContractId,
        publicMeta: { cold87HashHex: raw.cold87HashHex || "", cold87PublicKeyHex: raw.cold87PublicKeyHex || "" },
        secretPayload: {
          cold87PublicKeyHex: raw.cold87PublicKeyHex || "",
          cold87SecretKeyHex: raw.cold87SecretKeyHex || "",
          cold87HashHex: raw.cold87HashHex || "",
        },
        passphrase: coldPass,
      }),
    );
    const coldCheck = decryptKeystore(JSON.parse(fs.readFileSync(coldPath, "utf8")), coldPass);
    if (
      coldCheck.cold87HashHex !== (raw.cold87HashHex || "") ||
      coldCheck.cold87SecretKeyHex !== raw.cold87SecretKeyHex
    ) {
      throw new Error("Cold keystore verification round-trip failed");
    }
    filesWritten.push(coldPath);
  }

  if (opts.shredSource) {
    shredFileSync(inResolved);
  }

  console.log(
    JSON.stringify(
      {
        command: "seal",
        mode: "vault-split",
        network,
        vaultContractId,
        filesWritten,
        shreddedSource: opts.shredSource,
      },
      null,
      2,
    ),
  );
}

async function handleReconcile(opts, vaultSecrets, secretTracker) {
  const network = resolveNetwork(opts, vaultSecrets);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const vaultId = vaultSecrets.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  const signer = selectSigner(opts.signer, pqOnlyMode, vaultSecrets);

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

    const hasMoreEventPages = (res, seenCursors, fallbackLatestLedger) => {
      const nextCursor = res?.cursor;
      if (!nextCursor || seenCursors.has(nextCursor)) return false;
      const pageEvents = res?.events ?? [];
      if (pageEvents.length >= 100) return true;
      if (/^\d+-/.test(String(nextCursor))) {
        const cursorLedger = BigInt(String(nextCursor).split("-")[0]) >> 32n;
        const rawLatest = res?.latestLedger ?? fallbackLatestLedger;
        const numLatest = Number(rawLatest);
        const targetLatest = Number.isSafeInteger(numLatest) && numLatest > 0 ? BigInt(numLatest) : 0n;
        return targetLatest > 0n && cursorLedger < targetLatest;
      }
      return false;
    };

    const rawEvents = [];
    const seenCursors = new Set();
    let cursor = null;
    let truncated = false;
    const MAX_PAGES = 50;
    for (let page = 0; page < MAX_PAGES; page++) {
      const req = {
        filters: buildCap67DepositFilters({ vaultContractId: vaultId, allowedSacIds }),
        limit: 100,
        ...(cursor ? { cursor } : { startLedger: clampedStart }),
      };
      const eventsRes = await server.getEvents(req);
      const pageEvents = eventsRes.events ?? [];
      rawEvents.push(...pageEvents);
      if (!hasMoreEventPages(eventsRes, seenCursors, latestLedger)) {
        truncated = false;
        break;
      }
      seenCursors.add(eventsRes.cursor);
      cursor = eventsRes.cursor;
      if (page === MAX_PAGES - 1) {
        truncated = true;
      }
    }
    if (truncated) {
      process.stderr.write(
        "Warning: event scan hit 50-page cap before latestLedger; pass --start-ledger closer to deposit ledger.\n",
      );
    }
    const parsed = await parseCap67DepositEvents(rawEvents, {
      vaultContractId: vaultId,
      allowedSacIds,
    });

    const seenRefs = new Set();
    for (const evt of parsed) {
      const refHashHex = bytesToHex(evt.refHash);
      if (seenRefs.has(refHashHex)) continue;
      seenRefs.add(refHashHex);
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

  const payer = await resolveFeePayer(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const seqMap = new Map();
  const results = [];

  for (const p of pending) {
    const txRes = await invokeWithVaultAuth(server, {
      vaultContractId: vaultId,
      payer,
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

async function handleTransferSub(opts, vaultSecrets, secretTracker) {
  if (opts.fromMux === null || opts.toMux === null) {
    throw new Error("transfer-sub requires --from-mux <id> and --to-mux <id>");
  }
  if (opts.assets.length !== 1) {
    throw new Error("transfer-sub requires exactly one --asset <spec>");
  }
  if (opts.amount === null || opts.amount <= 0n) {
    throw new Error("transfer-sub requires positive --amount <stroops>");
  }
  const network = resolveNetwork(opts, vaultSecrets);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const asset = resolveAssetSpec(opts.assets[0], network);
  const vaultId = vaultSecrets.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  const signer = selectSigner(opts.signer, pqOnlyMode, vaultSecrets);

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

  const payer = await resolveFeePayer(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txRes = await invokeWithVaultAuth(server, {
    vaultContractId: vaultId,
    payer,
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

async function handleWithdraw(opts, vaultSecrets, secretTracker) {
  const muxIds = parseMuxIds(opts.muxRaw);
  if (muxIds.length !== 1) throw new Error("withdraw requires exactly one --mux <id>");
  if (opts.assets.length !== 1) throw new Error("withdraw requires exactly one --asset <spec>");
  if (!opts.to) throw new Error("withdraw requires --to <G|M|C|W address>");
  if (opts.amount === null || opts.amount <= 0n) {
    throw new Error("withdraw requires positive --amount <stroops>");
  }
  const network = resolveNetwork(opts, vaultSecrets);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const asset = resolveAssetSpec(opts.assets[0], network);
  const vaultId = vaultSecrets.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  const signer = selectSigner(opts.signer, pqOnlyMode, vaultSecrets, { allowOperator: true });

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

  const payer = await resolveFeePayer(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txRes = await invokeWithVaultAuth(server, {
    vaultContractId: vaultId,
    payer,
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

async function handleSetOperator(opts, vaultSecrets, secretTracker) {
  if (!vaultSecrets.opPq44Id) throw new Error("Keystore missing opPq44IdHex");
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

  const network = resolveNetwork(opts, vaultSecrets);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const asset = resolveAssetSpec(opts.assets[0], network);
  const vaultId = vaultSecrets.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  const signer = selectSigner(opts.signer, pqOnlyMode, vaultSecrets);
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
          opPq44IdHex: bytesToHex(vaultSecrets.opPq44Id),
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

  const payer = await resolveFeePayer(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txRes = await invokeWithVaultAuth(server, {
    vaultContractId: vaultId,
    payer,
    method: "set_operator_policy",
    args: [
      scBytes(vaultSecrets.opPq44Id),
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

async function handleExtendTtl(opts, publicMeta, secretTracker) {
  const network = resolveNetwork(opts, publicMeta);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const vaultId = opts.vault || publicMeta?.vaultContractId || "";
  if (!StrKey.isValidContract(vaultId)) {
    throw new Error("extend-ttl requires --vault <C-address> or --keyfile <path>");
  }
  const assets = (opts.assets.length > 0 ? opts.assets : ["XLM", "USDC"]).map((s) =>
    resolveAssetSpec(s, network),
  );
  const muxIds = parseMuxIds(opts.muxRaw, []);
  const pqKeys = publicMeta?.public?.pq65HashHex
    ? [scBytes(hexToBytes(publicMeta.public.pq65HashHex, "pq65HashHex"))]
    : [];
  const edKeys = publicMeta?.public?.edSovPublicKey
    ? [scBytes(Uint8Array.from(StrKey.decodeEd25519PublicKey(publicMeta.public.edSovPublicKey)))]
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

  const payer = await resolveFeePayer(network, opts, secretTracker, { allowRelayer: false });
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txOpts = { networkPassphrase, inclusionFeeStroops, seqMap: new Map() };
  const results = {};

  results.extendTtl = await submitStandardOp(
    server,
    payer.feePayerKp,
    new Contract(vaultId).call("extend_ttl", scVec(pqKeys), scVec(edKeys), scVec(tokenVals)),
    txOpts,
  );
  if (publicMeta?.public?.opPq44IdHex) {
    results.extendOperatorTtl = await submitStandardOp(
      server,
      payer.feePayerKp,
      new Contract(vaultId).call(
        "extend_operator_ttl",
        scBytes(hexToBytes(publicMeta.public.opPq44IdHex, "opPq44IdHex")),
        scVec(tokenVals),
      ),
      txOpts,
    );
  }
  if (muxIds.length > 0 && assets.length > 0) {
    results.extendSubTtl = [];
    for (const muxId of muxIds) {
      const subRes = await submitStandardOp(
        server,
        payer.feePayerKp,
        new Contract(vaultId).call("extend_sub_ttl", scU64(muxId), scVec(tokenVals)),
        txOpts,
      );
      results.extendSubTtl.push({ muxId: muxId.toString(), ...subRes });
    }
  }
  console.log(JSON.stringify({ command: "extend-ttl", network, vaultContractId: vaultId, results }, null, 2));
}

async function handleLockdown(opts, vaultSecrets, secretTracker) {
  if (!opts.confirmLockdown) {
    throw new Error(
      "Refusing irreversible Q-Day Lockdown without --confirm-irreversible-lockdown flag. This permanently disables all classical Ed25519 sovereigns and operators on this vault.",
    );
  }
  const network = resolveNetwork(opts, vaultSecrets);
  const networkPassphrase = network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
  const vaultId = vaultSecrets.vaultContractId;
  const server = createFailoverRpcServer(resolveRpcUrls(opts, network), { timeout: 20_000 });
  const pqOnlyMode = Boolean(
    await queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  );
  if (pqOnlyMode) {
    throw new Error(`Vault ${vaultId} is already in PQ-only mode.`);
  }
  const signer = selectSigner(opts.signer === "auto" ? "hybrid" : opts.signer, false, vaultSecrets);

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

  const payer = await resolveFeePayer(network, opts, secretTracker);
  const feeStats = await server.getFeeStats();
  const inclusionFeeStroops = selectDynamicFeeStroops(feeStats);
  const txRes = await invokeWithVaultAuth(server, {
    vaultContractId: vaultId,
    payer,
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
    switch (opts.command) {
      case "status": {
        const publicMeta = opts.keyfile ? loadPublicMetaFromKeyfile(opts.keyfile) : null;
        await handleStatus(opts, publicMeta);
        break;
      }
      case "w-address": {
        const publicMeta = opts.keyfile ? loadPublicMetaFromKeyfile(opts.keyfile) : null;
        handleWAddress(opts, publicMeta);
        break;
      }
      case "extend-ttl": {
        const publicMeta = opts.keyfile ? loadPublicMetaFromKeyfile(opts.keyfile) : null;
        await handleExtendTtl(opts, publicMeta, secretTracker);
        break;
      }
      case "keygen-cold":
        await handleKeygenCold(opts, secretTracker);
        break;
      case "seal":
        await handleSeal(opts);
        break;
      case "reconcile": {
        if (!opts.keyfile) throw new Error("reconcile requires --keyfile <abs-path-outside-repo>");
        const vaultSecrets = await loadVaultSecretsForRole(opts.keyfile, secretTracker, {
          action: "reconcile",
          requiredRole: "sovereign",
        });
        await handleReconcile(opts, vaultSecrets, secretTracker);
        break;
      }
      case "transfer-sub": {
        if (!opts.keyfile) throw new Error("transfer-sub requires --keyfile <abs-path-outside-repo>");
        const vaultSecrets = await loadVaultSecretsForRole(opts.keyfile, secretTracker, {
          action: "transfer-sub",
          requiredRole: "sovereign",
        });
        await handleTransferSub(opts, vaultSecrets, secretTracker);
        break;
      }
      case "withdraw": {
        if (!opts.keyfile) throw new Error("withdraw requires --keyfile <abs-path-outside-repo>");
        const requiredRole = opts.signer === "operator44" ? "any" : "sovereign";
        const meta = loadPublicMetaFromKeyfile(opts.keyfile);
        const allowAutoOperator = opts.signer === "auto" && meta.role === KEYSTORE_ROLES.OPERATOR;
        const vaultSecrets = await loadVaultSecretsForRole(opts.keyfile, secretTracker, {
          action: "withdraw",
          requiredRole: allowAutoOperator ? "any" : requiredRole,
        });
        await handleWithdraw(opts, vaultSecrets, secretTracker);
        break;
      }
      case "set-operator": {
        if (!opts.keyfile) throw new Error("set-operator requires --keyfile <abs-path-outside-repo>");
        const vaultSecrets = await loadVaultSecretsForRole(opts.keyfile, secretTracker, {
          action: "set-operator",
          requiredRole: "sovereign",
        });
        await handleSetOperator(opts, vaultSecrets, secretTracker);
        break;
      }
      case "lockdown": {
        if (!opts.confirmLockdown) {
          throw new Error(
            "Refusing irreversible Q-Day Lockdown without --confirm-irreversible-lockdown flag. This permanently disables all classical Ed25519 sovereigns and operators on this vault.",
          );
        }
        if (!opts.keyfile) throw new Error("lockdown requires --keyfile <abs-path-outside-repo>");
        const vaultSecrets = await loadVaultSecretsForRole(opts.keyfile, secretTracker, {
          action: "lockdown",
          requiredRole: "sovereign",
        });
        await handleLockdown(opts, vaultSecrets, secretTracker);
        break;
      }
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
