# `mux204` End-to-End Integration Guide

Complete standalone reference for integrating **`mux204`** (`CAP-0084` W-address sub-accounts, `CAP-0067` deposit reconciliation, `CAP-0087` native FIPS 204 `ML-DSA`, and `CAP-0088` millisecond ledger clocks) into any Stellar wallet, passkey identity app, payment checkout, anchor, or merchant treasury.

> **Prototype & Boundary Notice:** `mux204` targets `soroban-sdk 30.0.0` (`wasm32v1-none`) and has **not** undergone a third-party external security audit. Under Protocol 30, outer Layer-1 fee-payer envelopes remain classical Ed25519; treasury principal and policy changes are enforced inside `__check_auth` via NIST FIPS 204 `ML-DSA`.

---

## 1. Pinned Contract Artifacts & Canonical SACs

Verify every deployment against the exact compiled bytecode before submitting transactions:

| Item | Value |
| --- | --- |
| Contract binary | `apps/web/public/mux204.wasm` (`39,753` B, `wasm32v1-none`) |
| WASM SHA-256 | `0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5` |
| Testnet XLM SAC | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` |
| Testnet USDC SAC | `CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA` |
| Mainnet XLM SAC | `CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA` |
| Mainnet USDC SAC | `CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75` |

Configure RPC failover once with `@mux204/sdk`:

```js
import { xdr } from "@stellar/stellar-sdk";
import { createFailoverRpcServer } from "@mux204/sdk";

export const WASM_SHA256 =
  "0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5";

const server = createFailoverRpcServer([
  "https://mainnet.sorobanrpc.com",
  "https://rpc.lightsail.network",
  "https://stellar.api.onfinality.io/public",
]);

// Confirm the pinned WASM bytecode is already uploaded on-chain (saves upload fees).
export async function isWasmUploaded(rpcServer, hashHex = WASM_SHA256) {
  const key = xdr.LedgerKey.contractCode(
    new xdr.LedgerKeyContractCode({ hash: Buffer.from(hashHex, "hex") }),
  );
  const res = await rpcServer.getLedgerEntries(key);
  return (res?.entries?.length ?? 0) > 0;
}
```

---

## 2. Deterministic Vault Prediction & Zero-Keyfile Derivation

`mux204` vaults require **no database and no stored keyfiles**. Derive a user's C-address vault and in-memory `DerivedVaultKeySuite` deterministically from their owner identifier, network passphrase, and slot (`0..9`):

```js
import { Networks } from "@stellar/stellar-sdk";
import { deriveVaultSalt, predictVaultContractId } from "@mux204/sdk";

const networkPassphrase = Networks.PUBLIC; // or Networks.TESTNET
const salt = await deriveVaultSalt({
  networkPassphrase,
  walletAddress: ownerAddress,
  vaultSlot: 0,
});
const predictedVaultId = await predictVaultContractId({
  networkPassphrase,
  walletAddress: ownerAddress,
  vaultSlot: 0,
  salt,
});
```

### Choose a Derivation Pattern

| Pattern | SDK Function | Best For |
| --- | --- | --- |
| **A1. Standalone Passkey `PRF` (Zero Passphrase)** | `deriveVaultKeySuiteFromSymmetricEntropy` | Passkey identity providers that already expose a 32-byte WebAuthn `PRF` (`HMAC-SHA-256`) secret |
| **A2. Dual-Factor Wallet + Passkey `PRF` (Zero Passphrase)** | `deriveVaultKeySuiteFromSep53AndPrf` (Varial/Freighter) or `deriveVaultKeySuiteFromManageDataAndPrf` (LOBSTR) | Browser apps pairing a Stellar wallet signature with a WebAuthn `PRF` passkey |
| **B1. Wallet + PQ Passphrase (Portable Fallback)** | `deriveVaultKeySuiteFromEntropy` or `deriveVaultKeySuiteFromManageDataTx` | Non-PRF environments or cross-domain recovery (`>= 12`-char passphrase, `600,000` PBKDF2-SHA-512 rounds) |
| **B2. Non-Stellar / Custom Signer Adapter** | `deriveVaultKeySuiteFromRawEntropy` | Implementing `Mux204WalletAdapter` for EVM, Solana, or custom hardware signers |

> **LOBSTR Signer network note:** LOBSTR Signer Extension ignores app `networkPassphrase` hints and signs on whichever network is active inside the extension. If local `manageData` verification fails, prompt the user to switch LOBSTR Signer to the matching network (Stellar Mainnet / Testnet) and retry.

**Standalone Passkey `PRF` example (Pattern A1):**

```js
import { ENTROPY_DOMAINS, deriveVaultKeySuiteFromSymmetricEntropy } from "@mux204/sdk";

// prfOutputBytes: 32-byte Uint8Array returned by WebAuthn PRF on a STABLE rpId.
const suite = await deriveVaultKeySuiteFromSymmetricEntropy({
  ownerId: userStableId,          // e.g., Stellar G-address or passkey user handle (no delimiter chars)
  symmetricEntropyBytes: prfOutputBytes,
  networkPassphrase,
  vaultSlot: 0,
  entropyDomain: ENTROPY_DOMAINS.PASSKEY_PRF, // Keep constant across releases
  coldRecoveryHashHex: offlineColdHashHex,    // Strongly recommended on Mainnet (see Section 6)
  deployerAddress: feePayerGAddress,          // Optional; lets SDK compute predicted suite.vaultId
});
```

> **WebAuthn `PRF` Portability Rule:** WebAuthn `PRF` outputs are cryptographically bound to the authenticator's **`rpId`** (domain). Keep `rpId` and `entropyDomain` stable across app versions, and **always attach an offline `ML-DSA-87` `coldRecoveryHashHex`** on real Mainnet vaults so long-term recovery never depends on a single domain name.

### Mandatory In-Memory Key Lifecycle

1. Store `suite` strictly in module-closure RAM — never write `suite`, `prfOutputBytes`, seeds, or secret keys to `localStorage`, `sessionStorage`, IndexedDB, logs, or `window`.
2. Call `suite.zeroize()` on disconnect, explicit lock, inactivity timeout (recommended: 5 minutes), account/network/slot switch, and `window.addEventListener("pagehide", ...)`.
3. Only public identifiers (`vaultId`, `pq65HashHex`, `opPq44IdHex`, `cold87HashHex`, and WebAuthn `credentialId`) may be cached client-side.

---

## 3. One-Transaction Vault Deployment (`CAP-0058` Constructor)

Instantiate the uploaded WASM using `buildCreateVaultOperation`, which encodes the exact 5-argument `mux204::__constructor(init_ed_pk, init_pq_scheme, init_pq_pk, cold_recovery_hash, reconciler)`:

```js
import { Account, BASE_FEE, TransactionBuilder } from "@stellar/stellar-sdk";
import { buildCreateVaultOperation } from "@mux204/sdk";

const createOp = buildCreateVaultOperation({
  deployerAddress: feePayerGAddress,
  wasmHashHex: WASM_SHA256,
  salt,
  edSovPk32: suite.edSovPk32,
  pq65Pk: suite.pq65.publicKey,
  coldRecoveryHash32: suite.cold87Hash,
  reconcilerAddress: optionalReconcilerGOrC || null, // Non-withdrawing attribution helper
});

const tx = new TransactionBuilder(new Account(feePayerGAddress, currentSeq), {
  fee: BASE_FEE,
  networkPassphrase,
})
  .addOperation(createOp)
  .setTimeout(30)
  .build();
```

Prepare/assemble via Soroban RPC (`server.prepareTransaction(tx)`), sign with the outer fee-payer wallet or relayer, and submit. After confirmation, verify on-chain instance WASM hash and persistent keys (`DataKey::Sovereign(0, pq65Hash)` and `DataKey::ClassicalSovereign(0, edSovPk32)`) before accepting Mainnet deposits.

---

## 4. Receiving Deposits & Checkout (`CAP-0084` W-address + `CAP-0067`)

### Generate Per-User or Per-Order W-addresses

Assign each user, invoice, or order a unique unsigned 64-bit integer `mux_id`:

```js
import { decodeMuxedContractAddress, encodeMuxedContractAddress } from "@mux204/sdk";

const invoiceWAddress = encodeMuxedContractAddress(vaultId, 1042n);
// 69-char W-address StrKey (0xB0 + 32 B contract hash + 8 B BE mux_id + CRC16)
const decoded = decodeMuxedContractAddress(invoiceWAddress);
// { contractId: vaultId, muxId: 1042n, versionByte: 0xB0, versionPrefix: "W", ... }
```

### Important Payment Rail Constraint

- **Use Soroban SAC `transfer` (or `mux204::deposit_muxed`)** when sending to a W-address. Classic `Operation.payment` envelopes cannot target W-address StrKeys directly.
- When calling `mux204::deposit_muxed(from, to_w, token, amount)`, the contract passes the un-muxed vault C-address to `SAC.transfer` so passive `CAP-0067` reconciliation can **never** double-count an atomic deposit.

### Paginated `CAP-0067` Event Scanning & Reconciliation

Follow Soroban RPC TOID cursors across empty pages (bounded by a max ledger lookback) and fail closed through `buildCap67DepositFilters` + `classifyCap67DepositEvent`:

```js
import { Address, Contract, xdr } from "@stellar/stellar-sdk";
import { buildCap67DepositFilters, parseCap67DepositEvents } from "@mux204/sdk";

const filters = buildCap67DepositFilters({
  vaultContractId: vaultId,
  allowedSacIds: [xlmSacId, usdcSacId],
});

let cursor = undefined;
const rawEvents = [];
for (let page = 0; page < 20; page++) {
  const res = await server.getEvents(
    cursor ? { cursor, filters, limit: 100 } : { startLedger, filters, limit: 100 },
  );
  if (res.events?.length) rawEvents.push(...res.events);
  if (!res.cursor || res.cursor === cursor || !res.events?.length) {
    // Advance only when RPC returns a new cursor; stop on cycle or end of range.
    if (!res.cursor || res.cursor === cursor || Number(res.latestLedger) <= startLedger) break;
  }
  cursor = res.cursor;
}

const deposits = await parseCap67DepositEvents(rawEvents, {
  vaultContractId: vaultId,
  allowedSacIds: [xlmSacId, usdcSacId],
});

const vault = new Contract(vaultId);
for (const d of deposits) {
  // Check read-only is_attributed(ref_hash) first to skip already-reconciled deposits.
  const attrOp = vault.call(
    "attribute_unallocated",
    Address.fromString(d.sacContractId).toScVal(),
    xdr.ScVal.scvU64(xdr.Uint64.fromString(d.muxId.toString())),
    // i128 amount & BytesN<32> d.refHash
  );
  // Submit via configured reconciler or sovereign signer.
}
```

> **Production RPC scaling tip:** On busy Mainnet RPCs, bound each `getEvents` window to `<= 1,500` ledgers (scanning backwards in chunks with exclusive `endLedger`) to avoid upstream HTTP `502` timeouts, and offer an O(1) 1-ledger lookup (`getTransaction(txHash)` → `getEvents({ startLedger: ledger, endLedger: ledger + 1 })`) as an instant fallback.

### Checking 1:1 On-Chain Solvency

Always compare the vault's live SAC balance against `total_allocated(token)`:

$$\text{unallocated} = \text{SAC.balance}(\text{vaultId}) - \text{total\_allocated}(\text{token}) \ge 0$$

If an issuer executes a clawback on a regulated asset (`AUTH_REVOCABLE | AUTH_CLAWBACK_ENABLED`), `SAC.balance` drops below `total_allocated`, and a sovereign settles the deficit monotonically via `reconcile_clawback(token, mux_id, amount)` bounded by `total_allocated - SAC.balance`.

---

## 5. Contract Entrypoints, Operator Limits & Two-Pass Signing

### Core Contract Methods (`crates/mux204/src/lib.rs`)

| Method | Auth | Key Arguments |
| --- | --- | --- |
| `__constructor` | Deployer | `(init_ed_pk: BytesN<32>, init_pq_scheme: PqScheme, init_pq_pk: Bytes, cold_recovery_hash: BytesN<32>, reconciler: Option<Address>)` |
| `deposit_muxed` | `from` | `(from: Address, to: MuxedAddress, token: Address, amount: i128)` |
| `attribute_unallocated` | Reconciler / Sovereign | `(token: Address, mux_id: u64, amount: i128, ref_hash: BytesN<32>)` |
| `withdraw_from_sub` | Sovereign or Operator | `(mux_id: u64, token: Address, to: MuxedAddress, amount: i128)` |
| `transfer_sub` | Sovereign or Operator | `(from_mux_id: u64, to_mux_id: u64, token: Address, amount: i128)` |
| `sweep_unallocated` | Sovereign | `(token: Address, to: MuxedAddress, amount: i128)` |
| `reallocate_sub` | Sovereign | `(from_mux_id: u64, to_mux_id: u64, token: Address, amount: i128)` |
| `reconcile_clawback` | Sovereign | `(token: Address, mux_id: u64, amount: i128)` |
| `set_operator` | Sovereign | `(scheme: OperatorScheme, pub_key: Bytes) -> BytesN<32>` |
| `set_operator_policy` | Sovereign | `(op_id: BytesN<32>, token: Address, per_tx_cap: i128, daily_cap: i128, valid_until_ts: u64)` |
| `revoke_operator` | Sovereign | `(op_id: BytesN<32>)` — `O(1)` generation increment wipes old policy & spend |
| `set_reconciler` | Sovereign | `(reconciler: Option<Address>)` |
| `activate_pq_only_mode` | Sovereign / Cold | `()` — irreversible one-way switch disabling all classical Ed25519 signers |
| `propose_upgrade` / `execute_upgrade` / `cancel_upgrade` / `freeze_upgrades` | Sovereign | `7`-day (`604,800s`) timelock (`#37 UpgradeTimelocked` before maturity) |
| `execute_cold_recovery` | Cold `ML-DSA-87` | `(new_ed_pk: Option<BytesN<32>>, new_pq_scheme: PqScheme, new_pq_pk: Bytes, new_cold_hash: Option<BytesN<32>>, lock_pq_only: bool)` |
| `extend_ttl` / `extend_operator_ttl` / `extend_sub_ttl` | Permissionless | Adaptive `max_ttl()` renewal helpers |
| `sub_balance` / `total_allocated` / `unallocated_balance` / `is_attributed` / `pq_only_mode` / `signer_epoch` / `sovereign_count` / `upgrades_frozen` / `operator_spent` | Read-only | Direct simulation queries (no signature or fee required) |

### Signing Mode Matrix

| Vault Posture | Signer Role | Encoder |
| --- | --- | --- |
| `pq_only_mode == false` (default) | Sovereign | `encodeHybridSig(edPk32, edSig64, pqPkHash32, mlDsa65Sig)` |
| `pq_only_mode == true` | Sovereign | `encodeSovereignMlDsaSig(pqPkHash32, mlDsa65Sig)` |
| Either (pre- or post-lockdown) | Daily Ops (`ML-DSA-44`) | `encodeOperatorMlDsa44Sig(opId32, mlDsa44Sig)` |
| `pq_only_mode == false` only | Daily Ops (`Ed25519`) | `encodeOperatorEd25519Sig(opId32, edSig64)` |
| Emergency recovery | Offline `ML-DSA-87` root | `encodeColdRecoveryWitnessSig("MlDsa87", rawPk2592, mlDsa87Sig)` |

### Executing Two-Pass Enforcing Transactions & Error Unwrapping

Always route `mux204` invocations through `submitOperations` (or `prepareAndSignPqTransaction`). Do **not** overwrite Pass-1 `sorobanData` before running Pass 2 (`enforce`).

```js
import { Address, Contract, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import {
  CTX_OPERATOR,
  MUX204_ERROR_NAMES,
  RestoreRequiredError,
  encodeOperatorMlDsa44Sig,
  extractContractErrorCode,
  signMlDsa,
  submitOperations,
} from "@mux204/sdk";

const vault = new Contract(vaultId);
const op = vault.call(
  "withdraw_from_sub",
  xdr.ScVal.scvU64(xdr.Uint64.fromString("1042")),
  Address.fromString(usdcSacId).toScVal(),
  new xdr.MuxedAddress(...).toScVal(), // Or Address.fromString(destGOrC).toScVal()
  nativeToScVal(1_000_000n, { type: "i128" }), // 0.10 USDC (7 decimals)
);

try {
  const result = await submitOperations([op], {
    server,
    sourceAccount: feePayerAccount, // Fresh sequence loaded from RPC
    vaultContractId: vaultId,
    networkPassphrase,
    signFeePayerTx,                 // Browser wallet or stateless fee relayer
    signPayload: (payload32) =>
      encodeOperatorMlDsa44Sig(
        suite.opPq44Id,
        signMlDsa("MlDsa44", payload32, suite.pq44.secretKey, CTX_OPERATOR),
      ),
  });
  if (result.status !== "confirmed") {
    throw new Error(`Status ${result.status} (txHash=${result.txHash}): ${result.error}`);
  }
} catch (err) {
  if (err instanceof RestoreRequiredError) {
    // Submit Soroban archival restore transaction for err.restorePreamble, then retry.
  }
  const code = err?.contractErrorCode ?? extractContractErrorCode(err?.rawEvents);
  const name = code != null ? MUX204_ERROR_NAMES[code] : null;
  console.error({ code, name, message: err.message });
}
```

Common custom `__check_auth` error codes recovered from `DiagnosticEvent` XDR:
- `#4 DirectExternalCallForbidden` — attempted external `SAC.transfer(vault, ...)` bypass.
- `#6 InvalidSigner` — unknown key or revoked prior-epoch signer after cold recovery.
- `#8 PqOnlyModeActive` — classical Ed25519 signer used after `activate_pq_only_mode()`.
- `#9 HybridRequired` — pure `SovereignMlDsa` used before `activate_pq_only_mode()`.
- `#13 PerTxCapExceeded` — operator payout exceeded `per_tx_cap` (or same-ledger burst limit).
- `#37 UpgradeTimelocked` — `execute_upgrade()` called before 7-day (`604,800s`) delay elapsed.

---

## 6. Production Operations & Security Checklist

1. **Offline Cold Recovery Root (`ML-DSA-87`):** Generate off-network via `npm run vault:ops -- keygen-cold`, store the encrypted mode-`0600` keystore offline, and pass **only** the 32-byte SHA-256 hex digest (`coldRecoveryHashHex`) at vault deployment.
2. **Role-Separated Fee Paying:** Keep only a minimal XLM fee float on the outer Ed25519 fee-payer account, or deploy the optional stateless Cloudflare Worker relayer in [`examples/gas-relayer/`](../examples/gas-relayer/README.md) (strict `ADDRESS` auth allowlist, zero `SOURCE_ACCOUNT`, hard fee cap, finite `timeBounds`).
3. **Adaptive TTL Maintenance:** Run permissionless `extend_ttl`, `extend_operator_ttl`, and `extend_sub_ttl` calls periodically so instance and persistent entries stay live under `CAP-0088` variable ledger speeds.
4. **Local CLI Management:** Use `npm run vault:ops -- --help` for encrypted `scrypt` + `AES-256-GCM` keystore operations (`status`, `w-address`, `reconcile`, `transfer-sub`, `withdraw`, `set-operator`, `extend-ttl`, `keygen-cold`, `seal`, and gated `lockdown`).
5. **Audit Before High TVL:** `mux204` is an unaudited prototype; complete an independent smart-contract and cryptography review before holding significant Mainnet value.

---

## 7. Dual-Rail Checkout & Naming Integration Pattern

Applications and naming registries that already route **classic G-address rails** (cross-chain bridges/solvers, legacy `SEP-0007` payment URIs, or un-muxed settlement APIs) should **not** overwrite a merchant's single classic address field with a `mux204` vault C-address.

1. **Separate Optional Vault Pointer:** Store the `mux204` vault contract ID (C-address, validated strictly via `StrKey.isValidContract` — never a pre-muxed W-address or classic G-address/M-address) in a dedicated optional record alongside the existing classic G-address (e.g., `pay_vault_address` next to `pay_address`).
2. **Legacy Single-Rail Compatibility:** If an integration only has the vault pointer in the primary address field (C-address or W-address), treat the classic G-address rail as absent rather than falling back silently to an account owner key.
3. **Single Unified Checkout Sheet:** Route direct Stellar `CAP-0084` W-address SAC transfers to the vault C-address (deriving a deterministic per-order `mux_id` and omitting classic `MEMO_TEXT`), while routing cross-chain bridges and `SEP-0007` QR flows to the un-muxed classic G-address inside the same checkout session.
4. **Rail-Locked Settlement Verification:** Never sum inbound transfers across C-addresses and G-addresses in one transaction. Verify C-address vault settlements strictly by matching `CAP-0067` `to_muxed_id === expectedMuxedId` (rejecting un-muxed C-address transfers that only carry an outer `MEMO_TEXT`), and verify classic G-address settlements by exact `MEMO_TEXT` or M-address `muxedId`.
