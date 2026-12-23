# `@mux204/sdk`

TypeScript-typed ESM SDK (`v0.1.0`, `MIT OR Apache-2.0`) for **mux204** on Stellar Protocol 30 (`CAP-0084`, `CAP-0067`, `CAP-0087`, `CAP-0088`).

> **Prototype notice:** Targets `soroban-sdk 30.0.0` (`wasm32v1-none`) and `@stellar/stellar-sdk@^17.5.0`. This package has **not** undergone a third-party external security audit.

## Requirements & Installation

- **Runtime:** `Node.js >= 22.12.0` or modern ES2022 browser
- **Peer dependency:** `@stellar/stellar-sdk@^17.5.0`
- **Runtime dependency:** `@noble/post-quantum@^0.5.4`

From the `mux204` workspace root:

```bash
npm install
npm run test:sdk       # 25 unit + FIPS 204 golden-vector tests
npm run typecheck:sdk  # Strict NodeNext check against types/index.d.ts
```

When vendoring or linking in another workspace, depend on `packages/sdk` (`@mux204/sdk`) alongside `@stellar/stellar-sdk@^17.5.0` and `@noble/post-quantum@^0.5.4`.

---

## Exported API Surface

All exports match [`types/index.d.ts`](./types/index.d.ts) and [`src/index.js`](./src/index.js) verbatim.

### 1. FIPS 204 `ML-DSA` & `VaultSignature` XDR Encoders (`mldsa.js`)

| Export | Purpose |
| --- | --- |
| `PQ_SCHEME`, `OPERATOR_SCHEME`, `ML_DSA_SIZES` | Scheme IDs (`MlDsa44: 0`, `MlDsa65: 1`, `MlDsa87: 2`; `Ed25519: 0`, `MlDsa44: 1`) and byte lengths |
| `CTX_SOVEREIGN`, `CTX_OPERATOR`, `CTX_COLD_RECOVERY` | Domain-separation context bytes (`mux204:v1:*`) passed to FIPS 204 `sign`/`verify` |
| `normalizePqScheme`, `getMlDsaAlg` | Resolve scheme ID/name to `@noble/post-quantum` algorithm object |
| `keygenMlDsa`, `signMlDsa`, `verifyMlDsa` | Deterministic keygen (from 32-byte seed), context-bound signing, and verification |
| `encodeHybridSig(edPk32, edSig64, pqPkHash32, pqSig)` | Encodes `VaultSignature::Hybrid` (required when `pq_only_mode == false`) |
| `encodeSovereignMlDsaSig(pqPkHash32, pqSig)` | Encodes `VaultSignature::SovereignMlDsa` (used when `pq_only_mode == true`) |
| `encodeOperatorMlDsa44Sig(opId32, pqSig)` | Encodes `VaultSignature::OperatorMlDsa44` for spend-capped daily payouts |
| `encodeOperatorEd25519Sig(opId32, edSig64)` | Encodes `VaultSignature::OperatorEd25519` (pre-lockdown only; `#8` after switch) |
| `encodeColdRecoveryWitnessSig(scheme, rawPk, pqSig)` | Encodes `VaultSignature::ColdRecoveryWitness` for hash-committed `ML-DSA-87` recovery |

### 2. Two-Pass Enforcing Simulation & Error Decoding (`sim.js`)

| Export | Purpose |
| --- | --- |
| `createFailoverRpcServer(urls, opts?)` | Multi-URL `rpc.Server` wrapper retrying transient `503`/network errors and aborting on `400` |
| `prepareAndSignPqTransaction(opts)` | Pass 1 (`record`) -> `signPayload(payload32)` -> Pass 2 (`enforce`) without mutating Pass-1 `sorobanData` |
| `extractContractErrorCode(rawEvents?)` | Recovers custom `__check_auth` `Error(Contract, #N)` code from `DiagnosticEvent` XDR frames |
| `MUX204_ERROR_NAMES` | Maps every contract error discriminant `1..=40` to its exact Rust variant name |
| `RestoreRequiredError` | Thrown when Pass 2 reports `restorePreamble` so callers can submit archival restoration first |

### 3. `CAP-0084` W-address StrKey & `CAP-0067` Deposit Reconciliation (`cap67.js`)

| Export | Purpose |
| --- | --- |
| `encodeMuxedContractAddress(contractId, muxId)` | Encodes `(C-address, u64)` to a 69-char W-address StrKey (`0xB0` + 32 B hash + 8 B BE `mux_id` + CRC16) |
| `decodeMuxedContractAddress(wAddress)` | Validates checksum and extracts `{ contractId, muxId, versionByte, versionPrefix, crc16Hex, ... }` |
| `buildCap67DepositFilters({ vaultContractId, allowedSacIds })` | Builds strict Soroban RPC `EventFilter[]` for allowlisted SAC `transfer`/`mint` events |
| `classifyCap67DepositEvent(evt, opts)` | Fail-closed classifier returning `{ accepted: true, deposit }` or `{ accepted: false, reason }` |
| `parseCap67DepositEvents(events, opts)` | Filters and normalizes a batch of RPC events into deduplicable `Cap67Deposit[]` |
| `computeAttributionRefHash({ txHash, eventId })` | Returns `sha256(txHash:eventId)` 32-byte replay-protection key for `attribute_unallocated` |

### 4. `CAP-0088` Millisecond Clock & Draft SEP-43 Submission (`cap88.js`, `wallet.js`)

| Export | Purpose |
| --- | --- |
| `extractCloseTimeMs(headerInput)` | Decodes `LedgerHeaderHistoryEntry` XDR (`signedMs`, `emptyTxSetMs`, or legacy fallback) to `{ closeTimeMs, hasMillisecondPrecision, rawCloseTimeSec }` |
| `submitOperations(operations, opts)` | Runs two-pass signing, attaches `feePayerKeypair` or `signFeePayerTx`, precomputes `txHash`, submits, and returns `{ status, txHash, ledger?, prepared?, error? }` |

### 5. Deterministic Vault Prediction, Derivation & Wallet Adapters (`derive.js`)

| Export | Purpose |
| --- | --- |
| `ENTROPY_DOMAINS` | Domain tags: `SEP53`, `MANAGE_DATA_V1`, `PASSKEY_PRF`, `SEP53_PRF`, `MANAGE_DATA_PRF` |
| `PQ_DERIVATION_MIN_PASSPHRASE_LENGTH`, `DEFAULT_PQ_PBKDF2_ITERATIONS` | Passphrase fallback constants (`>= 12` chars, `600,000` PBKDF2-SHA-512 rounds) |
| `deriveVaultSalt({ networkPassphrase, walletAddress, vaultSlot? })` | Deterministic 32-byte `CREATE_CONTRACT` salt for slots `0..9` |
| `predictVaultContractId({ networkPassphrase, walletAddress, vaultSlot?, salt? })` | Predicts the exact C-address contract ID before deployment |
| `buildCreateVaultOperation(opts)` | Builds the 5-arg `CAP-0058` `createCustomContract` operation with `mux204.__constructor` |
| `buildPqDerivationChallenge`, `canonicalizeSep53Signature` | Origin-free SEP-0053 challenge builder and signature canonicalizer/verifier |
| `buildManageDataEntropyTx`, `verifyManageDataEntropySignature` | Triple-layer unbroadcastable `manageData` entropy challenge (`seq = 0`, `fee = 0`, expired 1970) |
| `deriveVaultKeySuiteFromSep53AndPrf(opts)` | Zero-passphrase dual-factor derivation (SEP-0053 wallet sig + WebAuthn `PRF`) |
| `deriveVaultKeySuiteFromManageDataAndPrf(opts)` | Zero-passphrase dual-factor derivation (`manageData` sig + WebAuthn `PRF`) |
| `deriveVaultKeySuiteFromSymmetricEntropy(opts)` | Zero-passphrase derivation from a standalone 32-byte symmetric source (e.g., WebAuthn `PRF` output) |
| `deriveVaultKeySuiteFromEntropy(opts)` | Portable fallback: SEP-0053 wallet sig + PQ passphrase |
| `deriveVaultKeySuiteFromManageDataTx(opts)` | Portable fallback: `manageData` sig + PQ passphrase |
| `deriveVaultKeySuiteFromRawEntropy(opts)` | Generic adapter path for non-Stellar signers implementing `Mux204WalletAdapter` |

### 6. Utilities (`utils.js`)

- `bytesToHex(bytes)` — lowercase hex encoder for `Uint8Array`.
- `sha256Bytes(input)` — WebCrypto SHA-256 helper for `Uint8Array | string`.

---

## Minimal Examples

### Encode a W-address Deposit & Parse `CAP-0067` Events

```js
import {
  buildCap67DepositFilters,
  encodeMuxedContractAddress,
  parseCap67DepositEvents,
} from "@mux204/sdk";

const wAddr = encodeMuxedContractAddress(vaultId, 1042n);
const filters = buildCap67DepositFilters({
  vaultContractId: vaultId,
  allowedSacIds: [xlmSacId, usdcSacId],
});
const { events } = await server.getEvents({ startLedger, filters, limit: 100 });
const deposits = await parseCap67DepositEvents(events, {
  vaultContractId: vaultId,
  allowedSacIds: [xlmSacId, usdcSacId],
});
```

### Derive In-Memory Keys & Execute a Payout (Zeroizing Afterward)

```js
import { Contract, xdr } from "@stellar/stellar-sdk";
import {
  CTX_SOVEREIGN,
  deriveVaultKeySuiteFromSymmetricEntropy,
  encodeHybridSig,
  signMlDsa,
  submitOperations,
} from "@mux204/sdk";

const suite = await deriveVaultKeySuiteFromSymmetricEntropy({
  ownerId: ownerIdentifier,
  symmetricEntropyBytes: prfOutputBytes, // 32-byte WebAuthn PRF output
  networkPassphrase,
  vaultSlot: 0,
  entropyDomain: "passkey-prf",
  coldRecoveryHashHex: offlineColdHashHex, // Recommended for Mainnet vaults
  deployerAddress: feePayerAddress,
});

try {
  const vault = new Contract(vaultId);
  const op = vault.call(
    "withdraw_from_sub",
    xdr.ScVal.scvU64(xdr.Uint64.fromString("1042")),
    /* token, to, amount ScVals */
  );
  const res = await submitOperations([op], {
    server,
    sourceAccount,
    vaultContractId: vaultId,
    networkPassphrase,
    signFeePayerTx,
    signPayload: (payload32) =>
      encodeHybridSig(
        suite.edSovPk32,
        suite.edSovKp.sign(payload32),
        suite.pq65Hash,
        signMlDsa("MlDsa65", payload32, suite.pq65.secretKey, CTX_SOVEREIGN),
      ),
  });
  console.log(res.status, res.txHash);
} finally {
  suite.zeroize();
}
```

See [`docs/INTEGRATION.md`](../../docs/INTEGRATION.md) for the complete end-to-end integration playbook (deployment, event pagination, solvency verification, operator limits, error handling, and production operations).
