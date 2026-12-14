# ADR-003: Two-Pass Enforcing Simulation and Diagnostic Contract Error Decoding

- **Status**: Accepted and verified on live Stellar Testnet (`2026-12-14`)
- **Context**: Custom Soroban smart accounts implementing `__check_auth` with variable-size FIPS 204 ML-DSA signatures (`2,420`–`4,627` bytes) cannot rely on single-pass `simulateTransaction` in recording mode.

## Problem

1. **Recording Mode Skips `__check_auth`**: In `record` mode, Soroban Host substitutes an emulated placeholder footprint (`512` bytes) and never executes the account contract's `__check_auth` function. Submitted transactions assembled directly from Pass 1 fail on-chain with under-metered CPU instructions, missing WASM verification cost, and mis-sized `signature` XDR bandwidth.
2. **`assembleTransaction` Auth Preservation and Expiration Zero-Trap**: SDK builders fail or trigger auth failures if `signatureExpirationLedger` remains `0` or if `authorizeEntry` receives raw bytes for a `C...` contract credential instead of `{ signatureScVal }`.
3. **Top-Level Error Flattening (`Error(Auth, InvalidAction)`)**: Live Testnet runs showed that when `__check_auth` returns a typed contract error (`Error::DirectExternalCallForbidden = #4`, `Error::PqOnlyModeActive = #8`, `Error::PerTxCapExceeded = #13`, `Error::InvalidSigner = #6`), RPC returns only `"HostError: Error(Auth, InvalidAction)"` in `rawSim.error`, burying the contract error code inside `DiagnosticEvent` XDR frames.

## Decision

Implement `prepareAndSignPqTransaction` in `packages/sdk/src/sim.js` as a strict four-stage pipeline:

1. **Pass 1 (`record`)**: Discover the invocation auth tree (`sim1.result.auth`) and `latestLedger`. Compute `validUntilLedger = latestLedger + lead` (strictly positive).
2. **Typed `VaultSignature` Authorization**: Sign every credential node matching `vaultContractId` via `authorizeEntry(entry, async (_preimage, payload32) => ({ signatureScVal }), validUntilLedger, networkPassphrase)` where `signatureScVal` is a domain-separated `VaultSignature` ScVal (`scvVec([scvSymbol(variant), ...])`).
3. **Pass 2 (`enforce`)**: Rebuild the transaction carrying the signed auth entries and execute `server._simulateTransaction(signedTx, undefined, "enforce")`. Soroban Host runs the full WASM `__check_auth` path, including host `ml_dsa_*_verify`, measuring exact CPU (`4.10M`–`6.91M` instructions), ledger read/write footprint, and `minResourceFee`.
4. **Diagnostic Error Decoding & Safe Assembly**: If Pass 2 fails, `extractContractErrorCode(rawSim2.events)` parses `xdr.DiagnosticEvent` topics (`["error", { type: "contract", code }]`) and surfaces `[Error(Contract, #N)]` directly on the thrown Error. Otherwise `rpc.assembleTransaction(signedTx, rawSim2)` updates `sorobanData` and fees while verifying `finalTx.operations[0].auth` retains every non-void `signatureScVal`.

## Consequences

- Every `mux204` invocation carries verified Pass-2 CPU, bandwidth, and storage fees before `sendTransaction` or wallet confirmation.
- Callers get actionable contract error diagnostics (`#4`, `#6`, `#8`, `#13`) pre-flight instead of opaque `Error(Auth, InvalidAction)`.
