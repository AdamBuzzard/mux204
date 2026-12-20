# Stateless Zero-Trust Fee-Payer Relayer (`mux204`)

Under Stellar Protocol 30 (`CAP-0087`), `ML-DSA` authorization runs inside `mux204::__check_auth`, while outer Layer-1 transaction envelopes require a classical Ed25519 fee-payer. This optional Cloudflare Worker keeps that gas-only Ed25519 key off developer laptops and inside a serverless secret store holding only a small XLM float (`5–10 XLM`).

## Enforced Security Invariants

- **Zero `SOURCE_ACCOUNT` Authorization:** Rejects any `SorobanAuthorizationEntry` with `sorobanCredentialsSourceAccount` so callers can never spend the relayer's gas float inside Soroban.
- **Vault Contract Allowlist:** Accepts strictly single `invokeContract` operations targeting `ALLOWED_VAULT_IDS`.
- **Hard Fee Cap & Unsigned Envelope Check:** Rejects `FeeBumpTransaction`, multi-op transactions, pre-signed envelopes, mismatched `sourceAccount`, and fees above `MAX_TOTAL_FEE_STROOPS`.
- **Optional Bearer Auth:** Set `RELAYER_AUTH_TOKEN` to require `Authorization: Bearer <token>` on `POST /relay` (constant-time comparison). `GET /health` exposes only public metadata.
- **Zero Secret Logging:** Secret key buffers are zeroized in `finally` and never printed or returned.

## Deploy

```bash
cp wrangler.toml.example wrangler.toml
# Edit ALLOWED_VAULT_IDS and STELLAR_RPC_URL
npx wrangler secret put FEE_PAYER_SECRET
npx wrangler secret put RELAYER_AUTH_TOKEN
npx wrangler deploy
```

## Use With `vault-ops`

```bash
export MUX204_RELAYER_TOKEN="<your-bearer-token>"
npm run vault:ops -- withdraw \
  --keyfile "$HOME/.config/mux204/operator-ml-dsa-44.enc.json" \
  --relayer-url "https://<your-worker>.workers.dev" \
  --mux 2001 --asset USDC --to "G..." --amount 1000000 --signer operator44
```
