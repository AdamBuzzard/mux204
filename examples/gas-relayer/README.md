# Least-Privilege Stateless Fee-Payer Relayer (`mux204`)

> **Prototype notice:** Unaudited reference code provided as-is with no SLA; use only with a small dedicated gas-float account.

Under Stellar Protocol 30 (`CAP-0087`), `ML-DSA` authorization runs inside `mux204::__check_auth`, while outer Layer-1 transaction envelopes require a classical Ed25519 fee-payer. This optional Cloudflare Worker keeps that gas-only Ed25519 key off developer laptops and inside a serverless secret store holding only a small XLM float (`5–10 XLM`).

## Enforced Security Invariants

- **Zero `SOURCE_ACCOUNT` & Strict Vault Auth Allowlist:** Requires at least one `sorobanCredentialsAddress` authorization entry strictly targeting `ALLOWED_VAULT_IDS` and rejects `sorobanCredentialsSourceAccount`, empty auth arrays, and any unknown credential types so callers can never spend the relayer's gas float inside Soroban.
- **Vault Contract Allowlist:** Accepts strictly single `invokeContract` operations targeting `ALLOWED_VAULT_IDS` with matching `op.source` (when set).
- **Hard Fee Cap, Finite Bounds & Unsigned Envelope Check:** Rejects `FeeBumpTransaction`, multi-op transactions, pre-signed envelopes, missing/infinite `timeBounds.maxTime` (> 600s), mismatched `sourceAccount`, and fees above `MAX_TOTAL_FEE_STROOPS`.
- **Mandatory Bearer Auth (Fail-Closed):** Requires `RELAYER_AUTH_TOKEN` (`>= 32` characters) and validates `Authorization: Bearer <token>` on `POST /relay` using SHA-256 constant-time digest comparison. `GET /health` exposes only public metadata.
- **Zero Secret Logging:** Secret key buffers are zeroized in `finally` and never printed or returned.

## Deploy

Keep your production `wrangler.toml` (with your private `ALLOWED_VAULT_IDS` and account ID) outside the git repo:

```bash
mkdir -p "$HOME/.config/mux204/relayer" && chmod 700 "$HOME/.config/mux204/relayer"
cp wrangler.toml.example "$HOME/.config/mux204/relayer/wrangler.toml"
# Edit main path, ALLOWED_VAULT_IDS, and comma-separated STELLAR_RPC_URL failover endpoints
npx wrangler secret put FEE_PAYER_SECRET --config "$HOME/.config/mux204/relayer/wrangler.toml"
npx wrangler secret put RELAYER_AUTH_TOKEN --config "$HOME/.config/mux204/relayer/wrangler.toml"
npx wrangler deploy --config "$HOME/.config/mux204/relayer/wrangler.toml"
```

`STELLAR_RPC_URL` accepts a single URL or a comma-separated list (for example `https://rpc.lightsail.network,https://mainnet.sorobanrpc.com`); the Worker fails over automatically on network errors, timeouts, non-2xx HTTP responses, or upstream JSON-RPC transport errors.

## Use With `vault-ops`

```bash
export MUX204_RELAYER_TOKEN="<your-bearer-token>"
npm run vault:ops -- withdraw \
  --keyfile "$HOME/.config/mux204/operator-ml-dsa-44.enc.json" \
  --relayer-url "https://<your-worker>.workers.dev" \
  --mux 2001 --asset USDC --to "G..." --amount 1000000 --signer operator44
```
