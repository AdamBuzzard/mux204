# Least-Privilege Stateless Fee-Payer Relayer (`mux204`)

> **Prototype notice:** Unaudited reference code provided as-is with no SLA; use only with a small dedicated XLM fee-float account.

Under Stellar Protocol 30 (`CAP-0087`), `ML-DSA` authorization runs inside `mux204::__check_auth`, while outer Layer-1 transaction envelopes require a classical Ed25519 fee-payer. This optional Cloudflare Worker keeps that fee-only Ed25519 key off developer laptops and inside a serverless secret store holding only a small XLM float (`5–10 XLM`).

## Enforced Security Invariants

- **Zero `SOURCE_ACCOUNT` & Strict Vault Auth Allowlist:** Requires at least one `sorobanCredentialsAddress` authorization entry strictly targeting `ALLOWED_VAULT_IDS` and rejects `sorobanCredentialsSourceAccount`, empty auth arrays, and any unknown credential types so callers can never spend the relayer's XLM fee float inside Soroban.
- **Vault Contract Allowlist:** Accepts strictly single `invokeContract` operations targeting `ALLOWED_VAULT_IDS` with matching `op.source` (when set).
- **Hard Fee Cap, Finite Bounds & Unsigned Envelope Check:** Rejects `FeeBumpTransaction`, multi-op transactions, pre-signed envelopes, missing/expired/inverted/infinite `timeBounds` (`> 600s`), mismatched `sourceAccount`, and fees above `MAX_TOTAL_FEE_STROOPS`.
- **Mandatory Bearer Auth & Body Limits (Fail-Closed):** Requires `RELAYER_AUTH_TOKEN` (`>= 32` characters, verified with SHA-256 + `timingSafeEqual`), `Content-Type: application/json` (`415`), and streaming `256 KiB` body cap (`413`) before ever decoding `FEE_PAYER_SECRET`. `GET /health` exposes only public metadata (set optional `RELAYER_PUBLIC_KEY` to avoid loading `FEE_PAYER_SECRET` on health probes).
- **Zero Secret Logging & Sanitized Errors:** Secret key buffers are zeroized in `finally`; HTTP `500`/`502` responses return static generic messages and structured logs record only RPC hostnames (never URL paths, query strings, API keys, or tokens).
- **Bounded HTTPS Failover:** Uses `@stellar/stellar-sdk/base` with `no_nodejs_compat`, accepts only `https://` URLs in `STELLAR_RPC_URL`, cancels non-2xx response bodies, enforces a `25s` total failover budget tied to `request.signal`, and fails over on HTTP errors, network errors, timeouts, JSON-RPC errors, and `TRY_AGAIN_LATER`.

## Deploy

Keep your production `wrangler.toml` (with your private `ALLOWED_VAULT_IDS` and account ID) outside the git repo, and run `npx wrangler` from the repository root so workspace dependencies (`@stellar/stellar-sdk/base`) resolve cleanly:

```bash
mkdir -p "$HOME/.config/mux204/relayer" && chmod 700 "$HOME/.config/mux204/relayer"
cp examples/gas-relayer/wrangler.toml.example "$HOME/.config/mux204/relayer/wrangler.toml"
# Edit main path, ALLOWED_VAULT_IDS, and comma-separated HTTPS STELLAR_RPC_URL failover endpoints
openssl rand -hex 32   # use as RELAYER_AUTH_TOKEN
npx wrangler secret put FEE_PAYER_SECRET --config "$HOME/.config/mux204/relayer/wrangler.toml"
npx wrangler secret put RELAYER_AUTH_TOKEN --config "$HOME/.config/mux204/relayer/wrangler.toml"
npx wrangler deploy --config "$HOME/.config/mux204/relayer/wrangler.toml"
```

## Production Hardening

- Bind a Custom Domain behind Cloudflare WAF / Access and set `workers_dev = false` (plus `preview_urls = false`).
- Uncomment `[[ratelimits]]` (`RELAY_RATE_LIMITER`) to throttle Bearer brute-force and XLM fee-float drain attempts at the edge (`429`).
- If `STELLAR_RPC_URL` contains a paid provider API key, remove it from `[vars]` and store it via `wrangler secret put STELLAR_RPC_URL`.
- Rotate `RELAYER_AUTH_TOKEN` periodically and keep only a minimal XLM fee float on the relayer account.

## Use With `vault-ops`

```bash
export MUX204_RELAYER_TOKEN="<your-bearer-token>"
npm run vault:ops -- withdraw \
  --keyfile "$HOME/.config/mux204/operator-ml-dsa-44.enc.json" \
  --relayer-url "https://<your-worker-domain>" \
  --mux 2001 --asset USDC --to "G..." --amount 1000000 --signer operator44
```
