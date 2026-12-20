import {
  Address,
  FeeBumpTransaction,
  Keypair,
  Networks,
  TransactionBuilder,
} from "@stellar/stellar-sdk/base";

const DEFAULT_MAX_FEE_STROOPS = 2_500_000;
const MIN_AUTH_TOKEN_LENGTH = 32;
const MAX_TX_WINDOW_SECS = 600;
const EXPIRED_GRACE_SECS = 30;
const MAX_BODY_BYTES = 262_144;
const MAX_TX_XDR_CHARS = 180_000;
const MAX_RPC_RESPONSE_BYTES = 262_144;
const RPC_ATTEMPT_TIMEOUT_MS = 10_000;
const RPC_TOTAL_BUDGET_MS = 25_000;

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    },
  });
}

function logEvent(level, event, details = {}) {
  const line = JSON.stringify({ event, ...details });
  if (level === "error") {
    console.error(line);
  } else {
    console.log(line);
  }
}

function safeRpcHost(rawUrl) {
  try {
    return new URL(rawUrl).host;
  } catch {
    return "invalid-host";
  }
}

async function constantTimeEquals(a, b) {
  const enc = new TextEncoder();
  const [ah, bh] = await Promise.all([
    globalThis.crypto.subtle.digest("SHA-256", enc.encode(String(a ?? ""))),
    globalThis.crypto.subtle.digest("SHA-256", enc.encode(String(b ?? ""))),
  ]);
  if (typeof globalThis.crypto?.subtle?.timingSafeEqual === "function") {
    return globalThis.crypto.subtle.timingSafeEqual(ah, bh);
  }
  const ab = new Uint8Array(ah);
  const bb = new Uint8Array(bh);
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function parseAllowlist(raw) {
  return new Set(
    String(raw ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
  );
}

function parseRpcUrls(raw) {
  const out = [];
  for (const part of String(raw ?? "").split(",")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "https:") {
        out.push(trimmed);
      }
    } catch {
      // Ignore malformed RPC URLs.
    }
  }
  return out;
}

function resolveNetworkPassphrase(rawNetwork) {
  const net = String(rawNetwork ?? "mainnet").trim().toLowerCase();
  if (net === "testnet") return { network: "testnet", networkPassphrase: Networks.TESTNET };
  if (net === "mainnet" || net === "public") {
    return { network: "mainnet", networkPassphrase: Networks.PUBLIC };
  }
  logEvent("error", "misconfigured_network");
  throw new RelayValidationError(500, "Relayer misconfigured");
}

class RelayValidationError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function readJsonWithLimit(msg, maxBytes) {
  const contentLength = Number(msg.headers?.get?.("content-length"));
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    await msg.body?.cancel?.().catch(() => {});
    throw new RelayValidationError(413, `Payload exceeds ${maxBytes}-byte limit`);
  }
  if (!msg.body) {
    throw new RelayValidationError(400, "Missing request body");
  }
  const reader = msg.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new RelayValidationError(413, `Payload exceeds ${maxBytes}-byte limit`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder().decode(merged));
  } catch {
    throw new RelayValidationError(400, "Request body must be valid JSON");
  }
}

export function validateRelayTransaction(
  txXdr,
  { relayerPublicKey, networkPassphrase, allowedVaultIds, maxFeeStroops = DEFAULT_MAX_FEE_STROOPS },
) {
  if (typeof txXdr !== "string" || txXdr.trim().length === 0) {
    throw new RelayValidationError(400, "Missing base64 transaction XDR");
  }
  const trimmedXdr = txXdr.trim();
  if (trimmedXdr.length > MAX_TX_XDR_CHARS) {
    throw new RelayValidationError(413, "Transaction XDR exceeds maximum allowed size");
  }
  if (!(allowedVaultIds instanceof Set) || allowedVaultIds.size === 0) {
    logEvent("error", "misconfigured_allowlist");
    throw new RelayValidationError(500, "Relayer misconfigured");
  }

  let parsed;
  try {
    parsed = TransactionBuilder.fromXDR(trimmedXdr, networkPassphrase);
  } catch {
    throw new RelayValidationError(400, "Invalid transaction XDR");
  }

  if (parsed instanceof FeeBumpTransaction) {
    throw new RelayValidationError(400, "FeeBump transactions are rejected");
  }
  if (parsed.operations.length !== 1) {
    throw new RelayValidationError(400, "Transaction must contain exactly one operation");
  }
  if (parsed.signatures.length > 0) {
    throw new RelayValidationError(400, "Incoming transaction must be unsigned on the outer envelope");
  }
  if (parsed.source !== relayerPublicKey) {
    throw new RelayValidationError(403, "Transaction sourceAccount must match relayer public key");
  }

  const minTime = Number(parsed.timeBounds?.minTime ?? 0);
  const maxTime = Number(parsed.timeBounds?.maxTime ?? 0);
  const nowSecs = Math.floor(Date.now() / 1000);
  if (
    !parsed.timeBounds ||
    !Number.isFinite(minTime) ||
    !Number.isFinite(maxTime) ||
    maxTime <= 0 ||
    minTime > maxTime ||
    maxTime < nowSecs - EXPIRED_GRACE_SECS ||
    maxTime > nowSecs + MAX_TX_WINDOW_SECS
  ) {
    throw new RelayValidationError(
      400,
      `Transaction must specify valid finite timeBounds.maxTime within ${MAX_TX_WINDOW_SECS}s`,
    );
  }

  const feeStroops = Number(parsed.fee);
  if (!Number.isFinite(feeStroops) || feeStroops <= 0 || feeStroops > maxFeeStroops) {
    throw new RelayValidationError(
      400,
      `Transaction fee ${parsed.fee} exceeds relayer cap (${maxFeeStroops} stroops)`,
    );
  }

  const op = parsed.operations[0];
  if (op.source && op.source !== relayerPublicKey) {
    throw new RelayValidationError(403, "Operation source must match relayer public key");
  }
  if (op.type !== "invokeHostFunction") {
    throw new RelayValidationError(400, "Only invokeHostFunction operations may be relayed");
  }
  const funcType =
    typeof op.func?.type === "string"
      ? op.func.type
      : typeof op.func?.switch === "function"
        ? op.func.switch().name
        : "";
  if (funcType !== "hostFunctionTypeInvokeContract") {
    throw new RelayValidationError(400, "Only invokeContract host functions may be relayed");
  }

  let targetContractId;
  try {
    const scAddr =
      op.func?.value?.contractAddress ??
      (typeof op.func?.invokeContract === "function"
        ? op.func.invokeContract().contractAddress()
        : null);
    if (!scAddr) throw new Error("missing contractAddress");
    targetContractId = Address.fromScAddress(scAddr).toString();
  } catch {
    throw new RelayValidationError(400, "Unable to decode target contract address");
  }
  if (!allowedVaultIds.has(targetContractId)) {
    throw new RelayValidationError(403, `Contract ${targetContractId} is not allowlisted`);
  }

  // Least-privilege guard: require explicit ADDRESS authorization strictly targeting
  // an allowlisted vault contract so the relayer never grants Soroban require_auth()
  // from its own gas float or relays unauthenticated gas-drain transactions.
  const authEntries = Array.isArray(op.auth) ? op.auth : [];
  if (authEntries.length === 0) {
    throw new RelayValidationError(403, "Transaction must contain at least one vault authorization entry");
  }
  for (const entry of authEntries) {
    const creds =
      typeof entry?.credentials === "function" ? entry.credentials() : entry?.credentials;
    const switchName =
      typeof creds?.type === "string"
        ? creds.type
        : typeof creds?.switch === "function"
          ? creds.switch().name
          : "";
    if (switchName === "sorobanCredentialsSourceAccount") {
      throw new RelayValidationError(
        403,
        "Rejected sorobanCredentialsSourceAccount authorization entry",
      );
    }
    if (switchName !== "sorobanCredentialsAddress" && switchName !== "sorobanCredentialsAddressV2") {
      throw new RelayValidationError(
        403,
        `Rejected unsupported Soroban credential type "${switchName || "unknown"}"`,
      );
    }
    let credAddr;
    try {
      const scCredAddr =
        creds?.value?.address ??
        (typeof creds?.addressV2 === "function" ? creds.addressV2()?.address?.() : creds?.addressV2?.address) ??
        (typeof creds?.address === "function" ? creds.address()?.address?.() : creds?.address?.address) ??
        null;
      if (!scCredAddr) throw new Error("missing credential address");
      credAddr = Address.fromScAddress(scCredAddr).toString();
    } catch {
      throw new RelayValidationError(403, "Unable to decode Soroban authorization credential address");
    }
    if (credAddr === relayerPublicKey || !allowedVaultIds.has(credAddr)) {
      throw new RelayValidationError(
        403,
        `Authorization credential ${credAddr} is not an allowlisted vault`,
      );
    }
  }

  return {
    tx: parsed,
    targetContractId,
    feeStroops,
    txHash: bytesToHex(parsed.hash()),
  };
}

function zeroizeKeypair(kp) {
  if (kp?._secretSeed instanceof Uint8Array) kp._secretSeed.fill(0);
  if (kp?._secretKey instanceof Uint8Array) kp._secretKey.fill(0);
}

export function createRelayerHandler(fetchImpl = globalThis.fetch) {
  return async function handleRequest(request, env) {
    const url = new URL(request.url);
    let relayerKp = null;

    try {
      const isHealth = request.method === "GET" && url.pathname === "/health";
      const isRelay = request.method === "POST" && url.pathname === "/relay";
      if (!isHealth && !isRelay) {
        return jsonResponse({ error: "Method or path not allowed" }, 405);
      }

      const rpcUrls = parseRpcUrls(env?.STELLAR_RPC_URL);
      if (rpcUrls.length === 0) {
        logEvent("error", "misconfigured_rpc_urls");
        return jsonResponse({ error: "Relayer misconfigured" }, 500);
      }
      const { network, networkPassphrase } = resolveNetworkPassphrase(env?.STELLAR_NETWORK);
      const allowedVaultIds = parseAllowlist(env?.ALLOWED_VAULT_IDS);
      if (allowedVaultIds.size === 0) {
        logEvent("error", "misconfigured_allowlist");
        return jsonResponse({ error: "Relayer misconfigured" }, 500);
      }
      const maxFeeRaw = Number(env?.MAX_TOTAL_FEE_STROOPS ?? DEFAULT_MAX_FEE_STROOPS);
      const maxFeeStroops =
        Number.isFinite(maxFeeRaw) && maxFeeRaw > 0 ? Math.floor(maxFeeRaw) : DEFAULT_MAX_FEE_STROOPS;

      if (isHealth) {
        let relayerPublicKey = String(env?.RELAYER_PUBLIC_KEY ?? "").trim();
        if (!relayerPublicKey) {
          const secret = String(env?.FEE_PAYER_SECRET ?? "").trim();
          if (!secret) {
            logEvent("error", "misconfigured_payer_secret");
            return jsonResponse({ error: "Relayer misconfigured" }, 500);
          }
          relayerKp = Keypair.fromSecret(secret);
          relayerPublicKey = relayerKp.publicKey();
        }
        return jsonResponse({
          ok: true,
          network,
          relayerPublicKey,
          allowedVaultCount: allowedVaultIds.size,
          maxFeeStroops,
        });
      }

      if (env?.RELAY_RATE_LIMITER && typeof env.RELAY_RATE_LIMITER.limit === "function") {
        const key = request.headers.get("cf-connecting-ip") || "global";
        const { success } = await env.RELAY_RATE_LIMITER.limit({ key });
        if (!success) {
          logEvent("log", "rate_limited");
          return jsonResponse({ error: "Rate limit exceeded" }, 429);
        }
      }

      const requiredToken = String(env?.RELAYER_AUTH_TOKEN ?? "").trim();
      if (requiredToken.length < MIN_AUTH_TOKEN_LENGTH) {
        logEvent("error", "misconfigured_auth_token");
        return jsonResponse({ error: "Relayer misconfigured" }, 500);
      }
      const authHeader = request.headers.get("authorization") || "";
      const expectedHeader = `Bearer ${requiredToken}`;
      if (!(await constantTimeEquals(authHeader, expectedHeader))) {
        logEvent("log", "auth_rejected");
        return jsonResponse({ error: "Unauthorized" }, 401);
      }

      const mediaType = (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
      if (mediaType !== "application/json") {
        await request.body?.cancel?.().catch(() => {});
        return jsonResponse({ error: "Content-Type must be application/json" }, 415);
      }

      const body = await readJsonWithLimit(request, MAX_BODY_BYTES);

      const secret = String(env?.FEE_PAYER_SECRET ?? "").trim();
      if (!secret) {
        logEvent("error", "misconfigured_payer_secret");
        return jsonResponse({ error: "Relayer misconfigured" }, 500);
      }
      relayerKp = Keypair.fromSecret(secret);
      const relayerPublicKey = relayerKp.publicKey();

      const validated = validateRelayTransaction(body?.txXdr, {
        relayerPublicKey,
        networkPassphrase,
        allowedVaultIds,
        maxFeeStroops,
      });

      validated.tx.sign(relayerKp);
      const signedXdr = validated.tx.toXDR("base64");

      let result = null;
      let lastTryAgainResult = null;
      let lastUpstreamErr = "Upstream RPC error";
      const deadline = Date.now() + RPC_TOTAL_BUDGET_MS;

      for (const rpcUrl of rpcUrls) {
        const remainingMs = deadline - Date.now();
        if (remainingMs <= 500) {
          lastUpstreamErr = "Upstream RPC deadline exceeded";
          break;
        }
        const rpcHost = safeRpcHost(rpcUrl);
        const timeoutSig = AbortSignal.timeout(Math.min(RPC_ATTEMPT_TIMEOUT_MS, remainingMs));
        const signal =
          request.signal && typeof AbortSignal.any === "function"
            ? AbortSignal.any([request.signal, timeoutSig])
            : timeoutSig;
        try {
          const rpcRes = await fetchImpl(rpcUrl, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "sendTransaction",
              params: { transaction: signedXdr },
            }),
            signal,
          });
          if (!rpcRes.ok) {
            await rpcRes.body?.cancel?.().catch(() => {});
            lastUpstreamErr = `Upstream RPC HTTP ${rpcRes.status}`;
            logEvent("error", "rpc_http_error", { rpcHost, httpStatus: rpcRes.status });
            continue;
          }
          const rpcJson = await readJsonWithLimit(rpcRes, MAX_RPC_RESPONSE_BYTES);
          if (rpcJson?.error) {
            lastUpstreamErr = "Upstream RPC error";
            logEvent("error", "rpc_json_error", { rpcHost });
            continue;
          }
          const candidate = rpcJson?.result ?? {};
          if (candidate.status === "TRY_AGAIN_LATER") {
            lastTryAgainResult = candidate;
            logEvent("log", "rpc_try_again_later", { rpcHost });
            continue;
          }
          result = candidate;
          logEvent("log", "relay_submitted", {
            rpcHost,
            status: candidate.status || "UNKNOWN",
            txHash: validated.txHash,
            targetContractId: validated.targetContractId,
            feeStroops: validated.feeStroops,
          });
          break;
        } catch (err) {
          if (request.signal?.aborted) {
            lastUpstreamErr = "Client disconnected";
            break;
          }
          const isTimeout = err?.name === "TimeoutError" || err?.name === "AbortError";
          lastUpstreamErr = isTimeout ? "Upstream RPC timeout" : "Upstream RPC transport error";
          logEvent("error", "rpc_attempt_failed", { rpcHost, isTimeout });
        }
      }
      if (result === null && lastTryAgainResult !== null) {
        result = lastTryAgainResult;
      }
      if (result === null) {
        return jsonResponse({ error: lastUpstreamErr }, 502);
      }
      return jsonResponse({
        status: result.status || "UNKNOWN",
        txHash: validated.txHash,
        targetContractId: validated.targetContractId,
        feeStroops: validated.feeStroops,
        errorResult: result.errorResultXdr ?? null,
      });
    } catch (err) {
      if (err instanceof RelayValidationError) {
        return jsonResponse({ error: err.message }, err.status);
      }
      logEvent("error", "unhandled_error", {
        path: url.pathname,
        errName: err instanceof Error ? err.name : "UnknownError",
      });
      return jsonResponse({ error: "Internal relayer error" }, 500);
    } finally {
      zeroizeKeypair(relayerKp);
    }
  };
}

export default {
  fetch: createRelayerHandler(),
};
