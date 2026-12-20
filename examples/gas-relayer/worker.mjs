import { Address, FeeBumpTransaction, Keypair, Networks, TransactionBuilder } from "@stellar/stellar-sdk";

const DEFAULT_MAX_FEE_STROOPS = 2_500_000;
const MIN_AUTH_TOKEN_LENGTH = 32;
const MAX_TX_WINDOW_SECS = 600;

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

async function constantTimeEquals(a, b) {
  const enc = new TextEncoder();
  const [ah, bh] = await Promise.all([
    globalThis.crypto.subtle.digest("SHA-256", enc.encode(String(a ?? ""))),
    globalThis.crypto.subtle.digest("SHA-256", enc.encode(String(b ?? ""))),
  ]);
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
  return String(raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function resolveNetworkPassphrase(rawNetwork) {
  const net = String(rawNetwork ?? "mainnet").trim().toLowerCase();
  if (net === "testnet") return { network: "testnet", networkPassphrase: Networks.TESTNET };
  if (net === "mainnet" || net === "public") {
    return { network: "mainnet", networkPassphrase: Networks.PUBLIC };
  }
  throw new RelayValidationError(500, `Unsupported STELLAR_NETWORK "${rawNetwork}"`);
}

class RelayValidationError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function validateRelayTransaction(
  txXdr,
  { relayerPublicKey, networkPassphrase, allowedVaultIds, maxFeeStroops = DEFAULT_MAX_FEE_STROOPS },
) {
  if (typeof txXdr !== "string" || txXdr.trim().length === 0) {
    throw new RelayValidationError(400, "Missing base64 transaction XDR");
  }
  if (!(allowedVaultIds instanceof Set) || allowedVaultIds.size === 0) {
    throw new RelayValidationError(500, "Relayer ALLOWED_VAULT_IDS allowlist is empty");
  }

  let parsed;
  try {
    parsed = TransactionBuilder.fromXDR(txXdr.trim(), networkPassphrase);
  } catch (err) {
    throw new RelayValidationError(
      400,
      `Invalid transaction XDR: ${err instanceof Error ? err.message : String(err)}`,
    );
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

  const maxTime = Number(parsed.timeBounds?.maxTime ?? 0);
  const nowSecs = Math.floor(Date.now() / 1000);
  if (!parsed.timeBounds || !Number.isFinite(maxTime) || maxTime <= 0 || maxTime > nowSecs + MAX_TX_WINDOW_SECS) {
    throw new RelayValidationError(
      400,
      `Transaction must specify finite timeBounds.maxTime within ${MAX_TX_WINDOW_SECS}s`,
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
    if (switchName !== "sorobanCredentialsAddress") {
      throw new RelayValidationError(
        403,
        `Rejected unsupported Soroban credential type "${switchName || "unknown"}"`,
      );
    }
    let credAddr;
    try {
      const scCredAddr =
        creds?.value?.address ??
        (typeof creds?.address === "function" ? creds.address().address() : null);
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
      const secret = String(env?.FEE_PAYER_SECRET ?? "").trim();
      if (!secret) {
        return jsonResponse({ error: "Relayer FEE_PAYER_SECRET is not configured" }, 500);
      }
      const rpcUrls = parseRpcUrls(env?.STELLAR_RPC_URL);
      if (rpcUrls.length === 0) {
        return jsonResponse({ error: "Relayer STELLAR_RPC_URL is not configured" }, 500);
      }
      const { network, networkPassphrase } = resolveNetworkPassphrase(env?.STELLAR_NETWORK);
      const allowedVaultIds = parseAllowlist(env?.ALLOWED_VAULT_IDS);
      const maxFeeRaw = Number(env?.MAX_TOTAL_FEE_STROOPS ?? DEFAULT_MAX_FEE_STROOPS);
      const maxFeeStroops =
        Number.isFinite(maxFeeRaw) && maxFeeRaw > 0 ? Math.floor(maxFeeRaw) : DEFAULT_MAX_FEE_STROOPS;

      relayerKp = Keypair.fromSecret(secret);
      const relayerPublicKey = relayerKp.publicKey();

      if (request.method === "GET" && url.pathname === "/health") {
        return jsonResponse({
          ok: true,
          network,
          relayerPublicKey,
          allowedVaultCount: allowedVaultIds.size,
          maxFeeStroops,
        });
      }

      if (request.method !== "POST" || url.pathname !== "/relay") {
        return jsonResponse({ error: "Method or path not allowed" }, 405);
      }

      const requiredToken = String(env?.RELAYER_AUTH_TOKEN ?? "").trim();
      if (requiredToken.length < MIN_AUTH_TOKEN_LENGTH) {
        return jsonResponse(
          { error: `Relayer RELAYER_AUTH_TOKEN must be configured (>= ${MIN_AUTH_TOKEN_LENGTH} chars)` },
          500,
        );
      }
      const authHeader = request.headers.get("authorization") || "";
      const expectedHeader = `Bearer ${requiredToken}`;
      if (!(await constantTimeEquals(authHeader, expectedHeader))) {
        return jsonResponse({ error: "Unauthorized" }, 401);
      }

      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: "Request body must be valid JSON" }, 400);
      }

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
      for (const rpcUrl of rpcUrls) {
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
            signal: AbortSignal.timeout(20_000),
          });
          if (!rpcRes.ok) {
            lastUpstreamErr = `Upstream RPC HTTP ${rpcRes.status}`;
            continue;
          }
          const rpcJson = await rpcRes.json();
          if (rpcJson?.error) {
            lastUpstreamErr = rpcJson.error.message || "Upstream RPC error";
            continue;
          }
          const candidate = rpcJson?.result ?? {};
          if (candidate.status === "TRY_AGAIN_LATER") {
            lastTryAgainResult = candidate;
            continue;
          }
          result = candidate;
          break;
        } catch (err) {
          lastUpstreamErr = err instanceof Error ? err.message : String(err);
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
      return jsonResponse(
        { error: err instanceof Error ? err.message : "Internal relayer error" },
        500,
      );
    } finally {
      zeroizeKeypair(relayerKp);
    }
  };
}

export default {
  fetch: createRelayerHandler(),
};
