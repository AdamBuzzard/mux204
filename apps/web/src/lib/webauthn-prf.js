import { sha256Bytes } from "@mux204/sdk";

const PRF_CRED_PREFIX = "mux204:prf-cred";
const WEBAUTHN_TIMEOUT_MS = 120_000;

function prfError(message) {
  const err = new Error(message);
  err.code = "PRF_UNSUPPORTED";
  return err;
}

function isAllZero(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

export function isWebAuthnSupported() {
  return (
    typeof window !== "undefined" &&
    Boolean(
      window.PublicKeyCredential &&
        navigator?.credentials?.create &&
        navigator?.credentials?.get,
    )
  );
}

export function isIpLiteralHost(hostname) {
  const host = String(hostname || "").trim();
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\[.*\]$/.test(host);
}

export function getWebAuthnRpId() {
  const host = typeof window !== "undefined" ? String(window.location.hostname || "").trim() : "";
  if (!host || isIpLiteralHost(host)) {
    throw prfError(
      `WebAuthn Passkeys require a hostname (e.g. http://localhost:4173 or HTTPS) rather than raw IP ${host || "unknown"}. Open http://localhost:4173 or use the Passphrase fallback below.`,
    );
  }
  return host;
}

export function bytesToBase64Url(u8) {
  let bin = "";
  for (let i = 0; i < u8.length; i++) {
    bin += String.fromCharCode(u8[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(b64u) {
  const clean = String(b64u || "").trim().replace(/-/g, "+").replace(/_/g, "/");
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function credStorageKey(networkTag, walletAddress) {
  return `${PRF_CRED_PREFIX}:${networkTag}:${walletAddress}`;
}

export function getSavedPrfCredentialId(networkTag, walletAddress) {
  if (!networkTag || !walletAddress) return "";
  try {
    return String(window.localStorage.getItem(credStorageKey(networkTag, walletAddress)) || "").trim();
  } catch {
    return "";
  }
}

export function savePrfCredentialId(networkTag, walletAddress, credentialIdB64u) {
  if (!networkTag || !walletAddress || !credentialIdB64u) return;
  try {
    window.localStorage.setItem(credStorageKey(networkTag, walletAddress), credentialIdB64u);
  } catch {
    // Ignore storage quota or private-mode restrictions; credential ID is public metadata only.
  }
}

export function clearSavedPrfCredentialId(networkTag, walletAddress) {
  if (!networkTag || !walletAddress) return;
  try {
    window.localStorage.removeItem(credStorageKey(networkTag, walletAddress));
  } catch {
    // Ignore storage restrictions.
  }
}

export async function buildPrfSalt32({ networkTag, walletAddress, vaultSlot }) {
  return sha256Bytes(`mux204:v1:webauthn-prf|${networkTag}|${walletAddress}|${vaultSlot}`);
}

export async function unlockWithPrfPasskey({
  walletAddress,
  networkTag,
  vaultSlot,
  credentialIdB64u = "",
}) {
  if (!isWebAuthnSupported()) {
    throw prfError(
      "WebAuthn Passkeys are unavailable in this browser. Try a modern Chromium/Safari browser or use the Passphrase fallback below.",
    );
  }
  const rpId = getWebAuthnRpId();
  const salt32 = await buildPrfSalt32({ networkTag, walletAddress, vaultSlot });
  const challenge = crypto.getRandomValues(new Uint8Array(32));

  const publicKey = {
    rpId,
    challenge,
    userVerification: "required",
    timeout: WEBAUTHN_TIMEOUT_MS,
    ...(credentialIdB64u
      ? { allowCredentials: [{ id: base64UrlToBytes(credentialIdB64u), type: "public-key" }] }
      : {}),
    extensions: {
      prf: {
        eval: { first: salt32 },
      },
    },
  };

  let cred;
  try {
    cred = await navigator.credentials.get({ publicKey });
  } catch (err) {
    if (err?.name === "NotSupportedError" || err?.name === "SecurityError") {
      throw prfError(
        `Passkey PRF failed (${err.message || err.name}). Try a Phone QR passkey / YubiKey 5, or use the Passphrase fallback below.`,
      );
    }
    throw err;
  }
  if (!cred) {
    throw new Error("Passkey assertion was cancelled or returned empty.");
  }

  const first = cred.getClientExtensionResults?.()?.prf?.results?.first;
  if (!(first instanceof ArrayBuffer) || first.byteLength !== 32) {
    throw prfError(
      "This passkey or browser did not return a 32-byte WebAuthn PRF secret. Try a Phone QR passkey / YubiKey 5, or use the Passphrase fallback below.",
    );
  }
  const prfOutputBytes = new Uint8Array(first.slice(0));
  if (isAllZero(prfOutputBytes)) {
    prfOutputBytes.fill(0);
    throw prfError("Passkey returned an all-zero PRF output; aborting fail-closed.");
  }

  const returnedCredId = bytesToBase64Url(new Uint8Array(cred.rawId));
  savePrfCredentialId(networkTag, walletAddress, returnedCredId);
  return { credentialIdB64u: returnedCredId, prfOutputBytes };
}

export async function registerPrfPasskey({ walletAddress, networkTag, vaultSlot }) {
  if (!isWebAuthnSupported()) {
    throw prfError(
      "WebAuthn Passkeys are unavailable in this browser. Try a modern Chromium/Safari browser or use the Passphrase fallback below.",
    );
  }
  const rpId = getWebAuthnRpId();
  const salt32 = await buildPrfSalt32({ networkTag, walletAddress, vaultSlot });
  const userId32 = await sha256Bytes(`mux204:v1:webauthn-user|${networkTag}|${walletAddress}`);
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const shortLabel = `${walletAddress.slice(0, 6)}...${walletAddress.slice(-6)}`;

  let cred;
  try {
    cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: "mux204 Treasury Terminal", id: rpId },
        user: {
          id: userId32,
          name: shortLabel,
          displayName: `mux204 (${shortLabel})`,
        },
        challenge,
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: {
          residentKey: "required",
          userVerification: "required",
        },
        timeout: WEBAUTHN_TIMEOUT_MS,
        extensions: {
          prf: {
            eval: { first: salt32 },
          },
        },
      },
    });
  } catch (err) {
    if (err?.name === "NotSupportedError" || err?.name === "SecurityError") {
      throw prfError(
        `Passkey creation failed (${err.message || err.name}). Try a Phone QR passkey / YubiKey 5, or use the Passphrase fallback below.`,
      );
    }
    throw err;
  }
  if (!cred) {
    throw new Error("Passkey registration was cancelled or returned empty.");
  }

  const prfExt = cred.getClientExtensionResults?.()?.prf;
  const credIdB64u = bytesToBase64Url(new Uint8Array(cred.rawId));
  if (!prfExt?.enabled) {
    throw prfError(
      "This passkey or browser does not support WebAuthn PRF. Try a Phone QR passkey / YubiKey 5, or use the Passphrase fallback below.",
    );
  }
  savePrfCredentialId(networkTag, walletAddress, credIdB64u);

  const first = prfExt.results?.first;
  if (first instanceof ArrayBuffer && first.byteLength === 32) {
    const prfOutputBytes = new Uint8Array(first.slice(0));
    if (!isAllZero(prfOutputBytes)) {
      return { credentialIdB64u: credIdB64u, prfOutputBytes };
    }
    prfOutputBytes.fill(0);
  }

  return unlockWithPrfPasskey({
    walletAddress,
    networkTag,
    vaultSlot,
    credentialIdB64u: credIdB64u,
  });
}
