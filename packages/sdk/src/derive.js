import { Address, Keypair, Networks, Operation, StrKey, xdr } from "@stellar/stellar-sdk";
import { PQ_SCHEME, keygenMlDsa } from "./mldsa.js";
import { bytesToHex, sha256Bytes } from "./utils.js";

export const PQ_DERIVATION_MIN_PASSPHRASE_LENGTH = 12;
export const DEFAULT_PQ_PBKDF2_ITERATIONS = 600_000;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("ascii", { fatal: true });
const BASE64_RE = /^[A-Za-z0-9+/]+=*$/;

function getWebCrypto() {
  const c = globalThis.crypto;
  if (!c?.subtle) {
    throw new Error("WebCrypto subtle API is required for PQ key derivation");
  }
  return c;
}

function resolveNetworkTag(networkPassphrase) {
  if (networkPassphrase === Networks.PUBLIC) return "PUBLIC";
  if (networkPassphrase === Networks.TESTNET) return "TESTNET";
  throw new Error("Unsupported networkPassphrase (expected Stellar PUBLIC or TESTNET)");
}

function validateSlot(vaultSlot) {
  if (!Number.isInteger(vaultSlot) || vaultSlot < 0 || vaultSlot > 0xffff_ffff) {
    throw new RangeError("vaultSlot must be a non-negative 32-bit integer");
  }
  return vaultSlot;
}

function decodeBase64Strict(b64) {
  const clean = b64.trim();
  if (!clean || clean.length % 4 !== 0 || !BASE64_RE.test(clean)) {
    throw new Error("Invalid base64 signature encoding");
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function isAllZero(bytes) {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) return false;
  }
  return true;
}

function hexToBytesStrict(hex, expectedLen, label) {
  const clean = String(hex ?? "").trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]+$/.test(clean) || clean.length !== expectedLen * 2) {
    throw new Error(`${label} must be a ${expectedLen}-byte (${expectedLen * 2}-char) hex string`);
  }
  const out = new Uint8Array(expectedLen);
  for (let i = 0; i < expectedLen; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function zeroizeBuffer(buf) {
  if (buf instanceof Uint8Array) buf.fill(0);
}

/**
 * Builds the immutable, origin-free SEP-0053 derivation challenge so vaults stay
 * recoverable across hosting origins (GitHub Pages, Cloudflare Pages, localhost, CLI).
 */
export function buildPqDerivationChallenge({ networkPassphrase, walletAddress, vaultSlot = 0 }) {
  const netTag = resolveNetworkTag(networkPassphrase);
  if (!StrKey.isValidEd25519PublicKey(walletAddress || "")) {
    throw new Error("walletAddress must be a valid Stellar Ed25519 G... public key");
  }
  const slot = validateSlot(vaultSlot);
  return `mux204:v1:pq-derive\nnetwork=${netTag}\nwallet=${walletAddress}\nslot=${slot}`;
}

function unwrapSignatureCandidates(rawInput) {
  if (rawInput instanceof Uint8Array) {
    if (rawInput.length === 64) {
      return [Uint8Array.from(rawInput)];
    }
    if (rawInput.length === 88) {
      const ascii = TEXT_DECODER.decode(rawInput);
      const decoded = decodeBase64Strict(ascii);
      return unwrapSignatureCandidates(decoded);
    }
    throw new Error(`Unexpected SEP-0053 signature byte length (${rawInput.length}; expected 64)`);
  }
  if (rawInput && typeof rawInput === "object" && rawInput.type === "Buffer" && Array.isArray(rawInput.data)) {
    return unwrapSignatureCandidates(Uint8Array.from(rawInput.data));
  }
  if (typeof rawInput === "string") {
    const decoded = decodeBase64Strict(rawInput);
    if (decoded.length === 64) {
      return [decoded];
    }
    // Older wallet extensions double-base64 encoded the 64-byte signature (88 ASCII chars).
    if (decoded.length === 88) {
      const innerAscii = TEXT_DECODER.decode(decoded);
      const innerDecoded = decodeBase64Strict(innerAscii);
      if (innerDecoded.length === 64) {
        return [innerDecoded];
      }
    }
    throw new Error(`Decoded SEP-0053 signature length ${decoded.length} (expected 64)`);
  }
  throw new TypeError("signedMessage must be a base64 string, Uint8Array, or Buffer JSON object");
}

/**
 * Normalizes wallet SEP-0053 signMessage output across extension versions into 64 raw
 * Ed25519 signature bytes and verifies locally via Keypair.verifyMessage before HKDF.
 */
export function canonicalizeSep53Signature({
  signedMessage,
  signerAddress,
  walletAddress,
  challenge,
}) {
  if (!StrKey.isValidEd25519PublicKey(walletAddress || "")) {
    throw new Error("walletAddress must be a valid Stellar Ed25519 G... public key");
  }
  if (signerAddress && signerAddress !== walletAddress) {
    throw new Error(
      `SEP-0053 signerAddress mismatch (expected ${walletAddress}, got ${signerAddress})`,
    );
  }
  if (typeof challenge !== "string" || challenge.length === 0) {
    throw new TypeError("challenge must be a non-empty string");
  }
  const candidates = unwrapSignatureCandidates(signedMessage);
  const kp = Keypair.fromPublicKey(walletAddress);
  for (const sig64 of candidates) {
    if (kp.verifyMessage(challenge, sig64)) {
      return sig64;
    }
  }
  throw new Error(
    "SEP-0053 signature failed local Ed25519 verification against walletAddress (non-deterministic signer or encoding drift)",
  );
}

/**
 * Public deterministic 32-byte contract salt allowing zero-popup vault address discovery.
 */
export async function deriveVaultSalt({ networkPassphrase, walletAddress, vaultSlot = 0 }) {
  const netTag = resolveNetworkTag(networkPassphrase);
  if (!StrKey.isValidEd25519PublicKey(walletAddress || "")) {
    throw new Error("walletAddress must be a valid Stellar Ed25519 G... public key");
  }
  const slot = validateSlot(vaultSlot);
  return sha256Bytes(`mux204:v1:vault-salt|${netTag}|${walletAddress}|${slot}`);
}

/**
 * Deterministically predicts the vault C... contract ID before deployment (zero localStorage).
 */
export async function predictVaultContractId({
  networkPassphrase,
  walletAddress,
  vaultSlot = 0,
  salt,
}) {
  resolveNetworkTag(networkPassphrase);
  if (!StrKey.isValidEd25519PublicKey(walletAddress || "")) {
    throw new Error("walletAddress must be a valid Stellar Ed25519 G... public key");
  }
  const salt32 =
    salt instanceof Uint8Array
      ? salt
      : await deriveVaultSalt({ networkPassphrase, walletAddress, vaultSlot });
  if (salt32.length !== 32) {
    throw new RangeError("salt must be 32 bytes");
  }
  const networkId = await sha256Bytes(networkPassphrase);
  const preimage = xdr.HashIdPreimage.envelopeTypeContractId(
    new xdr.HashIdPreimageContractId({
      networkId,
      contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAddress(
        new xdr.ContractIdPreimageFromAddress({
          address: new Address(walletAddress).toScAddress(),
          salt: salt32,
        }),
      ),
    }),
  );
  const contractHash = await sha256Bytes(preimage.toXdr());
  return StrKey.encodeContract(contractHash);
}

/**
 * Builds the 5-argument Protocol 30 `Operation.createCustomContract` matching `Mux204::__constructor`.
 */
export function buildCreateVaultOperation({
  deployerAddress,
  wasmHashHex,
  salt,
  edSovPk32,
  pq65Pk,
  coldRecoveryHash32,
  reconcilerAddress = null,
}) {
  if (!StrKey.isValidEd25519PublicKey(deployerAddress || "")) {
    throw new Error("deployerAddress must be a valid Stellar Ed25519 G... public key");
  }
  const wasmHash =
    wasmHashHex instanceof Uint8Array
      ? wasmHashHex
      : hexToBytesStrict(wasmHashHex, 32, "wasmHashHex");
  if (wasmHash.length !== 32 || isAllZero(wasmHash)) {
    throw new Error("wasmHash must be a non-zero 32-byte value");
  }
  if (!(salt instanceof Uint8Array) || salt.length !== 32) {
    throw new RangeError("salt must be a 32-byte Uint8Array");
  }
  if (!(edSovPk32 instanceof Uint8Array) || edSovPk32.length !== 32 || isAllZero(edSovPk32)) {
    throw new Error("edSovPk32 must be a non-zero 32-byte Uint8Array");
  }
  if (!(pq65Pk instanceof Uint8Array) || pq65Pk.length !== 1952) {
    throw new RangeError("pq65Pk must be a 1,952-byte ML-DSA-65 public key");
  }
  if (
    !(coldRecoveryHash32 instanceof Uint8Array) ||
    coldRecoveryHash32.length !== 32 ||
    isAllZero(coldRecoveryHash32)
  ) {
    throw new Error("coldRecoveryHash32 must be a non-zero 32-byte SHA-256 digest");
  }
  let reconcilerVal = xdr.ScVal.scvVoid();
  if (reconcilerAddress !== null && reconcilerAddress !== undefined && reconcilerAddress !== "") {
    reconcilerVal = new Address(reconcilerAddress).toScVal();
  }

  return Operation.createCustomContract({
    address: new Address(deployerAddress),
    wasmHash,
    salt,
    constructorArgs: [
      xdr.ScVal.scvBytes(edSovPk32),
      xdr.ScVal.scvU32(PQ_SCHEME.MlDsa65),
      xdr.ScVal.scvBytes(pq65Pk),
      xdr.ScVal.scvBytes(coldRecoveryHash32),
      reconcilerVal,
    ],
  });
}

async function hkdfSeed32(hkdfKey, salt, roleLabel) {
  const subtle = getWebCrypto().subtle;
  const bits = await subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: TEXT_ENCODER.encode(`mux204:v1:seed:${roleLabel}`),
    },
    hkdfKey,
    256,
  );
  return new Uint8Array(bits);
}

/**
 * Dual-factor PQ-safe RAM key derivation combining a locally verified SEP-0053
 * Ed25519 signature with a PBKDF2-SHA-512 stretched PQ Passphrase via HKDF-SHA-256.
 *
 * Breaking the classical wallet Ed25519 key alone does NOT reveal the derived ML-DSA
 * keys because the passphrase-derived 64-byte secret remains mixed into HKDF IKM.
 */
export async function deriveVaultKeySuiteFromEntropy({
  walletAddress,
  networkPassphrase,
  vaultSlot = 0,
  sep53Signature,
  signerAddress,
  passphrase,
  pbkdf2Iterations = DEFAULT_PQ_PBKDF2_ITERATIONS,
  coldRecoveryHashHex = "",
  minPassphraseLength = PQ_DERIVATION_MIN_PASSPHRASE_LENGTH,
}) {
  const netTag = resolveNetworkTag(networkPassphrase);
  const slot = validateSlot(vaultSlot);
  if (!Number.isInteger(pbkdf2Iterations) || pbkdf2Iterations < 100_000) {
    throw new RangeError("pbkdf2Iterations must be an integer >= 100000");
  }
  if (typeof passphrase !== "string" || passphrase.length < minPassphraseLength) {
    throw new Error(`PQ passphrase must be at least ${minPassphraseLength} characters`);
  }

  let externalColdHashBytes = null;
  if (coldRecoveryHashHex && String(coldRecoveryHashHex).trim().length > 0) {
    externalColdHashBytes = hexToBytesStrict(coldRecoveryHashHex, 32, "coldRecoveryHashHex");
    if (isAllZero(externalColdHashBytes)) {
      throw new Error("coldRecoveryHashHex cannot be all zeros");
    }
  }

  const challenge = buildPqDerivationChallenge({ networkPassphrase, walletAddress, vaultSlot: slot });
  const sig64 = canonicalizeSep53Signature({
    signedMessage: sep53Signature,
    signerAddress,
    walletAddress,
    challenge,
  });

  const subtle = getWebCrypto().subtle;
  const pbkdf2Salt = await sha256Bytes(`mux204:v1:pbkdf2|${netTag}|${walletAddress}|${slot}`);
  const passBytes = TEXT_ENCODER.encode(passphrase);

  let pbkdf2Out = null;
  let ikm = null;
  let edSeed = null;
  let pq65Seed = null;
  let pq44Seed = null;
  let cold87Seed = null;

  try {
    const basePassKey = await subtle.importKey("raw", passBytes, "PBKDF2", false, ["deriveBits"]);
    const pbkdf2Bits = await subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: pbkdf2Salt,
        iterations: pbkdf2Iterations,
        hash: "SHA-512",
      },
      basePassKey,
      512,
    );
    pbkdf2Out = new Uint8Array(pbkdf2Bits);
    ikm = concatBytes(sig64, pbkdf2Out);

    const hkdfKey = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
    edSeed = await hkdfSeed32(hkdfKey, pbkdf2Salt, "sovereign-ed25519");
    pq65Seed = await hkdfSeed32(hkdfKey, pbkdf2Salt, "sovereign-ml-dsa-65");
    pq44Seed = await hkdfSeed32(hkdfKey, pbkdf2Salt, "operator-ml-dsa-44");

    const edSovKp = Keypair.fromRawEd25519Seed(edSeed);
    const edSovPk32 = Uint8Array.from(edSovKp.rawPublicKey());
    const pq65 = keygenMlDsa(PQ_SCHEME.MlDsa65, pq65Seed);
    const pq65Hash = await sha256Bytes(pq65.publicKey);
    const pq44 = keygenMlDsa(PQ_SCHEME.MlDsa44, pq44Seed);

    let cold87 = null;
    let cold87Hash;
    let externalColdHash = false;
    if (externalColdHashBytes) {
      cold87Hash = externalColdHashBytes;
      externalColdHash = true;
    } else {
      cold87Seed = await hkdfSeed32(hkdfKey, pbkdf2Salt, "cold-ml-dsa-87");
      cold87 = keygenMlDsa(PQ_SCHEME.MlDsa87, cold87Seed);
      cold87Hash = await sha256Bytes(cold87.publicKey);
    }

    const salt = await deriveVaultSalt({ networkPassphrase, walletAddress, vaultSlot: slot });
    const vaultId = await predictVaultContractId({
      networkPassphrase,
      walletAddress,
      vaultSlot: slot,
      salt,
    });

    let zeroized = false;
    const zeroize = () => {
      if (zeroized) return;
      zeroized = true;
      zeroizeBuffer(edSovKp?._secretSeed);
      zeroizeBuffer(edSovKp?._secretKey);
      zeroizeBuffer(pq65?.secretKey);
      zeroizeBuffer(pq44?.secretKey);
      zeroizeBuffer(cold87?.secretKey);
    };

    return {
      walletAddress,
      networkPassphrase,
      networkTag: netTag,
      vaultSlot: slot,
      salt,
      vaultId,
      challenge,
      edSovKp,
      edSovPk32,
      pq65,
      pq65Hash,
      pq65HashHex: bytesToHex(pq65Hash),
      pq44,
      cold87,
      cold87Hash,
      cold87HashHex: bytesToHex(cold87Hash),
      externalColdHash,
      zeroize,
    };
  } finally {
    zeroizeBuffer(passBytes);
    zeroizeBuffer(sig64);
    zeroizeBuffer(pbkdf2Out);
    zeroizeBuffer(ikm);
    zeroizeBuffer(edSeed);
    zeroizeBuffer(pq65Seed);
    zeroizeBuffer(pq44Seed);
    zeroizeBuffer(cold87Seed);
  }
}
