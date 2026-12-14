import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { xdr } from "@stellar/stellar-sdk";

export const PQ_SCHEME = Object.freeze({
  MlDsa44: 0,
  MlDsa65: 1,
  MlDsa87: 2,
});

export const OPERATOR_SCHEME = Object.freeze({
  Ed25519: 0,
  MlDsa44: 1,
});

export const ML_DSA_SIZES = Object.freeze({
  [PQ_SCHEME.MlDsa44]: { name: "ML-DSA-44", pkBytes: 1312, sigBytes: 2420 },
  [PQ_SCHEME.MlDsa65]: { name: "ML-DSA-65", pkBytes: 1952, sigBytes: 3309 },
  [PQ_SCHEME.MlDsa87]: { name: "ML-DSA-87", pkBytes: 2592, sigBytes: 4627 },
});

const encoder = new TextEncoder();

export const CTX_SOVEREIGN = encoder.encode("mux204:v1:sovereign");
export const CTX_OPERATOR = encoder.encode("mux204:v1:operator");
export const CTX_COLD_RECOVERY = encoder.encode("mux204:v1:cold_recovery");

const SCHEME_TO_ALG = new Map([
  [PQ_SCHEME.MlDsa44, ml_dsa44],
  ["MlDsa44", ml_dsa44],
  [PQ_SCHEME.MlDsa65, ml_dsa65],
  ["MlDsa65", ml_dsa65],
  [PQ_SCHEME.MlDsa87, ml_dsa87],
  ["MlDsa87", ml_dsa87],
]);

/**
 * Resolves a numeric or string PqScheme identifier to its @noble/post-quantum instance.
 * @param {number|string} scheme
 */
export function getMlDsaAlg(scheme) {
  const alg = SCHEME_TO_ALG.get(scheme);
  if (!alg) {
    throw new Error(`Unsupported ML-DSA scheme: ${String(scheme)}`);
  }
  return alg;
}

/**
 * Generates an ML-DSA-44, 65, or 87 keypair from an optional 32-byte seed.
 * @param {number|string} scheme
 * @param {Uint8Array} [seed32]
 */
export function keygenMlDsa(scheme, seed32) {
  const alg = getMlDsaAlg(scheme);
  const seed = seed32 ?? globalThis.crypto.getRandomValues(new Uint8Array(32));
  if (!(seed instanceof Uint8Array) || seed.length !== 32) {
    throw new TypeError("seed32 must be a 32-byte Uint8Array");
  }
  return alg.keygen(seed);
}

/**
 * Signs a 32-byte Soroban auth payload with domain-separated FIPS 204 context bytes.
 * Uses @noble/post-quantum v0.5.0+ argument order: sign(msg, secretKey, { context }).
 * @param {number|string} scheme
 * @param {Uint8Array} payload32
 * @param {Uint8Array} secretKey
 * @param {Uint8Array} [contextBytes]
 */
export function signMlDsa(scheme, payload32, secretKey, contextBytes = CTX_SOVEREIGN) {
  if (!(payload32 instanceof Uint8Array) || payload32.length !== 32) {
    throw new TypeError("payload32 must be a 32-byte Uint8Array");
  }
  if (!(contextBytes instanceof Uint8Array) || contextBytes.length > 255) {
    throw new TypeError("contextBytes must be a Uint8Array of at most 255 bytes");
  }
  const alg = getMlDsaAlg(scheme);
  return alg.sign(payload32, secretKey, { context: contextBytes });
}

/**
 * Verifies a FIPS 204 ML-DSA signature with explicit domain-separation context bytes.
 * @param {number|string} scheme
 * @param {Uint8Array} signature
 * @param {Uint8Array} payload32
 * @param {Uint8Array} publicKey
 * @param {Uint8Array} [contextBytes]
 */
export function verifyMlDsa(scheme, signature, payload32, publicKey, contextBytes = CTX_SOVEREIGN) {
  const alg = getMlDsaAlg(scheme);
  return alg.verify(signature, payload32, publicKey, { context: contextBytes });
}

/**
 * Encodes raw bytes as lowercase hex without relying on Node-only Buffer.
 * @param {Uint8Array} bytes
 */
export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Computes raw 32-byte SHA-256 using WebCrypto (Node 20+ & browser compatible).
 * @param {Uint8Array|string} input
 */
export async function sha256Bytes(input) {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

function assertBytesLength(value, expected, label) {
  if (!(value instanceof Uint8Array) || value.length !== expected) {
    throw new TypeError(`${label} must be ${expected} bytes`);
  }
}

export function encodeOperatorEd25519Sig(opId32, edSig64) {
  assertBytesLength(opId32, 32, "opId32");
  assertBytesLength(edSig64, 64, "edSig64");
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("OperatorEd25519"),
    xdr.ScVal.scvBytes(opId32),
    xdr.ScVal.scvBytes(edSig64),
  ]);
}

export function encodeOperatorMlDsa44Sig(opId32, pqSig) {
  assertBytesLength(opId32, 32, "opId32");
  assertBytesLength(pqSig, ML_DSA_SIZES[PQ_SCHEME.MlDsa44].sigBytes, "ML-DSA-44 signature");
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("OperatorMlDsa44"),
    xdr.ScVal.scvBytes(opId32),
    xdr.ScVal.scvBytes(pqSig),
  ]);
}

export function encodeSovereignMlDsaSig(pqPkHash32, pqSig) {
  assertBytesLength(pqPkHash32, 32, "pqPkHash32");
  if (!(pqSig instanceof Uint8Array)) {
    throw new TypeError("pqSig must be a Uint8Array");
  }
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("SovereignMlDsa"),
    xdr.ScVal.scvBytes(pqPkHash32),
    xdr.ScVal.scvBytes(pqSig),
  ]);
}

export function encodeHybridSig(edPk32, edSig64, pqPkHash32, pqSig) {
  assertBytesLength(edPk32, 32, "edPk32");
  assertBytesLength(edSig64, 64, "edSig64");
  assertBytesLength(pqPkHash32, 32, "pqPkHash32");
  if (!(pqSig instanceof Uint8Array)) {
    throw new TypeError("pqSig must be a Uint8Array");
  }
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("Hybrid"),
    xdr.ScVal.scvBytes(edPk32),
    xdr.ScVal.scvBytes(edSig64),
    xdr.ScVal.scvBytes(pqPkHash32),
    xdr.ScVal.scvBytes(pqSig),
  ]);
}

export function encodeColdRecoveryWitnessSig(scheme, rawPk, pqSig) {
  const sizes = ML_DSA_SIZES[scheme];
  if (!sizes) {
    throw new TypeError(`Unsupported PqScheme: ${String(scheme)}`);
  }
  assertBytesLength(rawPk, sizes.pkBytes, `${sizes.name} public key`);
  assertBytesLength(pqSig, sizes.sigBytes, `${sizes.name} signature`);
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("ColdRecoveryWitness"),
    xdr.ScVal.scvU32(scheme),
    xdr.ScVal.scvBytes(rawPk),
    xdr.ScVal.scvBytes(pqSig),
  ]);
}
