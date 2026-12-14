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
  [PQ_SCHEME.MlDsa44]: { name: "ML-DSA-44", pkBytes: 1312, skBytes: 2560, sigBytes: 2420 },
  [PQ_SCHEME.MlDsa65]: { name: "ML-DSA-65", pkBytes: 1952, skBytes: 4032, sigBytes: 3309 },
  [PQ_SCHEME.MlDsa87]: { name: "ML-DSA-87", pkBytes: 2592, skBytes: 4896, sigBytes: 4627 },
});

const VALID_PQ_SIG_LENGTHS = new Set([2420, 3309, 4627]);

const encoder = new TextEncoder();

export const CTX_SOVEREIGN = encoder.encode("mux204:v1:sovereign");
export const CTX_OPERATOR = encoder.encode("mux204:v1:operator");
export const CTX_COLD_RECOVERY = encoder.encode("mux204:v1:cold_recovery");

const SCHEME_TO_ID = new Map([
  [PQ_SCHEME.MlDsa44, PQ_SCHEME.MlDsa44],
  ["MlDsa44", PQ_SCHEME.MlDsa44],
  [PQ_SCHEME.MlDsa65, PQ_SCHEME.MlDsa65],
  ["MlDsa65", PQ_SCHEME.MlDsa65],
  [PQ_SCHEME.MlDsa87, PQ_SCHEME.MlDsa87],
  ["MlDsa87", PQ_SCHEME.MlDsa87],
]);

const SCHEME_TO_ALG = new Map([
  [PQ_SCHEME.MlDsa44, ml_dsa44],
  [PQ_SCHEME.MlDsa65, ml_dsa65],
  [PQ_SCHEME.MlDsa87, ml_dsa87],
]);

/**
 * Normalizes numeric (`0|1|2`) or named (`"MlDsa44"|"MlDsa65"|"MlDsa87"`) PqScheme IDs.
 * @param {number|string} scheme
 */
export function normalizePqScheme(scheme) {
  const normalized = SCHEME_TO_ID.get(scheme);
  if (normalized === undefined) {
    throw new TypeError(`Unsupported ML-DSA scheme: ${String(scheme)}`);
  }
  return normalized;
}

/**
 * Resolves a PqScheme identifier to its `@noble/post-quantum` algorithm instance.
 * @param {number|string} scheme
 */
export function getMlDsaAlg(scheme) {
  const normalized = normalizePqScheme(scheme);
  return SCHEME_TO_ALG.get(normalized);
}

/**
 * Generates an ML-DSA-44, 65, or 87 keypair from an optional 32-byte seed.
 * @param {number|string} scheme
 * @param {Uint8Array} [seed32]
 */
export function keygenMlDsa(scheme, seed32) {
  const alg = getMlDsaAlg(scheme);
  const generatedSeed = seed32 === undefined;
  const seed = seed32 ?? globalThis.crypto.getRandomValues(new Uint8Array(32));
  if (!(seed instanceof Uint8Array) || seed.length !== 32) {
    throw new TypeError("seed32 must be a 32-byte Uint8Array");
  }
  try {
    return alg.keygen(seed);
  } finally {
    if (generatedSeed) {
      seed.fill(0);
    }
  }
}

/**
 * Signs a 32-byte Soroban auth payload with domain-separated FIPS 204 context bytes.
 * Validates expanded secretKey length so callers never pass a raw 32-byte seed.
 * @param {number|string} scheme
 * @param {Uint8Array} payload32
 * @param {Uint8Array} secretKey
 * @param {Uint8Array} [contextBytes]
 */
export function signMlDsa(scheme, payload32, secretKey, contextBytes = CTX_SOVEREIGN) {
  const id = normalizePqScheme(scheme);
  const sizes = ML_DSA_SIZES[id];
  if (!(payload32 instanceof Uint8Array) || payload32.length !== 32) {
    throw new TypeError("payload32 must be a 32-byte Uint8Array");
  }
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== sizes.skBytes) {
    throw new TypeError(`${sizes.name} secretKey must be ${sizes.skBytes} bytes`);
  }
  if (!(contextBytes instanceof Uint8Array) || contextBytes.length > 255) {
    throw new TypeError("contextBytes must be a Uint8Array of at most 255 bytes");
  }
  return SCHEME_TO_ALG.get(id).sign(payload32, secretKey, { context: contextBytes });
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
  const id = normalizePqScheme(scheme);
  const sizes = ML_DSA_SIZES[id];
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== sizes.pkBytes) {
    throw new TypeError(`${sizes.name} publicKey must be ${sizes.pkBytes} bytes`);
  }
  if (!(signature instanceof Uint8Array) || signature.length !== sizes.sigBytes) {
    return false;
  }
  return SCHEME_TO_ALG.get(id).verify(signature, payload32, publicKey, { context: contextBytes });
}

function assertBytesLength(value, expected, label) {
  if (!(value instanceof Uint8Array) || value.length !== expected) {
    throw new TypeError(`${label} must be ${expected} bytes`);
  }
}

function assertValidPqSig(pqSig) {
  if (!(pqSig instanceof Uint8Array) || !VALID_PQ_SIG_LENGTHS.has(pqSig.length)) {
    throw new TypeError(
      `pqSig must be a valid FIPS 204 ML-DSA signature (2420, 3309, or 4627 bytes)`,
    );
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
  assertValidPqSig(pqSig);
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
  assertValidPqSig(pqSig);
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("Hybrid"),
    xdr.ScVal.scvBytes(edPk32),
    xdr.ScVal.scvBytes(edSig64),
    xdr.ScVal.scvBytes(pqPkHash32),
    xdr.ScVal.scvBytes(pqSig),
  ]);
}

export function encodeColdRecoveryWitnessSig(scheme, rawPk, pqSig) {
  const schemeId = normalizePqScheme(scheme);
  const sizes = ML_DSA_SIZES[schemeId];
  assertBytesLength(rawPk, sizes.pkBytes, `${sizes.name} public key`);
  assertBytesLength(pqSig, sizes.sigBytes, `${sizes.name} signature`);
  return xdr.ScVal.scvVec([
    xdr.ScVal.scvSymbol("ColdRecoveryWitness"),
    xdr.ScVal.scvU32(schemeId),
    xdr.ScVal.scvBytes(rawPk),
    xdr.ScVal.scvBytes(pqSig),
  ]);
}
