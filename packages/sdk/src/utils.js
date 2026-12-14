const encoder = new TextEncoder();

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
