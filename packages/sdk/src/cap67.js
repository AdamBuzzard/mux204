import { Address, Contract, StrKey, scValToNative, xdr } from "@stellar/stellar-sdk";

const encoder = new TextEncoder();

function packUint64BE(muxId) {
  const val = typeof muxId === "bigint" ? muxId : BigInt(muxId);
  if (val < 0n || val > 0xffff_ffff_ffff_ffffn) {
    throw new RangeError(`muxId must fit in u64 (0..2^64-1), got ${val}`);
  }
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, val, false);
  return buf;
}

/**
 * Encodes a Soroban contract ID (`C...`) and u64 muxId into a Protocol 30 `W...` StrKey.
 */
export function encodeMuxedContractAddress(contractId, muxId) {
  if (!StrKey.isValidContract(contractId)) {
    throw new TypeError(`Invalid Soroban contract ID (expected C...): ${contractId}`);
  }
  const rawContract = StrKey.decodeContract(contractId);
  const packed = new Uint8Array(40);
  packed.set(rawContract, 0);
  packed.set(packUint64BE(muxId), 32);
  return StrKey.encodeMuxedContract(packed);
}

/**
 * Decodes a `W...` muxed contract address into `{ contractId, muxId, versionByte, rawPayloadBytes }`.
 */
export function decodeMuxedContractAddress(wAddress) {
  if (!StrKey.isValidMuxedContract(wAddress)) {
    throw new TypeError(`Invalid muxed contract address (expected W...): ${wAddress}`);
  }
  const rawPayloadBytes = Uint8Array.from(StrKey.decodeMuxedContract(wAddress));
  if (rawPayloadBytes.length !== 40) {
    throw new Error(`Unexpected W... payload length ${rawPayloadBytes.length}`);
  }
  const contractId = StrKey.encodeContract(rawPayloadBytes.subarray(0, 32));
  const muxId = new DataView(
    rawPayloadBytes.buffer,
    rawPayloadBytes.byteOffset,
    rawPayloadBytes.byteLength,
  ).getBigUint64(32, false);

  return {
    contractId,
    muxId,
    versionByte: StrKey.getVersionByteForPrefix("W"),
    rawPayloadBytes,
  };
}

function normalizeContractId(contractId) {
  if (!contractId) return null;
  if (typeof contractId === "string") return contractId;
  if (contractId instanceof Contract) return contractId.contractId();
  if (typeof contractId.contractId === "function") return contractId.contractId();
  return String(contractId);
}

function decodeScVal(val) {
  if (typeof val === "string") {
    return xdr.ScVal.fromXdr(val, "base64");
  }
  return val;
}

/**
 * Computes deterministic 32-byte attribution reference hash for `attribute_unallocated`.
 */
export async function computeAttributionRefHash({ txHash, eventId, opIndex = 0, eventIndex = 0 }) {
  if (!txHash || typeof txHash !== "string") {
    throw new TypeError("txHash is required to derive deterministic refHash");
  }
  const preimage = eventId ? `${txHash}:${eventId}` : `${txHash}:${opIndex}:${eventIndex}`;
  const digest = await globalThis.crypto.subtle.digest("SHA-256", encoder.encode(preimage));
  return new Uint8Array(digest);
}

/**
 * Classifies one RPC event against CAP-0067 `transfer` / `mint` rules and a trusted SAC allowlist.
 * Returns `{ accepted: true, deposit }` or `{ accepted: false, reason }`.
 */
export async function classifyCap67DepositEvent(evt, { vaultContractId, allowedSacIds }) {
  if (!StrKey.isValidContract(vaultContractId)) {
    throw new TypeError(`Invalid vaultContractId: ${vaultContractId}`);
  }
  const allowlist = allowedSacIds instanceof Set ? allowedSacIds : new Set(allowedSacIds ?? []);
  if (allowlist.size === 0) {
    throw new TypeError("allowedSacIds allowlist must contain at least one trusted SAC ID");
  }

  const sacContractId = normalizeContractId(evt?.contractId);
  if (!sacContractId || !allowlist.has(sacContractId)) {
    return { accepted: false, reason: "UNTRUSTED_CONTRACT_ID" };
  }

  const topics = (evt.topic ?? []).map(decodeScVal);
  if (topics.length < 2) {
    return { accepted: false, reason: "MISSING_TOPICS" };
  }

  const eventName = scValToNative(topics[0]);
  let from = null;
  let toScVal = null;

  if (eventName === "transfer") {
    if (topics.length < 3) {
      return { accepted: false, reason: "MALFORMED_TRANSFER_TOPICS" };
    }
    from = Address.fromScVal(topics[1]).toString();
    toScVal = topics[2];
  } else if (eventName === "mint") {
    toScVal = topics[1];
  } else {
    return { accepted: false, reason: "IGNORED_EVENT_TYPE" };
  }

  let toAddress;
  try {
    toAddress = Address.fromScVal(toScVal).toString();
  } catch {
    return { accepted: false, reason: "NON_ADDRESS_TARGET" };
  }
  if (toAddress !== vaultContractId) {
    return { accepted: false, reason: "WRONG_DESTINATION" };
  }

  const valNative = scValToNative(decodeScVal(evt.value));
  if (
    typeof valNative !== "object" ||
    valNative === null ||
    valNative.to_muxed_id === undefined ||
    valNative.to_muxed_id === null
  ) {
    return { accepted: false, reason: "MISSING_MUXED_ID" };
  }

  const muxId = BigInt(valNative.to_muxed_id);
  const amount = BigInt(valNative.amount);
  if (amount <= 0n) {
    return { accepted: false, reason: "NON_POSITIVE_AMOUNT" };
  }

  const txHash = evt.txHash ?? "";
  const refHash = txHash
    ? await computeAttributionRefHash({ txHash, eventId: evt.id })
    : null;

  return {
    accepted: true,
    deposit: {
      kind: eventName,
      sacContractId,
      from,
      to: toAddress,
      muxId,
      amount,
      txHash,
      eventId: evt.id ?? null,
      ledger: evt.ledger ?? null,
      refHash,
    },
  };
}

/**
 * Filters a batch of Soroban RPC events down to authentic CAP-0067 `transfer` & `mint`
 * passive deposits targeting `W...` sub-accounts of `vaultContractId`.
 */
export async function parseCap67DepositEvents(events, { vaultContractId, allowedSacIds }) {
  const deposits = [];
  for (const evt of events ?? []) {
    const res = await classifyCap67DepositEvent(evt, { vaultContractId, allowedSacIds });
    if (res.accepted) {
      deposits.push(res.deposit);
    }
  }
  return deposits;
}

/**
 * Builds Soroban RPC `getEvents` filters matching CAP-0067 `transfer` and `mint`
 * deposits targeting `vaultContractId` across `allowedSacIds`.
 */
export function buildCap67DepositFilters({ vaultContractId, allowedSacIds }) {
  if (!StrKey.isValidContract(vaultContractId)) {
    throw new TypeError(`Invalid vaultContractId: ${vaultContractId}`);
  }
  const contractIds = Array.from(allowedSacIds ?? []);
  if (contractIds.length === 0) {
    throw new TypeError("allowedSacIds must contain at least one trusted SAC ID");
  }
  const toXdr = Address.fromString(vaultContractId).toScVal().toXdr("base64");
  const transferXdr = xdr.ScVal.scvSymbol("transfer").toXdr("base64");
  const mintXdr = xdr.ScVal.scvSymbol("mint").toXdr("base64");
  return [
    { type: "contract", contractIds, topics: [[transferXdr, "*", toXdr, "**"]] },
    { type: "contract", contractIds, topics: [[mintXdr, toXdr, "**"]] },
  ];
}
