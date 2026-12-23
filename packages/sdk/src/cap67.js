import { Address, Contract, StrKey, scValToNative, xdr } from "@stellar/stellar-sdk";
import { bytesToHex, sha256Bytes } from "./utils.js";

const MAX_U64 = 0xffff_ffff_ffff_ffffn;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function decodeBase32(str) {
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of str) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new TypeError(`Invalid base32 character '${ch}' in StrKey`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function packUint64BE(muxId) {
  const val = typeof muxId === "bigint" ? muxId : BigInt(muxId);
  if (val < 0n || val > MAX_U64) {
    throw new RangeError(`muxId must fit in u64 (0..2^64-1), got ${val}`);
  }
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, val, false);
  return buf;
}

/**
 * Encodes a Soroban contract ID (C-address) and u64 muxId into a Protocol 30 W-address StrKey.
 */
export function encodeMuxedContractAddress(contractId, muxId) {
  if (!StrKey.isValidContract(contractId)) {
    throw new TypeError(`Invalid Soroban contract ID (expected C-address): ${contractId}`);
  }
  const rawContract = StrKey.decodeContract(contractId);
  const packed = new Uint8Array(40);
  packed.set(rawContract, 0);
  packed.set(packUint64BE(muxId), 32);
  return StrKey.encodeMuxedContract(packed);
}

/**
 * Decodes a W-address into `{ contractId, muxId, versionByte,
 * versionPrefix, crc16Hex, contractIdHex, muxIdHex, rawPayloadBytes }`.
 */
export function decodeMuxedContractAddress(wAddress) {
  if (!StrKey.isValidMuxedContract(wAddress)) {
    throw new TypeError(`Invalid muxed contract address (expected W-address): ${wAddress}`);
  }
  const rawPayloadBytes = Uint8Array.from(StrKey.decodeMuxedContract(wAddress));
  if (rawPayloadBytes.length !== 40) {
    throw new Error(`Unexpected W-address payload length ${rawPayloadBytes.length}`);
  }
  const raw43 = decodeBase32(wAddress);
  if (raw43.length !== 43) {
    throw new Error(`Unexpected W-address StrKey decoded byte length ${raw43.length}`);
  }
  const contractBytes = rawPayloadBytes.subarray(0, 32);
  const muxIdBytes = rawPayloadBytes.subarray(32, 40);
  const contractId = StrKey.encodeContract(contractBytes);
  const muxId = new DataView(
    rawPayloadBytes.buffer,
    rawPayloadBytes.byteOffset,
    rawPayloadBytes.byteLength,
  ).getBigUint64(32, false);

  return {
    contractId,
    muxId,
    versionByte: raw43[0],
    versionPrefix: "W",
    crc16Hex: bytesToHex(raw43.subarray(41, 43)),
    contractIdHex: bytesToHex(contractBytes),
    muxIdHex: bytesToHex(muxIdBytes),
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
 * Computes canonical 32-byte attribution reference hash from `{ txHash, eventId }`.
 * Requiring both prevents split-brain double attribution across event sources.
 */
export async function computeAttributionRefHash({ txHash, eventId }) {
  if (!txHash || typeof txHash !== "string") {
    throw new TypeError("txHash is required to derive canonical refHash");
  }
  if (!eventId || typeof eventId !== "string") {
    throw new TypeError("eventId is required to derive canonical refHash");
  }
  return sha256Bytes(`${txHash}:${eventId}`);
}

/**
 * Classifies one RPC event against CAP-0067 `transfer` / `mint` rules and a trusted SAC allowlist.
 * Fail-closed against failed calls, self-transfers, malformed XDR, out-of-range mux IDs,
 * missing txHash/eventId, and untrusted SAC contracts.
 */
export async function classifyCap67DepositEvent(evt, { vaultContractId, allowedSacIds }) {
  if (!StrKey.isValidContract(vaultContractId)) {
    throw new TypeError(`Invalid vaultContractId: ${vaultContractId}`);
  }
  const allowlist = allowedSacIds instanceof Set ? allowedSacIds : new Set(allowedSacIds ?? []);
  if (allowlist.size === 0) {
    throw new TypeError("allowedSacIds allowlist must contain at least one trusted SAC ID");
  }

  if (!evt || evt.inSuccessfulContractCall === false) {
    return { accepted: false, reason: "FAILED_CONTRACT_CALL" };
  }
  if (evt.type !== undefined && evt.type !== "contract") {
    return { accepted: false, reason: "NON_CONTRACT_EVENT" };
  }

  const sacContractId = normalizeContractId(evt.contractId);
  if (!sacContractId || !allowlist.has(sacContractId)) {
    return { accepted: false, reason: "UNTRUSTED_CONTRACT_ID" };
  }

  let topics;
  let eventName;
  let from = null;
  let toAddress;
  let muxId;
  let amount;

  try {
    topics = (evt.topic ?? []).map(decodeScVal);
    if (topics.length < 3) {
      return { accepted: false, reason: "MISSING_TOPICS" };
    }

    eventName = scValToNative(topics[0]);
    let toScVal = null;

    if (eventName === "transfer") {
      if (topics.length !== 4) {
        return { accepted: false, reason: "MALFORMED_TRANSFER_TOPICS" };
      }
      from = Address.fromScVal(topics[1]).toString();
      if (from === vaultContractId) {
        return { accepted: false, reason: "SELF_TRANSFER" };
      }
      toScVal = topics[2];
    } else if (eventName === "mint") {
      if (topics.length !== 3) {
        return { accepted: false, reason: "MALFORMED_MINT_TOPICS" };
      }
      toScVal = topics[1];
    } else {
      return { accepted: false, reason: "IGNORED_EVENT_TYPE" };
    }

    toAddress = Address.fromScVal(toScVal).toString();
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

    const rawMux = valNative.to_muxed_id;
    if (typeof rawMux !== "bigint" && !(typeof rawMux === "number" && Number.isSafeInteger(rawMux))) {
      return { accepted: false, reason: "MALFORMED_EVENT" };
    }
    muxId = BigInt(rawMux);
    if (muxId < 0n || muxId > MAX_U64) {
      return { accepted: false, reason: "MUX_ID_OUT_OF_RANGE" };
    }

    const rawAmt = valNative.amount;
    if (typeof rawAmt !== "bigint" && !(typeof rawAmt === "number" && Number.isSafeInteger(rawAmt))) {
      return { accepted: false, reason: "MALFORMED_EVENT" };
    }
    amount = BigInt(rawAmt);
    if (amount <= 0n) {
      return { accepted: false, reason: "NON_POSITIVE_AMOUNT" };
    }
  } catch {
    return { accepted: false, reason: "MALFORMED_EVENT" };
  }

  if (typeof evt.txHash !== "string" || evt.txHash.length === 0) {
    return { accepted: false, reason: "MISSING_TX_HASH" };
  }
  if (typeof evt.id !== "string" || evt.id.length === 0) {
    return { accepted: false, reason: "MISSING_EVENT_ID" };
  }

  const refHash = await computeAttributionRefHash({ txHash: evt.txHash, eventId: evt.id });

  return {
    accepted: true,
    deposit: {
      kind: eventName,
      sacContractId,
      from,
      to: toAddress,
      muxId,
      amount,
      txHash: evt.txHash,
      eventId: evt.id,
      ledger: evt.ledger ?? null,
      refHash,
    },
  };
}

/**
 * Filters a batch of Soroban RPC events down to authentic CAP-0067 `transfer` & `mint`
 * passive deposits targeting W-address sub-accounts of `vaultContractId`.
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
 * deposits targeting `vaultContractId` across `allowedSacIds` (chunked at max 5 contractIds per RPC limit).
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

  const filters = [];
  for (let i = 0; i < contractIds.length; i += 5) {
    const chunk = contractIds.slice(i, i + 5);
    filters.push(
      { type: "contract", contractIds: chunk, topics: [[transferXdr, "*", toXdr, "**"]] },
      { type: "contract", contractIds: chunk, topics: [[mintXdr, toXdr, "**"]] },
    );
  }
  return filters;
}
