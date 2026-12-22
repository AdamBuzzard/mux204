import type {
  Account,
  FeeBumpTransaction,
  Keypair,
  Transaction,
  rpc,
  xdr,
} from "@stellar/stellar-sdk";

export type PqSchemeId = 0 | 1 | 2;
export type PqSchemeInput = PqSchemeId | "MlDsa44" | "MlDsa65" | "MlDsa87";
export type OperatorSchemeId = 0 | 1;

export const PQ_SCHEME: Readonly<{ MlDsa44: 0; MlDsa65: 1; MlDsa87: 2 }>;
export const OPERATOR_SCHEME: Readonly<{ Ed25519: 0; MlDsa44: 1 }>;
export const ML_DSA_SIZES: Readonly<
  Record<PqSchemeId, { name: string; pkBytes: number; skBytes: number; sigBytes: number }>
>;

export const CTX_SOVEREIGN: Uint8Array;
export const CTX_OPERATOR: Uint8Array;
export const CTX_COLD_RECOVERY: Uint8Array;

export function bytesToHex(bytes: Uint8Array): string;
export function sha256Bytes(input: Uint8Array | string): Promise<Uint8Array>;

export interface MlDsaAlgorithm {
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(
    message: Uint8Array,
    secretKey: Uint8Array,
    opts?: { context?: Uint8Array; extraEntropy?: Uint8Array | false },
  ): Uint8Array;
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    opts?: { context?: Uint8Array },
  ): boolean;
}

export function normalizePqScheme(scheme: PqSchemeInput): PqSchemeId;
export function getMlDsaAlg(scheme: PqSchemeInput): MlDsaAlgorithm;
export function keygenMlDsa(
  scheme: PqSchemeInput,
  seed32?: Uint8Array,
): { publicKey: Uint8Array; secretKey: Uint8Array };
export function signMlDsa(
  scheme: PqSchemeInput,
  payload32: Uint8Array,
  secretKey: Uint8Array,
  contextBytes?: Uint8Array,
): Uint8Array;
export function verifyMlDsa(
  scheme: PqSchemeInput,
  signature: Uint8Array,
  payload32: Uint8Array,
  publicKey: Uint8Array,
  contextBytes?: Uint8Array,
): boolean;

export function encodeOperatorEd25519Sig(opId32: Uint8Array, edSig64: Uint8Array): xdr.ScVal;
export function encodeOperatorMlDsa44Sig(opId32: Uint8Array, pqSig: Uint8Array): xdr.ScVal;
export function encodeSovereignMlDsaSig(pqPkHash32: Uint8Array, pqSig: Uint8Array): xdr.ScVal;
export function encodeHybridSig(
  edPk32: Uint8Array,
  edSig64: Uint8Array,
  pqPkHash32: Uint8Array,
  pqSig: Uint8Array,
): xdr.ScVal;
export function encodeColdRecoveryWitnessSig(
  scheme: PqSchemeInput,
  rawPk: Uint8Array,
  pqSig: Uint8Array,
): xdr.ScVal;

export const MUX204_ERROR_NAMES: Readonly<Record<number, string>>;

export interface SimulationContractError extends Error {
  simulationPass: 1 | 2;
  rawHostError: string;
  diagnosticEventsCount: number;
  contractErrorCode?: number;
  contractErrorName?: string | null;
}

export class RestoreRequiredError extends Error {
  restorePreamble: rpc.Api.SimulateTransactionRestoreResponse["restorePreamble"];
  constructor(
    message: string,
    restorePreamble: rpc.Api.SimulateTransactionRestoreResponse["restorePreamble"],
  );
}

export function createFailoverRpcServer(urls: string[], opts?: rpc.Server.Options): rpc.Server;
export function extractContractErrorCode(
  rawEvents?: Array<string | xdr.DiagnosticEvent>,
): number | null;

export type SignPayloadResult = xdr.ScVal | { signatureScVal: xdr.ScVal; address?: string };

export interface PrepareAndSignOptions {
  server: rpc.Server;
  tx: Transaction;
  vaultContractId: string;
  signPayload: (
    payload32: Uint8Array,
    context: { entry: xdr.SorobanAuthorizationEntry; preimage: xdr.HashIdPreimage },
  ) => Promise<SignPayloadResult> | SignPayloadResult;
  extraSigners?: Array<{
    address: string;
    signer: Parameters<typeof import("@stellar/stellar-sdk").authorizeEntry>[1];
  }>;
  feePayerKeypair?: Keypair;
  networkPassphrase: string;
  expirationLeadLedgers?: number;
  onStage?: (stage: string, detail?: Record<string, unknown>) => void;
}

export interface AssembledSorobanTx {
  tx: Transaction | FeeBumpTransaction;
  innerTx: Transaction;
  isFeeBump: boolean;
}

export function assembleSorobanTxSafe(
  rawTx: Transaction,
  sim: rpc.Api.SimulateTransactionSuccessResponse,
  options?: {
    networkPassphrase?: string;
    feePayerKeypair?: Keypair;
    signers?: Keypair[];
  },
): AssembledSorobanTx;

export interface PreparedPqTransaction {
  tx: Transaction | FeeBumpTransaction;
  txHash: string;
  xdrBase64: string;
  cpuInstructions: number;
  diskReadBytes: number;
  writeBytes: number;
  minResourceFee: number;
  totalFeeStroops: number;
  txBytes: number;
  validUntilLedger: number;
  signMs: number;
  sim1: rpc.Api.SimulateTransactionSuccessResponse;
  sim2: rpc.Api.SimulateTransactionSuccessResponse;
}

export function prepareAndSignPqTransaction(
  options: PrepareAndSignOptions,
): Promise<PreparedPqTransaction>;

export function encodeMuxedContractAddress(
  contractId: string,
  muxId: bigint | number | string,
): string;
export function decodeMuxedContractAddress(wAddress: string): {
  contractId: string;
  muxId: bigint;
  versionByte: number;
  versionPrefix: "W";
  crc16Hex: string;
  contractIdHex: string;
  muxIdHex: string;
  rawPayloadBytes: Uint8Array;
};

export function computeAttributionRefHash(input: {
  txHash: string;
  eventId: string;
}): Promise<Uint8Array>;

export interface Cap67Deposit {
  kind: "transfer" | "mint";
  sacContractId: string;
  from: string | null;
  to: string;
  muxId: bigint;
  amount: bigint;
  txHash: string;
  eventId: string;
  ledger: number | null;
  refHash: Uint8Array;
}

export function classifyCap67DepositEvent(
  evt: unknown,
  opts: { vaultContractId: string; allowedSacIds: Iterable<string> },
): Promise<
  | { accepted: true; deposit: Cap67Deposit }
  | { accepted: false; reason: string }
>;

export function parseCap67DepositEvents(
  events: unknown[],
  opts: { vaultContractId: string; allowedSacIds: Iterable<string> },
): Promise<Cap67Deposit[]>;

export function buildCap67DepositFilters(opts: {
  vaultContractId: string;
  allowedSacIds: Iterable<string>;
}): rpc.Api.EventFilter[];

export function extractCloseTimeMs(headerInput: unknown): {
  closeTimeMs: bigint;
  hasMillisecondPrecision: boolean;
  rawCloseTimeSec: bigint;
};

export type SignFeePayerTx = (
  unsignedXdr: string,
  context: { networkPassphrase: string; sourceAddress: string; txHash: string },
) => Promise<string>;

export interface SubmitOperationsOptions {
  server: rpc.Server;
  sourceAccount: Account;
  vaultContractId?: string;
  signPayload?: PrepareAndSignOptions["signPayload"];
  extraSigners?: PrepareAndSignOptions["extraSigners"];
  feePayerKeypair?: Keypair;
  signFeePayerTx?: SignFeePayerTx;
  networkPassphrase: string;
  baseFee?: string | number;
  timeoutSeconds?: number;
  pollIntervalMs?: number;
  pollTimeoutMs?: number;
  expirationLeadLedgers?: number;
  onStage?: PrepareAndSignOptions["onStage"];
}

export function submitOperations(
  operations: Array<string | xdr.Operation>,
  options: SubmitOperationsOptions,
): Promise<{
  status: "confirmed" | "failed" | "retryable" | "unknown";
  txHash: string;
  ledger?: number;
  result?: rpc.Api.GetTransactionResponse;
  sendResult?: rpc.Api.SendTransactionResponse;
  prepared?: PreparedPqTransaction;
  error?: string;
}>;

export const PQ_DERIVATION_MIN_PASSPHRASE_LENGTH: number;
export const DEFAULT_PQ_PBKDF2_ITERATIONS: number;
export const ENTROPY_DOMAINS: Readonly<{
  SEP53: "sep53";
  MANAGE_DATA_V1: "manage-data-v1";
  PASSKEY_PRF: "passkey-prf";
  SEP53_PRF: "sep53-prf";
  MANAGE_DATA_PRF: "manage-data-prf";
}>;

export type WalletChainKind = "stellar" | "evm" | "solana" | "passkey" | "custom";

export interface Mux204WalletAdapter {
  id: string;
  name: string;
  chainKind: WalletChainKind;
  isAvailable(): Promise<boolean>;
  connect(): Promise<{ address: string; networkPassphrase?: string | null }>;
  getNetworkInfo?(): Promise<{ networkPassphrase: string | null; sorobanRpcUrl?: string | null } | null>;
  deriveSuite(opts: {
    address: string;
    networkPassphrase: string;
    vaultSlot: number;
    passphrase: string;
    coldRecoveryHashHex?: string;
  }): Promise<DerivedVaultKeySuite>;
  deriveSuiteWithPrf?(opts: {
    address: string;
    networkPassphrase: string;
    vaultSlot: number;
    prfOutputBytes: Uint8Array;
    coldRecoveryHashHex?: string;
  }): Promise<DerivedVaultKeySuite>;
  signL1FeeTx?: SignFeePayerTx;
}

export function buildPqDerivationChallenge(opts: {
  networkPassphrase: string;
  walletAddress: string;
  vaultSlot?: number;
}): string;

export function canonicalizeSep53Signature(opts: {
  signedMessage: string | Uint8Array | { type: "Buffer"; data: number[] };
  signerAddress?: string;
  walletAddress: string;
  challenge: string;
}): Uint8Array;

export function deriveVaultSalt(opts: {
  networkPassphrase: string;
  walletAddress: string;
  vaultSlot?: number;
}): Promise<Uint8Array>;

export function predictVaultContractId(opts: {
  networkPassphrase: string;
  walletAddress: string;
  vaultSlot?: number;
  salt?: Uint8Array;
}): Promise<string>;

export function buildManageDataEntropyTx(opts: {
  walletAddress: string;
  networkPassphrase: string;
  vaultSlot?: number;
}): Promise<{
  tx: Transaction;
  txXdr: string;
  txHash: string;
  challenge: string;
}>;

export function verifyManageDataEntropySignature(opts: {
  signedTxXdr: string;
  expectedTxHash: string;
  walletAddress: string;
  networkPassphrase: string;
}): Uint8Array;

export function buildCreateVaultOperation(opts: {
  deployerAddress: string;
  wasmHashHex: string | Uint8Array;
  salt: Uint8Array;
  edSovPk32: Uint8Array;
  pq65Pk: Uint8Array;
  coldRecoveryHash32: Uint8Array;
  reconcilerAddress?: string | null;
}): xdr.Operation;

export interface DerivedVaultKeySuite {
  ownerId: string;
  entropyDomain: string;
  walletAddress: string;
  networkPassphrase: string;
  networkTag: "PUBLIC" | "TESTNET";
  vaultSlot: number;
  salt: Uint8Array | null;
  vaultId: string | null;
  challenge?: string;
  edSovKp: Keypair;
  edSovPk32: Uint8Array;
  pq65: { publicKey: Uint8Array; secretKey: Uint8Array };
  pq65Hash: Uint8Array;
  pq65HashHex: string;
  pq44: { publicKey: Uint8Array; secretKey: Uint8Array };
  opPq44Id: Uint8Array;
  opPq44IdHex: string;
  cold87: { publicKey: Uint8Array; secretKey: Uint8Array } | null;
  cold87Hash: Uint8Array;
  cold87HashHex: string;
  externalColdHash: boolean;
  zeroize(): void;
}

export function deriveVaultKeySuiteFromRawEntropy(opts: {
  ownerId: string;
  rootEntropyBytes: Uint8Array;
  networkPassphrase: string;
  vaultSlot?: number;
  entropyDomain?: string;
  passphrase: string;
  pbkdf2Iterations?: number;
  coldRecoveryHashHex?: string;
  minPassphraseLength?: number;
  deployerAddress?: string | null;
}): Promise<DerivedVaultKeySuite>;

export function deriveVaultKeySuiteFromEntropy(opts: {
  walletAddress: string;
  networkPassphrase: string;
  vaultSlot?: number;
  sep53Signature: string | Uint8Array | { type: "Buffer"; data: number[] };
  signerAddress?: string;
  passphrase: string;
  pbkdf2Iterations?: number;
  coldRecoveryHashHex?: string;
  minPassphraseLength?: number;
}): Promise<DerivedVaultKeySuite>;

export function deriveVaultKeySuiteFromManageDataTx(opts: {
  walletAddress: string;
  networkPassphrase: string;
  vaultSlot?: number;
  signedTxXdr: string;
  passphrase: string;
  pbkdf2Iterations?: number;
  coldRecoveryHashHex?: string;
  minPassphraseLength?: number;
}): Promise<DerivedVaultKeySuite>;

export function deriveVaultKeySuiteFromSymmetricEntropy(opts: {
  ownerId: string;
  symmetricEntropyBytes: Uint8Array;
  additionalEntropyBytes?: Uint8Array | null;
  networkPassphrase: string;
  vaultSlot?: number;
  entropyDomain?: string;
  coldRecoveryHashHex?: string;
  deployerAddress?: string | null;
}): Promise<DerivedVaultKeySuite>;

export function deriveVaultKeySuiteFromSep53AndPrf(opts: {
  walletAddress: string;
  networkPassphrase: string;
  vaultSlot?: number;
  sep53Signature: string | Uint8Array | { type: "Buffer"; data: number[] };
  signerAddress?: string;
  prfOutputBytes: Uint8Array;
  coldRecoveryHashHex?: string;
}): Promise<DerivedVaultKeySuite>;

export function deriveVaultKeySuiteFromManageDataAndPrf(opts: {
  walletAddress: string;
  networkPassphrase: string;
  vaultSlot?: number;
  signedTxXdr: string;
  prfOutputBytes: Uint8Array;
  coldRecoveryHashHex?: string;
}): Promise<DerivedVaultKeySuite>;
