export { bytesToHex, sha256Bytes } from "./utils.js";

export {
  CTX_COLD_RECOVERY,
  CTX_OPERATOR,
  CTX_SOVEREIGN,
  ML_DSA_SIZES,
  OPERATOR_SCHEME,
  PQ_SCHEME,
  encodeColdRecoveryWitnessSig,
  encodeHybridSig,
  encodeOperatorEd25519Sig,
  encodeOperatorMlDsa44Sig,
  encodeSovereignMlDsaSig,
  getMlDsaAlg,
  keygenMlDsa,
  normalizePqScheme,
  signMlDsa,
  verifyMlDsa,
} from "./mldsa.js";

export {
  MUX204_ERROR_NAMES,
  RestoreRequiredError,
  assembleSorobanTxSafe,
  createFailoverRpcServer,
  extractContractErrorCode,
  prepareAndSignPqTransaction,
} from "./sim.js";

export {
  buildCap67DepositFilters,
  classifyCap67DepositEvent,
  computeAttributionRefHash,
  decodeMuxedContractAddress,
  encodeMuxedContractAddress,
  parseCap67DepositEvents,
} from "./cap67.js";

export { extractCloseTimeMs } from "./cap88.js";

export { submitOperations } from "./wallet.js";

export {
  DEFAULT_PQ_PBKDF2_ITERATIONS,
  ENTROPY_DOMAINS,
  PQ_DERIVATION_MIN_PASSPHRASE_LENGTH,
  buildCreateVaultOperation,
  buildManageDataEntropyTx,
  buildPqDerivationChallenge,
  canonicalizeSep53Signature,
  deriveVaultKeySuiteFromEntropy,
  deriveVaultKeySuiteFromManageDataAndPrf,
  deriveVaultKeySuiteFromManageDataTx,
  deriveVaultKeySuiteFromRawEntropy,
  deriveVaultKeySuiteFromSep53AndPrf,
  deriveVaultKeySuiteFromSymmetricEntropy,
  deriveVaultSalt,
  predictVaultContractId,
  verifyManageDataEntropySignature,
} from "./derive.js";
