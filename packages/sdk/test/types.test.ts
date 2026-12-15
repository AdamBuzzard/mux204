import { Account, Keypair, Networks, Transaction, rpc, xdr } from "@stellar/stellar-sdk";
import {
  CTX_COLD_RECOVERY,
  CTX_OPERATOR,
  CTX_SOVEREIGN,
  RestoreRequiredError,
  decodeMuxedContractAddress,
  encodeMuxedContractAddress,
  extractCloseTimeMs,
  getMlDsaAlg,
  parseCap67DepositEvents,
  prepareAndSignPqTransaction,
  submitOperations,
  type SimulationContractError,
} from "@mux204/sdk";

export async function typeSmokeCheck(
  server: rpc.Server,
  tx: Transaction,
  vaultContractId: string,
  account: Account,
  feePayer: Keypair,
): Promise<void> {
  const alg = getMlDsaAlg("MlDsa65");
  const kp = alg.keygen();
  void kp.publicKey;

  const wAddr: string = encodeMuxedContractAddress(vaultContractId, 1042n);
  const decoded = decodeMuxedContractAddress(wAddr);
  void decoded.crc16Hex;

  const deposits = await parseCap67DepositEvents([], {
    vaultContractId,
    allowedSacIds: [vaultContractId],
  });
  void deposits.length;

  const closeTime = extractCloseTimeMs("AAAA");
  void closeTime.closeTimeMs;

  const syncWrapped = await prepareAndSignPqTransaction({
    server,
    tx,
    vaultContractId,
    networkPassphrase: Networks.TESTNET,
    feePayerKeypair: feePayer,
    signPayload: (_payload32) => ({ signatureScVal: xdr.ScVal.scvVoid() }),
  });
  void syncWrapped.cpuInstructions;

  const syncScVal = await prepareAndSignPqTransaction({
    server,
    tx,
    vaultContractId,
    networkPassphrase: Networks.TESTNET,
    signPayload: (_payload32) => xdr.ScVal.scvVoid(),
  });
  void syncScVal.totalFeeStroops;

  const res = await submitOperations(["AAAA"], {
    server,
    sourceAccount: account,
    vaultContractId,
    networkPassphrase: Networks.TESTNET,
    signPayload: async (_payload32) => xdr.ScVal.scvVoid(),
  });
  void res.txHash;

  const handleErr = (err: unknown): number | undefined => {
    if (err instanceof RestoreRequiredError) {
      void err.restorePreamble;
      return undefined;
    }
    return (err as SimulationContractError).contractErrorCode;
  };
  void handleErr;
  void CTX_SOVEREIGN;
  void CTX_OPERATOR;
  void CTX_COLD_RECOVERY;
}
