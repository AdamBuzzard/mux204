import assert from "node:assert/strict";
import test from "node:test";
import {
  Address,
  Keypair,
  Networks,
  SorobanDataBuilder,
  StrKey,
  TransactionBuilder,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import {
  buildPqDerivationChallenge,
  deriveVaultKeySuiteFromEntropy,
  encodeMuxedContractAddress,
} from "@mux204/sdk";
import {
  getCanonicalSacs,
  isValidWithdrawDestination,
  parseU64MuxId,
  verifyDerivedSuiteOnChain,
  walletExecuteColdRecovery,
  walletRegisterOperatorAndCaps,
  walletTransferSub,
  walletWithdraw,
} from "../../apps/web/src/lib/wallet-vault-ops.js";

const TEST_VAULT_ID = "CDBZIZTRQHT4BGSKD6A3UQPKHGHAZTKBSPCAK3NHDDJT4OVAGTEAO3PB";
const FAST_ITERS = 100_000;

function makeMockAuthEntry(contractId) {
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddressV2(
      new xdr.SorobanAddressCredentials({
        address: Address.fromString(contractId).toScAddress(),
        nonce: xdr.Int64.fromString("1"),
        signatureExpirationLedger: 1200,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: Address.fromString(contractId).toScAddress(),
          functionName: "noop",
          args: [],
        }),
      ),
      subInvocations: [],
    }),
  });
}

function makeMockWallet(kp) {
  return {
    async signL1FeeTx(unsignedXdr, { networkPassphrase }) {
      const tx = TransactionBuilder.fromXDR(unsignedXdr, networkPassphrase);
      tx.sign(kp);
      return tx.toXDR("base64");
    },
  };
}

function createMockRpcServer({ walletPub, vaultId, returnValue = null }) {
  const capturedCalls = [];

  const server = {
    async getFeeStats() {
      return { sorobanInclusionFee: { p70: "10000" } };
    },
    async getLatestLedger() {
      return { sequence: 1000 };
    },
    async getAccount() {
      return { sequenceNumber: () => "10" };
    },
    async getLedgerEntries(...keys) {
      return {
        entries: keys.map((key) => ({ key })),
      };
    },
    async simulateTransaction(tx, _addl, authMode) {
      const op = tx.operations[0];
      const inv = op.func?.invokeContract;
      const method = inv ? String(inv.functionName) : "";
      if (method === "signer_epoch") {
        return {
          _parsed: true,
          id: "1",
          latestLedger: 1000,
          minResourceFee: "1000",
          events: [],
          transactionData: new SorobanDataBuilder().setResourceFee(1000).setResources(100_000, 0, 0),
          result: { retval: xdr.ScVal.scvU64(xdr.Uint64.fromString("0")), auth: [] },
        };
      }
      if (method === "pq_only_mode") {
        return {
          _parsed: true,
          id: "1",
          latestLedger: 1000,
          minResourceFee: "1000",
          events: [],
          transactionData: new SorobanDataBuilder().setResourceFee(1000).setResources(100_000, 0, 0),
          result: { retval: xdr.ScVal.scvBool(false), auth: [] },
        };
      }
      if (authMode === "enforce") {
        return {
          _parsed: true,
          id: "1",
          latestLedger: 1001,
          minResourceFee: "75000",
          events: [],
          transactionData: new SorobanDataBuilder().setResourceFee(75_000).setResources(5_000_000, 0, 0),
          result: { retval: xdr.ScVal.scvVoid(), auth: [] },
        };
      }
      return {
        _parsed: true,
        id: "1",
        latestLedger: 1000,
        minResourceFee: "50000",
        events: [],
        transactionData: new SorobanDataBuilder().setResourceFee(50_000).setResources(1_000_000, 0, 0),
        result: { retval: xdr.ScVal.scvVoid(), auth: [makeMockAuthEntry(vaultId)] },
      };
    },
    async sendTransaction(signedTx) {
      const op = signedTx.operations[0];
      const inv = op.func?.invokeContract;
      if (inv) {
        capturedCalls.push({
          method: String(inv.functionName),
          args: inv.args,
        });
      }
      return { status: "PENDING", hash: signedTx.hash().toString("hex") };
    },
    async getTransaction() {
      return {
        status: rpc.Api.GetTransactionStatus.SUCCESS,
        ledger: 1001,
        resultXdr: { feeCharged: "15000" },
        returnValue,
      };
    },
  };
  return { server, capturedCalls, walletPub };
}

test("parseU64MuxId enforces unsigned u64 bounds", () => {
  assert.equal(parseU64MuxId("0"), 0n);
  assert.equal(parseU64MuxId("1042"), 1042n);
  assert.equal(parseU64MuxId(" 18446744073709551615 "), 18_446_744_073_709_551_615n);
  for (const bad of ["-1", "18446744073709551616", "abc", "", "1.5", "10 20"]) {
    assert.throws(() => parseU64MuxId(bad, "test_mux"), /test_mux/);
  }
});

test("isValidWithdrawDestination accepts G..., M..., C..., W... and rejects invalid values", () => {
  const kp = Keypair.random();
  const gAddr = kp.publicKey();
  const mBytes = new Uint8Array(40);
  mBytes.set(kp.rawPublicKey(), 0);
  const mAddr = StrKey.encodeMed25519PublicKey(mBytes);
  const cAddr = TEST_VAULT_ID;
  const wAddr = encodeMuxedContractAddress(cAddr, 1042n);

  assert.equal(isValidWithdrawDestination(gAddr), true);
  assert.equal(isValidWithdrawDestination(mAddr), true);
  assert.equal(isValidWithdrawDestination(cAddr), true);
  assert.equal(isValidWithdrawDestination(wAddr), true);
  assert.equal(isValidWithdrawDestination("NOT_AN_ADDRESS"), false);
  assert.equal(isValidWithdrawDestination(""), false);
  assert.equal(isValidWithdrawDestination(null), false);
});

test("verifyDerivedSuiteOnChain uses static ContractDataDurability.persistent and matches all keys", async () => {
  const kp = Keypair.random();
  const challenge = buildPqDerivationChallenge({
    networkPassphrase: Networks.TESTNET,
    walletAddress: kp.publicKey(),
    vaultSlot: 0,
  });
  const sep53Sig = Buffer.from(kp.signMessage(challenge)).toString("base64");
  const suite = await deriveVaultKeySuiteFromEntropy({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.TESTNET,
    vaultSlot: 0,
    sep53Signature: sep53Sig,
    passphrase: "correct-horse-battery-staple",
    pbkdf2Iterations: FAST_ITERS,
  });
  try {
    const { server } = createMockRpcServer({ walletPub: kp.publicKey(), vaultId: TEST_VAULT_ID });
    const status = await verifyDerivedSuiteOnChain(server, {
      vaultId: TEST_VAULT_ID,
      network: "testnet",
      pq65Hash: suite.pq65Hash,
      edSovPk32: suite.edSovPk32,
      opPq44Id: suite.opPq44Id,
    });
    assert.deepEqual(status, {
      epoch: 0,
      pqOnlyMode: false,
      hasSovereignPq: true,
      hasSovereignEd: true,
      hasOperatorPq44: true,
      sovereignReady: true,
    });
  } finally {
    suite.zeroize();
  }
});

test("walletRegisterOperatorAndCaps, walletTransferSub, walletWithdraw encode exact Rust arg order and walletExecuteColdRecovery handles null returnValue", async () => {
  const kp = Keypair.random();
  const challenge = buildPqDerivationChallenge({
    networkPassphrase: Networks.TESTNET,
    walletAddress: kp.publicKey(),
    vaultSlot: 0,
  });
  const sep53Sig = Buffer.from(kp.signMessage(challenge)).toString("base64");
  const suite = await deriveVaultKeySuiteFromEntropy({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.TESTNET,
    vaultSlot: 0,
    sep53Signature: sep53Sig,
    passphrase: "correct-horse-battery-staple",
    pbkdf2Iterations: FAST_ITERS,
  });
  const sacs = getCanonicalSacs("testnet");
  const wallet = makeMockWallet(kp);
  const { server, capturedCalls } = createMockRpcServer({
    walletPub: kp.publicKey(),
    vaultId: TEST_VAULT_ID,
    returnValue: null,
  });

  try {
    // 1. set_operator_policy: (op_id: BytesN<32>, token: Address, per_tx_cap, daily_cap, valid_until_ts)
    await walletRegisterOperatorAndCaps(server, {
      wallet,
      suite,
      network: "testnet",
      vaultId: TEST_VAULT_ID,
      pqOnlyMode: false,
      xlmPerTx: 50_000_000n,
      xlmDaily: 200_000_000n,
      usdcPerTx: 10_000_000n,
      usdcDaily: 50_000_000n,
    });
    const policyCalls = capturedCalls.filter((c) => c.method === "set_operator_policy");
    assert.equal(policyCalls.length, 2);
    assert.equal(policyCalls[0].args[0].type, "scvBytes");
    assert.deepEqual(Buffer.from(scValToNative(policyCalls[0].args[0])), Buffer.from(suite.opPq44Id));
    assert.equal(policyCalls[0].args[1].type, "scvAddress");
    assert.equal(Address.fromScAddress(policyCalls[0].args[1].value).toString(), sacs.XLM);
    assert.equal(policyCalls[1].args[0].type, "scvBytes");
    assert.equal(Address.fromScAddress(policyCalls[1].args[1].value).toString(), sacs.USDC);
    assert.equal(policyCalls[0].args[2].type, "scvI128");
    assert.equal(scValToNative(policyCalls[0].args[2]), 50_000_000n);
    assert.equal(policyCalls[0].args[3].type, "scvI128");
    assert.equal(scValToNative(policyCalls[0].args[3]), 200_000_000n);
    assert.equal(policyCalls[0].args[4].type, "scvU64");

    // 2. transfer_sub: (from_mux_id: u64, to_mux_id: u64, token: Address, amount: i128)
    await walletTransferSub(server, {
      wallet,
      suite,
      network: "testnet",
      vaultId: TEST_VAULT_ID,
      pqOnlyMode: false,
      fromMux: 1042n,
      toMux: 2001n,
      assetSymbol: "USDC",
      amountStroops: 1_234_567n,
    });
    const xferCall = capturedCalls.find((c) => c.method === "transfer_sub");
    assert.ok(xferCall);
    assert.equal(xferCall.args[0].type, "scvU64");
    assert.equal(String(xferCall.args[0].value), "1042");
    assert.equal(xferCall.args[1].type, "scvU64");
    assert.equal(String(xferCall.args[1].value), "2001");
    assert.equal(xferCall.args[2].type, "scvAddress");
    assert.equal(Address.fromScAddress(xferCall.args[2].value).toString(), sacs.USDC);
    assert.equal(xferCall.args[3].type, "scvI128");
    assert.equal(scValToNative(xferCall.args[3]), 1_234_567n);

    // 3. withdraw_from_sub: (mux_id: u64, token: Address, to: MuxedAddress, amount: i128)
    const wDest = encodeMuxedContractAddress(TEST_VAULT_ID, 77n);
    await walletWithdraw(server, {
      wallet,
      suite,
      network: "testnet",
      vaultId: TEST_VAULT_ID,
      pqOnlyMode: false,
      muxId: 1042n,
      assetSymbol: "XLM",
      toAddress: wDest,
      amountStroops: 5_000_000n,
      signerMode: "auto",
    });
    const wdCall = capturedCalls.find((c) => c.method === "withdraw_from_sub");
    assert.ok(wdCall);
    assert.equal(wdCall.args[0].type, "scvU64");
    assert.equal(String(wdCall.args[0].value), "1042");
    assert.equal(wdCall.args[1].type, "scvAddress");
    assert.equal(Address.fromScAddress(wdCall.args[1].value).toString(), sacs.XLM);
    assert.equal(wdCall.args[2].type, "scvAddress");
    assert.equal(Address.fromScAddress(wdCall.args[2].value).toString(), wDest);
    assert.equal(wdCall.args[3].type, "scvI128");
    assert.equal(scValToNative(wdCall.args[3]), 5_000_000n);

    // 4. execute_cold_recovery handles returnValue: null cleanly
    const rec = await walletExecuteColdRecovery(server, {
      wallet,
      suite,
      network: "testnet",
      vaultId: TEST_VAULT_ID,
      pqOnlyMode: false,
    });
    assert.equal(rec.newPq65HashHex, suite.pq65HashHex);
  } finally {
    suite.zeroize();
  }
});
