import assert from "node:assert/strict";
import test from "node:test";
import {
  Address,
  Keypair,
  Networks,
  SorobanDataBuilder,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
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
  formatStroopsPlain,
  formatWalletError,
} from "../../apps/web/src/lib/format.js";
import { enhanceLobstrManageDataError } from "../../apps/web/src/lib/wallet-adapters.js";
import {
  getCanonicalSacs,
  isValidWithdrawDestination,
  parseU64MuxId,
  verifyDerivedSuiteOnChain,
  walletExecuteColdRecovery,
  walletLookupPendingDepositByTxHash,
  walletRegisterOperatorAndCaps,
  walletScanUnattributedDeposits,
  walletTransferSub,
  walletWithdraw,
} from "../../apps/web/src/lib/wallet-vault-ops.js";
import {
  buildPrfSalt32,
  bytesToBase64Url,
  getWebAuthnRpId,
  isIpLiteralHost,
  registerPrfPasskey,
  unlockWithPrfPasskey,
} from "../../apps/web/src/lib/webauthn-prf.js";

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

test("isValidWithdrawDestination accepts G, M, C, and W-addresses and rejects invalid values", () => {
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

test("webauthn-prf: host validation, salt determinism, 1-tap/2-step flows, and fail-closed checks", async () => {
  assert.equal(isIpLiteralHost("127.0.0.1"), true);
  assert.equal(isIpLiteralHost("[::1]"), true);
  assert.equal(isIpLiteralHost("localhost"), false);
  assert.equal(isIpLiteralHost("adambuzzard.github.io"), false);

  const kp = Keypair.random();
  const saltA = await buildPrfSalt32({ networkTag: "TESTNET", walletAddress: kp.publicKey(), vaultSlot: 0 });
  const saltB = await buildPrfSalt32({ networkTag: "TESTNET", walletAddress: kp.publicKey(), vaultSlot: 0 });
  const saltSlot1 = await buildPrfSalt32({ networkTag: "TESTNET", walletAddress: kp.publicKey(), vaultSlot: 1 });
  const saltPub = await buildPrfSalt32({ networkTag: "PUBLIC", walletAddress: kp.publicKey(), vaultSlot: 0 });
  assert.equal(saltA.length, 32);
  assert.deepEqual(saltA, saltB);
  assert.notDeepEqual(saltA, saltSlot1);
  assert.notDeepEqual(saltA, saltPub);

  const origWindowDesc = Object.getOwnPropertyDescriptor(globalThis, "window");
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");

  const installMockBrowser = ({ hostname, createImpl, getImpl }) => {
    const store = new Map();
    const mockWindow = {
      location: { hostname },
      PublicKeyCredential: class {},
      localStorage: {
        getItem: (k) => (store.has(k) ? store.get(k) : null),
        setItem: (k, v) => store.set(k, String(v)),
        removeItem: (k) => store.delete(k),
      },
    };
    Object.defineProperty(globalThis, "window", { value: mockWindow, configurable: true, writable: true });
    Object.defineProperty(globalThis, "navigator", {
      value: { credentials: { create: createImpl, get: getImpl } },
      configurable: true,
      writable: true,
    });
    return store;
  };

  try {
    // 1. Raw IP host rejected with PRF_UNSUPPORTED; localhost accepted
    installMockBrowser({ hostname: "127.0.0.1", createImpl: async () => null, getImpl: async () => null });
    assert.throws(() => getWebAuthnRpId(), (err) => err.code === "PRF_UNSUPPORTED");

    // 2. 1-tap create() returning prf.enabled + 32B results.first saves ONLY public credId
    const rawId = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const prf32 = new Uint8Array(32).map((_, i) => (i + 11) & 0xff);
    const prfHex = Buffer.from(prf32).toString("hex");
    let getCalls = 0;
    const store1 = installMockBrowser({
      hostname: "localhost",
      createImpl: async () => ({
        rawId: rawId.buffer,
        getClientExtensionResults: () => ({
          prf: { enabled: true, results: { first: prf32.buffer.slice(0) } },
        }),
      }),
      getImpl: async () => {
        getCalls += 1;
        return null;
      },
    });
    assert.equal(getWebAuthnRpId(), "localhost");
    const oneTap = await registerPrfPasskey({
      walletAddress: kp.publicKey(),
      networkTag: "TESTNET",
      vaultSlot: 0,
    });
    assert.equal(getCalls, 0);
    assert.equal(oneTap.credentialIdB64u, bytesToBase64Url(rawId));
    assert.deepEqual(oneTap.prfOutputBytes, prf32);
    const storedValues = Array.from(store1.values());
    assert.deepEqual(storedValues, [bytesToBase64Url(rawId)]);
    assert.equal(storedValues.some((v) => v.includes(prfHex)), false);

    // 3. 2-step create() returning prf.enabled without results.first falls through to get()
    installMockBrowser({
      hostname: "localhost",
      createImpl: async () => ({
        rawId: rawId.buffer,
        getClientExtensionResults: () => ({ prf: { enabled: true } }),
      }),
      getImpl: async () => {
        getCalls += 1;
        return {
          rawId: rawId.buffer,
          getClientExtensionResults: () => ({
            prf: { results: { first: prf32.buffer.slice(0) } },
          }),
        };
      },
    });
    const twoStep = await registerPrfPasskey({
      walletAddress: kp.publicKey(),
      networkTag: "TESTNET",
      vaultSlot: 0,
    });
    assert.equal(getCalls, 1);
    assert.deepEqual(twoStep.prfOutputBytes, prf32);

    // 4. Fail-closed when prf.enabled === false
    installMockBrowser({
      hostname: "localhost",
      createImpl: async () => ({
        rawId: rawId.buffer,
        getClientExtensionResults: () => ({ prf: { enabled: false } }),
      }),
      getImpl: async () => null,
    });
    await assert.rejects(
      () => registerPrfPasskey({ walletAddress: kp.publicKey(), networkTag: "TESTNET", vaultSlot: 0 }),
      (err) => err.code === "PRF_UNSUPPORTED",
    );

    // 5. Fail-closed when unlockWithPrfPasskey returns all-zero 32-byte PRF output
    installMockBrowser({
      hostname: "localhost",
      createImpl: async () => null,
      getImpl: async () => ({
        rawId: rawId.buffer,
        getClientExtensionResults: () => ({
          prf: { results: { first: new Uint8Array(32).buffer } },
        }),
      }),
    });
    await assert.rejects(
      () => unlockWithPrfPasskey({ walletAddress: kp.publicKey(), networkTag: "TESTNET", vaultSlot: 0 }),
      (err) => err.code === "PRF_UNSUPPORTED",
    );
  } finally {
    if (origWindowDesc) Object.defineProperty(globalThis, "window", origWindowDesc);
    else delete globalThis.window;
    if (origNavDesc) Object.defineProperty(globalThis, "navigator", origNavDesc);
    else delete globalThis.navigator;
  }
});

test("walletScanUnattributedDeposits follows multi-chunk Soroban RPC TOID cursors across empty pages", async () => {
  const sacs = getCanonicalSacs("testnet");
  const senderKp = Keypair.random();
  const c0 = `${(6352000n << 32n).toString().padStart(19, "0")}-4294967295`;
  const c1 = `${(6353345n << 32n).toString().padStart(19, "0")}-4294967295`;
  const c2 = `${(6353348n << 32n).toString().padStart(19, "0")}-4294967295`;
  const depositEvt = {
    type: "contract",
    ledger: 6353340,
    id: `${(6353340n << 32n).toString().padStart(19, "0")}-0000000000`,
    txHash: "ab".repeat(32),
    inSuccessfulContractCall: true,
    contractId: sacs.XLM,
    topic: [
      xdr.ScVal.scvSymbol("transfer"),
      Address.fromString(senderKp.publicKey()).toScVal(),
      Address.fromString(TEST_VAULT_ID).toScVal(),
      xdr.ScVal.scvString("xlm"),
    ],
    value: xdr.ScVal.scvMap([
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("amount"),
        val: nativeToScVal(100_000_000n, { type: "i128" }),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("to_muxed_id"),
        val: xdr.ScVal.scvU64(xdr.Uint64.fromString("1042")),
      }),
    ]),
  };

  const getEventsCalls = [];
  const server = {
    async getHealth() {
      return { latestLedger: 6353348, oldestLedger: 6232383 };
    },
    async getEvents(req) {
      getEventsCalls.push(req);
      if (getEventsCalls.length === 1) {
        assert.equal(req.startLedger, 6351849);
        return { events: [], cursor: c0, latestLedger: 6353347 };
      }
      if (getEventsCalls.length === 2) {
        assert.equal(req.cursor, c0);
        return { events: [depositEvt], cursor: c1, latestLedger: 6353348 };
      }
      assert.equal(req.cursor, c1);
      return { events: [], cursor: c2, latestLedger: 6353348 };
    },
    async simulateTransaction() {
      return {
        _parsed: true,
        id: "1",
        latestLedger: 6353348,
        minResourceFee: "1000",
        events: [],
        transactionData: new SorobanDataBuilder().setResourceFee(1000).setResources(100_000, 0, 0),
        result: { retval: xdr.ScVal.scvBool(false), auth: [] },
      };
    },
  };

  const pending = await walletScanUnattributedDeposits(server, {
    vaultId: TEST_VAULT_ID,
    network: "testnet",
  });
  assert.equal(getEventsCalls.length, 3);
  assert.equal(pending.length, 1);
  assert.equal(pending[0].symbol, "XLM");
  assert.equal(pending[0].muxId, 1042n);
  assert.equal(pending[0].amount, 100_000_000n);
  assert.equal(pending.truncated, false);
});

test("webauthn-prf HIGH-01/MED-01/LOW-01/02: random user.id, excludeCredentials, ArrayBufferView zeroing, corrupt cred fallback, IPv6 check", async () => {
  assert.equal(isIpLiteralHost("::1"), true);
  assert.equal(isIpLiteralHost("fe80::1"), true);

  const kp = Keypair.random();
  const origWindowDesc = Object.getOwnPropertyDescriptor(globalThis, "window");
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, "navigator");

  const installMockBrowser = ({ createImpl, getImpl }) => {
    const store = new Map();
    Object.defineProperty(globalThis, "window", {
      value: {
        location: { hostname: "localhost" },
        PublicKeyCredential: class {},
        localStorage: {
          getItem: (k) => (store.has(k) ? store.get(k) : null),
          setItem: (k, v) => store.set(k, String(v)),
          removeItem: (k) => store.delete(k),
        },
      },
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, "navigator", {
      value: { credentials: { create: createImpl, get: getImpl } },
      configurable: true,
      writable: true,
    });
    return store;
  };

  try {
    // 1. Two registerPrfPasskey calls produce distinct random 32-byte user.id & pass excludeCredentials
    const seenUserIds = [];
    const seenExcludes = [];
    const existingCredBytes = new Uint8Array([9, 8, 7, 6]);
    const existingCredB64u = bytesToBase64Url(existingCredBytes);
    const prfSrc1 = new Uint8Array(32).map((_, i) => (i + 3) & 0xff);
    const prfSrc2 = new Uint8Array(32).map((_, i) => (i + 9) & 0xff);
    const prfExpected1 = Uint8Array.from(prfSrc1);
    let callIdx = 0;
    installMockBrowser({
      createImpl: async ({ publicKey }) => {
        seenUserIds.push(Buffer.from(publicKey.user.id).toString("hex"));
        seenExcludes.push(publicKey.excludeCredentials || []);
        const view = callIdx === 0 ? prfSrc1 : prfSrc2;
        callIdx += 1;
        return {
          rawId: new Uint8Array([1, 2, 3, callIdx]).buffer,
          getClientExtensionResults: () => ({
            prf: { enabled: true, results: { first: view } },
          }),
        };
      },
      getImpl: async () => null,
    });

    const r1 = await registerPrfPasskey({
      walletAddress: kp.publicKey(),
      networkTag: "TESTNET",
      vaultSlot: 0,
      excludeCredentialIds: [existingCredB64u],
    });
    await registerPrfPasskey({
      walletAddress: kp.publicKey(),
      networkTag: "TESTNET",
      vaultSlot: 0,
    });
    assert.equal(seenUserIds[0].length, 64);
    assert.notEqual(seenUserIds[0], seenUserIds[1]);
    assert.equal(seenExcludes[0].length, 1);
    assert.deepEqual(Array.from(seenExcludes[0][0].id), Array.from(existingCredBytes));
    // MED-01: ArrayBufferView accepted, copy returned intact, source buffer immediately zeroed
    assert.deepEqual(r1.prfOutputBytes, prfExpected1);
    assert.equal(prfSrc1.every((b) => b === 0), true);
    assert.equal(prfSrc2.every((b) => b === 0), true);

    // 2. LOW-01: corrupt saved credentialIdB64u clears storage and omits allowCredentials
    let capturedGetOpts = null;
    const prfGetSrc = new Uint8Array(32).fill(0x55);
    const store = installMockBrowser({
      createImpl: async () => null,
      getImpl: async ({ publicKey }) => {
        capturedGetOpts = publicKey;
        return {
          rawId: new Uint8Array([4, 5, 6, 7]).buffer,
          getClientExtensionResults: () => ({
            prf: { results: { first: prfGetSrc.buffer } },
          }),
        };
      },
    });
    store.set(`mux204:prf-cred:TESTNET:${kp.publicKey()}`, "!!!not-base64!!!");
    const unlocked = await unlockWithPrfPasskey({
      walletAddress: kp.publicKey(),
      networkTag: "TESTNET",
      vaultSlot: 0,
      credentialIdB64u: "!!!not-base64!!!",
    });
    assert.equal(capturedGetOpts.allowCredentials, undefined);
    assert.equal(unlocked.prfOutputBytes.every((b) => b === 0x55), true);
    assert.equal(prfGetSrc.every((b) => b === 0), true);
    assert.equal(store.get(`mux204:prf-cred:TESTNET:${kp.publicKey()}`), bytesToBase64Url(new Uint8Array([4, 5, 6, 7])));
  } finally {
    if (origWindowDesc) Object.defineProperty(globalThis, "window", origWindowDesc);
    else delete globalThis.window;
    if (origNavDesc) Object.defineProperty(globalThis, "navigator", origNavDesc);
    else delete globalThis.navigator;
  }
});

test("walletScanUnattributedDeposits deduplicates overlapping refHash events and breaks cursor cycles", async () => {
  const sacs = getCanonicalSacs("testnet");
  const senderKp = Keypair.random();
  const c0 = `${(6352000n << 32n).toString().padStart(19, "0")}-4294967295`;
  const evt = {
    type: "contract",
    ledger: 6353340,
    id: `${(6353340n << 32n).toString().padStart(19, "0")}-0000000000`,
    txHash: "cd".repeat(32),
    inSuccessfulContractCall: true,
    contractId: sacs.XLM,
    topic: [
      xdr.ScVal.scvSymbol("transfer"),
      Address.fromString(senderKp.publicKey()).toScVal(),
      Address.fromString(TEST_VAULT_ID).toScVal(),
      xdr.ScVal.scvString("xlm"),
    ],
    value: xdr.ScVal.scvMap([
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("amount"),
        val: nativeToScVal(50_000_000n, { type: "i128" }),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("to_muxed_id"),
        val: xdr.ScVal.scvU64(xdr.Uint64.fromString("1042")),
      }),
    ]),
  };
  let calls = 0;
  const server = {
    async getHealth() {
      return { latestLedger: 6353348, oldestLedger: 6232383 };
    },
    async getEvents() {
      calls += 1;
      // Return same cursor c0 repeatedly -> seenCursors MUST break after call 2!
      return { events: [evt], cursor: c0, latestLedger: 6353348 };
    },
    async simulateTransaction() {
      return {
        _parsed: true,
        id: "1",
        latestLedger: 6353348,
        minResourceFee: "1000",
        events: [],
        transactionData: new SorobanDataBuilder().setResourceFee(1000).setResources(100_000, 0, 0),
        result: { retval: xdr.ScVal.scvBool(false), auth: [] },
      };
    },
  };
  const pending = await walletScanUnattributedDeposits(server, {
    vaultId: TEST_VAULT_ID,
    network: "testnet",
  });
  assert.equal(calls, 2);
  assert.equal(pending.length, 1);
  assert.equal(pending[0].amount, 50_000_000n);
});

test("walletScanUnattributedDeposits scans backwards in <=1500-ledger chunks with endLedger and deduplicates", async () => {
  const sacs = getCanonicalSacs("testnet");
  const senderKp = Keypair.random();
  const makeEvt = (ledger, txByte, amount) => ({
    type: "contract",
    ledger,
    id: `${(BigInt(ledger) << 32n).toString().padStart(19, "0")}-0000000000`,
    txHash: txByte.repeat(32),
    inSuccessfulContractCall: true,
    contractId: sacs.XLM,
    topic: [
      xdr.ScVal.scvSymbol("transfer"),
      Address.fromString(senderKp.publicKey()).toScVal(),
      Address.fromString(TEST_VAULT_ID).toScVal(),
      xdr.ScVal.scvString("xlm"),
    ],
    value: xdr.ScVal.scvMap([
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("amount"),
        val: nativeToScVal(amount, { type: "i128" }),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("to_muxed_id"),
        val: xdr.ScVal.scvU64(xdr.Uint64.fromString("9001")),
      }),
    ]),
  });

  const evtDup = makeEvt(6351850, "11", 25_000_000n);
  const evtOlder = makeEvt(6349000, "22", 75_000_000n);
  const seenReqs = [];
  const server = {
    async getHealth() {
      return { latestLedger: 6353348, oldestLedger: 6232383 };
    },
    async getEvents(req) {
      seenReqs.push(req);
      if (seenReqs.length === 1) return { events: [evtDup], latestLedger: 6353348 };
      if (seenReqs.length === 2) return { events: [evtDup], latestLedger: 6353348 };
      return { events: [evtOlder], latestLedger: 6353348 };
    },
    async simulateTransaction() {
      return {
        _parsed: true,
        id: "1",
        latestLedger: 6353348,
        minResourceFee: "1000",
        events: [],
        transactionData: new SorobanDataBuilder().setResourceFee(1000).setResources(100_000, 0, 0),
        result: { retval: xdr.ScVal.scvBool(false), auth: [] },
      };
    },
  };

  const pending = await walletScanUnattributedDeposits(server, {
    vaultId: TEST_VAULT_ID,
    network: "testnet",
    lookbackLedgers: 4_500,
    chunkSize: 1_500,
  });
  assert.equal(seenReqs.length, 3);
  assert.equal(seenReqs[0].startLedger, 6351849);
  assert.equal("endLedger" in seenReqs[0], false);
  assert.equal(seenReqs[1].startLedger, 6350349);
  assert.equal(seenReqs[1].endLedger, 6351849);
  assert.equal(seenReqs[2].startLedger, 6348849);
  assert.equal(seenReqs[2].endLedger, 6350349);
  assert.equal(pending.length, 2);
  assert.equal(pending.scannedLedgers, 4_500);
  assert.equal(pending.truncated, false);
});

test("walletLookupPendingDepositByTxHash queries 1 ledger, filters txHash, and reports alreadyAttributed", async () => {
  const sacs = getCanonicalSacs("mainnet");
  const senderKp = Keypair.random();
  const targetHash = "aa".repeat(32);
  const otherHash = "bb".repeat(32);
  const makeEvt = (txHash, amount) => ({
    type: "contract",
    ledger: 66_050_100,
    id: `${(66050100n << 32n).toString().padStart(19, "0")}-0000000000`,
    txHash,
    inSuccessfulContractCall: true,
    contractId: sacs.USDC,
    topic: [
      xdr.ScVal.scvSymbol("transfer"),
      Address.fromString(senderKp.publicKey()).toScVal(),
      Address.fromString(TEST_VAULT_ID).toScVal(),
      xdr.ScVal.scvString("usdc"),
    ],
    value: xdr.ScVal.scvMap([
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("amount"),
        val: nativeToScVal(amount, { type: "i128" }),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("to_muxed_id"),
        val: xdr.ScVal.scvU64(xdr.Uint64.fromString("7700123456")),
      }),
    ]),
  });

  let capturedReq = null;
  let attributedFlag = false;
  const server = {
    async getTransaction(h) {
      if (h === "cc".repeat(32)) return { status: rpc.Api.GetTransactionStatus.NOT_FOUND };
      return { status: rpc.Api.GetTransactionStatus.SUCCESS, ledger: 66_050_100 };
    },
    async getEvents(req) {
      capturedReq = req;
      return {
        events: [makeEvt(otherHash, 99_000_000n), makeEvt(targetHash, 10_000_000n)],
        latestLedger: 66_050_200,
      };
    },
    async simulateTransaction() {
      return {
        _parsed: true,
        id: "1",
        latestLedger: 66_050_200,
        minResourceFee: "1000",
        events: [],
        transactionData: new SorobanDataBuilder().setResourceFee(1000).setResources(100_000, 0, 0),
        result: { retval: xdr.ScVal.scvBool(attributedFlag), auth: [] },
      };
    },
  };

  await assert.rejects(
    () => walletLookupPendingDepositByTxHash(server, { vaultId: TEST_VAULT_ID, network: "mainnet", txHash: "not-a-hash" }),
    /64-character hex/,
  );
  await assert.rejects(
    () => walletLookupPendingDepositByTxHash(server, { vaultId: TEST_VAULT_ID, network: "mainnet", txHash: "cc".repeat(32) }),
    /not found/i,
  );

  const unattr = await walletLookupPendingDepositByTxHash(server, {
    vaultId: TEST_VAULT_ID,
    network: "mainnet",
    txHash: targetHash,
  });
  assert.equal(capturedReq.startLedger, 66_050_100);
  assert.equal(capturedReq.endLedger, 66_050_101);
  assert.equal(unattr.ledger, 66_050_100);
  assert.equal(unattr.pending.length, 1);
  assert.equal(unattr.pending[0].symbol, "USDC");
  assert.equal(unattr.pending[0].amount, 10_000_000n);
  assert.equal(unattr.pending[0].muxId, 7700123456n);
  assert.equal(unattr.alreadyAttributedCount, 0);

  attributedFlag = true;
  const attr = await walletLookupPendingDepositByTxHash(server, {
    vaultId: TEST_VAULT_ID,
    network: "mainnet",
    txHash: targetHash,
  });
  assert.equal(attr.pending.length, 0);
  assert.equal(attr.alreadyAttributedCount, 1);
});

test("formatWalletError and formatStroopsPlain never emit [object Object] or commas", () => {
  assert.equal(formatStroopsPlain(12345_0000000n), "12345.0000000");
  assert.equal(formatStroopsPlain(1_0000000n), "1.0000000");
  assert.equal(formatWalletError({ code: -4 }), "User declined access");
  assert.equal(
    formatWalletError({ response: { status: 502, statusText: "Bad Gateway", data: { error: "Upstream down" } } }),
    "HTTP 502 Bad Gateway: Upstream down",
  );
  assert.equal(formatWalletError(new Error("[object Object]")).includes("[object Object]"), false);
  assert.equal(formatWalletError({}).includes("[object Object]"), false);
  assert.equal(formatWalletError("[object Object]").includes("[object Object]"), false);
  assert.equal(
    formatWalletError({ message: "declined", contractErrorCode: 13 }),
    "Error(Contract, #13): declined",
  );
});

test("enhanceLobstrManageDataError adds active-network hint for verification mismatch", () => {
  const mainnetErr = enhanceLobstrManageDataError(
    new Error("Signed manageData challenge failed local Ed25519 verification against walletAddress"),
    Networks.PUBLIC,
  );
  assert.match(mainnetErr.message, /LOBSTR Signer/);
  assert.match(mainnetErr.message, /Stellar Mainnet \(Public\)/);

  const testnetErr = enhanceLobstrManageDataError(
    new Error("challenge hash mismatch"),
    Networks.TESTNET,
  );
  assert.match(testnetErr.message, /Stellar Testnet/);

  const unrelated = new Error("User declined access");
  assert.equal(enhanceLobstrManageDataError(unrelated, Networks.PUBLIC), unrelated);
});
