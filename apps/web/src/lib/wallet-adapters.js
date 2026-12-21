import freighterApi from "@stellar/freighter-api";
import {
  getPublicKey as lobstrGetPublicKey,
  isConnected as lobstrIsConnected,
  signTransaction as lobstrSignTransaction,
} from "@lobstrco/signer-extension-api";
import {
  buildManageDataEntropyTx,
  buildPqDerivationChallenge,
  deriveVaultKeySuiteFromEntropy,
  deriveVaultKeySuiteFromManageDataAndPrf,
  deriveVaultKeySuiteFromManageDataTx,
  deriveVaultKeySuiteFromSep53AndPrf,
} from "@mux204/sdk";
import { formatWalletError } from "./format.js";

/**
 * Strict CSP-aligned Soroban RPC origin allowlist matching `apps/web/public/_headers`
 * and `apps/web/vite.config.js`. Custom wallet RPC endpoints outside this list are
 * ignored silently so browser CSP errors can never disrupt signing flows.
 */
export const ALLOWED_RPC_ORIGINS = new Set([
  "https://soroban-testnet.stellar.org",
  "https://mainnet.sorobanrpc.com",
  "https://rpc.lightsail.network",
  "https://stellar.api.onfinality.io",
]);

export function filterAllowedRpcUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return null;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "https:") return null;
    if (!ALLOWED_RPC_ORIGINS.has(parsed.origin)) return null;
    return parsed.toString().replace(/\/+$/, "");
  } catch {
    return null;
  }
}

export function isFramedUnsafe() {
  try {
    return window.top !== window.self;
  } catch {
    return true;
  }
}

function unwrapFreighterError(res, fallbackMsg) {
  if (res?.error) {
    const msg = formatWalletError(res.error);
    throw new Error(msg || fallbackMsg);
  }
}

export function enhanceLobstrManageDataError(err, networkPassphrase) {
  const raw = formatWalletError(err);
  if (/failed local Ed25519 verification|challenge hash mismatch|could not be decoded/i.test(raw)) {
    const expectedNet = String(networkPassphrase || "").includes("Public Global")
      ? "Stellar Mainnet (Public)"
      : "Stellar Testnet";
    return new Error(
      `Signed manageData challenge failed verification. LOBSTR Signer ignores app network hints and signs on whichever network is active inside the extension — switch LOBSTR Signer to ${expectedNet} and try again.`,
    );
  }
  return err instanceof Error ? err : new Error(raw);
}

/**
 * Varial / Freighter browser extension adapter implementing `Mux204WalletAdapter`.
 * Uses native SEP-0053 `signMessage` + Soroban `signTransaction`.
 */
export const varialAdapter = {
  id: "varial",
  name: "Varial / Freighter",
  chainKind: "stellar",
  silentAddressCheck: true,

  async isAvailable() {
    try {
      const res = await freighterApi.isConnected();
      return Boolean(res?.isConnected && !res?.error);
    } catch {
      return false;
    }
  },

  async getCurrentAddress() {
    try {
      const res = await freighterApi.getAddress();
      if (res?.error) return null;
      const addr = String(res?.address || "").trim();
      return addr || null;
    } catch {
      return null;
    }
  },

  async getNetworkInfo() {
    try {
      const details = await freighterApi.getNetworkDetails();
      if (details?.error) return null;
      return {
        networkPassphrase: details?.networkPassphrase || null,
        sorobanRpcUrl: filterAllowedRpcUrl(details?.sorobanRpcUrl),
      };
    } catch {
      return null;
    }
  },

  async connect() {
    const avail = await this.isAvailable();
    if (!avail) {
      throw new Error(
        "Varial / Freighter extension was not detected. Install or unlock Varial (Freighter) and try again.",
      );
    }
    const access = await freighterApi.requestAccess();
    unwrapFreighterError(access, "Varial / Freighter denied connection");
    const addrRes = await freighterApi.getAddress();
    unwrapFreighterError(addrRes, "Unable to read Varial / Freighter address");
    const address = String(access?.address || addrRes?.address || "").trim();
    if (!address) {
      throw new Error("Varial / Freighter returned an empty Stellar address");
    }
    const netInfo = await this.getNetworkInfo();
    return {
      address,
      networkPassphrase: netInfo?.networkPassphrase || null,
      sorobanRpcUrl: netInfo?.sorobanRpcUrl || null,
    };
  },

  async deriveSuite({ address, networkPassphrase, vaultSlot, passphrase, coldRecoveryHashHex = "" }) {
    const challenge = buildPqDerivationChallenge({
      networkPassphrase,
      walletAddress: address,
      vaultSlot,
    });
    const signed = await freighterApi.signMessage(challenge, { address });
    unwrapFreighterError(signed, "Varial / Freighter cancelled SEP-0053 message signing");
    return deriveVaultKeySuiteFromEntropy({
      walletAddress: address,
      networkPassphrase,
      vaultSlot,
      sep53Signature: signed?.signedMessage,
      signerAddress: signed?.signerAddress,
      passphrase,
      coldRecoveryHashHex,
    });
  },

  async deriveSuiteWithPrf({ address, networkPassphrase, vaultSlot, prfOutputBytes, coldRecoveryHashHex = "" }) {
    const challenge = buildPqDerivationChallenge({
      networkPassphrase,
      walletAddress: address,
      vaultSlot,
    });
    const signed = await freighterApi.signMessage(challenge, { address });
    unwrapFreighterError(signed, "Varial / Freighter cancelled SEP-0053 message signing");
    return deriveVaultKeySuiteFromSep53AndPrf({
      walletAddress: address,
      networkPassphrase,
      vaultSlot,
      sep53Signature: signed?.signedMessage,
      signerAddress: signed?.signerAddress,
      prfOutputBytes,
      coldRecoveryHashHex,
    });
  },

  async signL1FeeTx(unsignedXdr, { networkPassphrase, sourceAddress }) {
    const res = await freighterApi.signTransaction(unsignedXdr, {
      networkPassphrase,
      address: sourceAddress,
    });
    unwrapFreighterError(res, "Varial / Freighter rejected transaction signing");
    const signedXdr = res?.signedTxXdr;
    if (typeof signedXdr !== "string" || !signedXdr.trim()) {
      throw new Error("Varial / Freighter did not return signedTxXdr");
    }
    return signedXdr.trim();
  },
};

/**
 * LOBSTR Signer Extension adapter implementing `Mux204WalletAdapter`.
 * Uses a triple-layer unbroadcastable `manageData` challenge (`seq = 0, fee = 0, maxTime = 1`)
 * and verifies network passphrase match locally because LOBSTR does not take a network arg.
 */
export const lobstrAdapter = {
  id: "lobstr",
  name: "LOBSTR Signer",
  chainKind: "stellar",
  silentAddressCheck: false,

  async isAvailable() {
    try {
      return Boolean(await lobstrIsConnected());
    } catch {
      return false;
    }
  },

  async getCurrentAddress() {
    try {
      const pubKey = String((await lobstrGetPublicKey()) || "").trim();
      return pubKey || null;
    } catch {
      return null;
    }
  },

  async getNetworkInfo() {
    // LOBSTR Signer does not expose its active network before signing; verified in deriveSuite().
    return null;
  },

  async connect() {
    const avail = await this.isAvailable();
    if (!avail) {
      throw new Error(
        "LOBSTR Signer extension was not detected. Install or unlock LOBSTR Signer and try again.",
      );
    }
    const pubKey = String((await lobstrGetPublicKey()) || "").trim();
    if (!pubKey) {
      throw new Error("LOBSTR Signer returned an empty Stellar public key");
    }
    return {
      address: pubKey,
      networkPassphrase: null,
      sorobanRpcUrl: null,
    };
  },

  async deriveSuite({ address, networkPassphrase, vaultSlot, passphrase, coldRecoveryHashHex = "" }) {
    const challengeTx = await buildManageDataEntropyTx({
      walletAddress: address,
      networkPassphrase,
      vaultSlot,
    });
    let signedTxXdr;
    try {
      signedTxXdr = await lobstrSignTransaction(challengeTx.txXdr);
    } catch (err) {
      const msg = formatWalletError(err);
      throw new Error(
        msg ? `LOBSTR Signer cancelled or failed: ${msg}` : "LOBSTR Signer cancelled challenge signing",
      );
    }
    try {
      return await deriveVaultKeySuiteFromManageDataTx({
        walletAddress: address,
        networkPassphrase,
        vaultSlot,
        signedTxXdr,
        passphrase,
        coldRecoveryHashHex,
      });
    } catch (err) {
      throw enhanceLobstrManageDataError(err, networkPassphrase);
    }
  },

  async deriveSuiteWithPrf({ address, networkPassphrase, vaultSlot, prfOutputBytes, coldRecoveryHashHex = "" }) {
    const challengeTx = await buildManageDataEntropyTx({
      walletAddress: address,
      networkPassphrase,
      vaultSlot,
    });
    let signedTxXdr;
    try {
      signedTxXdr = await lobstrSignTransaction(challengeTx.txXdr);
    } catch (err) {
      const msg = formatWalletError(err);
      throw new Error(
        msg ? `LOBSTR Signer cancelled or failed: ${msg}` : "LOBSTR Signer cancelled challenge signing",
      );
    }
    try {
      return await deriveVaultKeySuiteFromManageDataAndPrf({
        walletAddress: address,
        networkPassphrase,
        vaultSlot,
        signedTxXdr,
        prfOutputBytes,
        coldRecoveryHashHex,
      });
    } catch (err) {
      throw enhanceLobstrManageDataError(err, networkPassphrase);
    }
  },

  async signL1FeeTx(unsignedXdr) {
    let signedTxXdr;
    try {
      signedTxXdr = await lobstrSignTransaction(unsignedXdr);
    } catch (err) {
      const msg = formatWalletError(err);
      throw new Error(
        msg ? `LOBSTR Signer rejected transaction: ${msg}` : "LOBSTR Signer rejected transaction signing",
      );
    }
    if (typeof signedTxXdr !== "string" || !signedTxXdr.trim()) {
      throw new Error("LOBSTR Signer did not return a signed XDR envelope");
    }
    return signedTxXdr.trim();
  },
};

export const WALLET_ADAPTERS = Object.freeze({
  varial: varialAdapter,
  lobstr: lobstrAdapter,
});

export function getWalletAdapter(id) {
  return WALLET_ADAPTERS[id] || null;
}
