const ENV_RPC_URLS = (import.meta.env?.VITE_STELLAR_RPC_URLS ?? "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const ENV_MAINNET_RPC_URLS = (import.meta.env?.VITE_STELLAR_MAINNET_RPC_URLS ?? "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

export const TESTNET_RPC_URLS =
  ENV_RPC_URLS.length > 0 ? ENV_RPC_URLS : ["https://soroban-testnet.stellar.org"];
export const MAINNET_RPC_URLS =
  ENV_MAINNET_RPC_URLS.length > 0
    ? ENV_MAINNET_RPC_URLS
    : [
        "https://mainnet.sorobanrpc.com",
        "https://rpc.lightsail.network",
        "https://stellar.api.onfinality.io/public",
      ];
export const FRIENDBOT_URL = "https://friendbot.stellar.org";

export const PINNED_VAULT_ID = "CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS";
export const PINNED_DEPLOY_TX = "7716f879f8ebf453eeddab18e5a9590e3290d983019226396a38bf8e0b7ef17d";
export const PINNED_WASM_SHA256 = "0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5";
export const PINNED_WASM_BYTES = 39753;

export const PINNED_XLM_SAC_ID = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
export const PINNED_TUSD_SAC_ID = "CBWYGDDKPT6AN4GHYWU574QSWCBIXHXWX5KYRIWF2MKSYK55FWRHDATZ";
export const TESTNET_XLM_SAC_ID = PINNED_XLM_SAC_ID;
export const TESTNET_USDC_SAC_ID = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
export const MAINNET_XLM_SAC_ID = "CAS3J7GYLGXMF6TDJBBYYSE3HQ6BBSMLNUQ34T6TZMYMW2EVH34XOWMA";
export const MAINNET_USDC_SAC_ID = "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75";
export const PINNED_W_1042 =
  "WBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEAAAAAAAAAAECKWYY";

export const PINNED_MAINNET_CANARY = {
  vaultId: "CDBZIZTRQHT4BGSKD6A3UQPKHGHAZTKBSPCAK3NHDDJT4OVAGTEAO3PB",
  deployTx: "cbd321447a53c3b86d88d806d67271a73ed10bdf0cf2ccff60f839bd09025d60",
  uploadTx: "d26d967395e34d79fb1603cf13f1ec0a50ea2dd431172885ed74eafd019b9215",
  xlmSacId: MAINNET_XLM_SAC_ID,
  usdcSacId: MAINNET_USDC_SAC_ID,
  rows: [
    {
      proof: "1a",
      action: "Passive W... XLM (0.20 XLM) + Circle USDC (0.10 USDC) deposits & CAP-0067 attribute_unallocated",
      outcome: "Confirmed",
      outcomeTone: "emerald",
      cpu: "—",
      bytes: "5,060 B (3.83%)",
      fee: "778,274 stroops (0.0778274 XLM)",
      txHash: "0e9b6f61cd7a92742d28415bbeb1d8b824d4284d25f9e5f6ecd74520292fb20d",
      note: "XLM deposit 44adc925…; USDC deposit 25a3672b…; USDC attr 3016c315…",
    },
    {
      proof: "1b",
      action: "Zero-SAC internal transfer_sub split (#1042 -> #2001, XLM + USDC)",
      outcome: "Confirmed",
      outcomeTone: "emerald",
      cpu: "—",
      bytes: "4,756 B (3.60%)",
      fee: "286,971 stroops (0.0286971 XLM)",
      txHash: "66022c47a1ed41c082a49f466d636ab896dd81d62412e4cc49d62aae7bf4ebe6",
      note: "USDC transfer_sub abe14102… (286,975 stroops); 0 SAC movement",
    },
    {
      proof: "2a",
      action: "Hybrid AND (Ed25519 + ML-DSA-65) XLM payout via submitOperations",
      outcome: "Confirmed",
      outcomeTone: "emerald",
      cpu: "—",
      bytes: "4,980 B (3.77%)",
      fee: "23,486 stroops (0.0023486 XLM)",
      txHash: "307c8d3a4cbfa23f99b195613969f3adf23fd8039ee54bed7ede4e0490ebbbc9",
      highlight: true,
    },
    {
      proof: "2b",
      action: "Hybrid AND (Ed25519 + ML-DSA-65) USDC payout via submitOperations",
      outcome: "Confirmed",
      outcomeTone: "emerald",
      cpu: "—",
      bytes: "5,024 B (3.80%)",
      fee: "23,709 stroops (0.0023709 XLM)",
      txHash: "5118b1500169f17ee767cd9bf2140dea412c1c3f055db49c784706944b1b2ec",
    },
    {
      proof: "3a",
      action: "Bounded OperatorMlDsa44 XLM payout (first OperatorSpend write)",
      outcome: "Confirmed",
      outcomeTone: "emerald",
      cpu: "—",
      bytes: "4,332 B (3.28%)",
      fee: "611,000 stroops (0.0611000 XLM)",
      txHash: "6285e8c642a3cef75aba8e99541ba55174e7cfd03c667cff3ef3cb671751f648",
    },
    {
      proof: "3b",
      action: "Bounded OperatorMlDsa44 USDC payout (independent asset cap)",
      outcome: "Confirmed",
      outcomeTone: "emerald",
      cpu: "—",
      bytes: "4,376 B (3.31%)",
      fee: "611,224 stroops (0.0611224 XLM)",
      txHash: "6ac732177351c7da567f4a4acef54de67bb15b05fcbd47caf52cd3622a0273d7",
    },
    {
      proof: "4",
      action: "1-Tx Q-Day Lockdown (activate_pq_only_mode)",
      outcome: "Confirmed",
      outcomeTone: "amber",
      cpu: "—",
      bytes: "4,308 B (3.26%)",
      fee: "16,656 stroops (0.0016656 XLM)",
      txHash: "a1fda4adc3c5a2ea988c4d8312019c45fcf083be50e14b923d69ce28e2992d80",
    },
    {
      proof: "5a",
      action: "Post-lockdown pure SovereignMlDsa (ML-DSA-65) XLM sweep via submitOperations",
      outcome: "Confirmed",
      outcomeTone: "emerald",
      cpu: "5,103,024 (1.28%)",
      bytes: "4,740 B (3.59%)",
      fee: "22,606 stroops (0.0022606 XLM)",
      txHash: "f7706b00bfdc79e338f174d62cc3d97a1c9af2466727d386238dc174be61cead",
      highlight: true,
    },
    {
      proof: "5b",
      action: "Post-lockdown pure SovereignMlDsa (ML-DSA-65) USDC sweep (FINAL TVL = 0)",
      outcome: "Confirmed",
      outcomeTone: "emerald",
      cpu: "5,133,957 (1.28%)",
      bytes: "4,784 B (3.62%)",
      fee: "22,831 stroops (0.0022831 XLM)",
      txHash: "947c256f0052d5adad22554ed517dcbc9e711030778f43b649664592afede123",
      note: "100% of XLM + USDC principal returned; final TVL = 0 EXACT",
    },
  ],
};

export const MAX_TX_CPU = 400_000_000;
export const MAX_TX_BYTES = 132_096;

export function explorerTxUrl(hash, network = "testnet") {
  const slug = network === "mainnet" ? "public" : "testnet";
  return `https://stellar.expert/explorer/${slug}/tx/${encodeURIComponent(hash)}`;
}

export function explorerContractUrl(contractId, network = "testnet") {
  const slug = network === "mainnet" ? "public" : "testnet";
  return `https://stellar.expert/explorer/${slug}/contract/${encodeURIComponent(contractId)}`;
}

export const VERIFIED_SPIKE_ROWS = [
  {
    proof: "1a–1c",
    action: "Passive W... XLM transfer + TUSD mint + CAP-0067 Fake-SAC & CAP-0088 closeTimeMs",
    outcome: "Confirmed",
    outcomeTone: "emerald",
    cpu: "—",
    bytes: "—",
    fee: "—",
    txHash: "235cfeef76f553c9a0d267c4b1072a0505740e9c292fe51f00d2993ba4b46bee",
    note: "XLM transfer; TUSD mint 202bf9a6...; ledger 6249118 closeTimeMs 1797269243169",
  },
  {
    proof: "2",
    action: "Hybrid AND (Ed25519 + ML-DSA-65) withdraw_from_sub via submitOperations",
    outcome: "Confirmed",
    outcomeTone: "emerald",
    cpu: "6,117,853 (1.53%)",
    bytes: "4,980 B (3.77%)",
    fee: "23,130 stroops (0.0023130 XLM)",
    txHash: "fff627c0d69fb532b5f38eab484236951539cf3ee63867ad2b4dff4927fbf4a6",
  },
  {
    proof: "3",
    action: "Direct external SAC.transfer(vault, recipient) bypass attempt",
    outcome: "Blocked (enforce)",
    outcomeTone: "crimson",
    cpu: "—",
    bytes: "—",
    fee: "—",
    errorText: "Error(Contract, #4) DirectExternalCallForbidden",
  },
  {
    proof: "4a",
    action: "Classical OperatorEd25519 baseline withdraw_from_sub (first OperatorSpend write)",
    outcome: "Confirmed",
    outcomeTone: "emerald",
    cpu: "3,476,270 (0.87%)",
    bytes: "1,976 B (1.50%)",
    fee: "888,487 stroops (0.0888487 XLM)",
    txHash: "a266f663e995e91072e1f1708a34188358b3ec27c92c0f57100527c8657730e4",
    highlight: true,
  },
  {
    proof: "4b",
    action: "1-Tx Q-Day Lockdown (activate_pq_only_mode) via Hybrid AND",
    outcome: "Confirmed",
    outcomeTone: "amber",
    cpu: "5,719,331 (1.43%)",
    bytes: "4,308 B (3.26%)",
    fee: "16,218 stroops (0.0016218 XLM)",
    txHash: "49f5e133f62e4118886ce4d17f33528fd67d888d5df28ca9e9152f4738be35a7",
  },
  {
    proof: "5",
    action: "Post-lockdown classical OperatorEd25519 withdraw_from_sub",
    outcome: "Blocked (enforce)",
    outcomeTone: "crimson",
    cpu: "—",
    bytes: "—",
    fee: "—",
    errorText: "Error(Contract, #8) PqOnlyModeActive",
  },
  {
    proof: "6a",
    action: "Post-lockdown OperatorMlDsa44 XLM payout (first OperatorSpend write)",
    outcome: "Confirmed",
    outcomeTone: "emerald",
    cpu: "4,468,208 (1.12%)",
    bytes: "4,332 B (3.28%)",
    fee: "893,921 stroops (0.0893921 XLM)",
    txHash: "d4af289839c7262334ceba26c4825f6acac9bcf510cf31dfe38312d3c971a020",
    highlight: true,
  },
  {
    proof: "6b",
    action: "Post-lockdown OperatorMlDsa44 TUSD payout (independent asset cap)",
    outcome: "Confirmed",
    outcomeTone: "emerald",
    cpu: "4,499,283 (1.12%)",
    bytes: "4,376 B (3.31%)",
    fee: "894,145 stroops (0.0894145 XLM)",
    txHash: "ae4cffcb285f68f63bc49c7302bc8962bdd776dbcdb20d012b58fc8b5c83b93a",
  },
  {
    proof: "6c",
    action: "Post-lockdown OperatorMlDsa44 payout above per_tx_cap",
    outcome: "Blocked (enforce)",
    outcomeTone: "crimson",
    cpu: "—",
    bytes: "—",
    fee: "—",
    errorText: "Error(Contract, #13) PerTxCapExceeded",
  },
  {
    proof: "6d",
    action: "Post-lockdown pure SovereignMlDsa (ML-DSA-65) withdraw_from_sub",
    outcome: "Confirmed",
    outcomeTone: "emerald",
    cpu: "5,185,669 (1.30%)",
    bytes: "4,740 B (3.59%)",
    fee: "22,326 stroops (0.0022326 XLM)",
    txHash: "c7ca13e4622d1d0b05437e69fb128960a1df476a0ccbd4a9cb9c06e311c97a88",
  },
  {
    proof: "6e",
    action: "7-day timelocked propose_upgrade + immediate execute_upgrade attempt",
    outcome: "Proposed / Blocked",
    outcomeTone: "amber",
    cpu: "—",
    bytes: "—",
    fee: "—",
    txHash: "d9a812aebc8bcf59af1fad00c7c029065f81b615c698ec7971c0bf39d06fa2da",
    note: "Immediate execute rejected with Error(Contract, #37) UpgradeTimelocked",
  },
  {
    proof: "7",
    action: "81x hash-committed ML-DSA-87 execute_cold_recovery + epoch 0->1 wipe",
    outcome: "Confirmed / Old Rejected",
    outcomeTone: "emerald",
    cpu: "7,168,035 (1.79%)",
    bytes: "11,924 B (9.03%)",
    fee: "5,425,108 stroops (0.5425108 XLM)",
    txHash: "6ce8686565ceb014b3e0073c96f77f48f152ee8b593e32d9097adc6d7f0ea94a",
    note: "Wiped old epoch-0 sovereign (Error(Contract, #6) InvalidSigner) & PendingUpgrade",
  },
];
