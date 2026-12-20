import { defineConfig } from "vite";

const BASE_CONNECT_ORIGINS = [
  "https://soroban-testnet.stellar.org",
  "https://mainnet.sorobanrpc.com",
  "https://rpc.lightsail.network",
  "https://stellar.api.onfinality.io",
  "https://friendbot.stellar.org",
];

function collectConnectOrigins() {
  const origins = new Set(BASE_CONNECT_ORIGINS);
  for (const raw of [
    process.env.VITE_STELLAR_RPC_URLS ?? "",
    process.env.VITE_STELLAR_MAINNET_RPC_URLS ?? "",
  ]) {
    for (const part of raw.split(",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      try {
        const u = new URL(trimmed);
        if (u.protocol === "https:") {
          origins.add(u.origin);
        }
      } catch {
        // Ignore invalid override entries during CSP generation.
      }
    }
  }
  return Array.from(origins);
}

function cspMetaPlugin() {
  return {
    name: "mux204-build-csp-meta",
    apply: "build",
    transformIndexHtml() {
      const connectSrc = ["'self'", ...collectConnectOrigins()].join(" ");
      const policy = [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        `connect-src ${connectSrc}`,
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'none'",
      ].join("; ");
      return [
        {
          tag: "meta",
          attrs: {
            "http-equiv": "Content-Security-Policy",
            content: `${policy};`,
          },
          injectTo: "head-prepend",
        },
      ];
    },
  };
}

export default defineConfig({
  base: "./",
  plugins: [cspMetaPlugin()],
  build: {
    target: "es2022",
    outDir: "dist",
    sourcemap: false,
    assetsInlineLimit: 0,
  },
  server: {
    port: 4173,
    strictPort: false,
  },
});
