import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import tty from "node:tty";

export const KEYSTORE_FORMAT = "mux204-keystore-v1";

export const KEYSTORE_ROLES = Object.freeze({
  OPERATOR: "operator-ml-dsa-44",
  SOVEREIGN: "sovereign-hybrid",
  COLD: "cold-recovery-ml-dsa-87",
  PAYER: "payer",
  BUNDLE: "vault-bundle",
});

export const DEFAULT_SCRYPT_PARAMS = Object.freeze({
  N: 131072,
  r: 8,
  p: 1,
  dkLen: 32,
});

const SCRYPT_MAXMEM = 256 * 1024 * 1024;
const MIN_PASSPHRASE_LENGTH = 12;
const MIN_SCRYPT_N = 1024;
const MAX_SCRYPT_N = 1_048_576;
const MAX_SCRYPT_R = 16;
const MAX_SCRYPT_P = 8;

function canonicalJson(val) {
  if (val === null || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const keys = Object.keys(val).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(val[k])}`).join(",")}}`;
}

function buildAad(role, network, vaultContractId, publicMeta = {}) {
  const safeMeta = publicMeta && typeof publicMeta === "object" ? publicMeta : {};
  const pubHash = crypto.createHash("sha256").update(canonicalJson(safeMeta), "utf8").digest("hex");
  return Buffer.from(
    `${KEYSTORE_FORMAT}:${String(role ?? "")}:${String(network ?? "")}:${String(vaultContractId ?? "")}:${pubHash}`,
    "utf8",
  );
}

function validateScryptParams({ N, r, p, dkLen }) {
  if (
    !Number.isInteger(N) ||
    N < MIN_SCRYPT_N ||
    N > MAX_SCRYPT_N ||
    (N & (N - 1)) !== 0 ||
    !Number.isInteger(r) ||
    r < 1 ||
    r > MAX_SCRYPT_R ||
    !Number.isInteger(p) ||
    p < 1 ||
    p > MAX_SCRYPT_P ||
    dkLen !== 32
  ) {
    throw new Error("Invalid scrypt parameters in keystore");
  }
}

export function isEncryptedKeystore(obj) {
  return Boolean(
    obj &&
      typeof obj === "object" &&
      obj.format === KEYSTORE_FORMAT &&
      obj.kdf &&
      typeof obj.kdf === "object" &&
      obj.cipher &&
      typeof obj.cipher === "object",
  );
}

export function assertPassphrase(passphrase) {
  if (typeof passphrase !== "string" || passphrase.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters long`);
  }
}

export function encryptKeystore({
  role,
  network,
  vaultContractId = "",
  publicMeta = {},
  secretPayload,
  passphrase,
  kdfParams = DEFAULT_SCRYPT_PARAMS,
}) {
  assertPassphrase(passphrase);
  if (!role || typeof role !== "string") {
    throw new Error("Keystore role is required");
  }
  if (network !== "mainnet" && network !== "testnet") {
    throw new Error(`Invalid keystore network "${network}" (expected mainnet or testnet)`);
  }
  const N = Number(kdfParams?.N ?? DEFAULT_SCRYPT_PARAMS.N);
  const r = Number(kdfParams?.r ?? DEFAULT_SCRYPT_PARAMS.r);
  const p = Number(kdfParams?.p ?? DEFAULT_SCRYPT_PARAMS.p);
  const dkLen = Number(kdfParams?.dkLen ?? DEFAULT_SCRYPT_PARAMS.dkLen);
  validateScryptParams({ N, r, p, dkLen });

  const normalizedPublic = publicMeta && typeof publicMeta === "object" ? publicMeta : {};
  const salt = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  let key;
  try {
    key = crypto.scryptSync(passphrase, salt, dkLen, { N, r, p, maxmem: SCRYPT_MAXMEM });
  } catch (err) {
    throw new Error(
      `Failed to derive keystore key: ${err instanceof Error ? err.message : String(err)}`,
    );
  }
  const plaintext = Buffer.from(JSON.stringify(secretPayload ?? {}), "utf8");
  const aad = buildAad(role, network, vaultContractId, normalizedPublic);

  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      format: KEYSTORE_FORMAT,
      role,
      network,
      vaultContractId: String(vaultContractId ?? ""),
      createdAt: new Date().toISOString(),
      public: normalizedPublic,
      kdf: {
        name: "scrypt",
        salt: salt.toString("base64"),
        N,
        r,
        p,
        dkLen,
      },
      cipher: {
        name: "aes-256-gcm",
        iv: iv.toString("base64"),
        tag: authTag.toString("base64"),
        ciphertext: ciphertext.toString("base64"),
      },
    };
  } finally {
    key.fill(0);
    plaintext.fill(0);
  }
}

export function decryptKeystore(keystoreObj, passphrase) {
  if (!isEncryptedKeystore(keystoreObj)) {
    throw new Error(`Invalid keystore format (expected ${KEYSTORE_FORMAT})`);
  }
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("Passphrase is required to decrypt keystore");
  }
  if (keystoreObj.kdf?.name !== "scrypt") {
    throw new Error(`Unsupported KDF "${keystoreObj.kdf?.name}" (expected scrypt)`);
  }
  if (keystoreObj.cipher?.name !== "aes-256-gcm") {
    throw new Error(`Unsupported cipher "${keystoreObj.cipher?.name}" (expected aes-256-gcm)`);
  }

  const N = Number(keystoreObj.kdf.N);
  const r = Number(keystoreObj.kdf.r);
  const p = Number(keystoreObj.kdf.p);
  const dkLen = Number(keystoreObj.kdf.dkLen ?? 32);
  validateScryptParams({ N, r, p, dkLen });

  const salt = Buffer.from(String(keystoreObj.kdf.salt ?? ""), "base64");
  const iv = Buffer.from(String(keystoreObj.cipher.iv ?? ""), "base64");
  const tag = Buffer.from(String(keystoreObj.cipher.tag ?? ""), "base64");
  const ciphertext = Buffer.from(String(keystoreObj.cipher.ciphertext ?? ""), "base64");
  if (salt.length < 16 || iv.length !== 12 || tag.length !== 16 || ciphertext.length === 0) {
    throw new Error("Malformed keystore binary fields");
  }

  let key;
  try {
    key = crypto.scryptSync(passphrase, salt, dkLen, { N, r, p, maxmem: SCRYPT_MAXMEM });
  } catch {
    throw new Error("Failed to derive keystore key (invalid scrypt parameters)");
  }
  const aad = buildAad(
    keystoreObj.role,
    keystoreObj.network,
    keystoreObj.vaultContractId,
    keystoreObj.public,
  );
  let plaintext = null;

  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return JSON.parse(plaintext.toString("utf8"));
  } catch {
    throw new Error("Failed to decrypt keystore (wrong passphrase or tampered file)");
  } finally {
    key.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

export function readPublicKeystoreMeta(filePath) {
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
  if (isEncryptedKeystore(raw)) {
    return {
      isEncrypted: true,
      isPublicManifest: false,
      role: raw.role,
      network: raw.network === "mainnet" ? "mainnet" : "testnet",
      vaultContractId: raw.vaultContractId || raw.public?.vaultContractId || "",
      public: raw.public || {},
      raw,
    };
  }
  const hasSecret = Boolean(
    raw.secretKey ||
      raw.edSovSecretKey ||
      raw.pq65SecretKeyHex ||
      raw.pq44SecretKeyHex ||
      raw.cold87SecretKeyHex,
  );
  return {
    isEncrypted: false,
    isPublicManifest: !hasSecret,
    role: raw.role || (hasSecret ? (raw.vaultContractId ? KEYSTORE_ROLES.BUNDLE : KEYSTORE_ROLES.PAYER) : "public-manifest"),
    network: raw.network === "mainnet" ? "mainnet" : "testnet",
    vaultContractId: raw.vaultContractId || "",
    public: {
      sampleW1042: raw.sampleW1042,
      wasmHashHex: raw.wasmHashHex,
      deployTxHash: raw.deployTxHash,
      publicKey: raw.publicKey,
      edSovPublicKey: raw.edSovPublicKey,
      pq65PublicKeyHex: raw.pq65PublicKeyHex,
      pq65HashHex: raw.pq65HashHex,
      pq44PublicKeyHex: raw.pq44PublicKeyHex,
      opPq44IdHex: raw.opPq44IdHex,
      cold87PublicKeyHex: raw.cold87PublicKeyHex,
      cold87HashHex: raw.cold87HashHex,
    },
    raw,
  };
}

function readHiddenLine(promptText) {
  return new Promise((resolve, reject) => {
    let stream = process.stdin;
    let openedTty = false;
    let fd = null;

    if (!process.stdin.isTTY) {
      try {
        fd = fs.openSync("/dev/tty", "r+");
        stream = new tty.ReadStream(fd);
        openedTty = true;
      } catch {
        if (fd !== null) {
          try {
            fs.closeSync(fd);
          } catch {
            // Ignore close errors.
          }
        }
        reject(
          new Error(
            "No interactive TTY available for hidden passphrase prompt. Set the keystore passphrase environment variable instead.",
          ),
        );
        return;
      }
    }

    if (typeof stream.setRawMode !== "function") {
      if (openedTty && fd !== null) {
        try {
          stream.destroy();
          fs.closeSync(fd);
        } catch {
          // Ignore close errors.
        }
      }
      reject(
        new Error(
          "Interactive terminal does not support raw mode for hidden passphrase input. Set the keystore passphrase environment variable instead.",
        ),
      );
      return;
    }

    const writeOut = (text) => {
      if (openedTty && fd !== null) {
        fs.writeSync(fd, text);
      } else {
        process.stderr.write(text);
      }
    };

    const wasRaw = typeof stream.isRaw === "boolean" ? stream.isRaw : false;
    const chunks = [];

    const cleanup = () => {
      stream.removeListener("data", onData);
      if (typeof stream.setRawMode === "function") {
        try {
          stream.setRawMode(wasRaw);
        } catch {
          // Ignore terminal teardown errors.
        }
      }
      if (!openedTty) {
        stream.pause();
      } else if (fd !== null) {
        try {
          stream.destroy();
          fs.closeSync(fd);
        } catch {
          // Ignore close errors.
        }
      }
    };

    const onData = (buf) => {
      const str = buf.toString("utf8");
      for (const ch of str) {
        if (ch === "\n" || ch === "\r") {
          writeOut("\n");
          cleanup();
          resolve(chunks.join(""));
          return;
        }
        if (ch === "\u0003") {
          writeOut("\n");
          cleanup();
          reject(new Error("Passphrase entry cancelled"));
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          chunks.pop();
          continue;
        }
        chunks.push(ch);
      }
    };

    writeOut(promptText);
    stream.setRawMode(true);
    stream.resume();
    stream.on("data", onData);
  });
}

export async function promptHiddenPassphrase(promptText, { confirm = false } = {}) {
  const first = await readHiddenLine(promptText);
  if (confirm) {
    assertPassphrase(first);
    const second = await readHiddenLine("Confirm passphrase: ");
    if (first !== second) {
      throw new Error("Passphrases did not match");
    }
  }
  return first;
}

export async function resolvePassphrase({
  envVar,
  fallbackEnvVar = "MUX204_KEYSTORE_PASSPHRASE",
  promptLabel = "Enter keystore passphrase: ",
  confirm = false,
} = {}) {
  if (envVar && typeof process.env[envVar] === "string" && process.env[envVar].length > 0) {
    const val = process.env[envVar];
    if (confirm) assertPassphrase(val);
    return val;
  }
  if (
    fallbackEnvVar &&
    typeof process.env[fallbackEnvVar] === "string" &&
    process.env[fallbackEnvVar].length > 0
  ) {
    const val = process.env[fallbackEnvVar];
    if (confirm) assertPassphrase(val);
    return val;
  }
  return promptHiddenPassphrase(promptLabel, { confirm });
}

function writeJsonAtomic(filePath, obj, mode) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
  const fd = fs.openSync(tmpPath, "w", mode);
  try {
    fs.writeFileSync(fd, `${JSON.stringify(obj, null, 2)}\n`, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(tmpPath, mode);
  fs.renameSync(tmpPath, filePath);
}

export function writeMode600Json(filePath, obj) {
  writeJsonAtomic(filePath, obj, 0o600);
}

export function writeMode644Json(filePath, obj) {
  writeJsonAtomic(filePath, obj, 0o644);
}

export function shredFileSync(filePath) {
  if (!fs.existsSync(filePath)) return;
  const stat = fs.statSync(filePath);
  const size = Math.max(stat.size, 64);
  const fd = fs.openSync(filePath, "r+");
  try {
    const rnd = crypto.randomBytes(size);
    fs.writeSync(fd, rnd, 0, size, 0);
    fs.fsyncSync(fd);
    rnd.fill(0);
    const zeros = Buffer.alloc(size);
    fs.writeSync(fd, zeros, 0, size, 0);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.unlinkSync(filePath);
}
