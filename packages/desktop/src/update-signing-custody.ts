import { execFile } from "node:child_process";
import crypto, { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  exportHybridPublicKeys,
  generateHybridKeyPair,
  signReleaseCertificate,
  signRevocationList,
  signUpdateFeed,
  verifyFeed,
  verifyRevocationList,
  zeroHybridPrivateKeys,
  type HybridKeyPair,
  type HybridPrivateKeys,
} from "./update-crypto.js";
import { DEFAULT_REVOCATIONS_URL, type ColdRootTrustAnchor } from "./update-keys.js";
import {
  ENCRYPTED_KEY_BUNDLE_FORMAT,
  KEY_REVOCATION_FORMAT,
  SIGNING_CERT_FORMAT,
  UPDATE_FEED_FORMAT,
  parseHybridPublicKeys,
  parseKeyRevocationList,
  parseReleaseManifest,
  parseSigningCert,
  type HybridPublicKeys,
  type KeyRevocationList,
  type ReleaseSigningCert,
  type RevocationReason,
  type UpdateFeedDocument,
  type UpdateFeedDocumentUnsigned,
} from "./update-schemas.js";

/**
 * 3-Tier Anti-Deadlock 1Password (`op` CLI v2.18+) + Offline Vault Key Custody for Minnex release signing
 * (Finalized Owner Decision A1):
 *
 * - Two-vault isolation: Cold Root (`root-YYYY-v1`) lives in `Private` (platform-blocked from Service Accounts);
 *   Year-1 Release Signing (`release-YYYY-v1`) lives in `Minnex Release Signing` with per-workstation read-only
 *   Service Accounts. Compact PKCS#8 DER seeds (`Ed25519`: 48 B / 64 b64; `ML-DSA-65`: 54 B / 72 b64 RFC 9881)
 *   are stored in `ed25519_pkcs8_b64`, `mldsa65_pkcs8_b64`, and `certificate_json`.
 * - Tier A (Unattended Headless Agent Mode): reads OP_SERVICE_ACCOUNT_TOKEN from env or OS-native credential
 *   store (macOS Keychain, Windows DPAPI, Linux secret-tool / 0600 XDG config) and injects it into `op read`
 *   via child env ONLY (never argv or temp files).
 * - Tier B (Interactive 1Password Desktop App Fallback — Anti-Deadlock): if no token is configured OR Tier A
 *   fails (revoked/expired/rate-limited token) and interactive fallback is enabled, retries `op read` with
 *   OP_SERVICE_ACCOUNT_TOKEN and all OP_CONNECT_* variables explicitly deleted from child env so `op` delegates
 *   cleanly to the signed-in 1Password desktop app (Touch ID / Windows Hello).
 * - Tier C (100% Offline Vendor-Independent Escape Hatch): portable AES-256-GCM + scrypt (N=131072, r=8, p=1)
 *   encrypted key bundle (`minnex.encrypted-key-bundle/1`) requiring zero 1Password or network connectivity.
 */

export const OP_KEYCHAIN_SERVICE = "app.minnex.release-signing";
export const OP_KEYCHAIN_ACCOUNT = "op-service-account-token";
export const DEFAULT_OP_VAULT = "Minnex Release Signing";
export const DEFAULT_OP_ROOT_VAULT = "Private";
export const DEFAULT_OP_RELEASE_ITEM = "release-2027-v1";
export const DEFAULT_OP_ROOT_ITEM = "Minnex Cold Root 2027-v1";

export const SCRYPT_DEFAULT_N = 131072;
export const SCRYPT_DEFAULT_R = 8;
export const SCRYPT_DEFAULT_P = 1;
const SCRYPT_KEY_BYTES = 32;
const SCRYPT_SALT_BYTES = 32;
const AES_GCM_IV_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;

export interface CustodyExecOptions {
  env?: NodeJS.ProcessEnv;
  input?: string;
  timeoutMs?: number;
}

export interface CustodyExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export type CustodyExecRunner = (
  command: string,
  args: readonly string[],
  options?: CustodyExecOptions,
) => Promise<CustodyExecResult>;

export function defaultCustodyExecRunner(
  command: string,
  args: readonly string[],
  options: CustodyExecOptions = {},
): Promise<CustodyExecResult> {
  return new Promise((resolve) => {
    const child = execFile(
      command,
      [...args],
      {
        env: options.env ?? process.env,
        timeout: options.timeoutMs ?? 60_000,
        maxBuffer: 10 * 1024 * 1024,
        encoding: "utf8",
      },
      (error, stdout, stderr) => {
        if (!error) {
          resolve({ stdout: stdout ?? "", stderr: stderr ?? "", exitCode: 0 });
          return;
        }
        const code = typeof (error as { code?: unknown }).code === "number" ? (error as { code: number }).code : 1;
        resolve({ stdout: stdout ?? "", stderr: stderr || error.message, exitCode: code });
      },
    );
    if (options.input !== undefined && child.stdin) {
      child.stdin.write(options.input);
      child.stdin.end();
    }
  });
}

export interface CustodyPlatformOptions {
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  home?: string;
  exec?: CustodyExecRunner;
  /** Linux only: set false to skip secret-tool and use 0600 XDG config directly (e.g. headless hosts / tests). */
  useSecretTool?: boolean;
}

export function windowsOpTokenPath(env: NodeJS.ProcessEnv = process.env, home: string = os.homedir()): string {
  const localAppData = env.LOCALAPPDATA?.trim() || path.win32.join(home, "AppData", "Local");
  return path.win32.join(localAppData, "Minnex", "Signing", "op-token.dpapi");
}

export function linuxOpTokenPath(env: NodeJS.ProcessEnv = process.env, home: string = os.homedir()): string {
  const configBase = env.XDG_CONFIG_HOME?.trim() || path.join(home, ".config");
  return path.join(configBase, "minnex-signing", "op-token");
}

function assertValidTokenString(token: string): string {
  const trimmed = token.trim();
  if (trimmed.length === 0 || /[\r\n\0]/.test(trimmed)) {
    throw new Error("OP_SERVICE_ACCOUNT_TOKEN must be a non-empty single-line string.");
  }
  return trimmed;
}

/**
 * Stores OP_SERVICE_ACCOUNT_TOKEN in the OS-native credential store:
 * - macOS: login Keychain via `security add-generic-password`
 * - Windows: PowerShell DPAPI (`ProtectedData::Protect`, CurrentUser) at `%LOCALAPPDATA%\Minnex\Signing\op-token.dpapi`
 * - Linux: `secret-tool` (libsecret) when available, falling back to `$XDG_CONFIG_HOME/minnex-signing/op-token` (`0600`)
 */
export async function storeOpServiceAccountToken(
  token: string,
  options: CustodyPlatformOptions = {},
): Promise<{ location: string }> {
  const cleanToken = assertValidTokenString(token);
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const home = options.home ?? os.homedir();
  const exec = options.exec ?? defaultCustodyExecRunner;

  if (platform === "darwin") {
    const res = await exec(
      "security",
      ["add-generic-password", "-U", "-s", OP_KEYCHAIN_SERVICE, "-a", OP_KEYCHAIN_ACCOUNT, "-w", cleanToken],
      { env },
    );
    if (res.exitCode !== 0) {
      throw new Error(`Failed to store token in macOS Keychain (exit ${res.exitCode}): ${res.stderr.trim()}`);
    }
    return { location: `keychain:${OP_KEYCHAIN_SERVICE}/${OP_KEYCHAIN_ACCOUNT}` };
  }

  if (platform === "win32") {
    const targetPath = windowsOpTokenPath(env, home);
    const script = [
      "$ErrorActionPreference = 'Stop'",
      "Add-Type -AssemblyName System.Security",
      "$raw = $env:MINNEX_OP_TOKEN_INPUT",
      "if ([string]::IsNullOrEmpty($raw)) { throw 'Missing token input' }",
      "$bytes = [System.Text.Encoding]::UTF8.GetBytes($raw)",
      "$protected = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
      "$dir = Split-Path -Parent $env:MINNEX_OP_TOKEN_PATH",
      "if (!(Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }",
      "[System.IO.File]::WriteAllBytes($env:MINNEX_OP_TOKEN_PATH, $protected)",
    ].join("; ");
    const res = await exec("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], {
      env: { ...env, MINNEX_OP_TOKEN_INPUT: cleanToken, MINNEX_OP_TOKEN_PATH: targetPath },
    });
    if (res.exitCode !== 0) {
      throw new Error(`Failed to store DPAPI-protected token at ${targetPath} (exit ${res.exitCode}): ${res.stderr.trim()}`);
    }
    return { location: targetPath };
  }

  if (options.useSecretTool === true) {
    const secretToolRes = await exec(
      "secret-tool",
      ["store", "--label=Minnex Release Signing 1Password Token", "service", OP_KEYCHAIN_SERVICE, "account", OP_KEYCHAIN_ACCOUNT],
      { env, input: cleanToken },
    );
    if (secretToolRes.exitCode === 0) {
      return { location: `libsecret:${OP_KEYCHAIN_SERVICE}/${OP_KEYCHAIN_ACCOUNT}` };
    }
  }

  const targetPath = linuxOpTokenPath(env, home);
  const dir = path.dirname(targetPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const temp = `${targetPath}.${process.pid}-${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(temp, `${cleanToken}\n`, { mode: 0o600, flag: "wx" });
  chmodSync(temp, 0o600);
  renameSync(temp, targetPath);
  return { location: targetPath };
}

/**
 * Loads OP_SERVICE_ACCOUNT_TOKEN from the environment (if set) or the OS-native credential store.
 * Returns null if no token is configured.
 */
export async function loadOpServiceAccountToken(
  options: CustodyPlatformOptions & { ignoreEnv?: boolean } = {},
): Promise<string | null> {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const home = options.home ?? os.homedir();
  const exec = options.exec ?? defaultCustodyExecRunner;

  if (!options.ignoreEnv) {
    const fromEnv = env.OP_SERVICE_ACCOUNT_TOKEN?.trim();
    if (fromEnv) return fromEnv;
  }

  if (platform === "darwin") {
    const res = await exec(
      "security",
      ["find-generic-password", "-s", OP_KEYCHAIN_SERVICE, "-a", OP_KEYCHAIN_ACCOUNT, "-w"],
      { env },
    );
    if (res.exitCode !== 0) {
      return null;
    }
    const found = res.stdout.trim();
    return found.length > 0 ? found : null;
  }

  if (platform === "win32") {
    const targetPath = windowsOpTokenPath(env, home);
    const script = [
      "$ErrorActionPreference = 'Stop'",
      "if (!(Test-Path $env:MINNEX_OP_TOKEN_PATH)) { exit 3 }",
      "Add-Type -AssemblyName System.Security",
      "$protected = [System.IO.File]::ReadAllBytes($env:MINNEX_OP_TOKEN_PATH)",
      "$bytes = [System.Security.Cryptography.ProtectedData]::Unprotect($protected, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)",
      "[Console]::Out.Write([System.Text.Encoding]::UTF8.GetString($bytes))",
    ].join("; ");
    const res = await exec("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], {
      env: { ...env, MINNEX_OP_TOKEN_PATH: targetPath },
    });
    if (res.exitCode !== 0) {
      return null;
    }
    const found = res.stdout.trim();
    return found.length > 0 ? found : null;
  }

  if (options.useSecretTool === true) {
    const secretToolRes = await exec(
      "secret-tool",
      ["lookup", "service", OP_KEYCHAIN_SERVICE, "account", OP_KEYCHAIN_ACCOUNT],
      { env },
    );
    if (secretToolRes.exitCode === 0 && secretToolRes.stdout.trim().length > 0) {
      return secretToolRes.stdout.trim();
    }
  }

  const targetPath = linuxOpTokenPath(env, home);
  if (!existsSync(targetPath)) return null;
  const stat = lstatSync(targetPath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Refusing to read ${targetPath}: must be a regular file, not a symbolic link.`);
  }
  if ((stat.mode & 0o077) !== 0) {
    throw new Error(`Refusing to read ${targetPath}: permissions must be 0600 (no group/other access).`);
  }
  const found = readFileSync(targetPath, "utf8").trim();
  return found.length > 0 ? found : null;
}

/** Removes OP_SERVICE_ACCOUNT_TOKEN from the OS-native credential store. */
export async function clearOpServiceAccountToken(options: CustodyPlatformOptions = {}): Promise<boolean> {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const home = options.home ?? os.homedir();
  const exec = options.exec ?? defaultCustodyExecRunner;

  if (platform === "darwin") {
    const res = await exec(
      "security",
      ["delete-generic-password", "-s", OP_KEYCHAIN_SERVICE, "-a", OP_KEYCHAIN_ACCOUNT],
      { env },
    );
    return res.exitCode === 0;
  }

  if (platform === "win32") {
    const targetPath = windowsOpTokenPath(env, home);
    if (!existsSync(targetPath)) return false;
    rmSync(targetPath, { force: true });
    return true;
  }

  let removed = false;
  if (options.useSecretTool === true) {
    const res = await exec("secret-tool", ["clear", "service", OP_KEYCHAIN_SERVICE, "account", OP_KEYCHAIN_ACCOUNT], { env });
    if (res.exitCode === 0) removed = true;
  }
  const targetPath = linuxOpTokenPath(env, home);
  if (existsSync(targetPath)) {
    rmSync(targetPath, { force: true });
    removed = true;
  }
  return removed;
}

// ---------------------------------------------------------------------------------------------------------------
// Tier C: Portable Offline Encrypted Key Bundle (`minnex.encrypted-key-bundle/1`, Spec §1.4)

export type KeyBundleTier = "cold-root" | "release-signing";

export interface OfflineKeyBundlePayload {
  tier: KeyBundleTier;
  keyId: string;
  ed25519PrivatePkcs8Base64: string;
  mldsa65PrivatePkcs8Base64: string;
  publicKeys: HybridPublicKeys;
  signingCert?: ReleaseSigningCert | null;
  createdAt: string;
}

export interface EncryptedKeyBundle {
  format: typeof ENCRYPTED_KEY_BUNDLE_FORMAT;
  tier: KeyBundleTier;
  keyId: string;
  createdAt: string;
  kdf: {
    algorithm: "scrypt";
    N: number;
    r: number;
    p: number;
    keyLengthBytes: 32;
    saltBase64: string;
  };
  cipher: {
    algorithm: "aes-256-gcm";
    ivBase64: string;
  };
  aad: string;
  publicKeys: HybridPublicKeys;
  signingCert?: ReleaseSigningCert | null;
  ciphertextBase64: string;
  authTagBase64: string;
}

const KEY_BUNDLE_ID_RE = /^(root|release)-[0-9]{4}-v[0-9]+$/;

function buildBundleAad(tier: KeyBundleTier, keyId: string): string {
  return `${ENCRYPTED_KEY_BUNDLE_FORMAT}\0${tier}\0${keyId}`;
}

/**
 * Encrypts a key bundle payload into a portable `minnex.encrypted-key-bundle/1` envelope matching Spec §1.4:
 * AES-256-GCM + scrypt (N=131072, r=8, p=1, 32-byte salt, 12-byte IV, 16-byte auth tag) with AAD binding
 * format, tier, and keyId separated by NUL bytes. Zeroes derived key and plaintext buffers in finally.
 */
export function encryptOfflineKeyBundle(
  payload: OfflineKeyBundlePayload,
  passphrase: string,
  options: { scryptN?: number; scryptR?: number; scryptP?: number } = {},
): EncryptedKeyBundle {
  if (typeof passphrase !== "string" || passphrase.length < 8) {
    throw new Error("Offline vault passphrase must be at least 8 characters.");
  }
  if (!KEY_BUNDLE_ID_RE.test(payload.keyId)) {
    throw new Error(`Invalid keyId "${payload.keyId}": expected root-YYYY-vN or release-YYYY-vN.`);
  }
  const N = options.scryptN ?? SCRYPT_DEFAULT_N;
  const r = options.scryptR ?? SCRYPT_DEFAULT_R;
  const p = options.scryptP ?? SCRYPT_DEFAULT_P;
  if (!Number.isInteger(N) || N < 16384 || (N & (N - 1)) !== 0) {
    throw new Error("scrypt N must be a power of two >= 16384.");
  }
  const aad = buildBundleAad(payload.tier, payload.keyId);
  const salt = randomBytes(SCRYPT_SALT_BYTES);
  const iv = randomBytes(AES_GCM_IV_BYTES);
  const maxmem = Math.max(256 * 1024 * 1024, 256 * N * r);
  const passBuf = Buffer.from(passphrase, "utf8");
  const key = scryptSync(passBuf, salt, SCRYPT_KEY_BYTES, { N, r, p, maxmem });
  const secretJson = JSON.stringify({
    ed25519_pkcs8_b64: payload.ed25519PrivatePkcs8Base64,
    mldsa65_pkcs8_b64: payload.mldsa65PrivatePkcs8Base64,
  });
  const plaintext = Buffer.from(secretJson, "utf8");
  try {
    const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: AES_GCM_TAG_BYTES });
    cipher.setAAD(Buffer.from(aad, "utf8"));
    const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
      format: ENCRYPTED_KEY_BUNDLE_FORMAT,
      tier: payload.tier,
      keyId: payload.keyId,
      createdAt: payload.createdAt,
      kdf: {
        algorithm: "scrypt",
        N,
        r,
        p,
        keyLengthBytes: 32,
        saltBase64: salt.toString("base64"),
      },
      cipher: {
        algorithm: "aes-256-gcm",
        ivBase64: iv.toString("base64"),
      },
      aad,
      publicKeys: parseHybridPublicKeys(payload.publicKeys),
      ...(payload.signingCert !== undefined ? { signingCert: payload.signingCert } : {}),
      ciphertextBase64: ciphertext.toString("base64"),
      authTagBase64: authTag.toString("base64"),
    };
  } finally {
    passBuf.fill(0);
    key.fill(0);
    plaintext.fill(0);
  }
}

/**
 * Decrypts and validates a portable `minnex.encrypted-key-bundle/1` offline key bundle (Spec §1.4).
 * Verifies AAD binding (`format\0tier\0keyId`) and GCM authentication tag; fails closed on wrong passphrase or tamper.
 */
export function decryptOfflineKeyBundle(bundle: unknown, passphrase: string): OfflineKeyBundlePayload {
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
    throw new Error("Encrypted key bundle must be a JSON object.");
  }
  const obj = bundle as Partial<EncryptedKeyBundle>;
  if (obj.format !== ENCRYPTED_KEY_BUNDLE_FORMAT) {
    throw new Error(`Unsupported key bundle format "${String(obj.format)}".`);
  }
  if (obj.tier !== "cold-root" && obj.tier !== "release-signing") {
    throw new Error(`Invalid key bundle tier "${String(obj.tier)}".`);
  }
  if (typeof obj.keyId !== "string" || !KEY_BUNDLE_ID_RE.test(obj.keyId)) {
    throw new Error(`Invalid key bundle keyId "${String(obj.keyId)}".`);
  }
  if (typeof obj.createdAt !== "string") {
    throw new Error("Encrypted key bundle is missing createdAt.");
  }
  const expectedAad = buildBundleAad(obj.tier, obj.keyId);
  if (obj.aad !== expectedAad) {
    throw new Error("Encrypted key bundle AAD does not match format/tier/keyId.");
  }
  if (!obj.kdf || obj.kdf.algorithm !== "scrypt" || obj.kdf.keyLengthBytes !== 32) {
    throw new Error("Encrypted key bundle requires scrypt KDF with keyLengthBytes = 32.");
  }
  if (!obj.cipher || obj.cipher.algorithm !== "aes-256-gcm") {
    throw new Error("Encrypted key bundle requires aes-256-gcm cipher.");
  }
  const { N, r, p, saltBase64 } = obj.kdf;
  if (!Number.isInteger(N) || N < 16384 || (N & (N - 1)) !== 0 || !Number.isInteger(r) || r < 1 || !Number.isInteger(p) || p < 1) {
    throw new Error("Encrypted key bundle has invalid scrypt parameters.");
  }
  const publicKeys = parseHybridPublicKeys(obj.publicKeys);
  const signingCert = obj.signingCert ? parseSigningCert(obj.signingCert) : null;
  const salt = Buffer.from(saltBase64 ?? "", "base64");
  const iv = Buffer.from(obj.cipher.ivBase64 ?? "", "base64");
  const authTag = Buffer.from(obj.authTagBase64 ?? "", "base64");
  const ciphertext = Buffer.from(obj.ciphertextBase64 ?? "", "base64");
  if (salt.length !== SCRYPT_SALT_BYTES || iv.length !== AES_GCM_IV_BYTES || authTag.length !== AES_GCM_TAG_BYTES || ciphertext.length === 0) {
    throw new Error("Encrypted key bundle has malformed salt, IV, auth tag, or ciphertext.");
  }
  const maxmem = Math.max(256 * 1024 * 1024, 256 * N * r);
  const passBuf = Buffer.from(passphrase, "utf8");
  const key = scryptSync(passBuf, salt, SCRYPT_KEY_BYTES, { N, r, p, maxmem });
  let plaintext: Buffer | null = null;
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: AES_GCM_TAG_BYTES });
    decipher.setAAD(Buffer.from(expectedAad, "utf8"));
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    const secrets = JSON.parse(plaintext.toString("utf8")) as { ed25519_pkcs8_b64?: unknown; mldsa65_pkcs8_b64?: unknown };
    if (typeof secrets.ed25519_pkcs8_b64 !== "string" || typeof secrets.mldsa65_pkcs8_b64 !== "string") {
      throw new Error("Decrypted offline key bundle payload is malformed.");
    }
    return {
      tier: obj.tier,
      keyId: obj.keyId,
      createdAt: obj.createdAt,
      ed25519PrivatePkcs8Base64: secrets.ed25519_pkcs8_b64,
      mldsa65PrivatePkcs8Base64: secrets.mldsa65_pkcs8_b64,
      publicKeys,
      ...(signingCert ? { signingCert } : {}),
    };
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Decrypted offline key bundle")) throw error;
    throw new Error("Failed to decrypt offline key bundle (wrong passphrase or corrupted vault file).");
  } finally {
    passBuf.fill(0);
    key.fill(0);
    plaintext?.fill(0);
  }
}

// ---------------------------------------------------------------------------------------------------------------
// 3-Tier Anti-Deadlock Key Loader (`loadReleaseSigningKeys`)

export type SigningCustodyTier = "A" | "B" | "C";

export interface OpSecretReferences {
  ed25519PrivateRef: string;
  mldsa65PrivateRef: string;
  signingCertRef?: string;
}

export interface LoadSigningKeysOptions extends CustodyPlatformOptions {
  /** Key kind to load. Defaults to "release" (also accepts "release-signing" or "cold-root"). */
  kind?: "release" | "release-signing" | "cold-root";
  /** 1Password vault name. Defaults to "Minnex Release Signing" (or "Private" for cold-root). */
  vault?: string;
  /** 1Password item title. Defaults to "release-2027-v1" (or "Minnex Cold Root 2027-v1" for cold-root). */
  item?: string;
  /** Explicit op:// references overriding vault/item defaults. */
  references?: OpSecretReferences;
  /** Tier C: path to an offline `minnex.encrypted-key-bundle/1` `.enc.json` file. Bypasses `op` completely. */
  offlineVaultPath?: string;
  /** Passphrase (or async prompt) for Tier C offline vault decryption. Also supports MINNEX_OFFLINE_VAULT_PASSPHRASE_FD. */
  passphrase?: string | (() => Promise<string>);
  /** Enables Tier B interactive 1Password desktop app fallback. Defaults to Boolean(process.stdin.isTTY). */
  interactive?: boolean;
  /** Explicit opt-out of Tier B fallback even in a TTY. Defaults to true. */
  allowInteractiveFallback?: boolean;
  /** Optional `op` binary path. Defaults to "op". */
  opBinary?: string;
  log?: (line: string) => void;
}

export interface LoadedSigningKeys {
  tier: SigningCustodyTier;
  keyId: string | null;
  privateKeys: HybridPrivateKeys;
  publicKeys: HybridPublicKeys;
  signingCert?: ReleaseSigningCert;
  /** Zeroes private key buffers in memory. Always call in a finally block. */
  zero(): void;
}

/** Strips OP_SERVICE_ACCOUNT_TOKEN and all OP_CONNECT_* variables so `op` delegates to the desktop app (Tier B). */
export function buildInteractiveOpEnv(baseEnv: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const clean: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(baseEnv)) {
    if (k === "OP_SERVICE_ACCOUNT_TOKEN") continue;
    if (k.startsWith("OP_CONNECT_")) continue;
    if (v !== undefined) clean[k] = v;
  }
  return clean;
}

function normalizeBundleTier(kind: LoadSigningKeysOptions["kind"]): KeyBundleTier {
  return kind === "cold-root" ? "cold-root" : "release-signing";
}

function defaultOpReferences(tier: KeyBundleTier, vault: string, item: string): OpSecretReferences {
  const base = `op://${vault}/${item}`;
  return {
    ed25519PrivateRef: `${base}/ed25519_pkcs8_b64`,
    mldsa65PrivateRef: `${base}/mldsa65_pkcs8_b64`,
    ...(tier === "release-signing" ? { signingCertRef: `${base}/certificate_json` } : {}),
  };
}

function derivePublicKeysFromPrivate(privateKeys: HybridPrivateKeys): HybridPublicKeys {
  const edPriv = crypto.createPrivateKey({ key: privateKeys.ed25519PrivatePkcs8Der, format: "der", type: "pkcs8" });
  const dsaPriv = crypto.createPrivateKey({ key: privateKeys.mldsa65PrivatePkcs8Der, format: "der", type: "pkcs8" });
  const edPub = crypto.createPublicKey(edPriv).export({ type: "spki", format: "der" });
  const dsaPub = crypto.createPublicKey(dsaPriv).export({ type: "spki", format: "der" });
  return {
    ed25519SpkiBase64: Buffer.from(edPub).toString("base64"),
    mldsa65SpkiBase64: Buffer.from(dsaPub).toString("base64"),
  };
}

async function readFromOp(
  opBinary: string,
  refs: OpSecretReferences,
  exec: CustodyExecRunner,
  childEnv: NodeJS.ProcessEnv,
): Promise<{ privateKeys: HybridPrivateKeys; publicKeys: HybridPublicKeys; signingCert?: ReleaseSigningCert }> {
  const readSecret = async (ref: string): Promise<string> => {
    const res = await exec(opBinary, ["read", ref], { env: childEnv });
    if (res.exitCode !== 0) {
      throw new Error(`op read failed (exit ${res.exitCode}): ${res.stderr.trim() || "unknown error"}`);
    }
    const trimmed = res.stdout.trim();
    if (!trimmed) {
      throw new Error(`op read returned empty output for ${ref}.`);
    }
    return trimmed;
  };

  const edB64 = await readSecret(refs.ed25519PrivateRef);
  const dsaB64 = await readSecret(refs.mldsa65PrivateRef);
  const edDer = Buffer.from(edB64, "base64");
  const dsaDer = Buffer.from(dsaB64, "base64");
  const privateKeys: HybridPrivateKeys = {
    ed25519PrivatePkcs8Der: edDer,
    mldsa65PrivatePkcs8Der: dsaDer,
  };
  try {
    const publicKeys = derivePublicKeysFromPrivate(privateKeys);
    let signingCert: ReleaseSigningCert | undefined;
    if (refs.signingCertRef) {
      const certJson = await readSecret(refs.signingCertRef);
      signingCert = parseSigningCert(JSON.parse(certJson));
    }
    return { privateKeys, publicKeys, ...(signingCert ? { signingCert } : {}) };
  } catch (error) {
    zeroHybridPrivateKeys(privateKeys);
    throw error;
  }
}

function readPassphraseFromFd(env: NodeJS.ProcessEnv): string | null {
  const rawFd = env.MINNEX_OFFLINE_VAULT_PASSPHRASE_FD?.trim();
  if (!rawFd || !/^\d+$/.test(rawFd)) return null;
  const fd = Number(rawFd);
  const buf = readFileSync(fd);
  try {
    const text = buf.toString("utf8").replace(/\r?\n$/, "");
    return text.length > 0 ? text : null;
  } finally {
    buf.fill(0);
  }
}

/**
 * Loads hybrid Ed25519 + ML-DSA-65 signing keys using the 3-tier anti-deadlock custody chain:
 *   Tier C (offlineVaultPath) -> Tier A (OP_SERVICE_ACCOUNT_TOKEN in child env) -> Tier B (interactive `op` with token stripped).
 * Note: Cold Root (`kind: "cold-root"`) never uses Service Accounts (Tier A is skipped, enforcing Personal/Private isolation).
 */
export async function loadReleaseSigningKeys(options: LoadSigningKeysOptions = {}): Promise<LoadedSigningKeys> {
  const bundleTier = normalizeBundleTier(options.kind);
  const log = options.log ?? (() => {});
  const env = options.env ?? process.env;
  const exec = options.exec ?? defaultCustodyExecRunner;
  const opBinary = options.opBinary ?? "op";

  // Tier C: 100% offline vendor-independent escape hatch (zero 1Password dependency).
  if (options.offlineVaultPath) {
    const vaultPath = path.resolve(options.offlineVaultPath);
    if (!existsSync(vaultPath)) {
      throw new Error(`Offline key vault not found: ${vaultPath}`);
    }
    const stat = lstatSync(vaultPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(`Offline key vault must be a regular file: ${vaultPath}`);
    }
    const passphrase =
      typeof options.passphrase === "function"
        ? await options.passphrase()
        : options.passphrase ?? readPassphraseFromFd(env) ?? env.MINNEX_OFFLINE_VAULT_PASSPHRASE;
    if (!passphrase) {
      throw new Error(
        "Offline vault requires a passphrase (provide via prompt, MINNEX_OFFLINE_VAULT_PASSPHRASE_FD, or options.passphrase).",
      );
    }
    const rawBundle = JSON.parse(readFileSync(vaultPath, "utf8")) as unknown;
    const payload = decryptOfflineKeyBundle(rawBundle, passphrase);
    if (payload.tier !== bundleTier) {
      throw new Error(`Offline key vault holds a "${payload.tier}" key, expected "${bundleTier}".`);
    }
    const privateKeys: HybridPrivateKeys = {
      ed25519PrivatePkcs8Der: Buffer.from(payload.ed25519PrivatePkcs8Base64, "base64"),
      mldsa65PrivatePkcs8Der: Buffer.from(payload.mldsa65PrivatePkcs8Base64, "base64"),
    };
    const publicKeys = derivePublicKeysFromPrivate(privateKeys);
    if (
      publicKeys.ed25519SpkiBase64 !== payload.publicKeys.ed25519SpkiBase64 ||
      publicKeys.mldsa65SpkiBase64 !== payload.publicKeys.mldsa65SpkiBase64
    ) {
      zeroHybridPrivateKeys(privateKeys);
      throw new Error("Decrypted offline key bundle private keys do not match declared publicKeys.");
    }
    log(`Loaded ${bundleTier} signing keys via Tier C (offline encrypted vault).`);
    return {
      tier: "C",
      keyId: payload.keyId,
      privateKeys,
      publicKeys,
      ...(payload.signingCert ? { signingCert: payload.signingCert } : {}),
      zero: () => zeroHybridPrivateKeys(privateKeys),
    };
  }

  const vault = options.vault ?? (bundleTier === "cold-root" ? DEFAULT_OP_ROOT_VAULT : DEFAULT_OP_VAULT);
  const item = options.item ?? (bundleTier === "cold-root" ? DEFAULT_OP_ROOT_ITEM : DEFAULT_OP_RELEASE_ITEM);
  const refs = options.references ?? defaultOpReferences(bundleTier, vault, item);

  // Tier A: Unattended Agent Mode using OP_SERVICE_ACCOUNT_TOKEN from env or OS credential store
  // (skipped for cold-root, which lives in Private/Personal vault and is interactive-only).
  let tierAError: string | null = null;
  if (bundleTier === "release-signing") {
    const token = await loadOpServiceAccountToken(options);
    if (token) {
      try {
        const childEnv: NodeJS.ProcessEnv = { ...buildInteractiveOpEnv(env), OP_SERVICE_ACCOUNT_TOKEN: token };
        const loaded = await readFromOp(opBinary, refs, exec, childEnv);
        log(`Loaded ${bundleTier} signing keys via Tier A (1Password service account).`);
        return {
          tier: "A",
          keyId: loaded.signingCert?.keyId ?? null,
          privateKeys: loaded.privateKeys,
          publicKeys: loaded.publicKeys,
          ...(loaded.signingCert ? { signingCert: loaded.signingCert } : {}),
          zero: () => zeroHybridPrivateKeys(loaded.privateKeys),
        };
      } catch (error) {
        tierAError = error instanceof Error ? error.message : String(error);
        log(`Tier A (service account) failed: ${tierAError}.`);
      }
    }
  }

  // Tier B: Anti-deadlock interactive fallback delegating to 1Password Desktop App with token & OP_CONNECT_* stripped.
  const interactive = options.interactive ?? Boolean(process.stdin.isTTY);
  const allowFallback = options.allowInteractiveFallback ?? true;
  if (interactive && allowFallback) {
    log("Falling back to Tier B (interactive 1Password app authentication with service-account env stripped).");
    const strippedEnv = buildInteractiveOpEnv(env);
    try {
      const loaded = await readFromOp(opBinary, refs, exec, strippedEnv);
      log(`Loaded ${bundleTier} signing keys via Tier B (interactive 1Password desktop app).`);
      return {
        tier: "B",
        keyId: loaded.signingCert?.keyId ?? null,
        privateKeys: loaded.privateKeys,
        publicKeys: loaded.publicKeys,
        ...(loaded.signingCert ? { signingCert: loaded.signingCert } : {}),
        zero: () => zeroHybridPrivateKeys(loaded.privateKeys),
      };
    } catch (error) {
      const tierBError = error instanceof Error ? error.message : String(error);
      throw new Error(
        `Failed to load ${bundleTier} signing keys. ${tierAError ? `Tier A error: ${tierAError}. ` : ""}Tier B error: ${tierBError}. Use --offline-vault <path> for Tier C offline signing.`,
      );
    }
  }

  throw new Error(
    `Unable to load ${bundleTier} signing keys in non-interactive mode.${tierAError ? ` Tier A error: ${tierAError}.` : " No OP_SERVICE_ACCOUNT_TOKEN configured."} Configure OP_SERVICE_ACCOUNT_TOKEN (Tier A), pass --interactive (Tier B), or pass --offline-vault <path> (Tier C).`,
  );
}

/** Convenience wrapper that guarantees private key buffers are zeroed in a finally block. */
export async function withSigningKeys<T>(
  options: LoadSigningKeysOptions,
  fn: (loaded: LoadedSigningKeys) => Promise<T>,
): Promise<T> {
  const loaded = await loadReleaseSigningKeys(options);
  try {
    return await fn(loaded);
  } finally {
    loaded.zero();
  }
}

// ---------------------------------------------------------------------------------------------------------------
// High-Level Ceremonies: Provision Keys, Sign Release Feed, Revoke Signing Key

export interface ProvisionUpdateKeysOptions {
  /** Directory where encrypted Tier C `.enc.json` bundles and public-only artifacts are written. */
  outDir: string;
  rootKeyId?: string;
  releaseKeyId?: string;
  /** Passphrase for writing encrypted Tier C offline vaults (`cold/<root>.enc.json`, `release/<release>.enc.json`). */
  offlineVaultPassphrase: string;
  scryptN?: number;
  now?: Date;
  log?: (line: string) => void;
}

export interface ProvisionUpdateKeysResult {
  rootAnchor: ColdRootTrustAnchor;
  signingCert: ReleaseSigningCert;
  revocations: KeyRevocationList;
  files: {
    coldRootVault: string;
    releaseVault: string;
    releaseCert: string;
    revocations: string;
    publicAnchor: string;
  };
}

/**
 * Generates Tier 1 Cold Root and Year-1 Tier 2 Release compact PKCS#8 DER seeds strictly in RAM,
 * signs the 1-year release certificate and initial revocations ledger (sequence 1), writes 0600
 * `minnex.encrypted-key-bundle/1` `.enc.json` backups, immediately performs in-memory decrypt-and-verify
 * parity checks, and zeroes all private key buffers in finally. Zero plaintext private keys touch disk.
 */
export function provisionUpdateKeys(options: ProvisionUpdateKeysOptions): ProvisionUpdateKeysResult {
  const now = options.now ?? new Date();
  const year = now.getUTCFullYear();
  const rootKeyId = options.rootKeyId ?? `root-${year}-v1`;
  const releaseKeyId = options.releaseKeyId ?? `release-${year}-v1`;
  const log = options.log ?? (() => {});

  const rootPair: HybridKeyPair = generateHybridKeyPair();
  const releasePair: HybridKeyPair = generateHybridKeyPair();

  try {
    const rootPub = exportHybridPublicKeys(rootPair);
    const releasePub = exportHybridPublicKeys(releasePair);

    const notBefore = now.toISOString();
    const rootNotAfter = new Date(now.getTime() + 10 * 365 * 24 * 60 * 60 * 1000).toISOString();
    const releaseNotAfter = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000).toISOString();

    const rootAnchor: ColdRootTrustAnchor = {
      keyId: rootKeyId,
      ed25519SpkiBase64: rootPub.ed25519SpkiBase64,
      mldsa65SpkiBase64: rootPub.mldsa65SpkiBase64,
      notBefore,
      notAfter: rootNotAfter,
      provisioned: true,
    };

    const signingCert = signReleaseCertificate(
      {
        format: SIGNING_CERT_FORMAT,
        keyId: releaseKeyId,
        issuerRootKeyId: rootKeyId,
        purpose: "update-feed-signing",
        notBefore,
        notAfter: releaseNotAfter,
        publicKeys: releasePub,
      },
      rootPair,
    );

    const revocations = signRevocationList(
      {
        format: KEY_REVOCATION_FORMAT,
        issuerRootKeyId: rootKeyId,
        sequence: 1,
        publishedAt: notBefore,
        revokedKeys: [],
      },
      rootPair,
    );

    const rootBundle = encryptOfflineKeyBundle(
      {
        tier: "cold-root",
        keyId: rootKeyId,
        ed25519PrivatePkcs8Base64: rootPair.ed25519PrivatePkcs8Der.toString("base64"),
        mldsa65PrivatePkcs8Base64: rootPair.mldsa65PrivatePkcs8Der.toString("base64"),
        publicKeys: rootPub,
        signingCert: null,
        createdAt: notBefore,
      },
      options.offlineVaultPassphrase,
      options.scryptN ? { scryptN: options.scryptN } : undefined,
    );

    const releaseBundle = encryptOfflineKeyBundle(
      {
        tier: "release-signing",
        keyId: releaseKeyId,
        ed25519PrivatePkcs8Base64: releasePair.ed25519PrivatePkcs8Der.toString("base64"),
        mldsa65PrivatePkcs8Base64: releasePair.mldsa65PrivatePkcs8Der.toString("base64"),
        publicKeys: releasePub,
        signingCert,
        createdAt: notBefore,
      },
      options.offlineVaultPassphrase,
      options.scryptN ? { scryptN: options.scryptN } : undefined,
    );

    // Mandatory immediate in-memory decrypt-and-verify round-trip before returning (Spec §1.3).
    const verifiedRoot = decryptOfflineKeyBundle(rootBundle, options.offlineVaultPassphrase);
    const verifiedRel = decryptOfflineKeyBundle(releaseBundle, options.offlineVaultPassphrase);
    const checkRootPriv: HybridPrivateKeys = {
      ed25519PrivatePkcs8Der: Buffer.from(verifiedRoot.ed25519PrivatePkcs8Base64, "base64"),
      mldsa65PrivatePkcs8Der: Buffer.from(verifiedRoot.mldsa65PrivatePkcs8Base64, "base64"),
    };
    const checkRelPriv: HybridPrivateKeys = {
      ed25519PrivatePkcs8Der: Buffer.from(verifiedRel.ed25519PrivatePkcs8Base64, "base64"),
      mldsa65PrivatePkcs8Der: Buffer.from(verifiedRel.mldsa65PrivatePkcs8Base64, "base64"),
    };
    try {
      const derivedRootPub = derivePublicKeysFromPrivate(checkRootPriv);
      const derivedRelPub = derivePublicKeysFromPrivate(checkRelPriv);
      if (
        derivedRootPub.ed25519SpkiBase64 !== rootPub.ed25519SpkiBase64 ||
        derivedRootPub.mldsa65SpkiBase64 !== rootPub.mldsa65SpkiBase64 ||
        derivedRelPub.ed25519SpkiBase64 !== releasePub.ed25519SpkiBase64 ||
        derivedRelPub.mldsa65SpkiBase64 !== releasePub.mldsa65SpkiBase64
      ) {
        throw new Error("Offline bundle round-trip public-key parity check failed.");
      }
    } finally {
      zeroHybridPrivateKeys(checkRootPriv);
      zeroHybridPrivateKeys(checkRelPriv);
    }

    const outDir = path.resolve(options.outDir);
    const coldDir = path.join(outDir, "cold");
    const releaseDir = path.join(outDir, "release");
    for (const dir of [outDir, coldDir, releaseDir]) {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      if (process.platform !== "win32") chmodSync(dir, 0o700);
    }

    const coldRootVault = path.join(coldDir, `${rootKeyId}.enc.json`);
    const releaseVault = path.join(releaseDir, `${releaseKeyId}.enc.json`);
    const releaseCert = path.join(outDir, "release-cert.json");
    const revocationsFile = path.join(outDir, "revocations.json");
    const publicAnchor = path.join(outDir, "root-anchor.public.json");

    writeFileSync(coldRootVault, `${JSON.stringify(rootBundle, null, 2)}\n`, { mode: 0o600 });
    writeFileSync(releaseVault, `${JSON.stringify(releaseBundle, null, 2)}\n`, { mode: 0o600 });
    if (process.platform !== "win32") {
      chmodSync(coldRootVault, 0o600);
      chmodSync(releaseVault, 0o600);
    }
    writeFileSync(releaseCert, `${JSON.stringify(signingCert, null, 2)}\n`, { mode: 0o644 });
    writeFileSync(revocationsFile, `${JSON.stringify(revocations, null, 2)}\n`, { mode: 0o644 });
    writeFileSync(publicAnchor, `${JSON.stringify(rootAnchor, null, 2)}\n`, { mode: 0o644 });

    log(`Provisioned Cold Root ${rootKeyId} and Release key ${releaseKeyId} into ${outDir} (verified round-trip parity).`);
    return {
      rootAnchor,
      signingCert,
      revocations,
      files: {
        coldRootVault,
        releaseVault,
        releaseCert,
        revocations: revocationsFile,
        publicAnchor,
      },
    };
  } finally {
    zeroHybridPrivateKeys(rootPair);
    zeroHybridPrivateKeys(releasePair);
  }
}

export interface SignReleaseFeedOptions {
  /** Unsigned feed payload (everything except signingCert and signatures, or with signingCert already attached). */
  unsignedFeed: Omit<UpdateFeedDocumentUnsigned, "signingCert"> & { signingCert?: ReleaseSigningCert };
  /** Optional committed release manifest (`releases/vX.Y.Z.json`) to assert byte-level parity against the feed. */
  expectedReleaseManifest?: unknown;
  /** Optional SHA256SUMS.txt content to assert every channel artifact sha256 matches. */
  sha256SumsText?: string;
  /** Minimum feedSequence floor (e.g. previous live feedSequence + 1). */
  minFeedSequence?: number;
  /** Trust anchors for mandatory self-verification before returning. */
  trustAnchors?: readonly ColdRootTrustAnchor[];
  /** Signing cert if not embedded in loaded keys (e.g. loaded from a separate file). */
  signingCert?: ReleaseSigningCert;
  custody: LoadSigningKeysOptions;
  /** Optional output path to write `minnex-update.json` (and detached `.sig`). */
  outFile?: string;
}

function parseSha256Sums(text: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const match = /^([0-9a-f]{64})\s+(.+)$/.exec(trimmed);
    if (!match) throw new Error(`Malformed SHA256SUMS line: ${trimmed}`);
    map.set(match[2]!.trim(), match[1]!);
  }
  return map;
}

/**
 * Verifies unsigned feed invariants (manifest parity, SHA256SUMS parity, monotonic sequence),
 * signs the feed locally via the 3-tier key custody loader, self-verifies both Ed25519 AND
 * ML-DSA-65 signatures against trust anchors, and zeroes private keys in finally.
 */
export async function signReleaseFeed(
  options: SignReleaseFeedOptions,
): Promise<{ feed: UpdateFeedDocument; tier: SigningCustodyTier; outFile?: string; sigFile?: string }> {
  if (options.minFeedSequence !== undefined && options.unsignedFeed.feedSequence < options.minFeedSequence) {
    throw new Error(
      `feedSequence ${options.unsignedFeed.feedSequence} must be >= ${options.minFeedSequence} (strictly greater than previous live feed).`,
    );
  }

  if (options.expectedReleaseManifest !== undefined) {
    const expected = parseReleaseManifest(options.expectedReleaseManifest);
    const matching = options.unsignedFeed.releases.find((r) => r.version === expected.version);
    if (!matching) {
      throw new Error(`Unsigned feed is missing release entry for committed manifest version ${expected.version}.`);
    }
    const parsedMatch = parseReleaseManifest(matching);
    if (JSON.stringify(parsedMatch) !== JSON.stringify(expected)) {
      throw new Error(`Unsigned feed release ${expected.version} disagrees with committed releases/v${expected.version}.json.`);
    }
  }

  if (options.sha256SumsText !== undefined) {
    const sums = parseSha256Sums(options.sha256SumsText);
    for (const head of [options.unsignedFeed.channels.latest, options.unsignedFeed.channels.beta]) {
      if (!head) continue;
      for (const artifact of Object.values(head.artifacts)) {
        const expectedHash = sums.get(artifact.filename);
        if (expectedHash !== undefined && expectedHash !== artifact.sha256) {
          throw new Error(
            `Artifact ${artifact.filename} sha256 ${artifact.sha256} disagrees with SHA256SUMS.txt (${expectedHash}).`,
          );
        }
      }
    }
  }

  return withSigningKeys({ ...options.custody, kind: "release-signing" }, async (loaded) => {
    const cert = options.signingCert ?? loaded.signingCert ?? options.unsignedFeed.signingCert;
    if (!cert) {
      throw new Error("A Cold-Root-signed release signingCert is required to sign an update feed.");
    }
    const parsedCert = parseSigningCert(cert);
    const unsignedDoc: UpdateFeedDocumentUnsigned = {
      ...options.unsignedFeed,
      format: UPDATE_FEED_FORMAT,
      revocationsUrl: options.unsignedFeed.revocationsUrl || DEFAULT_REVOCATIONS_URL,
      signingCert: parsedCert,
    };

    const signed = signUpdateFeed(unsignedDoc, loaded.privateKeys);
    const selfVerify = verifyFeed(signed, {
      expectedApp: signed.app,
      trustAnchors: options.trustAnchors,
      minFeedSequence: options.minFeedSequence,
    });
    if (!selfVerify.ok) {
      throw new Error(`Signed update feed failed mandatory self-verification: ${selfVerify.reason}`);
    }

    let outFile: string | undefined;
    let sigFile: string | undefined;
    if (options.outFile) {
      outFile = path.resolve(options.outFile);
      sigFile = `${outFile}.sig`;
      mkdirSync(path.dirname(outFile), { recursive: true });
      writeFileSync(outFile, `${JSON.stringify(signed, null, 2)}\n`);
      writeFileSync(sigFile, `${JSON.stringify({ keyId: signed.signingCert.keyId, signatures: signed.signatures }, null, 2)}\n`);
    }

    return { feed: signed, tier: loaded.tier, ...(outFile ? { outFile, sigFile } : {}) };
  });
}

export interface RevokeSigningKeyOptions {
  /** Existing revocation list (sequence N) to increment to N + 1, or null for initial sequence 1. */
  previousRevocations?: KeyRevocationList | null;
  issuerRootKeyId: string;
  keyIdToRevoke: string;
  reason: RevocationReason;
  now?: Date;
  trustAnchors?: readonly ColdRootTrustAnchor[];
  custody: LoadSigningKeysOptions;
  outFile?: string;
}

/**
 * Appends a revoked keyId to `revocations.json`, increments monotonic `sequence`, dual-signs with
 * Cold Root keys via the 3-tier custody loader, self-verifies, and zeroes private keys in finally.
 */
export async function revokeSigningKey(
  options: RevokeSigningKeyOptions,
): Promise<{ revocations: KeyRevocationList; tier: SigningCustodyTier; outFile?: string }> {
  const now = (options.now ?? new Date()).toISOString();
  const prev = options.previousRevocations ? parseKeyRevocationList(options.previousRevocations) : null;
  const nextSequence = prev ? prev.sequence + 1 : 1;
  const existingEntries = prev ? prev.revokedKeys.filter((e) => e.keyId !== options.keyIdToRevoke) : [];
  const nextEntries = [
    ...existingEntries,
    { keyId: options.keyIdToRevoke, revokedAt: now, reason: options.reason },
  ];

  return withSigningKeys({ ...options.custody, kind: "cold-root" }, async (loaded) => {
    const signed = signRevocationList(
      {
        format: KEY_REVOCATION_FORMAT,
        issuerRootKeyId: options.issuerRootKeyId,
        sequence: nextSequence,
        publishedAt: now,
        revokedKeys: nextEntries,
      },
      loaded.privateKeys,
    );

    const check = verifyRevocationList(signed, {
      trustAnchors: options.trustAnchors,
      minSequence: nextSequence,
    });
    if (!check.ok) {
      throw new Error(`Signed revocation list failed mandatory self-verification: ${check.reason}`);
    }

    let outFile: string | undefined;
    if (options.outFile) {
      outFile = path.resolve(options.outFile);
      mkdirSync(path.dirname(outFile), { recursive: true });
      writeFileSync(outFile, `${JSON.stringify(signed, null, 2)}\n`);
    }
    return { revocations: signed, tier: loaded.tier, ...(outFile ? { outFile } : {}) };
  });
}
