import { execFile } from "node:child_process";
import crypto, { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  DOMAIN_UPDATE_FEED,
  canonicalizeJcs,
  exportHybridPublicKeys,
  generateHybridKeyPair,
  signReleaseCertificate,
  signRevocationList,
  signUpdateFeed,
  signUpdateTimestamp,
  verifyFeed,
  verifyHybridDocument,
  verifyReleaseCertificate,
  verifyRevocationList,
  verifyUpdateTimestamp,
  zeroHybridPrivateKeys,
  type HybridKeyPair,
  type HybridPrivateKeys,
} from "./update-crypto.js";
import { DEFAULT_REVOCATIONS_URL, type ColdRootTrustAnchor } from "./update-keys.js";
import {
  DEFAULT_FEED_VALIDITY_DAYS,
  DEFAULT_TIMESTAMP_VALIDITY_DAYS,
  ENCRYPTED_KEY_BUNDLE_FORMAT,
  KEY_REVOCATION_FORMAT,
  MAX_FEED_VALIDITY_DAYS,
  MAX_TIMESTAMP_VALIDITY_DAYS,
  SIGNING_CERT_FORMAT,
  UPDATE_FEED_FORMAT,
  UPDATE_TIMESTAMP_FORMAT,
  compareSemver,
  isValidSemver,
  parseHybridPublicKeys,
  parseKeyRevocationList,
  parseReleaseManifest,
  parseSemver,
  parseSigningCert,
  parseUpdateFeedDocument,
  type FeedArtifactEntry,
  type FeedChannelHead,
  type HybridPublicKeys,
  type KeyRevocationList,
  type ReleaseSigningCert,
  type RevocationReason,
  type UpdateFeedDocument,
  type UpdateFeedDocumentUnsigned,
  type UpdateTimestampDocument,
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
  /** Linux only: defaults to true (libsecret via `secret-tool`). Set false only for headless fallback when explicitly allowed. */
  useSecretTool?: boolean;
  /** Linux only: explicit opt-in required to allow falling back to a 0600 plaintext file when secret-tool is unavailable. */
  allowPlaintextFileFallback?: boolean;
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

function escapeMacSecurityInteractiveArg(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/**
 * Stores OP_SERVICE_ACCOUNT_TOKEN in the OS-native credential store with ZERO secrets in child `argv`:
 * - macOS: login Keychain via `security -i` interactive stdin (`add-generic-password`)
 * - Windows: PowerShell DPAPI (`ProtectedData::Protect`, CurrentUser) at `%LOCALAPPDATA%\Minnex\Signing\op-token.dpapi`
 * - Linux: `secret-tool` (libsecret) by default; refuses plaintext `0600` file fallback unless explicitly opted in.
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
    const commandLine = `add-generic-password -U -s ${escapeMacSecurityInteractiveArg(OP_KEYCHAIN_SERVICE)} -a ${escapeMacSecurityInteractiveArg(OP_KEYCHAIN_ACCOUNT)} -w ${escapeMacSecurityInteractiveArg(cleanToken)}\n`;
    const res = await exec("security", ["-i"], { env, input: commandLine });
    if (res.exitCode !== 0 || /security:\s*SecKeychain|error:/i.test(res.stderr)) {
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

  let secretToolErr = "";
  if (options.useSecretTool !== false) {
    const secretToolRes = await exec(
      "secret-tool",
      ["store", "--label=Minnex Release Signing 1Password Token", "service", OP_KEYCHAIN_SERVICE, "account", OP_KEYCHAIN_ACCOUNT],
      { env, input: cleanToken },
    );
    if (secretToolRes.exitCode === 0) {
      return { location: `libsecret:${OP_KEYCHAIN_SERVICE}/${OP_KEYCHAIN_ACCOUNT}` };
    }
    secretToolErr = secretToolRes.stderr.trim() || `exit ${secretToolRes.exitCode}`;
  }

  if (options.allowPlaintextFileFallback !== true) {
    throw new Error(
      `Failed to store OP_SERVICE_ACCOUNT_TOKEN via Linux secret-tool${secretToolErr ? ` (${secretToolErr})` : ""}. Refusing plaintext 0600 file fallback unless allowPlaintextFileFallback (--allow-plaintext-file-fallback) is explicitly enabled.`,
    );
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

  if (options.useSecretTool !== false) {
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
  if (options.useSecretTool !== false) {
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

export type KeyBundleTier = "cold-root" | "release-signing" | "timestamp-signing";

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

const KEY_BUNDLE_ID_RE = /^(root|release|timestamp)-[0-9]{4}-v[0-9]+$/;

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
    throw new Error(`Invalid keyId "${payload.keyId}": expected root-YYYY-vN, release-YYYY-vN, or timestamp-YYYY-vN.`);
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
  if (obj.tier !== "cold-root" && obj.tier !== "release-signing" && obj.tier !== "timestamp-signing") {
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

/**
 * Re-encrypts an existing offline `minnex.encrypted-key-bundle/1` bundle under a fresh distinct passphrase,
 * immediately verifying decrypt + public-key parity before returning.
 */
export function reencryptOfflineKeyBundle(
  bundle: unknown,
  oldPassphrase: string,
  newPassphrase: string,
  options: { scryptN?: number; scryptR?: number; scryptP?: number } = {},
): EncryptedKeyBundle {
  if (typeof newPassphrase !== "string" || newPassphrase.length < 8) {
    throw new Error("New offline vault passphrase must be at least 8 characters.");
  }
  if (newPassphrase === oldPassphrase) {
    throw new Error("New offline vault passphrase must differ from the previous passphrase.");
  }
  const payload = decryptOfflineKeyBundle(bundle, oldPassphrase);
  const reencrypted = encryptOfflineKeyBundle(payload, newPassphrase, options);
  const verified = decryptOfflineKeyBundle(reencrypted, newPassphrase);
  const checkPriv: HybridPrivateKeys = {
    ed25519PrivatePkcs8Der: Buffer.from(verified.ed25519PrivatePkcs8Base64, "base64"),
    mldsa65PrivatePkcs8Der: Buffer.from(verified.mldsa65PrivatePkcs8Base64, "base64"),
  };
  try {
    const derivedPub = derivePublicKeysFromPrivate(checkPriv);
    if (
      derivedPub.ed25519SpkiBase64 !== payload.publicKeys.ed25519SpkiBase64 ||
      derivedPub.mldsa65SpkiBase64 !== payload.publicKeys.mldsa65SpkiBase64
    ) {
      throw new Error("Re-encrypted offline key bundle failed public-key parity check.");
    }
  } finally {
    zeroHybridPrivateKeys(checkPriv);
  }
  return reencrypted;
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
  /** Key kind to load. Defaults to "release" (also accepts "release-signing", "timestamp-signing", or "cold-root"). */
  kind?: "release" | "release-signing" | "timestamp-signing" | "cold-root";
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
  if (kind === "cold-root") return "cold-root";
  if (kind === "timestamp-signing") return "timestamp-signing";
  return "release-signing";
}

function defaultOpReferences(tier: KeyBundleTier, vault: string, item: string): OpSecretReferences {
  const base = `op://${vault}/${item}`;
  return {
    ed25519PrivateRef: `${base}/ed25519_pkcs8_b64`,
    mldsa65PrivateRef: `${base}/mldsa65_pkcs8_b64`,
    ...(tier === "release-signing" || tier === "timestamp-signing" ? { signingCertRef: `${base}/certificate_json` } : {}),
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
  if (bundleTier === "release-signing" || bundleTier === "timestamp-signing") {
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
  /** Dedicated recovery passphrase for Cold Root offline vault (MUST be distinct from releaseVaultPassphrase). */
  coldRootVaultPassphrase: string;
  /** Dedicated recovery passphrase for Release Signing offline vault (MUST be distinct from coldRootVaultPassphrase). */
  releaseVaultPassphrase: string;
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
 * `minnex.encrypted-key-bundle/1` `.enc.json` backups encrypted with DISTINCT recovery passphrases,
 * immediately performs in-memory decrypt-and-verify parity checks, and zeroes all private key
 * buffers in finally. Zero plaintext private keys touch disk.
 */
export function provisionUpdateKeys(options: ProvisionUpdateKeysOptions): ProvisionUpdateKeysResult {
  const coldPass = options.coldRootVaultPassphrase;
  const releasePass = options.releaseVaultPassphrase;
  if (typeof coldPass !== "string" || coldPass.length < 8) {
    throw new Error("coldRootVaultPassphrase must be a non-empty string of at least 8 characters.");
  }
  if (typeof releasePass !== "string" || releasePass.length < 8) {
    throw new Error("releaseVaultPassphrase must be a non-empty string of at least 8 characters.");
  }
  if (coldPass === releasePass) {
    throw new Error("coldRootVaultPassphrase and releaseVaultPassphrase MUST be distinct recovery secrets.");
  }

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
      coldPass,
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
      releasePass,
      options.scryptN ? { scryptN: options.scryptN } : undefined,
    );

    // Mandatory immediate in-memory decrypt-and-verify round-trip with distinct passphrases (Spec §1.3).
    const verifiedRoot = decryptOfflineKeyBundle(rootBundle, coldPass);
    const verifiedRel = decryptOfflineKeyBundle(releaseBundle, releasePass);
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

    log(`Provisioned Cold Root ${rootKeyId} and Release key ${releaseKeyId} into ${outDir} (distinct passphrases verified).`);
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

export interface MintTimestampCertificateOptions {
  issuerRootKeyId: string;
  timestampKeyId?: string;
  /** Validity duration in days (default 365, max 370). */
  validityDays?: number;
  now?: Date;
  trustAnchors?: readonly ColdRootTrustAnchor[];
  /** Cold Root key custody options (used unless rootPrivateKeys is passed directly). */
  custody?: LoadSigningKeysOptions;
  rootPrivateKeys?: HybridPrivateKeys;
  /** Optional output directory to write `timestamp/<timestampKeyId>.enc.json` and `timestamp-cert.json`. */
  outDir?: string;
  /** Dedicated recovery passphrase for encrypting the timestamp offline vault (required when outDir is set). */
  timestampVaultPassphrase?: string;
  scryptN?: number;
  log?: (line: string) => void;
}

export interface MintTimestampCertificateResult {
  signingCert: ReleaseSigningCert;
  publicKeys: HybridPublicKeys;
  tier?: SigningCustodyTier;
  files?: {
    timestampVault: string;
    timestampCert: string;
  };
}

const TIMESTAMP_KEY_ID_RE = /^timestamp-[0-9]{4}-v[0-9]+$/;

/**
 * Mints a narrowly delegated `minnex.signing-cert/1` with `purpose: "update-timestamp-signing"` and
 * `timestamp-YYYY-vN` keyId, certified by the offline Cold Root key so routine timestamp refreshes
 * never touch Cold Root. Zeroes all private key buffers in finally.
 */
export async function mintTimestampCertificate(
  options: MintTimestampCertificateOptions,
): Promise<MintTimestampCertificateResult> {
  const now = options.now ?? new Date();
  const year = now.getUTCFullYear();
  const timestampKeyId = options.timestampKeyId ?? `timestamp-${year}-v1`;
  if (!TIMESTAMP_KEY_ID_RE.test(timestampKeyId)) {
    throw new Error(`timestampKeyId "${timestampKeyId}" must match timestamp-YYYY-vN.`);
  }
  const validityDays = options.validityDays ?? 365;
  if (!Number.isFinite(validityDays) || validityDays <= 0 || validityDays > 370) {
    throw new Error("Timestamp certificate validityDays must be between 1 and 370.");
  }
  if (options.outDir && (typeof options.timestampVaultPassphrase !== "string" || options.timestampVaultPassphrase.length < 8)) {
    throw new Error("mintTimestampCertificate with outDir requires timestampVaultPassphrase (>= 8 characters).");
  }

  const tsPair = generateHybridKeyPair();
  const log = options.log ?? (() => {});
  try {
    const tsPub = exportHybridPublicKeys(tsPair);
    const notBefore = now.toISOString();
    const notAfter = new Date(now.getTime() + validityDays * 24 * 60 * 60 * 1000).toISOString();

    const signWithRoot = async (
      rootPrivateKeys: HybridPrivateKeys,
      tier?: SigningCustodyTier,
    ): Promise<MintTimestampCertificateResult> => {
      const signingCert = signReleaseCertificate(
        {
          format: SIGNING_CERT_FORMAT,
          keyId: timestampKeyId,
          issuerRootKeyId: options.issuerRootKeyId,
          purpose: "update-timestamp-signing",
          notBefore,
          notAfter,
          publicKeys: tsPub,
        },
        rootPrivateKeys,
      );

      const verifiedCert = verifyReleaseCertificate(signingCert, {
        trustAnchors: options.trustAnchors,
        now,
        referenceTime: notBefore,
        allowedPurposes: ["update-timestamp-signing"],
      });
      if (!verifiedCert.ok) {
        throw new Error(`Minted timestamp certificate failed self-verification: ${verifiedCert.reason}`);
      }

      let files: { timestampVault: string; timestampCert: string } | undefined;
      if (options.outDir) {
        const pass = options.timestampVaultPassphrase!;
        const bundle = encryptOfflineKeyBundle(
          {
            tier: "timestamp-signing",
            keyId: timestampKeyId,
            ed25519PrivatePkcs8Base64: tsPair.ed25519PrivatePkcs8Der.toString("base64"),
            mldsa65PrivatePkcs8Base64: tsPair.mldsa65PrivatePkcs8Der.toString("base64"),
            publicKeys: tsPub,
            signingCert,
            createdAt: notBefore,
          },
          pass,
          options.scryptN ? { scryptN: options.scryptN } : undefined,
        );
        const checkDecrypted = decryptOfflineKeyBundle(bundle, pass);
        const checkPriv: HybridPrivateKeys = {
          ed25519PrivatePkcs8Der: Buffer.from(checkDecrypted.ed25519PrivatePkcs8Base64, "base64"),
          mldsa65PrivatePkcs8Der: Buffer.from(checkDecrypted.mldsa65PrivatePkcs8Base64, "base64"),
        };
        try {
          const derived = derivePublicKeysFromPrivate(checkPriv);
          if (
            derived.ed25519SpkiBase64 !== tsPub.ed25519SpkiBase64 ||
            derived.mldsa65SpkiBase64 !== tsPub.mldsa65SpkiBase64
          ) {
            throw new Error("Timestamp offline key bundle round-trip parity check failed.");
          }
        } finally {
          zeroHybridPrivateKeys(checkPriv);
        }

        const outDir = path.resolve(options.outDir);
        const tsDir = path.join(outDir, "timestamp");
        for (const dir of [outDir, tsDir]) {
          mkdirSync(dir, { recursive: true, mode: 0o700 });
          if (process.platform !== "win32") chmodSync(dir, 0o700);
        }
        const timestampVault = path.join(tsDir, `${timestampKeyId}.enc.json`);
        const timestampCert = path.join(outDir, "timestamp-cert.json");
        writeFileSync(timestampVault, `${JSON.stringify(bundle, null, 2)}\n`, { mode: 0o600 });
        if (process.platform !== "win32") chmodSync(timestampVault, 0o600);
        writeFileSync(timestampCert, `${JSON.stringify(signingCert, null, 2)}\n`, { mode: 0o644 });
        files = { timestampVault, timestampCert };
      }

      log(`Minted delegated timestamp certificate ${timestampKeyId} (purpose: update-timestamp-signing).`);
      return {
        signingCert,
        publicKeys: tsPub,
        ...(tier ? { tier } : {}),
        ...(files ? { files } : {}),
      };
    };

    if (options.rootPrivateKeys) {
      return await signWithRoot(options.rootPrivateKeys);
    }
    if (!options.custody) {
      throw new Error("mintTimestampCertificate requires either rootPrivateKeys or custody options.");
    }
    return await withSigningKeys({ ...options.custody, kind: "cold-root" }, (loaded) =>
      signWithRoot(loaded.privateKeys, loaded.tier),
    );
  } finally {
    zeroHybridPrivateKeys(tsPair);
  }
}

export interface ReleaseProvenanceSpec {
  /** Expected GitHub repository (`owner/repo`). */
  repo: string;
  /** Expected exact 40-character lowercase hex Git commit SHA. */
  commit: string;
  /** Expected release Git tag (e.g. `v0.9.8`). */
  tag: string;
  /** Expected GitHub Actions signer workflow identity (e.g. `ZarK/minnex.photos/.github/workflows/desktop-release.yml`). */
  workflow: string;
  /** Optional local git repository directory for `git verify-tag`. */
  repoDir?: string;
  /** Optional approved tag signer identity/email checked against git verify-tag or GitHub verified tag metadata. */
  expectedTagSigner?: string;
}

export interface ProvenanceVerificationInput {
  provenance: ReleaseProvenanceSpec;
  artifactPaths: readonly string[];
  exec: CustodyExecRunner;
}

export type ReleaseProvenanceVerifier = (input: ProvenanceVerificationInput) => Promise<void>;

const REPO_SLUG_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const COMMIT_SHA_RE = /^[0-9a-f]{40}$/;
const TAG_RE = /^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

function attestationJsonMatchesCommit(node: unknown, expectedCommit: string): boolean {
  if (typeof node === "string") {
    return node.toLowerCase() === expectedCommit.toLowerCase();
  }
  if (Array.isArray(node)) {
    return node.some((item) => attestationJsonMatchesCommit(item, expectedCommit));
  }
  if (node && typeof node === "object") {
    return Object.values(node as Record<string, unknown>).some((val) =>
      attestationJsonMatchesCommit(val, expectedCommit),
    );
  }
  return false;
}

function collectAttestationSubjectSha256s(node: unknown, out: Set<string>): void {
  if (Array.isArray(node)) {
    for (const item of node) collectAttestationSubjectSha256s(item, out);
    return;
  }
  if (!node || typeof node !== "object") return;
  const rec = node as Record<string, unknown>;
  if (Array.isArray(rec.subject)) {
    for (const subj of rec.subject) {
      if (subj && typeof subj === "object") {
        const digest = (subj as Record<string, unknown>).digest;
        if (digest && typeof digest === "object" && typeof (digest as Record<string, unknown>).sha256 === "string") {
          out.add(((digest as Record<string, unknown>).sha256 as string).toLowerCase());
        }
      }
    }
  }
  for (const val of Object.values(rec)) {
    collectAttestationSubjectSha256s(val, out);
  }
}

/**
 * Default mandatory provenance verifier for `sign-release`:
 * 1. Verifies the signed Git tag resolves to the exact expected commit (`git verify-tag` or `gh api`),
 *    and checks `expectedTagSigner` when supplied.
 * 2. Runs `gh attestation verify` against `--repo` and `--signer-workflow` for EVERY new executable artifact,
 *    requiring non-empty parsed JSON attestation output bound to `provenance.commit` (and artifact SHA-256).
 */
export async function defaultVerifyReleaseProvenance(input: ProvenanceVerificationInput): Promise<void> {
  const { provenance, artifactPaths, exec } = input;
  if (!REPO_SLUG_RE.test(provenance.repo)) {
    throw new Error(`Invalid provenance repo "${provenance.repo}": expected owner/repo.`);
  }
  if (!COMMIT_SHA_RE.test(provenance.commit)) {
    throw new Error(`Invalid provenance commit "${provenance.commit}": expected 40-char lowercase hex SHA.`);
  }
  if (!TAG_RE.test(provenance.tag)) {
    throw new Error(`Invalid provenance tag "${provenance.tag}": expected vX.Y.Z.`);
  }
  if (!provenance.workflow || provenance.workflow.trim().length === 0) {
    throw new Error("Provenance --workflow is required.");
  }
  if (artifactPaths.length === 0) {
    throw new Error("Provenance verification requires at least one executable artifact.");
  }

  // 1. Verify signed tag, approved signer identity (when specified), and exact commit parity.
  const localRepoDir = provenance.repoDir ? path.resolve(provenance.repoDir) : null;
  if (localRepoDir && existsSync(path.join(localRepoDir, ".git"))) {
    const verifyTag = await exec("git", ["-C", localRepoDir, "verify-tag", provenance.tag]);
    if (verifyTag.exitCode !== 0) {
      throw new Error(`git verify-tag ${provenance.tag} failed: ${verifyTag.stderr.trim() || verifyTag.stdout.trim()}`);
    }
    if (provenance.expectedTagSigner) {
      if (!verifyTag.stderr.includes(provenance.expectedTagSigner)) {
        throw new Error(
          `Verified tag ${provenance.tag} signer does not match expected tag signer "${provenance.expectedTagSigner}".`,
        );
      }
    }
    const rev = await exec("git", ["-C", localRepoDir, "rev-list", "-n", "1", provenance.tag]);
    const resolvedCommit = rev.stdout.trim();
    if (rev.exitCode !== 0 || resolvedCommit !== provenance.commit) {
      throw new Error(`Tag ${provenance.tag} resolves to commit "${resolvedCommit}", expected "${provenance.commit}".`);
    }
  } else {
    const refRes = await exec("gh", ["api", `repos/${provenance.repo}/git/ref/tags/${provenance.tag}`]);
    if (refRes.exitCode !== 0) {
      throw new Error(`Failed to fetch tag ${provenance.tag} from ${provenance.repo}: ${refRes.stderr.trim()}`);
    }
    const refJson = JSON.parse(refRes.stdout) as { object?: { type?: string; sha?: string } };
    if (refJson.object?.type !== "tag" || !refJson.object.sha) {
      throw new Error(`Tag ${provenance.tag} on ${provenance.repo} must be a signed annotated tag.`);
    }
    const tagRes = await exec("gh", ["api", `repos/${provenance.repo}/git/tags/${refJson.object.sha}`]);
    if (tagRes.exitCode !== 0) {
      throw new Error(`Failed to fetch annotated tag object for ${provenance.tag}: ${tagRes.stderr.trim()}`);
    }
    const tagJson = JSON.parse(tagRes.stdout) as {
      object?: { sha?: string };
      tagger?: { name?: string; email?: string };
      verification?: { verified?: boolean; reason?: string; payload?: string };
    };
    if (tagJson.verification?.verified !== true) {
      throw new Error(
        `Tag ${provenance.tag} signature is not verified on GitHub (${String(tagJson.verification?.reason ?? "unverified")}).`,
      );
    }
    if (provenance.expectedTagSigner) {
      const signerMatches =
        tagJson.tagger?.email === provenance.expectedTagSigner ||
        tagJson.tagger?.name === provenance.expectedTagSigner;
      if (!signerMatches) {
        throw new Error(
          `Verified tag ${provenance.tag} signer does not match expected tag signer "${provenance.expectedTagSigner}".`,
        );
      }
    }
    if (tagJson.object?.sha !== provenance.commit) {
      throw new Error(
        `Verified tag ${provenance.tag} points to commit "${String(tagJson.object?.sha)}", expected "${provenance.commit}".`,
      );
    }
  }

  // 2. Verify SLSA / GitHub Artifact Attestation for EVERY new executable artifact.
  for (const artifactPath of artifactPaths) {
    const att = await exec("gh", [
      "attestation",
      "verify",
      artifactPath,
      "--repo",
      provenance.repo,
      "--signer-workflow",
      provenance.workflow,
      "--format",
      "json",
    ]);
    if (att.exitCode !== 0) {
      throw new Error(
        `Artifact attestation verification failed for ${path.basename(artifactPath)}: ${att.stderr.trim() || att.stdout.trim()}`,
      );
    }
    const rawJson = att.stdout.trim();
    if (rawJson.length === 0) {
      throw new Error(`Artifact attestation verification for ${path.basename(artifactPath)} returned empty JSON output.`);
    }
    let parsedAtt: unknown;
    try {
      parsedAtt = JSON.parse(rawJson);
    } catch {
      throw new Error(`Artifact attestation verification for ${path.basename(artifactPath)} returned invalid JSON.`);
    }
    if (Array.isArray(parsedAtt) && parsedAtt.length === 0) {
      throw new Error(`Artifact attestation verification for ${path.basename(artifactPath)} returned zero attestations.`);
    }
    if (!attestationJsonMatchesCommit(parsedAtt, provenance.commit)) {
      throw new Error(
        `Artifact attestation for ${path.basename(artifactPath)} does not bind expected commit ${provenance.commit}.`,
      );
    }
    if (existsSync(artifactPath)) {
      const subjectDigests = new Set<string>();
      collectAttestationSubjectSha256s(parsedAtt, subjectDigests);
      if (subjectDigests.size > 0) {
        const fileSha256 = createHash("sha256").update(readFileSync(artifactPath)).digest("hex");
        if (!subjectDigests.has(fileSha256)) {
          throw new Error(
            `Artifact attestation subject SHA-256 for ${path.basename(artifactPath)} does not match actual file digest ${fileSha256}.`,
          );
        }
      }
    }
  }
}

export interface SignReleaseFeedOptions {
  /** Unsigned feed payload (`feedSequence` and `expiresAt` are derived/validated automatically). */
  unsignedFeed: Omit<UpdateFeedDocumentUnsigned, "signingCert" | "feedSequence" | "expiresAt"> & {
    feedSequence?: number;
    expiresAt?: string;
    signingCert?: ReleaseSigningCert;
  };
  /** REQUIRED: committed release manifest (`releases/vX.Y.Z.json`) matching the newly released version. */
  expectedReleaseManifest: unknown;
  /** REQUIRED: SHA256SUMS.txt content covering 100% of new executable artifacts with zero undeclared extras. */
  sha256SumsText: string;
  /** REQUIRED: directory containing the actual downloaded release artifact files for recomputing exact digests. */
  artifactsDir: string;
  /** REQUIRED: current verified revocations.json (raw JSON Buffer/string or parsed KeyRevocationList) bound into timestamp.json. */
  revocations: KeyRevocationList | string | Buffer;
  /** Previous live minnex-update.json (required unless initializing sequence 1 with `minFeedSequence: 1`). */
  previousFeed?: UpdateFeedDocument | null;
  /** Minimum feedSequence floor (must be 1 when previousFeed is omitted). */
  minFeedSequence?: number;
  /** REQUIRED: release provenance specification (repo, commit, tag, workflow). */
  provenance: ReleaseProvenanceSpec;
  /** Injectable provenance verifier for unit tests; defaults to defaultVerifyReleaseProvenance (git verify-tag / gh attestation verify). */
  provenanceVerifier?: ReleaseProvenanceVerifier;
  /** Validity duration for feed.expiresAt in days (default 30, max 90). */
  feedValidityDays?: number;
  /** Validity duration for timestamp.expiresAt in days (default 7, max 14). */
  timestampValidityDays?: number;
  /** Optional previous timestampSequence (defaults to deriving from feedSequence). */
  previousTimestampSequence?: number;
  /** Trust anchors for mandatory self-verification before returning. */
  trustAnchors?: readonly ColdRootTrustAnchor[];
  /** Signing cert for feed if not embedded in loaded release keys. */
  signingCert?: ReleaseSigningCert;
  /** Custody options for Tier 2 Release Signing keys. */
  custody: LoadSigningKeysOptions;
  /** Optional separate custody options for delegated Tier 2 Timestamp Signing keys (`purpose: "update-timestamp-signing"`). */
  timestampCustody?: LoadSigningKeysOptions;
  /** Signing cert for timestamp if not embedded in loaded timestamp keys. */
  timestampSigningCert?: ReleaseSigningCert;
  /** Optional output path to write `minnex-update.json` (and detached `.sig`). */
  outFile?: string;
  /** Optional output path to write `timestamp.json` (defaults to sibling `timestamp.json` next to `outFile`). */
  timestampOutFile?: string;
  /** Optional: automatically collect sibling release artifacts from `SHA256SUMS.txt` + `artifactsDir` into `additionalArtifacts`. */
  includeSiblingArtifacts?: boolean;
  /** Base download URL used when `includeSiblingArtifacts` is true. */
  downloadBaseUrl?: string;
  now?: Date;
}

const EXECUTABLE_ARTIFACT_EXTS = [
  ".pkg.tar.zst",
  ".tar.gz",
  ".tar.xz",
  ".appimage",
  ".exe",
  ".msi",
  ".msix",
  ".dmg",
  ".pkg",
  ".zip",
  ".deb",
  ".rpm",
  ".tgz",
];

const SOURCE_ARCHIVE_EXT_RE = /\.(?:tar\.gz|tar\.xz|tar\.bz2|tar\.zst|tgz|zip)$/i;
const LGPL_ARCHIVE_TOKEN_RE = /(?:^|[-_.])lgpl(?:[-_.]|$)/i;
const SOURCE_SUFFIX_ARCHIVE_RE = /-sources?(?:-\d[0-9A-Za-z._-]*)?\.(?:tar\.gz|tar\.xz|tar\.bz2|tgz|zip)$/i;
const PLATFORM_ARCH_INSTALLER_RE =
  /(?:-(?:windows|macos|linux|win|osx|darwin)-(?:x64|arm64|amd64|x86_64|aarch64)|-(?:x64|arm64|amd64|x86_64|aarch64)-(?:windows|macos|linux|win|osx|darwin))(?:[-.]|$)/i;

/**
 * Classifies whether a release filename in `SHA256SUMS.txt` is an executable installer/package
 * that must be declared and SLSA-attested in the signed channel head.
 * Excludes metadata/signature files and LGPL or source-code tarballs/archives, while keeping
 * any archive carrying a platform+architecture installer tuple classified as executable.
 */
export function isExecutableArtifactFilename(filename: string): boolean {
  const base = path.basename(filename);
  const lower = base.toLowerCase();
  if (
    lower.endsWith(".blockmap") ||
    lower.endsWith(".yml") ||
    lower.endsWith(".yaml") ||
    lower.endsWith(".sig") ||
    lower.endsWith(".json") ||
    lower.endsWith(".txt") ||
    lower.endsWith(".asc") ||
    base === "PKGBUILD"
  ) {
    return false;
  }
  if (!PLATFORM_ARCH_INSTALLER_RE.test(base) && !lower.endsWith(".pkg.tar.zst")) {
    if (SOURCE_SUFFIX_ARCHIVE_RE.test(base)) {
      return false;
    }
    if (SOURCE_ARCHIVE_EXT_RE.test(lower) && LGPL_ARCHIVE_TOKEN_RE.test(base)) {
      return false;
    }
  }
  return EXECUTABLE_ARTIFACT_EXTS.some((ext) => lower.endsWith(ext));
}

function assertSafeArtifactBasename(filename: string, label = "Artifact filename"): void {
  if (
    typeof filename !== "string" ||
    filename.trim() === "" ||
    filename !== path.basename(filename) ||
    filename.includes("/") ||
    filename.includes("\\") ||
    filename.includes("..")
  ) {
    throw new Error(`${label} "${String(filename)}" must be a safe basename.`);
  }
}

function parseSha256Sums(text: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const match = /^([0-9a-f]{64})\s+\*?(.+)$/.exec(trimmed);
    if (!match) throw new Error(`Malformed SHA256SUMS line: ${trimmed}`);
    const filename = match[2]!.trim();
    assertSafeArtifactBasename(filename, "SHA256SUMS entry");
    const hash = match[1]!;
    const existing = map.get(filename);
    if (existing !== undefined && existing !== hash) {
      throw new Error(`Conflicting SHA256SUMS entries for ${filename}.`);
    }
    map.set(filename, hash);
  }
  return map;
}

interface VerifiedDiskArtifactDigest {
  artifactPath: string;
  sizeBytes: number;
  sha256: string;
  sha512: string;
  blockmapSha256?: string;
}

function inspectChecksummedArtifactFile(
  absArtifactsDir: string,
  filename: string,
  sums: ReadonlyMap<string, string>,
  requireBlockmap: boolean,
  cache?: Map<string, VerifiedDiskArtifactDigest>,
): VerifiedDiskArtifactDigest {
  assertSafeArtifactBasename(filename);
  const expectedSum = sums.get(filename);
  if (expectedSum === undefined) {
    throw new Error(`Missing SHA256SUMS.txt entry for artifact "${filename}".`);
  }

  let cached = cache?.get(filename);
  if (!cached) {
    const artifactPath = path.join(absArtifactsDir, filename);
    if (!existsSync(artifactPath)) {
      throw new Error(`Artifact file "${filename}" not found in artifactsDir (${absArtifactsDir}).`);
    }
    const stat = lstatSync(artifactPath);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(`Artifact "${filename}" must be a regular file, not a symbolic link.`);
    }
    const bytes = readFileSync(artifactPath);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    if (sha256 !== expectedSum) {
      throw new Error(
        `Artifact "${filename}" recomputed sha256 (${sha256}) disagrees with SHA256SUMS.txt (${expectedSum}).`,
      );
    }
    const sha512 = createHash("sha512").update(bytes).digest("base64");
    cached = {
      artifactPath,
      sizeBytes: bytes.length,
      sha256,
      sha512,
    };
    cache?.set(filename, cached);
  }

  const blockmapName = `${filename}.blockmap`;
  const blockmapPath = path.join(absArtifactsDir, blockmapName);
  const blockmapExpectedSum = sums.get(blockmapName);
  if (requireBlockmap || (blockmapExpectedSum !== undefined && existsSync(blockmapPath))) {
    if (cached.blockmapSha256 === undefined) {
      if (!existsSync(blockmapPath)) {
        throw new Error(`Declared blockmap "${blockmapName}" is missing from artifactsDir (${absArtifactsDir}).`);
      }
      const bmStat = lstatSync(blockmapPath);
      if (bmStat.isSymbolicLink() || !bmStat.isFile()) {
        throw new Error(`Blockmap "${blockmapName}" must be a regular file, not a symbolic link.`);
      }
      const bmSha = createHash("sha256").update(readFileSync(blockmapPath)).digest("hex");
      if (blockmapExpectedSum === undefined) {
        throw new Error(`Missing SHA256SUMS.txt entry for declared blockmap "${blockmapName}".`);
      }
      if (blockmapExpectedSum !== bmSha) {
        throw new Error(
          `Blockmap "${blockmapName}" recomputed sha256 (${bmSha}) disagrees with SHA256SUMS.txt (${blockmapExpectedSum}).`,
        );
      }
      cached.blockmapSha256 = bmSha;
    }
  }

  return cached;
}

export interface CollectSiblingReleaseArtifactsOptions {
  sha256SumsText: string;
  artifactsDir: string;
  primaryArtifacts: Record<string, FeedArtifactEntry>;
  downloadBaseUrl: string;
  version: string;
}

function collectSiblingReleaseArtifactsInternal(
  options: CollectSiblingReleaseArtifactsOptions,
  parsedSums?: ReadonlyMap<string, string>,
  digestCache?: Map<string, VerifiedDiskArtifactDigest>,
): FeedArtifactEntry[] {
  if (!isValidSemver(options.version)) {
    throw new Error(`collectSiblingReleaseArtifacts requires a valid semantic version, got "${String(options.version)}".`);
  }
  if (typeof options.downloadBaseUrl !== "string" || options.downloadBaseUrl.trim() === "") {
    throw new Error("collectSiblingReleaseArtifacts requires a non-empty downloadBaseUrl.");
  }
  const normalizedBaseUrl = options.downloadBaseUrl.trim().replace(/\/+$/, "");
  let parsedBaseUrl: URL;
  try {
    parsedBaseUrl = new URL(normalizedBaseUrl);
  } catch {
    throw new Error(`Invalid downloadBaseUrl "${options.downloadBaseUrl}".`);
  }
  if (parsedBaseUrl.protocol !== "https:" && parsedBaseUrl.protocol !== "http:") {
    throw new Error(`downloadBaseUrl "${options.downloadBaseUrl}" must use https or http.`);
  }
  if (typeof options.artifactsDir !== "string" || !existsSync(path.resolve(options.artifactsDir))) {
    throw new Error("collectSiblingReleaseArtifacts requires an existing artifactsDir.");
  }

  const sums = parsedSums ?? parseSha256Sums(options.sha256SumsText);
  const absArtifactsDir = path.resolve(options.artifactsDir);
  const primaryFilenames = new Set<string>(Object.values(options.primaryArtifacts).map((entry) => entry.filename));
  const escapedVersion = options.version.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const hasPrerelease = parseSemver(options.version).prerelease.length > 0;
  const versionTokenRe = hasPrerelease
    ? new RegExp(`(?<![0-9])${escapedVersion}(?![0-9])`)
    : new RegExp(`(?<![0-9])${escapedVersion}(?![0-9])(?!-(?:rc|beta|alpha|pre|dev)(?:[.-]|$))`, "i");

  const collected: FeedArtifactEntry[] = [];
  const sortedNames = [...sums.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const filename of sortedNames) {
    if (!isExecutableArtifactFilename(filename)) continue;
    if (primaryFilenames.has(filename)) continue;
    if (!versionTokenRe.test(filename)) continue;

    const inspected = inspectChecksummedArtifactFile(absArtifactsDir, filename, sums, false, digestCache);
    const entry: FeedArtifactEntry = {
      filename,
      url: `${normalizedBaseUrl}/${encodeURIComponent(filename)}`,
      sizeBytes: inspected.sizeBytes,
      sha256: inspected.sha256,
      sha512: inspected.sha512,
    };
    if (inspected.blockmapSha256 !== undefined) {
      const blockmapName = `${filename}.blockmap`;
      entry.blockmapUrl = `${normalizedBaseUrl}/${encodeURIComponent(blockmapName)}`;
      entry.blockmapSha256 = inspected.blockmapSha256;
    }
    collected.push(entry);
  }

  return collected;
}

/**
 * Inspects `SHA256SUMS.txt` and `artifactsDir` for remaining executable release artifacts belonging to
 * `version` that are not already declared in `primaryArtifacts`, computes exact `sizeBytes`, `sha256`,
 * and `sha512` (plus `.blockmap` metadata when present in both `SHA256SUMS.txt` and `artifactsDir`),
 * and returns deterministic `FeedArtifactEntry[]` items suitable for `FeedChannelHead.additionalArtifacts`.
 * Fails closed if any version-matching executable listed in `SHA256SUMS.txt` is missing from `artifactsDir`.
 */
export function collectSiblingReleaseArtifacts(options: CollectSiblingReleaseArtifactsOptions): FeedArtifactEntry[] {
  return collectSiblingReleaseArtifactsInternal(options);
}

function resolveRevocationsBytes(input: KeyRevocationList | string | Buffer): { rawBytes: Buffer; parsed: KeyRevocationList } {
  if (Buffer.isBuffer(input)) {
    return { rawBytes: input, parsed: parseKeyRevocationList(JSON.parse(input.toString("utf8"))) };
  }
  if (typeof input === "string") {
    const rawBytes = Buffer.from(input, "utf8");
    return { rawBytes, parsed: parseKeyRevocationList(JSON.parse(input)) };
  }
  const parsed = parseKeyRevocationList(input);
  const rawBytes = Buffer.from(`${JSON.stringify(parsed, null, 2)}\n`, "utf8");
  return { rawBytes, parsed };
}

/**
 * Fail-closed release signing ceremony:
 * 1. Requires committed release manifest, SHA256SUMS.txt, actual artifact files, verified revocations.json,
 *    previous feed (or explicit initial sequence 1), and verified Git tag + SLSA artifact provenance.
 * 2. Recomputes exact `sizeBytes`, `sha256`, and `sha512` from actual bytes in `artifactsDir`, requiring 100%
 *    SHA256SUMS coverage with zero missing, conflicting, or extra undeclared executable entries.
 * 3. Verifies retained channel heads match `previousFeed` bit-for-bit and contiguous `releases[]` history
 *    drops or mutates zero prior entries.
 * 4. Automatically derives `feedSequence`, sets `expiresAt`, dual-signs `minnex-update.json`, AND dual-signs
 *    `timestamp.json` binding exact bytes & sequences of `minnex-update.json` and `revocations.json`.
 */
export async function signReleaseFeed(
  options: SignReleaseFeedOptions,
): Promise<{
  feed: UpdateFeedDocument;
  timestamp: UpdateTimestampDocument;
  tier: SigningCustodyTier;
  outFile?: string;
  sigFile?: string;
  timestampOutFile?: string;
}> {
  if (options.expectedReleaseManifest === undefined || options.expectedReleaseManifest === null) {
    throw new Error("signReleaseFeed requires expectedReleaseManifest (--manifest).");
  }
  if (typeof options.sha256SumsText !== "string" || options.sha256SumsText.trim().length === 0) {
    throw new Error("signReleaseFeed requires non-empty sha256SumsText (--checksums).");
  }
  if (typeof options.artifactsDir !== "string" || !existsSync(path.resolve(options.artifactsDir))) {
    throw new Error("signReleaseFeed requires an existing artifactsDir (--artifacts-dir).");
  }
  if (options.revocations === undefined || options.revocations === null) {
    throw new Error("signReleaseFeed requires verified revocations (--revocations).");
  }
  if (!options.provenance) {
    throw new Error("signReleaseFeed requires provenance (--repo, --commit, --tag, --workflow).");
  }

  const now = options.now ?? new Date();
  const expectedManifest = parseReleaseManifest(options.expectedReleaseManifest);
  if (expectedManifest.app !== options.unsignedFeed.app) {
    throw new Error(
      `Committed release manifest app "${expectedManifest.app}" disagrees with feed app "${options.unsignedFeed.app}".`,
    );
  }
  if (options.provenance.tag !== `v${expectedManifest.version}`) {
    throw new Error(
      `Provenance tag "${options.provenance.tag}" does not match release manifest version "v${expectedManifest.version}".`,
    );
  }

  const matchingRelease = options.unsignedFeed.releases.find((r) => r.version === expectedManifest.version);
  if (!matchingRelease) {
    throw new Error(`Unsigned feed is missing release entry for committed manifest version ${expectedManifest.version}.`);
  }
  if (canonicalizeJcs(parseReleaseManifest(matchingRelease)) !== canonicalizeJcs(expectedManifest)) {
    throw new Error(
      `Unsigned feed release ${expectedManifest.version} disagrees with committed releases/v${expectedManifest.version}.json.`,
    );
  }

  // Verify revocations.json FIRST so revocations are authenticated before checking previousFeed.
  const { rawBytes: revRawBytes, parsed: parsedRevocations } = resolveRevocationsBytes(options.revocations);
  const revCheck = verifyRevocationList(parsedRevocations, {
    trustAnchors: options.trustAnchors,
    now,
  });
  if (!revCheck.ok) {
    throw new Error(`Revocations ledger failed verification: ${revCheck.reason}`);
  }
  const revSha256 = createHash("sha256").update(revRawBytes).digest("hex");
  const revSizeBytes = revRawBytes.length;

  // Validate previousFeed cryptographically (Cold Root cert chain + dual Ed25519/ML-DSA-65 signatures),
  // contiguous history, retained channel heads, and automatic feedSequence derivation.
  let previousFeed: UpdateFeedDocument | null = null;
  let derivedFeedSequence: number;
  if (options.previousFeed !== undefined && options.previousFeed !== null) {
    previousFeed = parseUpdateFeedDocument(options.previousFeed);
    if (previousFeed.app !== options.unsignedFeed.app) {
      throw new Error(`previousFeed app "${previousFeed.app}" disagrees with feed app "${options.unsignedFeed.app}".`);
    }
    const prevPublishedMs = Date.parse(previousFeed.publishedAt);
    const prevRevokedSet = new Set<string>();
    for (const entry of parsedRevocations.revokedKeys) {
      if (entry.reason === "key_compromise" || Date.parse(entry.revokedAt) <= prevPublishedMs) {
        prevRevokedSet.add(entry.keyId);
      }
    }
    const prevCertCheck = verifyReleaseCertificate(previousFeed.signingCert, {
      trustAnchors: options.trustAnchors,
      now: previousFeed.publishedAt,
      referenceTime: previousFeed.publishedAt,
      allowedPurposes: ["update-feed-signing"],
      revokedKeyIds: prevRevokedSet,
    });
    if (!prevCertCheck.ok) {
      throw new Error(`previousFeed failed cryptographic certificate verification: ${prevCertCheck.reason}`);
    }
    const prevSigCheck = verifyHybridDocument(
      DOMAIN_UPDATE_FEED,
      previousFeed as unknown as Record<string, unknown>,
      prevCertCheck.value.publicKeys,
    );
    if (!prevSigCheck.ok) {
      throw new Error(`previousFeed failed dual Ed25519/ML-DSA-65 signature verification: ${prevSigCheck.reason}`);
    }

    derivedFeedSequence = previousFeed.feedSequence + 1;
    if (options.minFeedSequence !== undefined && derivedFeedSequence < options.minFeedSequence) {
      throw new Error(
        `Derived feedSequence ${derivedFeedSequence} is lower than required minFeedSequence ${options.minFeedSequence}.`,
      );
    }
    if (options.unsignedFeed.feedSequence !== undefined && options.unsignedFeed.feedSequence !== derivedFeedSequence) {
      throw new Error(
        `Unsigned feedSequence ${options.unsignedFeed.feedSequence} disagrees with expected next sequence ${derivedFeedSequence} (previousFeed.feedSequence + 1).`,
      );
    }

    // Contiguous releases[] history check: ZERO dropped or mutated historical releases!
    const currentByVersion = new Map(
      options.unsignedFeed.releases.map((r) => [r.version, canonicalizeJcs(parseReleaseManifest(r))]),
    );
    for (const prevRelease of previousFeed.releases) {
      const currentCanonical = currentByVersion.get(prevRelease.version);
      if (currentCanonical === undefined) {
        throw new Error(
          `Release history gap: previous ${prevRelease.category} release ${prevRelease.version} was dropped from releases[].`,
        );
      }
      if (currentCanonical !== canonicalizeJcs(parseReleaseManifest(prevRelease))) {
        throw new Error(`Release history tamper: previous release ${prevRelease.version} was mutated.`);
      }
    }
  } else {
    if (options.minFeedSequence !== 1) {
      throw new Error(
        "previousFeed (--previous-feed) is required unless initializing sequence 1 with minFeedSequence: 1 (--min-seq 1).",
      );
    }
    derivedFeedSequence = 1;
    if (options.unsignedFeed.feedSequence !== undefined && options.unsignedFeed.feedSequence !== 1) {
      throw new Error(`Initial feed without previousFeed must use feedSequence 1, got ${options.unsignedFeed.feedSequence}.`);
    }
  }

  // Enforce strict channel invariants: channels.latest must NEVER carry a prerelease or beta manifest.
  if (parseSemver(options.unsignedFeed.channels.latest.version).prerelease.length > 0) {
    throw new Error(
      `channels.latest cannot reference prerelease version "${options.unsignedFeed.channels.latest.version}".`,
    );
  }
  const latestManifest = options.unsignedFeed.releases.find(
    (r) => r.version === options.unsignedFeed.channels.latest.version,
  );
  if (!latestManifest || latestManifest.channel !== "latest") {
    throw new Error(
      `channels.latest version "${options.unsignedFeed.channels.latest.version}" must correspond to a channel "latest" release manifest.`,
    );
  }
  if (expectedManifest.channel === "latest" && parseSemver(expectedManifest.version).prerelease.length > 0) {
    throw new Error(`Release manifest ${expectedManifest.version} on channel "latest" must not be a prerelease.`);
  }
  if (expectedManifest.channel === "beta" && options.unsignedFeed.channels.latest.version === expectedManifest.version) {
    throw new Error(`Beta release manifest ${expectedManifest.version} cannot be published to channels.latest.`);
  }

  // Validate channel heads: recompute digests from actual files for the new release head,
  // enforce strict SemVer advancement on updated heads, and require retained channel heads
  // to match previousFeed bit-for-bit.
  const sums = parseSha256Sums(options.sha256SumsText);
  const absArtifactsDir = path.resolve(options.artifactsDir);
  const declaredNewArtifactNames = new Set<string>();
  const newArtifactAbsPaths: string[] = [];
  const digestCache = new Map<string, VerifiedDiskArtifactDigest>();

  const verifyNewChannelHead = (rawHead: FeedChannelHead, channelName: "latest" | "beta"): FeedChannelHead => {
    let head = rawHead;
    if (options.includeSiblingArtifacts) {
      if (typeof options.downloadBaseUrl !== "string" || options.downloadBaseUrl.trim() === "") {
        throw new Error("signReleaseFeed with includeSiblingArtifacts requires downloadBaseUrl (--download-base-url).");
      }
      const alreadyDeclared: Record<string, FeedArtifactEntry> = { ...head.artifacts };
      for (const [idx, extra] of (head.additionalArtifacts ?? []).entries()) {
        alreadyDeclared[`__additional_${idx}`] = extra;
      }
      const siblings = collectSiblingReleaseArtifactsInternal(
        {
          sha256SumsText: options.sha256SumsText,
          artifactsDir: absArtifactsDir,
          primaryArtifacts: alreadyDeclared,
          downloadBaseUrl: options.downloadBaseUrl,
          version: head.version,
        },
        sums,
        digestCache,
      );
      if (head.additionalArtifacts !== undefined || siblings.length > 0) {
        head = {
          ...head,
          additionalArtifacts: [...(head.additionalArtifacts ?? []), ...siblings],
        };
      }
    }

    const entries = Object.entries(head.artifacts);
    if (entries.length === 0) {
      throw new Error(`New release channel head "${channelName}" (${head.version}) must declare at least one artifact.`);
    }

    const headSeenFilenames = new Set<string>();
    const verifySingleArtifact = (artifact: FeedArtifactEntry): FeedArtifactEntry => {
      assertSafeArtifactBasename(artifact.filename);
      if (headSeenFilenames.has(artifact.filename)) {
        throw new Error(`Channel head "${channelName}" declares duplicate artifact filename "${artifact.filename}".`);
      }
      headSeenFilenames.add(artifact.filename);

      const declaresBlockmap = artifact.blockmapSha256 != null || artifact.blockmapUrl != null;
      if (declaresBlockmap && !artifact.blockmapSha256) {
        throw new Error(`Artifact "${artifact.filename}" declares blockmapUrl without blockmapSha256.`);
      }
      const inspected = inspectChecksummedArtifactFile(
        absArtifactsDir,
        artifact.filename,
        sums,
        declaresBlockmap,
        digestCache,
      );

      if (inspected.sha256 !== artifact.sha256) {
        throw new Error(
          `Artifact "${artifact.filename}" feed sha256 (${artifact.sha256}) disagrees with actual file bytes (${inspected.sha256}).`,
        );
      }
      if (inspected.sizeBytes !== artifact.sizeBytes) {
        throw new Error(
          `Artifact "${artifact.filename}" feed sizeBytes (${artifact.sizeBytes}) disagrees with actual file size (${inspected.sizeBytes}).`,
        );
      }
      if (artifact.sha512 !== undefined && artifact.sha512 !== inspected.sha512) {
        throw new Error(`Artifact "${artifact.filename}" feed sha512 disagrees with actual file bytes.`);
      }
      if (declaresBlockmap && inspected.blockmapSha256 !== artifact.blockmapSha256) {
        const blockmapName = `${artifact.filename}.blockmap`;
        throw new Error(
          `Blockmap "${blockmapName}" sha256 (${String(inspected.blockmapSha256)}) disagrees with feed blockmapSha256 (${String(artifact.blockmapSha256)}).`,
        );
      }

      declaredNewArtifactNames.add(artifact.filename);
      if (!newArtifactAbsPaths.includes(inspected.artifactPath)) {
        newArtifactAbsPaths.push(inspected.artifactPath);
      }
      return {
        ...artifact,
        sizeBytes: inspected.sizeBytes,
        sha256: inspected.sha256,
        sha512: inspected.sha512,
      };
    };

    const verifiedArtifacts: Record<string, FeedArtifactEntry> = {};
    for (const [key, artifact] of entries) {
      verifiedArtifacts[key] = verifySingleArtifact(artifact);
    }

    let verifiedAdditional: FeedArtifactEntry[] | undefined;
    if (head.additionalArtifacts !== undefined) {
      if (!Array.isArray(head.additionalArtifacts)) {
        throw new Error(`Channel head "${channelName}" additionalArtifacts must be an array.`);
      }
      verifiedAdditional = head.additionalArtifacts.map((artifact) => verifySingleArtifact(artifact));
    }

    return {
      version: head.version,
      artifacts: verifiedArtifacts,
      ...(verifiedAdditional !== undefined ? { additionalArtifacts: verifiedAdditional } : {}),
    };
  };

  let verifiedLatestHead: FeedChannelHead;
  let verifiedBetaHead: FeedChannelHead | undefined;
  let matchedNewReleaseHead = false;

  if (expectedManifest.channel === "latest") {
    if (options.unsignedFeed.channels.latest.version !== expectedManifest.version) {
      throw new Error(
        `Latest release manifest ${expectedManifest.version} must update channels.latest (got ${options.unsignedFeed.channels.latest.version}).`,
      );
    }
    if (previousFeed && compareSemver(options.unsignedFeed.channels.latest.version, previousFeed.channels.latest.version) <= 0) {
      throw new Error(
        `channels.latest version "${options.unsignedFeed.channels.latest.version}" must be strictly greater than previousFeed.channels.latest.version "${previousFeed.channels.latest.version}".`,
      );
    }
    matchedNewReleaseHead = true;
    verifiedLatestHead = verifyNewChannelHead(options.unsignedFeed.channels.latest, "latest");
  } else {
    if (!previousFeed) {
      throw new Error(
        `Retained channel head "latest" (${options.unsignedFeed.channels.latest.version}) requires previousFeed for bit-for-bit verification.`,
      );
    }
    if (canonicalizeJcs(options.unsignedFeed.channels.latest) !== canonicalizeJcs(previousFeed.channels.latest)) {
      throw new Error(
        `Retained channel head "latest" (${options.unsignedFeed.channels.latest.version}) does not match previousFeed bit-for-bit.`,
      );
    }
    verifiedLatestHead = options.unsignedFeed.channels.latest;
  }

  if (options.unsignedFeed.channels.beta !== undefined) {
    if (options.unsignedFeed.channels.beta.version === expectedManifest.version) {
      if (
        previousFeed?.channels.beta &&
        compareSemver(options.unsignedFeed.channels.beta.version, previousFeed.channels.beta.version) <= 0
      ) {
        throw new Error(
          `channels.beta version "${options.unsignedFeed.channels.beta.version}" must be strictly greater than previousFeed.channels.beta.version "${previousFeed.channels.beta.version}".`,
        );
      }
      matchedNewReleaseHead = true;
      verifiedBetaHead = verifyNewChannelHead(options.unsignedFeed.channels.beta, "beta");
    } else {
      if (!previousFeed || !previousFeed.channels.beta) {
        throw new Error(
          `Retained channel head "beta" (${options.unsignedFeed.channels.beta.version}) requires previousFeed.channels.beta for bit-for-bit verification.`,
        );
      }
      if (canonicalizeJcs(options.unsignedFeed.channels.beta) !== canonicalizeJcs(previousFeed.channels.beta)) {
        throw new Error(
          `Retained channel head "beta" (${options.unsignedFeed.channels.beta.version}) does not match previousFeed.channels.beta bit-for-bit.`,
        );
      }
      verifiedBetaHead = options.unsignedFeed.channels.beta;
    }
  } else if (expectedManifest.channel === "beta") {
    throw new Error(`Beta release manifest ${expectedManifest.version} requires channels.beta to be set to ${expectedManifest.version}.`);
  }

  if (!matchedNewReleaseHead) {
    throw new Error(
      `No channel head in unsigned feed matches committed release manifest version ${expectedManifest.version}.`,
    );
  }

  // Reject any extra executable entries in SHA256SUMS.txt that are not declared in the new release channel head!
  for (const filename of sums.keys()) {
    if (isExecutableArtifactFilename(filename) && !declaredNewArtifactNames.has(filename)) {
      throw new Error(
        `Undeclared executable artifact "${filename}" in SHA256SUMS.txt is not referenced in the new channel head.`,
      );
    }
  }

  // Mandatory provenance check (Git signed tag + exact commit + SLSA artifact attestations).
  const exec = options.custody.exec ?? defaultCustodyExecRunner;
  const verifyProvenance = options.provenanceVerifier ?? defaultVerifyReleaseProvenance;
  await verifyProvenance({
    provenance: options.provenance,
    artifactPaths: newArtifactAbsPaths,
    exec,
  });

  const feedValidityDays = options.feedValidityDays ?? DEFAULT_FEED_VALIDITY_DAYS;
  if (!Number.isFinite(feedValidityDays) || feedValidityDays <= 0 || feedValidityDays > MAX_FEED_VALIDITY_DAYS) {
    throw new Error(`feedValidityDays must be between 1 and ${MAX_FEED_VALIDITY_DAYS}.`);
  }
  const timestampValidityDays = options.timestampValidityDays ?? DEFAULT_TIMESTAMP_VALIDITY_DAYS;
  if (
    !Number.isFinite(timestampValidityDays) ||
    timestampValidityDays <= 0 ||
    timestampValidityDays > MAX_TIMESTAMP_VALIDITY_DAYS
  ) {
    throw new Error(`timestampValidityDays must be between 1 and ${MAX_TIMESTAMP_VALIDITY_DAYS}.`);
  }

  const publishedAt = options.unsignedFeed.publishedAt || now.toISOString();
  const feedExpiresAt =
    options.unsignedFeed.expiresAt ??
    new Date(Date.parse(publishedAt) + feedValidityDays * 24 * 60 * 60 * 1000).toISOString();

  return withSigningKeys({ ...options.custody, kind: "release-signing" }, async (loaded) => {
    const cert = options.signingCert ?? loaded.signingCert ?? options.unsignedFeed.signingCert;
    if (!cert) {
      throw new Error("A Cold-Root-signed release signingCert is required to sign an update feed.");
    }
    const parsedCert = parseSigningCert(cert);
    const unsignedDoc: UpdateFeedDocumentUnsigned = {
      ...options.unsignedFeed,
      format: UPDATE_FEED_FORMAT,
      feedSequence: derivedFeedSequence,
      publishedAt,
      expiresAt: feedExpiresAt,
      revocationsUrl: options.unsignedFeed.revocationsUrl || DEFAULT_REVOCATIONS_URL,
      channels: {
        latest: verifiedLatestHead,
        ...(verifiedBetaHead ? { beta: verifiedBetaHead } : {}),
      },
      signingCert: parsedCert,
    };

    const signedFeed = signUpdateFeed(unsignedDoc, loaded.privateKeys);
    const selfVerify = verifyFeed(signedFeed, {
      expectedApp: signedFeed.app,
      trustAnchors: options.trustAnchors,
      revocations: parsedRevocations,
      minFeedSequence: derivedFeedSequence,
      now,
    });
    if (!selfVerify.ok) {
      throw new Error(`Signed update feed failed mandatory self-verification: ${selfVerify.reason}`);
    }

    const feedSerialized = `${JSON.stringify(signedFeed, null, 2)}\n`;
    const feedRawBytes = Buffer.from(feedSerialized, "utf8");
    const feedSha256 = createHash("sha256").update(feedRawBytes).digest("hex");
    const feedSizeBytes = feedRawBytes.length;

    const timestampSequence =
      options.previousTimestampSequence !== undefined ? options.previousTimestampSequence + 1 : derivedFeedSequence;
    const tsPublishedAt = now.toISOString();
    const tsExpiresAt = new Date(now.getTime() + timestampValidityDays * 24 * 60 * 60 * 1000).toISOString();

    const buildAndSignTimestamp = (tsPrivKeys: HybridPrivateKeys, tsCert: ReleaseSigningCert): UpdateTimestampDocument => {
      const signedTs = signUpdateTimestamp(
        {
          format: UPDATE_TIMESTAMP_FORMAT,
          app: signedFeed.app,
          timestampSequence,
          publishedAt: tsPublishedAt,
          expiresAt: tsExpiresAt,
          feed: {
            sequence: signedFeed.feedSequence,
            sha256: feedSha256,
            sizeBytes: feedSizeBytes,
          },
          revocations: {
            sequence: parsedRevocations.sequence,
            sha256: revSha256,
            sizeBytes: revSizeBytes,
          },
          signingCert: parseSigningCert(tsCert),
        },
        tsPrivKeys,
      );
      const tsCheck = verifyUpdateTimestamp(signedTs, {
        expectedApp: signedFeed.app,
        trustAnchors: options.trustAnchors,
        revocations: parsedRevocations,
        minTimestampSequence: timestampSequence,
        now,
      });
      if (!tsCheck.ok) {
        throw new Error(`Signed timestamp.json failed mandatory self-verification: ${tsCheck.reason}`);
      }
      return signedTs;
    };

    const signedTimestamp = options.timestampCustody
      ? await withSigningKeys({ ...options.timestampCustody, kind: "timestamp-signing" }, async (tsLoaded) => {
          const tsCert = options.timestampSigningCert ?? tsLoaded.signingCert;
          if (!tsCert) {
            throw new Error("A Cold-Root-signed timestamp signingCert is required when using timestampCustody.");
          }
          return buildAndSignTimestamp(tsLoaded.privateKeys, tsCert);
        })
      : buildAndSignTimestamp(loaded.privateKeys, parsedCert);

    let outFile: string | undefined;
    let sigFile: string | undefined;
    let timestampOutFile: string | undefined;
    if (options.outFile) {
      outFile = path.resolve(options.outFile);
      sigFile = `${outFile}.sig`;
      timestampOutFile = options.timestampOutFile
        ? path.resolve(options.timestampOutFile)
        : path.join(path.dirname(outFile), "timestamp.json");
      mkdirSync(path.dirname(outFile), { recursive: true });
      mkdirSync(path.dirname(timestampOutFile), { recursive: true });
      writeFileSync(outFile, feedSerialized);
      writeFileSync(
        sigFile,
        `${JSON.stringify({ keyId: signedFeed.signingCert.keyId, signatures: signedFeed.signatures }, null, 2)}\n`,
      );
      writeFileSync(timestampOutFile, `${JSON.stringify(signedTimestamp, null, 2)}\n`);
    }

    return {
      feed: signedFeed,
      timestamp: signedTimestamp,
      tier: loaded.tier,
      ...(outFile ? { outFile, sigFile, timestampOutFile } : {}),
    };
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
  const nowDate = options.now ?? new Date();
  const now = nowDate.toISOString();
  let prev: KeyRevocationList | null = null;
  if (options.previousRevocations !== undefined && options.previousRevocations !== null) {
    const prevCheck = verifyRevocationList(options.previousRevocations, {
      trustAnchors: options.trustAnchors,
      now: nowDate,
    });
    if (!prevCheck.ok) {
      throw new Error(`previousRevocations failed cryptographic verification: ${prevCheck.reason}`);
    }
    prev = prevCheck.value;
  }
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
      now: options.now,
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
