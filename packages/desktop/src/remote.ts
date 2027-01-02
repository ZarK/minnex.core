import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls, { type TLSSocket } from "node:tls";
import {
  InsecureStorageBackendError,
  inspectSafeStorageBackend,
  isRemoteToken,
  parseGatewaySetCookieHeaders,
  type GatewaySessionCookieDetails,
  type RemoteSafeStorage,
  type SafeStorageBackendStatus,
} from "./cookie.js";
import { RECONNECT_RETRY_MS, type ReconnectInfo } from "./pages.js";
import { parseRemoteGatewayUrl, type ParsedRemoteGatewayUrl } from "./ready-line.js";
import { compareSemver, isValidSemver, type ReleaseManifest } from "./update-schemas.js";

export const REMOTE_CONNECTION_FORMAT = "minnex.remote-connection/2" as const;
export const REMOTE_CONNECTION_FORMAT_V1 = "minnex.remote-connection/1" as const;
export const REMOTE_CREDENTIAL_SCHEME = "electron-safeStorage-v1" as const;
export const DEFAULT_REMOTE_TIMEOUT_MS = 5_000;

const DEVICE_ID_RE = /^dev_[0-9a-f]{16}$/;
const BASE64_RE = /^[A-Za-z0-9+/=]+$/;

export type ConnectionMode = "local" | "remote";

export interface SealedRemoteCredential {
  scheme: typeof REMOTE_CREDENTIAL_SCHEME;
  backend: string | null;
  ciphertextBase64: string;
}

export interface RemoteGatewayConfig {
  /** Normalized HTTPS gateway base URL: https://<host>(:<port>)?/<app>/ */
  url: string;
  /** Optional paired device identifier (`dev_<16 hex>`). */
  deviceId?: string | null;
  /** Optional paired library identifier (for multi-library apps such as Photos). */
  libraryId?: string | null;
  /**
   * Optional SHA-256 fingerprint (64 lowercase hex chars) of the gateway's TLS certificate.
   * When set, connections verify the peer certificate against this pin over TLS 1.3 BEFORE sending any HTTP bytes.
   * When null or omitted, connections rely strictly on system/Tailscale CA trust.
   */
  certPinSha256?: string | null;
  /** Sealed device credential using Electron safeStorage (`electron-safeStorage-v1`). */
  credential: SealedRemoteCredential;
  /** Human-recognizable name of the paired computer. */
  friendlyName: string;
  /** Last-known LAN IP addresses of the paired computer. */
  lanIps: string[];
  /** Last-known VPN or Tailscale IP addresses of the paired computer. */
  vpnIps: string[];
  /** OS and hardware summary of the paired computer. */
  hardwareSummary?: string | null;
  /** Last-known remote application version. */
  appVersion?: string | null;
  /** Last-known item count on the remote library. */
  itemCount?: number | null;
  /** ISO 8601 UTC timestamp of the last successful connection. */
  lastConnectedAt?: string | null;
}

export interface RemoteConnectionRecord {
  format: typeof REMOTE_CONNECTION_FORMAT;
  mode: ConnectionMode;
  remote: RemoteGatewayConfig | null;
}

/**
 * In-memory-only remote gateway target used when Linux `safeStorage` reports `basic_text` (or OS keyring is
 * unavailable) and the user opts into a session-only connection without persisting credentials to disk.
 */
export type SessionOnlyRemoteGatewayConfig = Omit<RemoteGatewayConfig, "credential"> & {
  credential?: SealedRemoteCredential | null;
};

export type RemoteConnectionDamagedCode =
  | "read_error"
  | "invalid_json"
  | "invalid_schema"
  | "unseal_failed"
  | "insecure_storage_backend";

export type RemoteConnectionReadState =
  | {
      status: "missing";
      path: string;
      record: RemoteConnectionRecord;
    }
  | {
      status: "ok";
      path: string;
      record: RemoteConnectionRecord;
      migratedFrom: typeof REMOTE_CONNECTION_FORMAT_V1 | null;
    }
  | {
      status: "damaged";
      path: string;
      code: RemoteConnectionDamagedCode;
      reason: string;
      rawPreview?: string;
    };

export type RemoteProbeFailureCode =
  | "invalid_config"
  | "cert_mismatch"
  | "cert_untrusted"
  | "auth_revoked"
  | "permission_denied"
  | "timeout"
  | "unreachable"
  | "incompatible_app"
  | "http_error"
  | "session_exchange_failed"
  | "insecure_storage_backend"
  | "aborted";

export type RemoteProbeResult =
  | {
      ok: true;
      app: string;
      version: string;
      negotiatedProtocol: string;
      certFingerprintSha256: string;
      itemCount?: number;
      wireProtocolVersion?: number;
      minClientVersion?: string | null;
      maxClientVersion?: string | null;
      tlsKeyExchangeGroup?: string;
      postQuantumTlsActive?: boolean;
    }
  | {
      ok: false;
      reasonCode: RemoteProbeFailureCode;
      reason: string;
      httpStatus?: number;
      hostErrorCode?: string;
    };

export type RemoteSessionExchangeResult =
  | {
      ok: true;
      app: string;
      cookiePath: string;
      cookies: GatewaySessionCookieDetails[];
      negotiatedProtocol: string;
      certFingerprintSha256: string;
    }
  | {
      ok: false;
      reasonCode: RemoteProbeFailureCode;
      reason: string;
      httpStatus?: number;
      hostErrorCode?: string;
    };

export interface RemoteHostCompatibility {
  friendlyName: string;
  version: string;
  wireProtocolVersion?: number;
  minClientVersion?: string | null;
  maxClientVersion?: string | null;
}

export type HostVersionAlignmentResult =
  | { aligned: true; direction: "aligned"; action: "proceed" }
  | {
      aligned: false;
      direction: "client_ahead_of_host";
      action: "defer_client_update";
      hostName: string;
      hostVersion: string;
      targetVersion: string;
      message: string;
    }
  | {
      aligned: false;
      direction: "host_ahead_of_client";
      action: "prompt_client_update";
      hostName: string;
      hostVersion: string;
      localVersion: string;
      minClientVersion?: string;
      message: string;
    };

/**
 * Only transient network/gateway-unavailability failures (`timeout`, `unreachable` including HTTP 502/503/504)
 * are eligible for automatic background retries. Certificate failures, 401 `auth_revoked`, 403 `permission_denied`,
 * and storage-backend errors are strictly terminal (0 automatic retries).
 */
export function isRetryableRemoteFailure(reasonCode: RemoteProbeFailureCode | string | undefined): boolean {
  return reasonCode === "timeout" || reasonCode === "unreachable";
}

/**
 * Checks version and wire-protocol alignment between a thin remote client and its paired host (Spec §2.6):
 * - Prevents a thin client from updating ahead of an incompatible host (`client_ahead_of_host`).
 * - Prompts the thin client to update when the paired host moves ahead (`host_ahead_of_client`).
 */
export function checkHostVersionAlignment(input: {
  localVersion: string;
  localWireProtocolVersion?: number;
  targetRelease?: Pick<ReleaseManifest, "version" | "wireProtocolVersion" | "minCompatibleHostVersion" | "maxCompatibleHostVersion"> | null;
  host: RemoteHostCompatibility;
}): HostVersionAlignmentResult {
  const { host, localVersion, localWireProtocolVersion, targetRelease } = input;

  if (
    (host.minClientVersion &&
      isValidSemver(host.minClientVersion) &&
      isValidSemver(localVersion) &&
      compareSemver(localVersion, host.minClientVersion) < 0) ||
    (host.wireProtocolVersion !== undefined &&
      localWireProtocolVersion !== undefined &&
      host.wireProtocolVersion > localWireProtocolVersion)
  ) {
    return {
      aligned: false,
      direction: "host_ahead_of_client",
      action: "prompt_client_update",
      hostName: host.friendlyName,
      hostVersion: host.version,
      localVersion,
      ...(host.minClientVersion ? { minClientVersion: host.minClientVersion } : {}),
      message: `'${host.friendlyName}' is running version ${host.version} and requires updating this app.`,
    };
  }

  if (targetRelease) {
    const hostTooOldByVersion =
      targetRelease.minCompatibleHostVersion != null &&
      isValidSemver(targetRelease.minCompatibleHostVersion) &&
      isValidSemver(host.version) &&
      compareSemver(host.version, targetRelease.minCompatibleHostVersion) < 0;
    const hostTooOldByWire =
      host.wireProtocolVersion !== undefined && targetRelease.wireProtocolVersion > host.wireProtocolVersion;
    if (hostTooOldByVersion || hostTooOldByWire) {
      return {
        aligned: false,
        direction: "client_ahead_of_host",
        action: "defer_client_update",
        hostName: host.friendlyName,
        hostVersion: host.version,
        targetVersion: targetRelease.version,
        message: `Update ${targetRelease.version} requires updating '${host.friendlyName}' first (currently ${host.version}).`,
      };
    }
  }

  return { aligned: true, direction: "aligned", action: "proceed" };
}

/** Extracts the negotiated TLS 1.3 key-exchange group (e.g. X25519MLKEM768 or X25519) from a TLSSocket. */
export function inspectTlsKeyExchangeGroup(tlsSocket: TLSSocket): {
  tlsKeyExchangeGroup: string;
  postQuantumTlsActive: boolean;
} {
  try {
    const eph = tlsSocket.getEphemeralKeyInfo?.() as { name?: string; type?: string } | null | undefined;
    const group =
      (eph && typeof eph.name === "string" && eph.name.trim()) ||
      (eph && typeof eph.type === "string" && eph.type.trim()) ||
      "unknown";
    const postQuantumTlsActive = /mlkem|kyber/i.test(group);
    return { tlsKeyExchangeGroup: group, postQuantumTlsActive };
  } catch {
    return { tlsKeyExchangeGroup: "unknown", postQuantumTlsActive: false };
  }
}

/** Normalizes a SHA-256 certificate fingerprint (with optional `sha256:` prefix, colons, or spaces) to 64 lowercase hex chars. */
export function normalizeCertPin(fingerprint: string): string {
  if (typeof fingerprint !== "string") {
    throw new Error("Certificate SHA-256 pin must be 64 hexadecimal characters.");
  }
  const cleaned = fingerprint
    .trim()
    .replace(/^sha256:/i, "")
    .replace(/[\s:]/g, "")
    .toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleaned)) {
    throw new Error("Certificate SHA-256 pin must be 64 hexadecimal characters.");
  }
  return cleaned;
}

/** Computes the SHA-256 fingerprint of a DER-encoded X.509 certificate in lowercase hex. */
export function certificateFingerprintSha256(certDer: Buffer): string {
  return createHash("sha256").update(certDer).digest("hex");
}

/** Constant-time verification of a DER certificate against an expected SHA-256 hex pin. */
export function verifyCertificatePin(certDer: Buffer, expectedPinSha256: string): boolean {
  if (!Buffer.isBuffer(certDer) || certDer.length === 0) return false;
  let normalized: string;
  try {
    normalized = normalizeCertPin(expectedPinSha256);
  } catch {
    return false;
  }
  const observed = createHash("sha256").update(certDer).digest();
  const expected = Buffer.from(normalized, "hex");
  return observed.length === expected.length && timingSafeEqual(observed, expected);
}

/** Checks whether persistent remote credential storage is permitted on this platform/keyring. */
export async function canPersistRemoteCredentials(
  storage: RemoteSafeStorage | null | undefined,
  platform: string = process.platform,
): Promise<SafeStorageBackendStatus> {
  return inspectSafeStorageBackend(storage, platform);
}

/**
 * Encrypts a paired remote device token with Electron safeStorage into a `minnex.remote-connection/2` credential object.
 * Refuses persistent encryption (`InsecureStorageBackendError`, code `insecure_storage_backend`) whenever encryption is
 * unavailable or Linux safeStorage falls back to `"basic_text"`.
 */
export async function sealRemoteCredential(
  storage: RemoteSafeStorage,
  token: string,
  options: { platform?: string } = {},
): Promise<SealedRemoteCredential> {
  if (!isRemoteToken(token)) {
    throw new Error("Paired remote token has an invalid format.");
  }
  const backendStatus = await inspectSafeStorageBackend(storage, options.platform);
  if (!backendStatus.persistentAllowed) {
    throw new InsecureStorageBackendError(backendStatus.backend ?? "unavailable", backendStatus.reason);
  }
  let sealed: Buffer;
  if ("encryptStringAsync" in storage && typeof storage.encryptStringAsync === "function") {
    sealed = await storage.encryptStringAsync(token);
  } else if ("encryptString" in storage && typeof storage.encryptString === "function") {
    sealed = Buffer.from(storage.encryptString(token));
  } else {
    throw new InsecureStorageBackendError(backendStatus.backend ?? "unavailable");
  }
  if (!Buffer.isBuffer(sealed) || sealed.length === 0 || sealed.includes(Buffer.from(token))) {
    throw new Error("OS credential encryption did not encrypt the token.");
  }
  return {
    scheme: REMOTE_CREDENTIAL_SCHEME,
    backend: backendStatus.backend,
    ciphertextBase64: sealed.toString("base64"),
  };
}

/**
 * Encrypts a paired remote token with Electron safeStorage, returning base64 ciphertext.
 * Refuses Linux `basic_text` and unavailable OS keyrings with `InsecureStorageBackendError`.
 */
export async function sealRemoteToken(
  storage: RemoteSafeStorage,
  token: string,
  options: { platform?: string } = {},
): Promise<string> {
  const credential = await sealRemoteCredential(storage, token, options);
  return credential.ciphertextBase64;
}

/**
 * Decrypts a sealed remote credential (`electron-safeStorage-v1` object, legacy Photos `{ scheme: "safeStorage" }` object,
 * or legacy Core base64 string) using Electron safeStorage.
 */
export async function unsealRemoteCredential(
  storage: RemoteSafeStorage,
  credential: SealedRemoteCredential | { scheme: "safeStorage"; ciphertextBase64: string } | string,
  options: { platform?: string } = {},
): Promise<string> {
  let ciphertextBase64: string;
  if (typeof credential === "string") {
    ciphertextBase64 = credential;
  } else if (
    credential &&
    typeof credential === "object" &&
    (credential.scheme === REMOTE_CREDENTIAL_SCHEME || credential.scheme === "safeStorage") &&
    typeof credential.ciphertextBase64 === "string"
  ) {
    ciphertextBase64 = credential.ciphertextBase64;
  } else {
    throw new Error("Encrypted remote credential has an unsupported scheme.");
  }

  if (!ciphertextBase64 || !BASE64_RE.test(ciphertextBase64)) {
    throw new Error("Encrypted remote token is malformed.");
  }
  const backendStatus = await inspectSafeStorageBackend(storage, options.platform);
  if (!backendStatus.persistentAllowed) {
    throw new InsecureStorageBackendError(backendStatus.backend ?? "unavailable", backendStatus.reason);
  }

  const sealed = Buffer.from(ciphertextBase64, "base64");
  let result: string;
  if ("decryptStringAsync" in storage && typeof storage.decryptStringAsync === "function") {
    result = (await storage.decryptStringAsync(sealed)).result;
  } else if ("decryptString" in storage && typeof storage.decryptString === "function") {
    result = storage.decryptString(sealed);
  } else {
    throw new InsecureStorageBackendError(backendStatus.backend ?? "unavailable");
  }

  if (!isRemoteToken(result)) {
    throw new Error("Decrypted remote credential is not a valid token.");
  }
  return result;
}

/** Decrypts a previously sealed base64 remote token or v2 credential with Electron safeStorage. */
export async function unsealRemoteToken(
  storage: RemoteSafeStorage,
  encryptedToken: SealedRemoteCredential | string,
  options: { platform?: string } = {},
): Promise<string> {
  return unsealRemoteCredential(storage, encryptedToken, options);
}

/** Path to the persisted remote connection file inside the app's state directory. */
export function remoteConnectionFilePath(stateDir: string): string {
  return path.join(stateDir, "remote-connection.json");
}

export function emptyRemoteConnection(): RemoteConnectionRecord {
  return { format: REMOTE_CONNECTION_FORMAT, mode: "local", remote: null };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: ReadonlySet<string>, context: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      throw new Error(`${context}: unexpected property "${key}".`);
    }
  }
}

function stringList(value: unknown, field: string): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) {
    throw new Error(`remote-connection.json: ${field} must be an array of strings.`);
  }
  return value.map((item) => item.trim()).filter(Boolean);
}

const V2_ROOT_KEYS = new Set(["format", "mode", "remote"]);
const V2_REMOTE_KEYS = new Set([
  "url",
  "deviceId",
  "libraryId",
  "certPinSha256",
  "credential",
  "friendlyName",
  "lanIps",
  "vpnIps",
  "hardwareSummary",
  "appVersion",
  "itemCount",
  "lastConnectedAt",
]);
const V2_CREDENTIAL_KEYS = new Set(["scheme", "backend", "ciphertextBase64"]);

function parseV2Credential(value: unknown): SealedRemoteCredential {
  if (!isPlainObject(value)) {
    throw new Error("remote-connection.json remote.credential must be an object.");
  }
  assertAllowedKeys(value, V2_CREDENTIAL_KEYS, "remote-connection.json remote.credential");
  if (value.scheme !== REMOTE_CREDENTIAL_SCHEME) {
    throw new Error(`remote-connection.json remote.credential.scheme must be "${REMOTE_CREDENTIAL_SCHEME}".`);
  }
  if (value.backend !== undefined && value.backend !== null && typeof value.backend !== "string") {
    throw new Error("remote-connection.json remote.credential.backend must be a string or null.");
  }
  if (
    typeof value.ciphertextBase64 !== "string" ||
    value.ciphertextBase64.length === 0 ||
    !BASE64_RE.test(value.ciphertextBase64)
  ) {
    throw new Error("remote-connection.json remote.credential.ciphertextBase64 must be a non-empty base64 string.");
  }
  return {
    scheme: REMOTE_CREDENTIAL_SCHEME,
    backend: (value.backend as string | null | undefined) ?? null,
    ciphertextBase64: value.ciphertextBase64,
  };
}

function parseV1EncryptedToken(value: unknown): SealedRemoteCredential {
  // Core v1 shape: base64 string
  if (typeof value === "string") {
    if (value.length === 0 || !BASE64_RE.test(value)) {
      throw new Error("remote-connection.json v1 remote.encryptedToken must be a non-empty base64 string.");
    }
    return {
      scheme: REMOTE_CREDENTIAL_SCHEME,
      backend: null,
      ciphertextBase64: value,
    };
  }
  // Photos v1 shape: { scheme: "safeStorage", ciphertextBase64: string }
  if (isPlainObject(value)) {
    if (value.scheme !== "safeStorage") {
      throw new Error('remote-connection.json v1 remote.encryptedToken.scheme must be "safeStorage".');
    }
    if (
      typeof value.ciphertextBase64 !== "string" ||
      value.ciphertextBase64.length === 0 ||
      !BASE64_RE.test(value.ciphertextBase64)
    ) {
      throw new Error("remote-connection.json v1 remote.encryptedToken.ciphertextBase64 must be a non-empty base64 string.");
    }
    return {
      scheme: REMOTE_CREDENTIAL_SCHEME,
      backend: null,
      ciphertextBase64: value.ciphertextBase64,
    };
  }
  throw new Error("remote-connection.json v1 remote.encryptedToken must be a base64 string or safeStorage object.");
}

function normalizeOptionalString(value: unknown, field: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") {
    throw new Error(`remote-connection.json ${field} must be a string or null.`);
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Validates and normalizes a parsed remote-connection.json object for `expectedApp`, transparently migrating
 * BOTH Core v1 (string `encryptedToken`) and Photos v1 (object `{ scheme: "safeStorage", ciphertextBase64 }`)
 * into canonical `minnex.remote-connection/2`.
 */
export function parseRemoteConnectionWithMeta(
  value: unknown,
  expectedApp: string,
): { record: RemoteConnectionRecord; migratedFrom: typeof REMOTE_CONNECTION_FORMAT_V1 | null } {
  if (!isPlainObject(value)) {
    throw new Error("remote-connection.json must be a JSON object.");
  }

  const format = value.format;
  if (format !== REMOTE_CONNECTION_FORMAT && format !== REMOTE_CONNECTION_FORMAT_V1) {
    throw new Error(
      `remote-connection.json format must be "${REMOTE_CONNECTION_FORMAT}" or "${REMOTE_CONNECTION_FORMAT_V1}".`,
    );
  }
  const isV1 = format === REMOTE_CONNECTION_FORMAT_V1;
  if (!isV1) {
    assertAllowedKeys(value, V2_ROOT_KEYS, "remote-connection.json");
  }

  if (value.mode !== "local" && value.mode !== "remote") {
    throw new Error('remote-connection.json mode must be "local" or "remote".');
  }

  if (value.remote === null || value.remote === undefined) {
    if (value.mode === "remote") {
      throw new Error('remote-connection.json mode "remote" requires a remote gateway record.');
    }
    return {
      record: { format: REMOTE_CONNECTION_FORMAT, mode: "local", remote: null },
      migratedFrom: isV1 ? REMOTE_CONNECTION_FORMAT_V1 : null,
    };
  }

  if (!isPlainObject(value.remote)) {
    throw new Error("remote-connection.json remote must be an object or null.");
  }
  const r = value.remote;
  if (!isV1) {
    assertAllowedKeys(r, V2_REMOTE_KEYS, "remote-connection.json remote");
  }

  if (typeof r.url !== "string") {
    throw new Error("remote-connection.json remote.url must be a string.");
  }
  const parsedUrl = parseRemoteGatewayUrl(r.url, expectedApp);
  if (!parsedUrl) {
    throw new Error(`remote-connection.json remote.url must be https://<host>/<app>/ for ${expectedApp}.`);
  }

  let deviceId: string | null = null;
  if (r.deviceId !== undefined && r.deviceId !== null && r.deviceId !== "") {
    if (typeof r.deviceId !== "string" || !DEVICE_ID_RE.test(r.deviceId)) {
      throw new Error("remote-connection.json remote.deviceId must match ^dev_[0-9a-f]{16}$ or be null.");
    }
    deviceId = r.deviceId;
  }

  const libraryId = normalizeOptionalString(r.libraryId, "remote.libraryId");

  let certPinSha256: string | null = null;
  if (r.certPinSha256 !== undefined && r.certPinSha256 !== null && r.certPinSha256 !== "") {
    if (typeof r.certPinSha256 !== "string") {
      throw new Error("The remote certificate pin must be a string or null.");
    }
    certPinSha256 = normalizeCertPin(r.certPinSha256);
  }

  const credential = isV1 ? parseV1EncryptedToken(r.encryptedToken) : parseV2Credential(r.credential);

  if (typeof r.friendlyName !== "string" || r.friendlyName.trim().length === 0 || r.friendlyName.trim().length > 120) {
    throw new Error("remote-connection.json remote.friendlyName must be a non-empty string (1..120 chars).");
  }

  const hardwareSummary = normalizeOptionalString(r.hardwareSummary, "remote.hardwareSummary");
  const appVersion = normalizeOptionalString(r.appVersion, "remote.appVersion");

  if (
    r.itemCount !== undefined &&
    r.itemCount !== null &&
    (typeof r.itemCount !== "number" || !Number.isInteger(r.itemCount) || r.itemCount < 0)
  ) {
    throw new Error("remote-connection.json remote.itemCount must be a non-negative integer or null.");
  }

  const lastConnectedAt = normalizeOptionalString(r.lastConnectedAt, "remote.lastConnectedAt");
  if (lastConnectedAt !== null && Number.isNaN(Date.parse(lastConnectedAt))) {
    throw new Error("remote-connection.json remote.lastConnectedAt must be a valid ISO date-time string or null.");
  }

  return {
    record: {
      format: REMOTE_CONNECTION_FORMAT,
      mode: value.mode,
      remote: {
        url: parsedUrl.url,
        deviceId,
        libraryId,
        certPinSha256,
        credential,
        friendlyName: r.friendlyName.trim(),
        lanIps: stringList(r.lanIps, "remote.lanIps"),
        vpnIps: stringList(r.vpnIps, "remote.vpnIps"),
        hardwareSummary,
        appVersion,
        itemCount: (r.itemCount as number | null | undefined) ?? null,
        lastConnectedAt,
      },
    },
    migratedFrom: isV1 ? REMOTE_CONNECTION_FORMAT_V1 : null,
  };
}

/** Validates and normalizes a parsed remote-connection.json object (v2 or migrated Core/Photos v1). */
export function parseRemoteConnection(value: unknown, expectedApp: string): RemoteConnectionRecord {
  return parseRemoteConnectionWithMeta(value, expectedApp).record;
}

function redactDamagedPreview(rawText: string): string {
  const scrubbed = rawText
    .replace(/"(ciphertextBase64|encryptedToken|token)"\s*:\s*"[^"]*"/gi, '"$1":"<redacted>"')
    .slice(0, 240);
  return scrubbed;
}

export interface ReadRemoteConnectionOptions {
  /**
   * Optional Electron safeStorage instance. When supplied and `mode === "remote"`, verifies that the stored
   * credential can be unsealed cleanly; unseal corruption surfaces as `{ status: "damaged", code: "unseal_failed" }`
   * without touching or overwriting the file on disk.
   */
  safeStorage?: RemoteSafeStorage;
  /** Platform override for Linux `basic_text` detection (defaults to `process.platform`). */
  platform?: string;
}

/**
 * Reads `remote-connection.json` distinguishing three explicit states:
 * - `"missing"` (`ENOENT`): returns clean default local mode.
 * - `"ok"`: returns normalized `minnex.remote-connection/2` record (migrating Core/Photos v1 transparently in memory).
 * - `"damaged"`: preserves the unreadable/invalid/unseal-failed file on disk untouched and surfaces the reason for explicit recovery.
 */
export async function readRemoteConnectionState(
  file: string,
  expectedApp: string,
  options: ReadRemoteConnectionOptions = {},
): Promise<RemoteConnectionReadState> {
  let text: string;
  try {
    text = await fs.readFile(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      return { status: "missing", path: file, record: emptyRemoteConnection() };
    }
    return {
      status: "damaged",
      path: file,
      code: "read_error",
      reason: `Could not read ${path.basename(file)}: ${error instanceof Error ? error.message : String(error)}`,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {
      status: "damaged",
      path: file,
      code: "invalid_json",
      reason: `${path.basename(file)} is not valid JSON.`,
      rawPreview: redactDamagedPreview(text),
    };
  }

  let record: RemoteConnectionRecord;
  let migratedFrom: typeof REMOTE_CONNECTION_FORMAT_V1 | null;
  try {
    const res = parseRemoteConnectionWithMeta(parsed, expectedApp);
    record = res.record;
    migratedFrom = res.migratedFrom;
  } catch (error) {
    return {
      status: "damaged",
      path: file,
      code: "invalid_schema",
      reason: error instanceof Error ? error.message : String(error),
      rawPreview: redactDamagedPreview(text),
    };
  }

  if (options.safeStorage && record.mode === "remote" && record.remote) {
    try {
      await unsealRemoteCredential(options.safeStorage, record.remote.credential, { platform: options.platform });
    } catch (error) {
      if (error instanceof InsecureStorageBackendError) {
        return {
          status: "damaged",
          path: file,
          code: "insecure_storage_backend",
          reason: error.message,
        };
      }
      return {
        status: "damaged",
        path: file,
        code: "unseal_failed",
        reason: `Stored remote credential could not be unsealed: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
  }

  return { status: "ok", path: file, record, migratedFrom };
}

/** Reads `remote-connection.json`. Returns local default when missing; throws (never silently falls back) when damaged. */
export async function readRemoteConnection(file: string, expectedApp: string): Promise<RemoteConnectionRecord> {
  const state = await readRemoteConnectionState(file, expectedApp);
  if (state.status === "damaged") {
    throw new Error(state.reason);
  }
  return state.record;
}

async function ensurePrivateParentDir(dir: string): Promise<void> {
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") {
    const resolved = path.resolve(dir);
    const root = path.parse(resolved).root;
    const tmp = path.resolve(os.tmpdir());
    if (resolved !== root && resolved !== tmp) {
      await fs.chmod(resolved, 0o700).catch(() => undefined);
    }
  }
}

async function writePrivateFileAtomic(file: string, content: string | Buffer): Promise<void> {
  await ensurePrivateParentDir(path.dirname(file));
  const temp = `${file}.${process.pid}-${randomBytes(6).toString("hex")}.partial`;
  try {
    const fh = await fs.open(temp, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, 0o600);
    try {
      if (process.platform !== "win32") {
        await fh.chmod(0o600);
      }
      await fh.writeFile(content, typeof content === "string" ? "utf8" : undefined);
      await fh.sync();
    } finally {
      await fh.close();
    }
    await fs.rename(temp, file);
    if (process.platform !== "win32") {
      await fs.chmod(file, 0o600);
    }
  } finally {
    await fs.rm(temp, { force: true }).catch(() => undefined);
  }
}

/**
 * Atomically writes `remote-connection.json` as canonical `minnex.remote-connection/2` with strict mode `0600`
 * inside a `0700` parent directory on POSIX.
 */
export async function writeRemoteConnection(
  file: string,
  record: RemoteConnectionRecord,
  expectedApp: string,
): Promise<RemoteConnectionRecord> {
  const validated = parseRemoteConnection(record, expectedApp);
  await writePrivateFileAtomic(file, `${JSON.stringify(validated, null, 2)}\n`);
  return validated;
}

function formatUtcArchiveStamp(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return (
    `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
    `T${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`
  );
}

/**
 * Explicit user recovery action for a damaged `remote-connection.json`:
 * archives the untouched damaged file to `remote-connection.json.corrupt-<UTC>` at mode `0600`
 * before writing a fresh `minnex.remote-connection/2` local-mode file at mode `0600`.
 */
export async function archiveDamagedRemoteConnectionAndUseLocal(
  file: string,
  expectedApp: string,
  now: () => Date = () => new Date(),
): Promise<{ archivedPath: string; record: RemoteConnectionRecord }> {
  const stamp = formatUtcArchiveStamp(now());
  let archivedPath = `${file}.corrupt-${stamp}`;
  try {
    await fs.access(archivedPath);
    archivedPath = `${file}.corrupt-${stamp}-${randomBytes(3).toString("hex")}`;
  } catch {
    // target does not exist yet
  }

  let damagedBytes: Buffer;
  try {
    damagedBytes = await fs.readFile(file);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      const record = await writeRemoteConnection(file, emptyRemoteConnection(), expectedApp);
      return { archivedPath, record };
    }
    if (code === "EACCES" || code === "EPERM") {
      // Unreadable damaged file (e.g. mode 0000): preserve it intact by renaming into the archive path.
      await ensurePrivateParentDir(path.dirname(archivedPath));
      await fs.rename(file, archivedPath);
      if (process.platform !== "win32") {
        await fs.chmod(archivedPath, 0o600).catch(() => undefined);
      }
      const record = await writeRemoteConnection(file, emptyRemoteConnection(), expectedApp);
      return { archivedPath, record };
    }
    throw error;
  }

  await writePrivateFileAtomic(archivedPath, damagedBytes);
  const record = await writeRemoteConnection(file, emptyRemoteConnection(), expectedApp);
  return { archivedPath, record };
}

/**
 * Switches between "local" (This computer) and "remote" mode while preserving the saved remote pairing record.
 * Refuses to silently overwrite a damaged `remote-connection.json`.
 */
export async function switchConnectionMode(
  file: string,
  expectedApp: string,
  mode: ConnectionMode,
): Promise<RemoteConnectionRecord> {
  const current = await readRemoteConnection(file, expectedApp);
  const next: RemoteConnectionRecord = {
    format: REMOTE_CONNECTION_FORMAT,
    mode,
    remote: current.remote,
  };
  return writeRemoteConnection(file, next, expectedApp);
}

// ---------- Identity-First TLS 1.3 Transport & Gateway Session Exchange (Finding 6) ----------

export interface ProbeRemoteOptions {
  timeoutMs?: number;
  /** Paired device Bearer token sent ONLY AFTER server TLS identity (pin or CA chain) is verified. */
  bearerToken?: string;
  /** Optional custom app health path (defaults to `/<app>/health`). */
  healthPath?: string;
  /** AbortSignal wired from `RemoteConnectionController` monotonic selection lifecycle. */
  signal?: AbortSignal;
  /** When true, attaches negotiated TLS 1.3 key-exchange group details (`tlsKeyExchangeGroup`, `postQuantumTlsActive`). */
  includeTlsDetails?: boolean;
}

export interface ExchangeSessionOptions {
  timeoutMs?: number;
  signal?: AbortSignal;
}

function classifyTlsError(error: NodeJS.ErrnoException): { reasonCode: RemoteProbeFailureCode; reason: string } {
  const code = error.code ?? "";
  if (
    code === "DEPTH_ZERO_SELF_SIGNED_CERT" ||
    code === "SELF_SIGNED_CERT_IN_CHAIN" ||
    code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE" ||
    code === "ERR_TLS_CERT_ALTNAME_INVALID" ||
    code === "CERT_HAS_EXPIRED" ||
    code === "CERT_NOT_YET_VALID" ||
    code === "UNABLE_TO_GET_ISSUER_CERT_LOCALLY" ||
    code.startsWith("ERR_TLS_") ||
    code.startsWith("ERR_SSL_")
  ) {
    return { reasonCode: "cert_untrusted", reason: `Certificate verification failed (${code}): ${error.message}` };
  }
  if (code === "ETIMEDOUT") {
    return { reasonCode: "timeout", reason: `Connection timed out: ${error.message}` };
  }
  return { reasonCode: "unreachable", reason: error.message || "Unable to reach remote gateway." };
}

function extractHostError(bodyText: string): { code?: string; message?: string } {
  try {
    const parsed = JSON.parse(bodyText) as {
      code?: unknown;
      message?: unknown;
      error?: { code?: unknown; message?: unknown } | string;
    };
    if (parsed && typeof parsed === "object") {
      if (typeof parsed.error === "string" && parsed.error.trim().length > 0) {
        return {
          code: parsed.error.trim(),
          ...(typeof parsed.message === "string" && parsed.message ? { message: parsed.message } : {}),
        };
      }
      if (parsed.error && typeof parsed.error === "object") {
        return {
          ...(typeof parsed.error.code === "string" && parsed.error.code ? { code: parsed.error.code } : {}),
          ...(typeof parsed.error.message === "string" && parsed.error.message ? { message: parsed.error.message } : {}),
        };
      }
      return {
        ...(typeof parsed.code === "string" && parsed.code ? { code: parsed.code } : {}),
        ...(typeof parsed.message === "string" && parsed.message ? { message: parsed.message } : {}),
      };
    }
  } catch {
    // non-JSON error body
  }
  return {};
}

interface VerifiedTlsConnection {
  socket: TLSSocket;
  negotiatedProtocol: string;
  certFingerprintSha256: string;
  tlsKeyExchangeGroup: string;
  postQuantumTlsActive: boolean;
}

type VerifiedTlsResult =
  | { ok: true; connection: VerifiedTlsConnection }
  | { ok: false; reasonCode: RemoteProbeFailureCode; reason: string };

/**
 * Establishes a TLS 1.2+ connection (preferring TLS 1.3; TLS 1.2 AEAD supported for macOS SecureTransport hosts)
 * and verifies server identity (constant-time `certPinSha256` leaf digest or system-trusted CA chain) BEFORE any
 * HTTP request or `Authorization: Bearer` header is ever created or written.
 */
async function connectVerifiedTlsSocket(
  parsed: ParsedRemoteGatewayUrl,
  expectedPin: string | null,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<VerifiedTlsResult> {
  if (signal?.aborted) {
    return { ok: false, reasonCode: "aborted", reason: "Remote connection was canceled." };
  }

  return new Promise<VerifiedTlsResult>((resolve) => {
    let settled = false;
    const isIpLiteral = net.isIP(parsed.hostname) !== 0;

    const tlsSocket = tls.connect({
      host: parsed.hostname,
      port: parsed.port,
      ...(isIpLiteral ? {} : { servername: parsed.hostname }),
      minVersion: "TLSv1.2",
      rejectUnauthorized: expectedPin === null,
    });

    const cleanupListeners = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
      tlsSocket.removeListener("secureConnect", onSecureConnect);
      tlsSocket.removeListener("error", onError);
      tlsSocket.removeListener("close", onEarlyClose);
    };

    const finish = (result: VerifiedTlsResult) => {
      if (settled) return;
      settled = true;
      cleanupListeners();
      resolve(result);
    };

    const onAbort = () => {
      tlsSocket.destroy();
      finish({ ok: false, reasonCode: "aborted", reason: "Remote connection was canceled." });
    };

    const onError = (error: NodeJS.ErrnoException) => {
      tlsSocket.destroy();
      finish({ ok: false, ...classifyTlsError(error) });
    };

    const onEarlyClose = () => {
      finish({ ok: false, reasonCode: "unreachable", reason: "Remote gateway closed the connection during TLS handshake." });
    };

    const onSecureConnect = () => {
      const negotiatedProtocol = tlsSocket.getProtocol?.() ?? "";
      if (negotiatedProtocol !== "TLSv1.3" && negotiatedProtocol !== "TLSv1.2") {
        tlsSocket.destroy();
        finish({
          ok: false,
          reasonCode: "cert_untrusted",
          reason: `Expected TLSv1.2 or TLSv1.3 but negotiated ${negotiatedProtocol || "unknown"}.`,
        });
        return;
      }
      const peer = tlsSocket.getPeerCertificate?.(false);
      const raw = peer && Buffer.isBuffer(peer.raw) ? peer.raw : null;
      if (!raw) {
        tlsSocket.destroy();
        finish({ ok: false, reasonCode: "cert_untrusted", reason: "Remote gateway presented no TLS certificate." });
        return;
      }
      const certFingerprintSha256 = certificateFingerprintSha256(raw);
      if (expectedPin !== null && !verifyCertificatePin(raw, expectedPin)) {
        tlsSocket.destroy();
        finish({
          ok: false,
          reasonCode: "cert_mismatch",
          reason: `Certificate fingerprint mismatch: expected ${expectedPin.slice(0, 16)}…, received ${certFingerprintSha256.slice(0, 16)}….`,
        });
        return;
      }
      const { tlsKeyExchangeGroup, postQuantumTlsActive } = inspectTlsKeyExchangeGroup(tlsSocket);
      finish({
        ok: true,
        connection: {
          socket: tlsSocket,
          negotiatedProtocol,
          certFingerprintSha256,
          tlsKeyExchangeGroup,
          postQuantumTlsActive,
        },
      });
    };

    const timer = setTimeout(() => {
      tlsSocket.destroy();
      finish({
        ok: false,
        reasonCode: "timeout",
        reason: `Connection timed out after ${Math.max(1, Math.round(timeoutMs / 1000))} s.`,
      });
    }, timeoutMs);

    signal?.addEventListener("abort", onAbort, { once: true });
    tlsSocket.once("secureConnect", onSecureConnect);
    tlsSocket.once("error", onError);
    tlsSocket.once("close", onEarlyClose);
  });
}

interface VerifiedHttpResponse {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  bodyText: string;
  negotiatedProtocol: string;
  certFingerprintSha256: string;
  tlsKeyExchangeGroup: string;
  postQuantumTlsActive: boolean;
}

type VerifiedHttpResult =
  | { ok: true; response: VerifiedHttpResponse }
  | { ok: false; reasonCode: RemoteProbeFailureCode; reason: string };

async function sendVerifiedHttpsRequest(input: {
  parsed: ParsedRemoteGatewayUrl;
  expectedPin: string | null;
  method: "GET" | "POST";
  path: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
  signal?: AbortSignal;
}): Promise<VerifiedHttpResult> {
  const startedAt = Date.now();
  const tlsResult = await connectVerifiedTlsSocket(input.parsed, input.expectedPin, input.timeoutMs, input.signal);
  if (!tlsResult.ok) return tlsResult;

  const { connection } = tlsResult;
  if (input.signal?.aborted) {
    connection.socket.destroy();
    return { ok: false, reasonCode: "aborted", reason: "Remote connection was canceled." };
  }

  const remainingMs = Math.max(50, input.timeoutMs - (Date.now() - startedAt));

  return new Promise<VerifiedHttpResult>((resolve) => {
    let settled = false;
    const finish = (result: VerifiedHttpResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      input.signal?.removeEventListener("abort", onAbort);
      resolve(result);
    };

    const reqHeaders: Record<string, string> = {
      host: input.parsed.host,
      ...input.headers,
      connection: "close",
    };
    const bodyBuffer = input.body !== undefined ? Buffer.from(input.body, "utf8") : undefined;
    if (bodyBuffer !== undefined) {
      reqHeaders["content-length"] = String(bodyBuffer.length);
    }

    const req = http.request(
      {
        hostname: input.parsed.hostname,
        port: input.parsed.port,
        path: input.path,
        method: input.method,
        headers: reqHeaders,
        // Omit `agent` so Node's ClientRequest invokes `createConnection` directly with our already-verified TLSSocket.
        createConnection: () => connection.socket,
      },
      (res) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        res.on("data", (chunk: Buffer) => {
          bytes += chunk.length;
          if (bytes <= 64 * 1024) chunks.push(chunk);
        });
        res.on("end", () => {
          connection.socket.destroy();
          finish({
            ok: true,
            response: {
              statusCode: res.statusCode ?? 0,
              headers: res.headers as Record<string, string | string[] | undefined>,
              bodyText: Buffer.concat(chunks).toString("utf8"),
              negotiatedProtocol: connection.negotiatedProtocol,
              certFingerprintSha256: connection.certFingerprintSha256,
              tlsKeyExchangeGroup: connection.tlsKeyExchangeGroup,
              postQuantumTlsActive: connection.postQuantumTlsActive,
            },
          });
        });
        res.on("error", (error: NodeJS.ErrnoException) => {
          finish({ ok: false, ...classifyTlsError(error) });
        });
      },
    );

    const onAbort = () => {
      req.destroy();
      connection.socket.destroy();
      finish({ ok: false, reasonCode: "aborted", reason: "Remote connection was canceled." });
    };

    const timer = setTimeout(() => {
      req.destroy();
      connection.socket.destroy();
      finish({
        ok: false,
        reasonCode: "timeout",
        reason: `Connection timed out after ${Math.max(1, Math.round(input.timeoutMs / 1000))} s.`,
      });
    }, remainingMs);

    input.signal?.addEventListener("abort", onAbort, { once: true });

    req.on("error", (error: NodeJS.ErrnoException) => {
      finish({ ok: false, ...classifyTlsError(error) });
    });

    if (bodyBuffer !== undefined) {
      req.write(bodyBuffer);
    }
    req.end();
  });
}

function classifyHttpFailure(
  statusCode: number,
  bodyText: string,
  fallbackContext: string,
): { ok: false; reasonCode: RemoteProbeFailureCode; reason: string; httpStatus: number; hostErrorCode?: string } {
  const hostError = extractHostError(bodyText);
  if (statusCode === 401) {
    return {
      ok: false,
      reasonCode: "auth_revoked",
      httpStatus: 401,
      hostErrorCode: hostError.code ?? "unauthorized",
      reason:
        hostError.message ??
        "This device is no longer authorized on the remote computer. Pair again to reconnect.",
    };
  }
  if (statusCode === 403) {
    return {
      ok: false,
      reasonCode: "permission_denied",
      httpStatus: 403,
      hostErrorCode: hostError.code ?? "forbidden",
      reason:
        hostError.message ??
        `The remote computer denied access (${hostError.code ?? "HTTP 403"}).`,
    };
  }
  if (statusCode === 502 || statusCode === 503 || statusCode === 504) {
    return {
      ok: false,
      reasonCode: "unreachable",
      httpStatus: statusCode,
      ...(hostError.code ? { hostErrorCode: hostError.code } : {}),
      reason: hostError.message ?? `${fallbackContext} is temporarily unavailable (HTTP ${statusCode}).`,
    };
  }
  return {
    ok: false,
    reasonCode: "http_error",
    httpStatus: statusCode,
    ...(hostError.code ? { hostErrorCode: hostError.code } : {}),
    reason: hostError.message ?? `${fallbackContext} returned HTTP ${statusCode || "unknown"}.`,
  };
}

/**
 * Probes `GET https://<host>:<port>/<app>/health` over TLS 1.3.
 * Verifies server identity (`certPinSha256` constant-time leaf digest or system CA trust) FIRST before writing
 * `Authorization: Bearer <deviceToken>`. Classifies `401` as terminal `auth_revoked`, `403` as terminal
 * `permission_denied` (preserving exact host error code), and `502`/`503`/`504` as transient `unreachable`.
 */
export async function probeRemoteGateway(
  config: Pick<RemoteGatewayConfig, "url" | "certPinSha256">,
  expectedApp: string,
  options: ProbeRemoteOptions = {},
): Promise<RemoteProbeResult> {
  const parsed = parseRemoteGatewayUrl(config.url, expectedApp);
  if (!parsed) {
    return {
      ok: false,
      reasonCode: "invalid_config",
      reason: `Invalid remote gateway URL for ${expectedApp}: ${config.url}`,
    };
  }
  let expectedPin: string | null = null;
  if (config.certPinSha256) {
    try {
      expectedPin = normalizeCertPin(config.certPinSha256);
    } catch (error) {
      return {
        ok: false,
        reasonCode: "invalid_config",
        reason: error instanceof Error ? error.message : String(error),
      };
    }
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_REMOTE_TIMEOUT_MS;
  const healthPath = options.healthPath ?? `${parsed.pathPrefix}health`;
  if (!healthPath.startsWith("/") || /[\r\n\x00-\x1f\x7f]/.test(healthPath)) {
    return {
      ok: false,
      reasonCode: "invalid_config",
      reason: `Invalid remote health path: ${healthPath}`,
    };
  }
  const headers: Record<string, string> = { accept: "application/json" };
  if (options.bearerToken) {
    headers.authorization = `Bearer ${options.bearerToken}`;
  }

  const httpResult = await sendVerifiedHttpsRequest({
    parsed,
    expectedPin,
    method: "GET",
    path: healthPath,
    headers,
    timeoutMs,
    signal: options.signal,
  });
  if (!httpResult.ok) return httpResult;

  const { response } = httpResult;
  if (response.statusCode !== 200) {
    return classifyHttpFailure(response.statusCode, response.bodyText, "Remote gateway health check");
  }

  let body: {
    status?: unknown;
    app?: unknown;
    version?: unknown;
    itemCount?: unknown;
    wireProtocolVersion?: unknown;
    minClientVersion?: unknown;
    maxClientVersion?: unknown;
  };
  try {
    body = JSON.parse(response.bodyText) as typeof body;
  } catch {
    return {
      ok: false,
      reasonCode: "http_error",
      reason: "Remote gateway /health did not return valid JSON.",
    };
  }

  if (body.status !== "ok" || body.app !== expectedApp || typeof body.version !== "string") {
    return {
      ok: false,
      reasonCode: "incompatible_app",
      reason: `Remote gateway /health reported app=${String(body.app)} status=${String(body.status)}, expected app=${expectedApp} status=ok.`,
    };
  }

  return {
    ok: true,
    app: body.app,
    version: body.version,
    negotiatedProtocol: response.negotiatedProtocol,
    certFingerprintSha256: response.certFingerprintSha256,
    ...(typeof body.itemCount === "number" && Number.isInteger(body.itemCount) && body.itemCount >= 0
      ? { itemCount: body.itemCount }
      : {}),
    ...(typeof body.wireProtocolVersion === "number" && Number.isInteger(body.wireProtocolVersion)
      ? { wireProtocolVersion: body.wireProtocolVersion }
      : {}),
    ...(typeof body.minClientVersion === "string" || body.minClientVersion === null
      ? { minClientVersion: body.minClientVersion }
      : {}),
    ...(typeof body.maxClientVersion === "string" || body.maxClientVersion === null
      ? { maxClientVersion: body.maxClientVersion }
      : {}),
    ...(options.includeTlsDetails
      ? {
          tlsKeyExchangeGroup: response.tlsKeyExchangeGroup,
          postQuantumTlsActive: response.postQuantumTlsActive,
        }
      : {}),
  };
}

/**
 * Exchanges a paired device Bearer token via `POST /pair/session` (`{ app }`) over identity-verified TLS 1.3
 * and validates the gateway-issued `Set-Cookie` header(s) (`minnex_<app>_gw`, plus `minnex_gw` only if issued for
 * a suite grant). Never accepts local launch cookies (`minnex_<app>_token`).
 */
export async function exchangeRemoteGatewaySession(
  config: Pick<RemoteGatewayConfig, "url" | "certPinSha256">,
  expectedApp: string,
  bearerToken: string,
  options: ExchangeSessionOptions = {},
): Promise<RemoteSessionExchangeResult> {
  const parsed = parseRemoteGatewayUrl(config.url, expectedApp);
  if (!parsed) {
    return {
      ok: false,
      reasonCode: "invalid_config",
      reason: `Invalid remote gateway URL for ${expectedApp}: ${config.url}`,
    };
  }
  if (!isRemoteToken(bearerToken)) {
    return {
      ok: false,
      reasonCode: "auth_revoked",
      reason: "Stored paired device token has an invalid format.",
    };
  }
  let expectedPin: string | null = null;
  if (config.certPinSha256) {
    try {
      expectedPin = normalizeCertPin(config.certPinSha256);
    } catch (error) {
      return {
        ok: false,
        reasonCode: "invalid_config",
        reason: error instanceof Error ? error.message : String(error),
      };
    }
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_REMOTE_TIMEOUT_MS;
  const httpResult = await sendVerifiedHttpsRequest({
    parsed,
    expectedPin,
    method: "POST",
    path: "/pair/session",
    headers: {
      accept: "application/json",
      "content-type": "application/json",
      authorization: `Bearer ${bearerToken}`,
    },
    body: JSON.stringify({ app: expectedApp }),
    timeoutMs,
    signal: options.signal,
  });
  if (!httpResult.ok) return httpResult;

  const { response } = httpResult;
  if (response.statusCode !== 200) {
    const classified = classifyHttpFailure(response.statusCode, response.bodyText, "Remote gateway session exchange");
    if (classified.reasonCode === "http_error") {
      return { ...classified, reasonCode: "session_exchange_failed" };
    }
    return classified;
  }

  let cookies: GatewaySessionCookieDetails[];
  try {
    cookies = parseGatewaySetCookieHeaders(response.headers["set-cookie"], parsed.url, expectedApp);
  } catch (error) {
    return {
      ok: false,
      reasonCode: "session_exchange_failed",
      reason: error instanceof Error ? error.message : String(error),
    };
  }

  return {
    ok: true,
    app: expectedApp,
    cookiePath: parsed.pathPrefix,
    cookies,
    negotiatedProtocol: response.negotiatedProtocol,
    certFingerprintSha256: response.certFingerprintSha256,
  };
}

// ---------- Monotonic RemoteConnectionController (Findings 6 & 7) ----------

export interface RemoteConnectOptions {
  /** Optional explicit plaintext bearer token (used for session-only connections when safeStorage is unavailable/basic_text). */
  bearerToken?: string;
  /** When false, never writes `remote-connection.json` (used for Linux `basic_text` session-only connections). Defaults to true. */
  persist?: boolean;
  /** When true (and `persist !== false`), persists `mode: "remote"` + `config` atomically inside `writeQueue`. */
  persistMode?: boolean;
}

export interface RemoteSessionCallbacks {
  /** Optional Electron safeStorage used to unseal `config.credential` before probing. */
  safeStorage?: RemoteSafeStorage;
  /** Platform override for Linux `basic_text` detection (defaults to `process.platform`). */
  platform?: string;
  /** Optional custom credential unsealer; overrides `safeStorage` when provided. */
  unsealToken?: (config: RemoteGatewayConfig) => Promise<string>;
  /** Optional custom probe implementation (receives `{ bearerToken, signal, timeoutMs }`). */
  probe?: (config: RemoteGatewayConfig, options?: ProbeRemoteOptions) => Promise<RemoteProbeResult>;
  /** Optional custom `POST /pair/session` implementation. Defaults to `exchangeRemoteGatewaySession` when a bearer token is present. */
  exchangeSession?: (
    config: RemoteGatewayConfig,
    bearerToken: string,
    options?: ExchangeSessionOptions,
  ) => Promise<RemoteSessionExchangeResult>;
  /** Stores ONLY the gateway-issued cookies from `POST /pair/session` into the Electron browser session. */
  applySessionCookies?: (
    cookies: GatewaySessionCookieDetails[],
    config: RemoteGatewayConfig,
    selectionId: number,
  ) => Promise<void> | void;
  onConnected: (info: {
    config: RemoteGatewayConfig;
    version: string;
    certFingerprintSha256: string;
    cookies: GatewaySessionCookieDetails[];
    selectionId: number;
  }) => Promise<void> | void;
  onUnreachable: (reconnect: ReconnectInfo) => Promise<void> | void;
  onUseLocal: (record: RemoteConnectionRecord) => Promise<void> | void;
  now?: () => string;
  retryIntervalMs?: number;
  timeoutMs?: number;
}

/**
 * Coordinates connecting to a paired remote gateway with:
 * - Pinned TLS identity verification BEFORE sending `Authorization: Bearer`
 * - Authenticated `GET /<app>/health` probe + `POST /pair/session` gateway cookie exchange
 * - Terminal classification for `cert_mismatch`, `cert_untrusted`, `401 auth_revoked`, and `403 permission_denied` (0 retries)
 * - Strictly monotonic `selectionId`, `AbortController`, and serialized FIFO `writeQueue` preventing stale probes,
 *   delayed cookie writes, or overlapping selections from ever overwriting a newer local or remote choice.
 */
export class RemoteConnectionController {
  private readonly file: string;
  private readonly app: string;
  private readonly productName: string;
  private readonly callbacks: RemoteSessionCallbacks;
  private readonly retryIntervalMs: number;
  private readonly timeoutMs: number;
  private selectionId = 0;
  private activeAbort: AbortController | null = null;
  private writeQueue: Promise<void> = Promise.resolve();
  private retryTimer: ReturnType<typeof setTimeout> | null = null;
  private disposed = false;
  private activeConfig: RemoteGatewayConfig | null = null;
  private activeConnectOptions: RemoteConnectOptions = {};

  constructor(options: { file: string; app: string; productName: string } & RemoteSessionCallbacks) {
    this.file = options.file;
    this.app = options.app;
    this.productName = options.productName;
    this.callbacks = options;
    this.retryIntervalMs = options.retryIntervalMs ?? RECONNECT_RETRY_MS;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_REMOTE_TIMEOUT_MS;
  }

  get config(): RemoteGatewayConfig | null {
    return this.activeConfig;
  }

  get currentSelectionId(): number {
    return this.selectionId;
  }

  isSelectionCurrent(selectionId: number): boolean {
    return !this.disposed && this.selectionId === selectionId;
  }

  cancelRetry(): void {
    if (this.retryTimer !== null) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
  }

  private advanceSelection(): { selectionId: number; signal: AbortSignal } {
    this.selectionId += 1;
    this.cancelRetry();
    if (this.activeAbort) {
      this.activeAbort.abort();
    }
    this.activeAbort = new AbortController();
    return { selectionId: this.selectionId, signal: this.activeAbort.signal };
  }

  /** Cancels any in-flight connection/retry attempt (e.g. on window close) without permanently disposing the controller. */
  cancelSelection(): void {
    this.advanceSelection();
    this.activeConfig = null;
    this.activeConnectOptions = {};
  }

  /** Permanently disposes the controller (e.g. on app quit), aborting in-flight requests and invalidating all selections. */
  dispose(): void {
    this.disposed = true;
    this.selectionId += 1;
    this.cancelRetry();
    if (this.activeAbort) {
      this.activeAbort.abort();
      this.activeAbort = null;
    }
    this.activeConfig = null;
    this.activeConnectOptions = {};
  }

  /** Serializes disk writes in FIFO order and skips any write whose selectionId is no longer current. */
  private enqueueWrite<T>(selectionId: number, writeFn: () => Promise<T>): Promise<T | null> {
    const run = this.writeQueue.then(async () => {
      if (!this.isSelectionCurrent(selectionId)) return null;
      return writeFn();
    });
    this.writeQueue = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  private buildReconnectInfo(
    config: RemoteGatewayConfig,
    failure: { reasonCode: RemoteProbeFailureCode; reason: string; hostErrorCode?: string },
  ): ReconnectInfo {
    return {
      productName: this.productName,
      app: this.app,
      friendlyName: config.friendlyName,
      gatewayUrl: config.url,
      lanIps: config.lanIps,
      vpnIps: config.vpnIps,
      hardwareSummary: config.hardwareSummary ?? undefined,
      appVersion: config.appVersion ?? undefined,
      itemCount: config.itemCount ?? null,
      lastConnectedAt: config.lastConnectedAt ?? null,
      reason: failure.reason,
      reasonCode: failure.reasonCode,
      ...(failure.hostErrorCode ? { hostErrorCode: failure.hostErrorCode } : {}),
      retryIntervalSeconds: Math.max(1, Math.round(this.retryIntervalMs / 1000)),
    };
  }

  private abortedResult(): RemoteProbeResult {
    return { ok: false, reasonCode: "aborted", reason: "Remote connection attempt was superseded." };
  }

  /**
   * Connects in memory without writing tokens or state to disk — used on Linux when `safeStorage` reports
   * `basic_text` and persistent storage is refused.
   */
  async connectSessionOnly(
    config: SessionOnlyRemoteGatewayConfig,
    plaintextBearerToken: string,
  ): Promise<RemoteProbeResult> {
    const ephemeralConfig: RemoteGatewayConfig = {
      ...config,
      credential: config.credential ?? {
        scheme: REMOTE_CREDENTIAL_SCHEME,
        backend: "session-memory",
        ciphertextBase64: "c2Vzc2lvbi1vbmx5",
      },
    };
    return this.connect(ephemeralConfig, { bearerToken: plaintextBearerToken, persist: false });
  }

  /** Saves a new remote gateway selection and connects to it under a single monotonic selectionId. */
  async selectRemote(config: RemoteGatewayConfig, options: Omit<RemoteConnectOptions, "persistMode"> = {}): Promise<RemoteProbeResult> {
    return this.connect(config, { ...options, persistMode: true });
  }

  async connect(config: RemoteGatewayConfig, options: RemoteConnectOptions = {}): Promise<RemoteProbeResult> {
    if (this.disposed) return this.abortedResult();
    const { selectionId, signal } = this.advanceSelection();
    this.activeConfig = config;
    this.activeConnectOptions = {
      ...(options.bearerToken !== undefined ? { bearerToken: options.bearerToken } : {}),
      ...(options.persist !== undefined ? { persist: options.persist } : {}),
    };
    const persist = options.persist !== false;

    // Persist new remote target selection immediately (serialized) when requested via selectRemote().
    if (persist && options.persistMode) {
      await this.enqueueWrite(selectionId, async () => {
        const state = await readRemoteConnectionState(this.file, this.app);
        if (!this.isSelectionCurrent(selectionId)) return null;
        if (state.status === "damaged") return null;
        return writeRemoteConnection(
          this.file,
          { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: config },
          this.app,
        );
      }).catch(() => null);
      if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
    }

    // 1. Unseal paired bearer token (unless explicitly provided in memory).
    let bearerToken: string | undefined = options.bearerToken;
    if (bearerToken === undefined) {
      if (this.callbacks.unsealToken) {
        try {
          bearerToken = await this.callbacks.unsealToken(config);
        } catch (error) {
          if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
          const failure = this.classifyUnsealFailure(error);
          await this.callbacks.onUnreachable(this.buildReconnectInfo(config, failure));
          return failure;
        }
      } else if (this.callbacks.safeStorage) {
        try {
          bearerToken = await unsealRemoteCredential(this.callbacks.safeStorage, config.credential, {
            platform: this.callbacks.platform,
          });
        } catch (error) {
          if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
          const failure = this.classifyUnsealFailure(error);
          await this.callbacks.onUnreachable(this.buildReconnectInfo(config, failure));
          return failure;
        }
      }
    }
    if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();

    // 2. Probe GET /<app>/health over pinned TLS with Authorization: Bearer.
    const probeOptions: ProbeRemoteOptions = {
      timeoutMs: this.timeoutMs,
      bearerToken,
      signal,
    };
    const probeFn =
      this.callbacks.probe ?? ((cfg, opts) => probeRemoteGateway(cfg, this.app, opts));
    const result = await probeFn(config, probeOptions);
    if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();

    if (!result.ok) {
      if (result.reasonCode === "aborted") return result;
      const reconnect = this.buildReconnectInfo(config, result);
      if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
      await this.callbacks.onUnreachable(reconnect);
      if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();

      if (isRetryableRemoteFailure(result.reasonCode)) {
        this.scheduleRetry(config, selectionId, options);
      }
      return result;
    }

    // 3. Exchange Bearer token via POST /pair/session for validated gateway-scoped Set-Cookie headers.
    let cookies: GatewaySessionCookieDetails[] = [];
    if (bearerToken !== undefined || this.callbacks.exchangeSession) {
      const exchangeFn =
        this.callbacks.exchangeSession ??
        ((cfg, tok, opts) => exchangeRemoteGatewaySession(cfg, this.app, tok, opts));
      const exchange = await exchangeFn(config, bearerToken ?? "", {
        timeoutMs: this.timeoutMs,
        signal,
      });
      if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
      if (!exchange.ok) {
        if (exchange.reasonCode === "aborted") return this.abortedResult();
        const reconnect = this.buildReconnectInfo(config, exchange);
        if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
        await this.callbacks.onUnreachable(reconnect);
        if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
        if (isRetryableRemoteFailure(exchange.reasonCode)) {
          this.scheduleRetry(config, selectionId, options);
        }
        return exchange;
      }
      cookies = exchange.cookies;
    }
    if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();

    const now = this.callbacks.now ? this.callbacks.now() : new Date().toISOString();
    const updated: RemoteGatewayConfig = {
      ...config,
      appVersion: result.version,
      itemCount: typeof result.itemCount === "number" ? result.itemCount : (config.itemCount ?? null),
      lastConnectedAt: now,
    };

    // 4. Persist updated metadata through the serialized FIFO writeQueue (re-checking selectionId inside the lock).
    if (persist) {
      await this.enqueueWrite(selectionId, async () => {
        const state = await readRemoteConnectionState(this.file, this.app);
        if (!this.isSelectionCurrent(selectionId)) return null;
        if (state.status === "damaged") return null;
        if (state.status === "ok" && state.record.mode === "remote") {
          return writeRemoteConnection(
            this.file,
            { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: updated },
            this.app,
          );
        }
        return null;
      }).catch(() => null);
      if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
    }

    // 5. Store ONLY gateway-issued session cookies in Electron browser session (re-checking before AND after).
    if (this.callbacks.applySessionCookies) {
      if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
      try {
        await this.callbacks.applySessionCookies(cookies, updated, selectionId);
      } catch (error) {
        if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
        return {
          ok: false,
          reasonCode: "session_exchange_failed",
          reason: `Could not store gateway session cookie: ${error instanceof Error ? error.message : String(error)}`,
        };
      }
      if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
    }

    // 6. Final monotonic check before updating activeConfig and invoking onConnected / loadURL.
    if (!this.isSelectionCurrent(selectionId)) return this.abortedResult();
    this.activeConfig = updated;
    await this.callbacks.onConnected({
      config: updated,
      version: result.version,
      certFingerprintSha256: result.certFingerprintSha256,
      cookies,
      selectionId,
    });
    return result;
  }

  private classifyUnsealFailure(error: unknown): {
    ok: false;
    reasonCode: RemoteProbeFailureCode;
    reason: string;
    hostErrorCode?: string;
  } {
    if (error instanceof InsecureStorageBackendError) {
      return {
        ok: false,
        reasonCode: "insecure_storage_backend",
        hostErrorCode: error.code,
        reason: error.message,
      };
    }
    const message = error instanceof Error ? error.message : String(error);
    return {
      ok: false,
      reasonCode: "auth_revoked",
      hostErrorCode: "credential_unseal_failed",
      reason: `Stored remote credential could not be decrypted: ${message}`,
    };
  }

  private scheduleRetry(config: RemoteGatewayConfig, expectedSelectionId: number, options: RemoteConnectOptions): void {
    this.cancelRetry();
    if (!this.isSelectionCurrent(expectedSelectionId)) return;
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      if (!this.isSelectionCurrent(expectedSelectionId)) return;
      if (this.activeConfig?.url !== config.url) return;
      void this.connect(config, { ...options, persistMode: false });
    }, this.retryIntervalMs);
  }

  async retryNow(): Promise<RemoteProbeResult | null> {
    if (this.disposed || !this.activeConfig) return null;
    return this.connect(this.activeConfig, this.activeConnectOptions);
  }

  async useLocalLibrary(): Promise<RemoteConnectionRecord> {
    if (this.disposed) return emptyRemoteConnection();
    const { selectionId } = this.advanceSelection();
    this.activeConfig = null;
    this.activeConnectOptions = {};
    const written = await this.enqueueWrite(selectionId, async () => {
      const current = await readRemoteConnection(this.file, this.app);
      if (!this.isSelectionCurrent(selectionId)) return null;
      return writeRemoteConnection(
        this.file,
        { format: REMOTE_CONNECTION_FORMAT, mode: "local", remote: current.remote },
        this.app,
      );
    });
    const record = written ?? emptyRemoteConnection();
    if (!this.isSelectionCurrent(selectionId)) return record;
    await this.callbacks.onUseLocal(record);
    return record;
  }

  /** Alias for `useLocalLibrary()` matching desktop controller ergonomics. */
  async useLocal(): Promise<RemoteConnectionRecord> {
    return this.useLocalLibrary();
  }

  /** Alias for `useLocalLibrary()` matching library-selection naming. */
  async selectLocal(): Promise<RemoteConnectionRecord> {
    return this.useLocalLibrary();
  }
}
