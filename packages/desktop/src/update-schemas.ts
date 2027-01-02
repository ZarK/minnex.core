/**
 * Strict wire-schema validators and SemVer helpers for Minnex fleet updates:
 * - minnex.signing-cert/1 (Root-certified 1-year release signing certificate)
 * - minnex.key-revocation/1 (Monotonic Cold-Root-signed revocation list)
 * - minnex.release-manifest/1 (Committed per-release releases/vX.Y.Z.json)
 * - minnex.update-feed/1 (Dual-signed minnex-update.json)
 * - minnex.storage-contract/1 (Committed storage-contract.json)
 * - minnex.updates/2 (Client update state file, migrating minnex.updates/1 cleanly)
 */

import {
  STORAGE_CONTRACT_FORMAT,
  parseStorageContract,
  type StorageContract,
  type StorageContractSqliteDatabase,
} from "@tjalve/minnex-storage";

export { STORAGE_CONTRACT_FORMAT, parseStorageContract };
export type { StorageContract, StorageContractSqliteDatabase };

export const SIGNING_CERT_FORMAT = "minnex.signing-cert/1";
export const KEY_REVOCATION_FORMAT = "minnex.key-revocation/1";
export const RELEASE_MANIFEST_FORMAT = "minnex.release-manifest/1";
export const UPDATE_FEED_FORMAT = "minnex.update-feed/1";
export const UPDATE_TIMESTAMP_FORMAT = "minnex.update-timestamp/1";
export const UPDATE_POLICY_FORMAT = "minnex.update-policy/1";
export const ENCRYPTED_KEY_BUNDLE_FORMAT = "minnex.encrypted-key-bundle/1";
export const PENDING_MIGRATION_UPDATE_FORMAT = "minnex.pending-migration-update/1";
export const UPDATE_SETTINGS_SCHEMA_V1 = "minnex.updates/1";
export const UPDATE_SETTINGS_SCHEMA_V2 = "minnex.updates/2";

export const CLOCK_SKEW_TOLERANCE_MS = 300_000; // 5 minutes
export const MAX_TIMESTAMP_VALIDITY_DAYS = 14;
export const DEFAULT_TIMESTAMP_VALIDITY_DAYS = 7;
export const DEFAULT_FEED_VALIDITY_DAYS = 30;
export const MAX_FEED_VALIDITY_DAYS = 90;

export const SIGNING_CERT_PURPOSES = ["update-feed-signing", "update-timestamp-signing"] as const;
export type SigningCertPurpose = (typeof SIGNING_CERT_PURPOSES)[number];

export const UPDATE_CATEGORIES = ["silent", "recommended", "security", "migration", "manual"] as const;
export type UpdateCategory = (typeof UPDATE_CATEGORIES)[number];

export const UPDATE_PLATFORMS = [
  "all",
  "win-x64",
  "win-arm64",
  "osx-arm64",
  "osx-x64",
  "linux-x64",
  "linux-arm64",
] as const;
export type UpdatePlatform = (typeof UPDATE_PLATFORMS)[number];

export const SECURITY_SCOPES = ["always", "network", "node"] as const;
export type SecurityScope = (typeof SECURITY_SCOPES)[number];

export const REVOCATION_REASONS = ["scheduled_rotation", "key_compromise", "superseded"] as const;
export type RevocationReason = (typeof REVOCATION_REASONS)[number];

export type UpdateFeedChannel = "latest" | "beta";

export interface HybridPublicKeys {
  ed25519SpkiBase64: string;
  mldsa65SpkiBase64: string;
}

export interface HybridSignatures {
  ed25519: string;
  mldsa65: string;
}

export interface ReleaseSigningCertUnsigned {
  format: typeof SIGNING_CERT_FORMAT;
  keyId: string;
  issuerRootKeyId: string;
  purpose: SigningCertPurpose;
  notBefore: string;
  notAfter: string;
  publicKeys: HybridPublicKeys;
}

export interface ReleaseSigningCert extends ReleaseSigningCertUnsigned {
  signatures: HybridSignatures;
}

export interface RevokedKeyEntry {
  keyId: string;
  revokedAt: string;
  reason: RevocationReason;
}

export interface KeyRevocationListUnsigned {
  format: typeof KEY_REVOCATION_FORMAT;
  issuerRootKeyId: string;
  sequence: number;
  publishedAt: string;
  expiresAt?: string;
  revokedKeys: RevokedKeyEntry[];
}

export interface KeyRevocationList extends KeyRevocationListUnsigned {
  signatures: HybridSignatures;
}

export interface ReleaseSecurityMeta {
  scope: SecurityScope;
  advisoryId?: string;
  pauseSurfaceUntilUpdated: boolean;
}

export interface ReleaseMigrationMeta {
  fromSchemaVersions: Record<string, number>;
  toSchemaVersions: Record<string, number>;
  estimatedDurationSeconds: number;
  description: string;
  downgradeSupported: false;
}

export interface ReleaseManifest {
  format: typeof RELEASE_MANIFEST_FORMAT;
  app: string;
  version: string;
  channel: UpdateFeedChannel;
  releasedAt: string;
  category: UpdateCategory;
  platforms: UpdatePlatform[];
  summary: string;
  security?: ReleaseSecurityMeta | null;
  migration?: ReleaseMigrationMeta | null;
  manualInstallBelowVersion?: string | null;
  manualReason?: string | null;
  wireProtocolVersion: number;
  minCompatibleHostVersion?: string | null;
  maxCompatibleHostVersion?: string | null;
}

export interface FeedArtifactEntry {
  filename: string;
  url: string;
  sizeBytes: number;
  sha256: string;
  sha512?: string;
  blockmapUrl?: string | null;
  blockmapSha256?: string | null;
  updaterManifestUrl?: string | null;
}

export interface FeedChannelHead {
  version: string;
  artifacts: Record<string, FeedArtifactEntry>;
  additionalArtifacts?: FeedArtifactEntry[];
}

export interface UpdateFeedDocumentUnsigned {
  format: typeof UPDATE_FEED_FORMAT;
  app: string;
  feedSequence: number;
  publishedAt: string;
  expiresAt?: string;
  revocationsUrl: string;
  channels: {
    latest: FeedChannelHead;
    beta?: FeedChannelHead;
  };
  releases: ReleaseManifest[];
  signingCert: ReleaseSigningCert;
}

export interface UpdateFeedDocument extends UpdateFeedDocumentUnsigned {
  signatures: HybridSignatures;
}

export interface UpdateTimestampDescriptor {
  sequence: number;
  sha256: string;
  sizeBytes: number;
}

export interface UpdateTimestampDocumentUnsigned {
  format: typeof UPDATE_TIMESTAMP_FORMAT;
  app: string;
  timestampSequence: number;
  publishedAt: string;
  expiresAt: string;
  feed: UpdateTimestampDescriptor;
  revocations: UpdateTimestampDescriptor;
  signingCert: ReleaseSigningCert;
}

export interface UpdateTimestampDocument extends UpdateTimestampDocumentUnsigned {
  signatures: HybridSignatures;
}

export interface UpdatePolicyDocument {
  format: typeof UPDATE_POLICY_FORMAT;
  app: string;
  stage: 0 | 1;
  feedUrl: string;
  revocationsUrl: string;
  timestampUrl: string;
}

export interface RolledBackVersionRecord {
  fromVersion: string;
  rolledBackAt: string;
  reason: string;
}

export interface PausedSurfaceRecord {
  scope: "network" | "node";
  requiredVersion: string;
  advisoryId?: string;
}

export interface UpdateSettingsV2 {
  schema: typeof UPDATE_SETTINGS_SCHEMA_V2;
  enabled: boolean;
  channel: UpdateFeedChannel;
  lastCheckedAt: string | null;
  lastFeedSequence: number;
  lastFeedSha256: string | null;
  lastRevocationSequence: number;
  lastRevocationSha256: string | null;
  lastTimestampSequence: number;
  lastTimestampSha256: string | null;
  cachedRevokedKeyIds: string[];
  cachedRevocationsVerifiedAt: string | null;
  initialCheckSent: boolean;
  rolledBackVersions: Record<string, RolledBackVersionRecord>;
  pausedSurfaces: PausedSurfaceRecord[];
}

const APP_ID_RE = /^[a-z][a-z0-9]*$/;
const SEMVER_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/;
const RELEASE_KEY_ID_RE = /^(?:release|timestamp)-[0-9]{4}-v[0-9]+$/;
const ROOT_KEY_ID_RE = /^root-[0-9]{4}-v[0-9]+$/;
const ADVISORY_ID_RE = /^(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-[0-9]{4}-[0-9]{4,}|MINNEX-SA-[0-9]{4}-[0-9]{3})$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const MAX_CERT_VALIDITY_MS = 370 * 24 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_TIMESTAMP_VALIDITY_MS = MAX_TIMESTAMP_VALIDITY_DAYS * DAY_MS;
const MAX_FEED_VALIDITY_MS = MAX_FEED_VALIDITY_DAYS * DAY_MS;

export interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

/** Parses a strict SemVer 2.0.0 string (no leading v, no build metadata). */
export function parseSemver(version: string): ParsedSemver {
  const match = SEMVER_RE.exec(version);
  if (!match) {
    throw new Error(`Invalid semantic version "${version}".`);
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  const pre = match[4] ? match[4].split(".") : [];
  for (const ident of pre) {
    if (ident === "" || !/^[0-9A-Za-z-]+$/.test(ident)) {
      throw new Error(`Invalid prerelease identifier in semantic version "${version}".`);
    }
  }
  return { major, minor, patch, prerelease: pre };
}

/** True when value is a valid semantic version string. */
export function isValidSemver(version: unknown): version is string {
  if (typeof version !== "string") return false;
  try {
    parseSemver(version);
    return true;
  } catch {
    return false;
  }
}

/** Compares two SemVer 2.0.0 strings: negative if a < b, 0 if equal, positive if a > b. */
export function compareSemver(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (pa.major !== pb.major) return pa.major - pb.major;
  if (pa.minor !== pb.minor) return pa.minor - pb.minor;
  if (pa.patch !== pb.patch) return pa.patch - pb.patch;
  if (pa.prerelease.length === 0 && pb.prerelease.length === 0) return 0;
  if (pa.prerelease.length === 0) return 1;
  if (pb.prerelease.length === 0) return -1;
  const len = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < len; i++) {
    const ia = pa.prerelease[i];
    const ib = pb.prerelease[i];
    if (ia === undefined) return -1;
    if (ib === undefined) return 1;
    const aNum = /^\d+$/.test(ia);
    const bNum = /^\d+$/.test(ib);
    if (aNum && bNum) {
      const diff = Number(ia) - Number(ib);
      if (diff !== 0) return diff;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ia !== ib) {
      return ia < ib ? -1 : 1;
    }
  }
  return 0;
}

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: readonly string[], label: string): void {
  const set = new Set(allowed);
  for (const key of Object.keys(obj)) {
    if (!set.has(key)) {
      throw new Error(`${label} contains unexpected property "${key}".`);
    }
  }
}

function assertIsoDateTime(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) {
    throw new Error(`${label} must be an ISO 8601 date-time string.`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new Error(`${label} is not a valid date-time.`);
  }
  return value;
}

function assertHttpUri(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new Error(`${label} must be a URI string.`);
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${label} is not a valid URI.`);
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`${label} must use https or http.`);
  }
  return value;
}

function assertBase64(value: unknown, label: string, minLength = 1, maxLength = Infinity): string {
  if (
    typeof value !== "string" ||
    value.length < minLength ||
    value.length > maxLength ||
    value.length % 4 !== 0 ||
    !BASE64_RE.test(value)
  ) {
    throw new Error(`${label} must be a valid base64 string.`);
  }
  return value;
}

export function parseHybridPublicKeys(value: unknown, label = "publicKeys"): HybridPublicKeys {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(obj, ["ed25519SpkiBase64", "mldsa65SpkiBase64"], label);
  const ed25519SpkiBase64 = assertBase64(obj.ed25519SpkiBase64, `${label}.ed25519SpkiBase64`, 56, 64);
  const mldsa65SpkiBase64 = assertBase64(obj.mldsa65SpkiBase64, `${label}.mldsa65SpkiBase64`, 2600, 2700);
  return { ed25519SpkiBase64, mldsa65SpkiBase64 };
}

export function parseHybridSignatures(value: unknown, label = "signatures"): HybridSignatures {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(obj, ["ed25519", "mldsa65"], label);
  const ed25519 = assertBase64(obj.ed25519, `${label}.ed25519`, 80, 96);
  const mldsa65 = assertBase64(obj.mldsa65, `${label}.mldsa65`, 4400, 4424);
  return { ed25519, mldsa65 };
}

/** Validates a minnex.signing-cert/1 certificate document. */
export function parseSigningCert(value: unknown, label = "signingCert"): ReleaseSigningCert {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(
    obj,
    ["format", "keyId", "issuerRootKeyId", "purpose", "notBefore", "notAfter", "publicKeys", "signatures"],
    label,
  );
  if (obj.format !== SIGNING_CERT_FORMAT) {
    throw new Error(`${label}.format must be "${SIGNING_CERT_FORMAT}".`);
  }
  if (typeof obj.keyId !== "string" || !RELEASE_KEY_ID_RE.test(obj.keyId)) {
    throw new Error(`${label}.keyId must match release-YYYY-vN or timestamp-YYYY-vN.`);
  }
  if (typeof obj.issuerRootKeyId !== "string" || !ROOT_KEY_ID_RE.test(obj.issuerRootKeyId)) {
    throw new Error(`${label}.issuerRootKeyId must match root-YYYY-vN.`);
  }
  if (typeof obj.purpose !== "string" || !(SIGNING_CERT_PURPOSES as readonly string[]).includes(obj.purpose)) {
    throw new Error(`${label}.purpose must be one of: ${SIGNING_CERT_PURPOSES.join(", ")}.`);
  }
  const notBefore = assertIsoDateTime(obj.notBefore, `${label}.notBefore`);
  const notAfter = assertIsoDateTime(obj.notAfter, `${label}.notAfter`);
  const spanMs = Date.parse(notAfter) - Date.parse(notBefore);
  if (spanMs <= 0) {
    throw new Error(`${label}.notAfter must be later than notBefore.`);
  }
  if (spanMs > MAX_CERT_VALIDITY_MS) {
    throw new Error(`${label} validity window exceeds 370 days.`);
  }
  const publicKeys = parseHybridPublicKeys(obj.publicKeys, `${label}.publicKeys`);
  const signatures = parseHybridSignatures(obj.signatures, `${label}.signatures`);
  return {
    format: SIGNING_CERT_FORMAT,
    keyId: obj.keyId,
    issuerRootKeyId: obj.issuerRootKeyId,
    purpose: obj.purpose as SigningCertPurpose,
    notBefore,
    notAfter,
    publicKeys,
    signatures,
  };
}

/** Validates a minnex.key-revocation/1 ledger document. */
export function parseKeyRevocationList(value: unknown, label = "revocations"): KeyRevocationList {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(
    obj,
    ["format", "issuerRootKeyId", "sequence", "publishedAt", "expiresAt", "revokedKeys", "signatures"],
    label,
  );
  if (obj.format !== KEY_REVOCATION_FORMAT) {
    throw new Error(`${label}.format must be "${KEY_REVOCATION_FORMAT}".`);
  }
  if (typeof obj.issuerRootKeyId !== "string" || !ROOT_KEY_ID_RE.test(obj.issuerRootKeyId)) {
    throw new Error(`${label}.issuerRootKeyId must match root-YYYY-vN.`);
  }
  if (typeof obj.sequence !== "number" || !Number.isInteger(obj.sequence) || obj.sequence < 1) {
    throw new Error(`${label}.sequence must be an integer >= 1.`);
  }
  const publishedAt = assertIsoDateTime(obj.publishedAt, `${label}.publishedAt`);
  let expiresAt: string | undefined;
  if (obj.expiresAt !== undefined) {
    expiresAt = assertIsoDateTime(obj.expiresAt, `${label}.expiresAt`);
    if (Date.parse(expiresAt) <= Date.parse(publishedAt)) {
      throw new Error(`${label}.expiresAt must be later than publishedAt.`);
    }
  }
  if (!Array.isArray(obj.revokedKeys)) {
    throw new Error(`${label}.revokedKeys must be an array.`);
  }
  const revokedKeys: RevokedKeyEntry[] = obj.revokedKeys.map((item, idx) => {
    const entry = asPlainObject(item, `${label}.revokedKeys[${idx}]`);
    assertAllowedKeys(entry, ["keyId", "revokedAt", "reason"], `${label}.revokedKeys[${idx}]`);
    if (typeof entry.keyId !== "string" || entry.keyId.trim() === "") {
      throw new Error(`${label}.revokedKeys[${idx}].keyId must be a non-empty string.`);
    }
    const revokedAt = assertIsoDateTime(entry.revokedAt, `${label}.revokedKeys[${idx}].revokedAt`);
    if (typeof entry.reason !== "string" || !(REVOCATION_REASONS as readonly string[]).includes(entry.reason)) {
      throw new Error(`${label}.revokedKeys[${idx}].reason must be one of: ${REVOCATION_REASONS.join(", ")}.`);
    }
    return {
      keyId: entry.keyId,
      revokedAt,
      reason: entry.reason as RevocationReason,
    };
  });
  const signatures = parseHybridSignatures(obj.signatures, `${label}.signatures`);
  return {
    format: KEY_REVOCATION_FORMAT,
    issuerRootKeyId: obj.issuerRootKeyId,
    sequence: obj.sequence,
    publishedAt,
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    revokedKeys,
    signatures,
  };
}

function parseSchemaVersionMap(value: unknown, min: number, label: string): Record<string, number> {
  const obj = asPlainObject(value, label);
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v !== "number" || !Number.isInteger(v) || v < min) {
      throw new Error(`${label}.${k} must be an integer >= ${min}.`);
    }
    out[k] = v;
  }
  return out;
}

/** Validates a minnex.release-manifest/1 document (releases/vX.Y.Z.json). */
export function parseReleaseManifest(value: unknown, label = "releaseManifest"): ReleaseManifest {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(
    obj,
    [
      "format",
      "app",
      "version",
      "channel",
      "releasedAt",
      "category",
      "platforms",
      "summary",
      "security",
      "migration",
      "manualInstallBelowVersion",
      "manualReason",
      "wireProtocolVersion",
      "minCompatibleHostVersion",
      "maxCompatibleHostVersion",
    ],
    label,
  );
  if (obj.format !== RELEASE_MANIFEST_FORMAT) {
    throw new Error(`${label}.format must be "${RELEASE_MANIFEST_FORMAT}".`);
  }
  if (typeof obj.app !== "string" || !APP_ID_RE.test(obj.app)) {
    throw new Error(`${label}.app must be lowercase letters and digits.`);
  }
  if (!isValidSemver(obj.version)) {
    throw new Error(`${label}.version must be a valid semantic version.`);
  }
  if (obj.channel !== "latest" && obj.channel !== "beta") {
    throw new Error(`${label}.channel must be "latest" or "beta".`);
  }
  const releasedAt = assertIsoDateTime(obj.releasedAt, `${label}.releasedAt`);
  if (typeof obj.category !== "string" || !(UPDATE_CATEGORIES as readonly string[]).includes(obj.category)) {
    throw new Error(`${label}.category must be one of: ${UPDATE_CATEGORIES.join(", ")}.`);
  }
  const category = obj.category as UpdateCategory;
  if (!Array.isArray(obj.platforms) || obj.platforms.length === 0) {
    throw new Error(`${label}.platforms must be a non-empty array.`);
  }
  const platforms: UpdatePlatform[] = obj.platforms.map((p, i) => {
    if (typeof p !== "string" || !(UPDATE_PLATFORMS as readonly string[]).includes(p)) {
      throw new Error(`${label}.platforms[${i}] is invalid: "${String(p)}".`);
    }
    return p as UpdatePlatform;
  });
  if (typeof obj.summary !== "string" || obj.summary.length < 8 || obj.summary.length > 200) {
    throw new Error(`${label}.summary must be a string between 8 and 200 characters.`);
  }
  if (typeof obj.wireProtocolVersion !== "number" || !Number.isInteger(obj.wireProtocolVersion) || obj.wireProtocolVersion < 1) {
    throw new Error(`${label}.wireProtocolVersion must be an integer >= 1.`);
  }

  let security: ReleaseSecurityMeta | null | undefined = undefined;
  if (obj.security !== undefined) {
    if (obj.security === null) {
      security = null;
    } else {
      const sec = asPlainObject(obj.security, `${label}.security`);
      assertAllowedKeys(sec, ["scope", "advisoryId", "pauseSurfaceUntilUpdated"], `${label}.security`);
      if (typeof sec.scope !== "string" || !(SECURITY_SCOPES as readonly string[]).includes(sec.scope)) {
        throw new Error(`${label}.security.scope must be one of: ${SECURITY_SCOPES.join(", ")}.`);
      }
      if (typeof sec.pauseSurfaceUntilUpdated !== "boolean") {
        throw new Error(`${label}.security.pauseSurfaceUntilUpdated must be a boolean.`);
      }
      if (sec.advisoryId !== undefined) {
        if (typeof sec.advisoryId !== "string" || !ADVISORY_ID_RE.test(sec.advisoryId)) {
          throw new Error(`${label}.security.advisoryId must match GHSA-..., CVE-..., or MINNEX-SA-...`);
        }
      }
      security = {
        scope: sec.scope as SecurityScope,
        ...(sec.advisoryId !== undefined ? { advisoryId: sec.advisoryId } : {}),
        pauseSurfaceUntilUpdated: sec.pauseSurfaceUntilUpdated,
      };
    }
  }

  let migration: ReleaseMigrationMeta | null | undefined = undefined;
  if (obj.migration !== undefined) {
    if (obj.migration === null) {
      migration = null;
    } else {
      const mig = asPlainObject(obj.migration, `${label}.migration`);
      assertAllowedKeys(
        mig,
        ["fromSchemaVersions", "toSchemaVersions", "estimatedDurationSeconds", "description", "downgradeSupported"],
        `${label}.migration`,
      );
      const fromSchemaVersions = parseSchemaVersionMap(mig.fromSchemaVersions, 0, `${label}.migration.fromSchemaVersions`);
      const toSchemaVersions = parseSchemaVersionMap(mig.toSchemaVersions, 1, `${label}.migration.toSchemaVersions`);
      if (
        typeof mig.estimatedDurationSeconds !== "number" ||
        !Number.isInteger(mig.estimatedDurationSeconds) ||
        mig.estimatedDurationSeconds < 1 ||
        mig.estimatedDurationSeconds > 3600
      ) {
        throw new Error(`${label}.migration.estimatedDurationSeconds must be an integer between 1 and 3600.`);
      }
      if (typeof mig.description !== "string" || mig.description.length < 10 || mig.description.length > 240) {
        throw new Error(`${label}.migration.description must be a string between 10 and 240 characters.`);
      }
      if (mig.downgradeSupported !== false) {
        throw new Error(`${label}.migration.downgradeSupported must be false.`);
      }
      migration = {
        fromSchemaVersions,
        toSchemaVersions,
        estimatedDurationSeconds: mig.estimatedDurationSeconds,
        description: mig.description,
        downgradeSupported: false,
      };
    }
  }

  let manualInstallBelowVersion: string | null | undefined = undefined;
  if (obj.manualInstallBelowVersion !== undefined) {
    if (obj.manualInstallBelowVersion === null) manualInstallBelowVersion = null;
    else if (isValidSemver(obj.manualInstallBelowVersion)) manualInstallBelowVersion = obj.manualInstallBelowVersion;
    else throw new Error(`${label}.manualInstallBelowVersion must be a valid semantic version or null.`);
  }

  let manualReason: string | null | undefined = undefined;
  if (obj.manualReason !== undefined) {
    if (obj.manualReason === null) manualReason = null;
    else if (typeof obj.manualReason === "string" && obj.manualReason.length <= 200) manualReason = obj.manualReason;
    else throw new Error(`${label}.manualReason must be a string of at most 200 characters or null.`);
  }

  let minCompatibleHostVersion: string | null | undefined = undefined;
  if (obj.minCompatibleHostVersion !== undefined) {
    if (obj.minCompatibleHostVersion === null) minCompatibleHostVersion = null;
    else if (isValidSemver(obj.minCompatibleHostVersion)) minCompatibleHostVersion = obj.minCompatibleHostVersion;
    else throw new Error(`${label}.minCompatibleHostVersion must be a valid semantic version or null.`);
  }

  let maxCompatibleHostVersion: string | null | undefined = undefined;
  if (obj.maxCompatibleHostVersion !== undefined) {
    if (obj.maxCompatibleHostVersion === null) maxCompatibleHostVersion = null;
    else if (isValidSemver(obj.maxCompatibleHostVersion)) maxCompatibleHostVersion = obj.maxCompatibleHostVersion;
    else throw new Error(`${label}.maxCompatibleHostVersion must be a valid semantic version or null.`);
  }

  // Conditional category invariants (allOf).
  if (category === "security" && !security) {
    throw new Error(`${label}: category "security" requires a non-null security object.`);
  }
  if (category === "migration" && !migration) {
    throw new Error(`${label}: category "migration" requires a non-null migration object.`);
  }
  if (category === "manual") {
    if (!manualInstallBelowVersion) {
      throw new Error(`${label}: category "manual" requires manualInstallBelowVersion.`);
    }
    if (!manualReason || manualReason.length < 8) {
      throw new Error(`${label}: category "manual" requires manualReason (at least 8 characters).`);
    }
  }

  return {
    format: RELEASE_MANIFEST_FORMAT,
    app: obj.app,
    version: obj.version,
    channel: obj.channel,
    releasedAt,
    category,
    platforms,
    summary: obj.summary,
    ...(security !== undefined ? { security } : {}),
    ...(migration !== undefined ? { migration } : {}),
    ...(manualInstallBelowVersion !== undefined ? { manualInstallBelowVersion } : {}),
    ...(manualReason !== undefined ? { manualReason } : {}),
    wireProtocolVersion: obj.wireProtocolVersion,
    ...(minCompatibleHostVersion !== undefined ? { minCompatibleHostVersion } : {}),
    ...(maxCompatibleHostVersion !== undefined ? { maxCompatibleHostVersion } : {}),
  };
}

function parseArtifactEntry(value: unknown, label: string): FeedArtifactEntry {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(
    obj,
    ["filename", "url", "sizeBytes", "sha256", "sha512", "blockmapUrl", "blockmapSha256", "updaterManifestUrl"],
    label,
  );
  if (typeof obj.filename !== "string" || obj.filename.trim() === "" || obj.filename.includes("/") || obj.filename.includes("\\") || obj.filename.includes("..")) {
    throw new Error(`${label}.filename must be a safe basename.`);
  }
  const url = assertHttpUri(obj.url, `${label}.url`);
  if (typeof obj.sizeBytes !== "number" || !Number.isInteger(obj.sizeBytes) || obj.sizeBytes < 1) {
    throw new Error(`${label}.sizeBytes must be an integer >= 1.`);
  }
  if (typeof obj.sha256 !== "string" || !SHA256_RE.test(obj.sha256)) {
    throw new Error(`${label}.sha256 must be 64 lowercase hex characters.`);
  }
  const out: FeedArtifactEntry = {
    filename: obj.filename,
    url,
    sizeBytes: obj.sizeBytes,
    sha256: obj.sha256,
  };
  if (obj.sha512 !== undefined) {
    if (typeof obj.sha512 !== "string" || obj.sha512.length === 0) {
      throw new Error(`${label}.sha512 must be a non-empty string.`);
    }
    out.sha512 = obj.sha512;
  }
  if (obj.blockmapUrl !== undefined) {
    out.blockmapUrl = obj.blockmapUrl === null ? null : assertHttpUri(obj.blockmapUrl, `${label}.blockmapUrl`);
  }
  if (obj.blockmapSha256 !== undefined) {
    if (obj.blockmapSha256 === null) out.blockmapSha256 = null;
    else if (typeof obj.blockmapSha256 === "string" && SHA256_RE.test(obj.blockmapSha256)) out.blockmapSha256 = obj.blockmapSha256;
    else throw new Error(`${label}.blockmapSha256 must be 64 lowercase hex characters or null.`);
  }
  if (obj.updaterManifestUrl !== undefined) {
    out.updaterManifestUrl = obj.updaterManifestUrl === null ? null : assertHttpUri(obj.updaterManifestUrl, `${label}.updaterManifestUrl`);
  }
  return out;
}

/** Validates a channel head (version, primary target artifacts, and optional sibling additionalArtifacts). */
export function parseFeedChannelHead(value: unknown, label = "channelHead"): FeedChannelHead {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(obj, ["version", "artifacts", "additionalArtifacts"], label);
  if (!isValidSemver(obj.version)) {
    throw new Error(`${label}.version must be a valid semantic version.`);
  }
  const rawArtifacts = asPlainObject(obj.artifacts, `${label}.artifacts`);
  const artifacts: Record<string, FeedArtifactEntry> = {};
  const seenFilenames = new Set<string>();
  for (const [key, entry] of Object.entries(rawArtifacts)) {
    const parsed = parseArtifactEntry(entry, `${label}.artifacts[${key}]`);
    if (seenFilenames.has(parsed.filename)) {
      throw new Error(`${label}.artifacts[${key}] duplicates artifact filename "${parsed.filename}".`);
    }
    seenFilenames.add(parsed.filename);
    artifacts[key] = parsed;
  }

  let additionalArtifacts: FeedArtifactEntry[] | undefined;
  if (obj.additionalArtifacts !== undefined) {
    if (!Array.isArray(obj.additionalArtifacts)) {
      throw new Error(`${label}.additionalArtifacts must be an array.`);
    }
    additionalArtifacts = obj.additionalArtifacts.map((entry, idx) => {
      const parsed = parseArtifactEntry(entry, `${label}.additionalArtifacts[${idx}]`);
      if (seenFilenames.has(parsed.filename)) {
        throw new Error(`${label}.additionalArtifacts[${idx}] duplicates artifact filename "${parsed.filename}".`);
      }
      seenFilenames.add(parsed.filename);
      return parsed;
    });
  }

  return {
    version: obj.version,
    artifacts,
    ...(additionalArtifacts !== undefined ? { additionalArtifacts } : {}),
  };
}

/** Validates a signed minnex.update-feed/1 document (minnex-update.json). */
export function parseUpdateFeedDocument(value: unknown, label = "updateFeed"): UpdateFeedDocument {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(
    obj,
    [
      "format",
      "app",
      "feedSequence",
      "publishedAt",
      "expiresAt",
      "revocationsUrl",
      "channels",
      "releases",
      "signingCert",
      "signatures",
    ],
    label,
  );
  if (obj.format !== UPDATE_FEED_FORMAT) {
    throw new Error(`${label}.format must be "${UPDATE_FEED_FORMAT}".`);
  }
  if (typeof obj.app !== "string" || !APP_ID_RE.test(obj.app)) {
    throw new Error(`${label}.app must be lowercase letters and digits.`);
  }
  if (typeof obj.feedSequence !== "number" || !Number.isInteger(obj.feedSequence) || obj.feedSequence < 1) {
    throw new Error(`${label}.feedSequence must be an integer >= 1.`);
  }
  const publishedAt = assertIsoDateTime(obj.publishedAt, `${label}.publishedAt`);
  let expiresAt: string | undefined;
  if (obj.expiresAt !== undefined) {
    expiresAt = assertIsoDateTime(obj.expiresAt, `${label}.expiresAt`);
    const spanMs = Date.parse(expiresAt) - Date.parse(publishedAt);
    if (spanMs <= 0) {
      throw new Error(`${label}.expiresAt must be later than publishedAt.`);
    }
    if (spanMs > MAX_FEED_VALIDITY_MS) {
      throw new Error(`${label} validity window exceeds ${MAX_FEED_VALIDITY_DAYS} days.`);
    }
  }
  const revocationsUrl = assertHttpUri(obj.revocationsUrl, `${label}.revocationsUrl`);
  const channelsObj = asPlainObject(obj.channels, `${label}.channels`);
  assertAllowedKeys(channelsObj, ["latest", "beta"], `${label}.channels`);
  const latest = parseFeedChannelHead(channelsObj.latest, `${label}.channels.latest`);
  const beta = channelsObj.beta !== undefined ? parseFeedChannelHead(channelsObj.beta, `${label}.channels.beta`) : undefined;
  if (!Array.isArray(obj.releases) || obj.releases.length === 0) {
    throw new Error(`${label}.releases must be a non-empty array.`);
  }
  const releases = obj.releases.map((item, idx) => {
    const manifest = parseReleaseManifest(item, `${label}.releases[${idx}]`);
    if (manifest.app !== obj.app) {
      throw new Error(`${label}.releases[${idx}].app "${manifest.app}" disagrees with feed app "${obj.app}".`);
    }
    return manifest;
  });
  const signingCert = parseSigningCert(obj.signingCert, `${label}.signingCert`);
  const signatures = parseHybridSignatures(obj.signatures, `${label}.signatures`);
  return {
    format: UPDATE_FEED_FORMAT,
    app: obj.app,
    feedSequence: obj.feedSequence,
    publishedAt,
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    revocationsUrl,
    channels: { latest, ...(beta ? { beta } : {}) },
    releases,
    signingCert,
    signatures,
  };
}

function parseTimestampDescriptor(value: unknown, label: string): UpdateTimestampDescriptor {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(obj, ["sequence", "sha256", "sizeBytes"], label);
  if (typeof obj.sequence !== "number" || !Number.isInteger(obj.sequence) || obj.sequence < 1) {
    throw new Error(`${label}.sequence must be an integer >= 1.`);
  }
  if (typeof obj.sha256 !== "string" || !SHA256_RE.test(obj.sha256)) {
    throw new Error(`${label}.sha256 must be 64 lowercase hex characters.`);
  }
  if (typeof obj.sizeBytes !== "number" || !Number.isInteger(obj.sizeBytes) || obj.sizeBytes < 1) {
    throw new Error(`${label}.sizeBytes must be an integer >= 1.`);
  }
  return { sequence: obj.sequence, sha256: obj.sha256, sizeBytes: obj.sizeBytes };
}

/** Validates a signed TUF-style minnex.update-timestamp/1 document (timestamp.json). */
export function parseUpdateTimestampDocument(value: unknown, label = "updateTimestamp"): UpdateTimestampDocument {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(
    obj,
    [
      "format",
      "app",
      "timestampSequence",
      "publishedAt",
      "expiresAt",
      "feed",
      "revocations",
      "signingCert",
      "signatures",
    ],
    label,
  );
  if (obj.format !== UPDATE_TIMESTAMP_FORMAT) {
    throw new Error(`${label}.format must be "${UPDATE_TIMESTAMP_FORMAT}".`);
  }
  if (typeof obj.app !== "string" || !APP_ID_RE.test(obj.app)) {
    throw new Error(`${label}.app must be lowercase letters and digits.`);
  }
  if (typeof obj.timestampSequence !== "number" || !Number.isInteger(obj.timestampSequence) || obj.timestampSequence < 1) {
    throw new Error(`${label}.timestampSequence must be an integer >= 1.`);
  }
  const publishedAt = assertIsoDateTime(obj.publishedAt, `${label}.publishedAt`);
  const expiresAt = assertIsoDateTime(obj.expiresAt, `${label}.expiresAt`);
  const spanMs = Date.parse(expiresAt) - Date.parse(publishedAt);
  if (spanMs <= 0) {
    throw new Error(`${label}.expiresAt must be later than publishedAt.`);
  }
  if (spanMs > MAX_TIMESTAMP_VALIDITY_MS) {
    throw new Error(`${label} validity window exceeds ${MAX_TIMESTAMP_VALIDITY_DAYS} days.`);
  }
  const feed = parseTimestampDescriptor(obj.feed, `${label}.feed`);
  const revocations = parseTimestampDescriptor(obj.revocations, `${label}.revocations`);
  const signingCert = parseSigningCert(obj.signingCert, `${label}.signingCert`);
  const signatures = parseHybridSignatures(obj.signatures, `${label}.signatures`);
  return {
    format: UPDATE_TIMESTAMP_FORMAT,
    app: obj.app,
    timestampSequence: obj.timestampSequence,
    publishedAt,
    expiresAt,
    feed,
    revocations,
    signingCert,
    signatures,
  };
}

/** Validates a baked-in runtime update policy document (minnex.update-policy/1). */
export function parseUpdatePolicy(value: unknown, label = "updatePolicy"): UpdatePolicyDocument {
  const obj = asPlainObject(value, label);
  assertAllowedKeys(obj, ["format", "app", "stage", "feedUrl", "revocationsUrl", "timestampUrl"], label);
  if (obj.format !== UPDATE_POLICY_FORMAT) {
    throw new Error(`${label}.format must be "${UPDATE_POLICY_FORMAT}".`);
  }
  if (typeof obj.app !== "string" || !APP_ID_RE.test(obj.app)) {
    throw new Error(`${label}.app must be lowercase letters and digits.`);
  }
  if (obj.stage !== 0 && obj.stage !== 1) {
    throw new Error(`${label}.stage must be 0 or 1.`);
  }
  const feedUrl = assertHttpUri(obj.feedUrl, `${label}.feedUrl`);
  const revocationsUrl = assertHttpUri(obj.revocationsUrl, `${label}.revocationsUrl`);
  const timestampUrl = assertHttpUri(obj.timestampUrl, `${label}.timestampUrl`);
  return {
    format: UPDATE_POLICY_FORMAT,
    app: obj.app,
    stage: obj.stage,
    feedUrl,
    revocationsUrl,
    timestampUrl,
  };
}

/** Default minnex.updates/2 settings state for an installed app version. */
export function defaultUpdateSettingsV2(version: string): UpdateSettingsV2 {
  const channel: UpdateFeedChannel = /^\d+\.\d+\.\d+-[0-9A-Za-z]/.test(version) ? "beta" : "latest";
  return {
    schema: UPDATE_SETTINGS_SCHEMA_V2,
    enabled: true,
    channel,
    lastCheckedAt: null,
    lastFeedSequence: 0,
    lastFeedSha256: null,
    lastRevocationSequence: 0,
    lastRevocationSha256: null,
    lastTimestampSequence: 0,
    lastTimestampSha256: null,
    cachedRevokedKeyIds: [],
    cachedRevocationsVerifiedAt: null,
    initialCheckSent: false,
    rolledBackVersions: {},
    pausedSurfaces: [],
  };
}

/**
 * Parses a minnex.updates/2 JSON object and cleanly migrates minnex.updates/1 (and earlier v2) objects
 * while preserving user preferences (`enabled` and `channel`).
 */
export function parseUpdateSettingsV2(value: unknown, fallbackVersion: string): UpdateSettingsV2 {
  const defaults = defaultUpdateSettingsV2(fallbackVersion);
  const obj = asPlainObject(value, "updates.json");
  if (obj.schema !== UPDATE_SETTINGS_SCHEMA_V1 && obj.schema !== UPDATE_SETTINGS_SCHEMA_V2) {
    throw new Error(`Unsupported updates.json schema "${String(obj.schema)}".`);
  }
  const enabled = typeof obj.enabled === "boolean" ? obj.enabled : defaults.enabled;
  const channel: UpdateFeedChannel = obj.channel === "latest" || obj.channel === "beta" ? obj.channel : defaults.channel;
  if (obj.schema === UPDATE_SETTINGS_SCHEMA_V1) {
    return {
      ...defaults,
      enabled,
      channel,
    };
  }
  const lastCheckedAt =
    typeof obj.lastCheckedAt === "string" && Number.isFinite(Date.parse(obj.lastCheckedAt)) ? obj.lastCheckedAt : null;
  const lastFeedSequence =
    typeof obj.lastFeedSequence === "number" && Number.isInteger(obj.lastFeedSequence) && obj.lastFeedSequence >= 0
      ? obj.lastFeedSequence
      : 0;
  const lastFeedSha256 = typeof obj.lastFeedSha256 === "string" && SHA256_RE.test(obj.lastFeedSha256) ? obj.lastFeedSha256 : null;
  const lastRevocationSequence =
    typeof obj.lastRevocationSequence === "number" && Number.isInteger(obj.lastRevocationSequence) && obj.lastRevocationSequence >= 0
      ? obj.lastRevocationSequence
      : 0;
  const lastRevocationSha256 =
    typeof obj.lastRevocationSha256 === "string" && SHA256_RE.test(obj.lastRevocationSha256) ? obj.lastRevocationSha256 : null;
  const lastTimestampSequence =
    typeof obj.lastTimestampSequence === "number" && Number.isInteger(obj.lastTimestampSequence) && obj.lastTimestampSequence >= 0
      ? obj.lastTimestampSequence
      : 0;
  const lastTimestampSha256 =
    typeof obj.lastTimestampSha256 === "string" && SHA256_RE.test(obj.lastTimestampSha256) ? obj.lastTimestampSha256 : null;
  const cachedRevokedKeyIds: string[] = [];
  if (Array.isArray(obj.cachedRevokedKeyIds)) {
    const seen = new Set<string>();
    for (const item of obj.cachedRevokedKeyIds) {
      if (typeof item === "string" && item.trim() !== "" && !seen.has(item)) {
        seen.add(item);
        cachedRevokedKeyIds.push(item);
      }
    }
  }
  const cachedRevocationsVerifiedAt =
    typeof obj.cachedRevocationsVerifiedAt === "string" && Number.isFinite(Date.parse(obj.cachedRevocationsVerifiedAt))
      ? obj.cachedRevocationsVerifiedAt
      : null;
  const initialCheckSent = typeof obj.initialCheckSent === "boolean" ? obj.initialCheckSent : false;

  const rolledBackVersions: Record<string, RolledBackVersionRecord> = {};
  if (obj.rolledBackVersions && typeof obj.rolledBackVersions === "object" && !Array.isArray(obj.rolledBackVersions)) {
    for (const [ver, rec] of Object.entries(obj.rolledBackVersions as Record<string, unknown>)) {
      if (!isValidSemver(ver) || !rec || typeof rec !== "object" || Array.isArray(rec)) continue;
      const r = rec as Record<string, unknown>;
      if (typeof r.fromVersion === "string" && typeof r.rolledBackAt === "string" && typeof r.reason === "string") {
        rolledBackVersions[ver] = {
          fromVersion: r.fromVersion,
          rolledBackAt: r.rolledBackAt,
          reason: r.reason,
        };
      }
    }
  }

  const pausedSurfaces: PausedSurfaceRecord[] = [];
  if (Array.isArray(obj.pausedSurfaces)) {
    for (const item of obj.pausedSurfaces) {
      if (!item || typeof item !== "object" || Array.isArray(item)) continue;
      const p = item as Record<string, unknown>;
      if ((p.scope === "network" || p.scope === "node") && typeof p.requiredVersion === "string" && isValidSemver(p.requiredVersion)) {
        pausedSurfaces.push({
          scope: p.scope,
          requiredVersion: p.requiredVersion,
          ...(typeof p.advisoryId === "string" ? { advisoryId: p.advisoryId } : {}),
        });
      }
    }
  }

  return {
    schema: UPDATE_SETTINGS_SCHEMA_V2,
    enabled,
    channel,
    lastCheckedAt,
    lastFeedSequence,
    lastFeedSha256,
    lastRevocationSequence,
    lastRevocationSha256,
    lastTimestampSequence,
    lastTimestampSha256,
    cachedRevokedKeyIds,
    cachedRevocationsVerifiedAt,
    initialCheckSent,
    rolledBackVersions,
    pausedSurfaces,
  };
}
