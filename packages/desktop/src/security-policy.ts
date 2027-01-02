import { createHash } from "node:crypto";

/**
 * Common Zero-Trust Security Policy & Authorization Engine (`M-zero-trust-capabilities-and-lifecycle`).
 *
 * Pure, side-effect-free TypeScript implementation with zero Electron imports so it can be shared
 * identically across the Electron desktop shell, Node.js app boundaries, build tooling, and tests.
 * Verified bit-for-bit against `zero-trust-policy-conformance.json`.
 */

export const SECURITY_POLICY_FORMAT = "minnex.security-policy/1" as const;
export const DEVICE_GRANTS_FORMAT = "minnex.device-grants/1" as const;

export const DATA_CATEGORIES = [
  "media_vision",
  "maps_places",
  "public_corpus",
  "personal_notes",
  "correspondence",
  "financial",
  "health_medical",
] as const;

export type DataCategory = (typeof DATA_CATEGORIES)[number];

export const DEFAULT_LOCAL_ONLY_CATEGORIES: readonly DataCategory[] = ["health_medical"] as const;

export const HOST_CAPABILITIES = [
  "runLocal",
  "sendCompute",
  "acceptCompute",
  "shareApps",
  "allowRemoteAdmin",
] as const;

export type HostCapabilityId = (typeof HOST_CAPABILITIES)[number];

export const GRANT_TYPES = [
  "app:view",
  "app:edit",
  "compute:submit",
  "admin:update",
] as const;

export type GrantType = (typeof GRANT_TYPES)[number];

export const DEVICE_KINDS = ["browser", "mobile-browser", "desktop", "node"] as const;
export type DeviceKind = (typeof DEVICE_KINDS)[number];

export const DEVICE_MIGRATION_STATES = [
  "explicit",
  "legacy-migrated",
  "legacy-pending-confirmation",
] as const;
export type DeviceMigrationState = (typeof DEVICE_MIGRATION_STATES)[number];

export const INVITE_USAGE_MODES = ["single_use", "multi_device_window"] as const;
export type InviteUsageMode = (typeof INVITE_USAGE_MODES)[number];

export const PAIRING_RESPONSE_HEADERS = Object.freeze({
  "cache-control": "no-store",
  pragma: "no-cache",
  "referrer-policy": "no-referrer",
} as const);

const CANONICAL_DATA_CATEGORY_SET: ReadonlySet<string> = new Set(DATA_CATEGORIES);
const DEVICE_KIND_SET: ReadonlySet<string> = new Set(DEVICE_KINDS);
const MIGRATION_STATE_SET: ReadonlySet<string> = new Set(DEVICE_MIGRATION_STATES);

const APP_ID_RE = /^[a-z][a-z0-9]*$/;
const LIBRARY_ID_RE = /^[A-Za-z0-9._-]{1,120}$/;
const SHARE_KEY_RE = /^[a-z][a-z0-9]*(?::[A-Za-z0-9._-]{1,120})?$/;
const PEER_ID_RE = /^[A-Za-z0-9._-]{1,80}$/;
const DEVICE_ID_RE = /^dev_[0-9a-f]{16}$/;
const GRANT_ID_RE = /^grt_[0-9a-f]{16}$/;
const TOKEN_SHA256_RE = /^[0-9a-f]{64}$/;
const ISO_DATETIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const SECRET_QUERY_PARAMS = new Set(["code", "token", "secret", "pairingcode", "pairing_code"]);
const RESERVED_RECORD_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const CONTROL_OR_BACKSLASH_RE = /[\x00-\x1f\x7f\\]/;
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const PERCENT_ESCAPE_RE = /%[0-9a-fA-F]{2}/;
const PERCENT_ESCAPE_RUN_RE = /(?:%[0-9a-fA-F]{2})+/g;
const MALFORMED_PERCENT_RE = /%(?![0-9a-fA-F]{2})/;

// ---------- Schema Types ----------

export type AppAllowlist = "*" | string[];
export type CategoryAllowlist = "*" | DataCategory[];

export interface ShareAppEntry {
  enabled: boolean;
  app: string;
  libraryId?: string | null;
  allowEdits: boolean;
  shareGeneration: number;
}

export interface TransportPolicy {
  requireHttps: true;
  tailscaleEnabled: boolean;
  tailscaleOnly: boolean;
  bindAddress?: string | null;
  port?: number | null;
  tlsCertPath?: string | null;
  tlsKeyPath?: string | null;
}

export interface OutboundPeerPolicy {
  peerId: string;
  label: string;
  enabled: boolean;
  allowedApps: AppAllowlist;
  allowedDataCategories: CategoryAllowlist;
  deniedDataCategories?: DataCategory[];
  peerGeneration: number;
}

export interface SecurityPolicyCapabilities {
  runLocal: { enabled: true };
  sendCompute: {
    enabled: boolean;
    localOnlyCategories: DataCategory[];
  };
  acceptCompute: {
    enabled: boolean;
    allowedApps: AppAllowlist;
    allowedDataCategories: CategoryAllowlist;
  };
  shareApps: Record<string, ShareAppEntry>;
  allowRemoteAdmin: { enabled: boolean };
}

export interface SecurityPolicyDocument {
  format: typeof SECURITY_POLICY_FORMAT;
  policyVersion: number;
  capabilities: SecurityPolicyCapabilities;
  transport: TransportPolicy;
  outboundPeers: Record<string, OutboundPeerPolicy>;
}

export type SecurityPolicy = SecurityPolicyDocument;

export type SecurityPolicyErrorCode =
  | "invalid_policy"
  | "https_required"
  | "policy_version_conflict";

export class SecurityPolicyError extends Error {
  override name = "SecurityPolicyError";
  readonly code: SecurityPolicyErrorCode;
  readonly status: 400 | 409;
  readonly field?: string;

  constructor(
    message: string,
    options: {
      code?: SecurityPolicyErrorCode;
      status?: 400 | 409;
      field?: string;
    } = {},
  ) {
    super(message);
    this.code = options.code ?? "invalid_policy";
    this.status = options.status ?? (this.code === "policy_version_conflict" ? 409 : 400);
    if (options.field !== undefined) {
      this.field = options.field;
    }
  }
}

export interface ShareAppPatchEntry {
  enabled: boolean;
  app: string;
  libraryId?: string | null;
  allowEdits: boolean;
  shareGeneration?: number;
}

export interface OutboundPeerPatchEntry {
  peerId: string;
  label: string;
  enabled: boolean;
  allowedApps: AppAllowlist;
  allowedDataCategories: CategoryAllowlist;
  deniedDataCategories?: DataCategory[];
  peerGeneration?: number;
}

export interface TransportPolicyPatch {
  requireHttps?: true;
  tailscaleEnabled?: boolean;
  tailscaleOnly?: boolean;
  bindAddress?: string | null;
  port?: number | null;
  tlsCertPath?: string | null;
  tlsKeyPath?: string | null;
}

export interface SecurityPolicyCapabilitiesPatch {
  sendCompute?: {
    enabled?: boolean;
    localOnlyCategories?: DataCategory[];
  };
  acceptCompute?: {
    enabled?: boolean;
    allowedApps?: AppAllowlist;
    allowedDataCategories?: CategoryAllowlist;
  };
  shareApps?: Record<string, ShareAppPatchEntry | null>;
  allowRemoteAdmin?: {
    enabled: boolean;
  };
}

export interface SecurityPolicyPatch {
  expectedPolicyVersion?: number;
  capabilities?: SecurityPolicyCapabilitiesPatch;
  transport?: TransportPolicyPatch;
  outboundPeers?: Record<string, OutboundPeerPatchEntry | null>;
}

export type AppGrantTarget =
  | { kind: "app"; app: string; libraryId?: string | null }
  | { kind: "suite"; includeFutureApps: boolean; grantedAppsSnapshot?: string[] };

export interface AppViewGrant {
  grantId: string;
  type: "app:view";
  target: AppGrantTarget;
  generation: number;
  grantedAt: string;
  grantedByInviteId?: string | null;
  expiresAt?: string | null;
}

export interface AppEditGrant {
  grantId: string;
  type: "app:edit";
  target: AppGrantTarget;
  generation: number;
  grantedAt: string;
  grantedByInviteId?: string | null;
  expiresAt?: string | null;
}

export interface ComputeSubmitGrant {
  grantId: string;
  type: "compute:submit";
  allowedApps: AppAllowlist;
  allowedDataCategories: CategoryAllowlist;
  generation: number;
  grantedAt: string;
  grantedByInviteId?: string | null;
  expiresAt?: string | null;
}

export interface AdminUpdateGrant {
  grantId: string;
  type: "admin:update";
  scope: "node";
  generation: number;
  grantedAt: string;
  grantedByInviteId?: string | null;
  expiresAt?: string | null;
}

export type DeviceGrant = AppViewGrant | AppEditGrant | ComputeSubmitGrant | AdminUpdateGrant;

export interface PairedDeviceRecord {
  id: string;
  label: string;
  kind: DeviceKind;
  tokenSha256: string;
  generation: number;
  migrationState: DeviceMigrationState;
  createdAt: string;
  lastActiveAt: string;
  grants: DeviceGrant[];
}

export interface DeviceGrantsDocument {
  format: typeof DEVICE_GRANTS_FORMAT;
  devices: PairedDeviceRecord[];
}

// ---------- Validation Primitives ----------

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

function assertPositiveInt(value: unknown, context: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    throw new Error(`${context} must be a positive integer.`);
  }
  return value;
}

function assertIsoDateTime(value: unknown, context: string): string {
  if (typeof value !== "string" || !ISO_DATETIME_RE.test(value) || Number.isNaN(Date.parse(value))) {
    throw new Error(`${context} must be a valid ISO 8601 date-time string.`);
  }
  return value;
}

export function isValidPolicyAppId(value: unknown): value is string {
  return typeof value === "string" && APP_ID_RE.test(value);
}

export function isDataCategory(value: unknown): value is DataCategory {
  return typeof value === "string" && CANONICAL_DATA_CATEGORY_SET.has(value);
}

function parseUniqueAppList(value: unknown, context: string): string[] {
  if (!Array.isArray(value)) {
    throw new Error(`${context} must be an array of app IDs.`);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of value) {
    if (!isValidPolicyAppId(item)) {
      throw new Error(`${context} contains invalid app ID: ${String(item)}.`);
    }
    if (seen.has(item)) {
      throw new Error(`${context} contains duplicate app ID "${item}".`);
    }
    seen.add(item);
    out.push(item);
  }
  return out;
}

function parseAppAllowlist(value: unknown, context: string): AppAllowlist {
  if (value === "*") return "*";
  return parseUniqueAppList(value, context);
}

function parseUniqueCategoryList(value: unknown, context: string): DataCategory[] {
  if (!Array.isArray(value)) {
    throw new Error(`${context} must be an array of canonical data categories.`);
  }
  const seen = new Set<DataCategory>();
  const out: DataCategory[] = [];
  for (const item of value) {
    if (!isDataCategory(item)) {
      throw new Error(`${context} contains unknown data category: ${String(item)}.`);
    }
    if (seen.has(item)) {
      throw new Error(`${context} contains duplicate data category "${item}".`);
    }
    seen.add(item);
    out.push(item);
  }
  return out;
}

function parseCategoryAllowlist(value: unknown, context: string): CategoryAllowlist {
  if (value === "*") return "*";
  return parseUniqueCategoryList(value, context);
}

function parseOptionalNullableString(value: unknown, context: string, maxLength?: number): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null) return null;
  if (typeof value !== "string") {
    throw new Error(`${context} must be a string or null.`);
  }
  if (maxLength !== undefined && (value.length === 0 || value.length > maxLength)) {
    throw new Error(`${context} must be between 1 and ${maxLength} characters.`);
  }
  return value;
}

// ---------- Canonical Defaults & Parsers ----------

export function defaultSecurityPolicy(): SecurityPolicyDocument {
  return {
    format: SECURITY_POLICY_FORMAT,
    policyVersion: 1,
    capabilities: {
      runLocal: { enabled: true },
      sendCompute: {
        enabled: false,
        localOnlyCategories: [...DEFAULT_LOCAL_ONLY_CATEGORIES],
      },
      acceptCompute: {
        enabled: false,
        allowedApps: [],
        allowedDataCategories: [],
      },
      shareApps: {},
      allowRemoteAdmin: { enabled: false },
    },
    transport: {
      requireHttps: true,
      tailscaleEnabled: false,
      tailscaleOnly: false,
      bindAddress: null,
      port: null,
      tlsCertPath: null,
      tlsKeyPath: null,
    },
    outboundPeers: {},
  };
}

const POLICY_ROOT_KEYS = new Set(["format", "policyVersion", "capabilities", "transport", "outboundPeers"]);
const CAPABILITIES_KEYS = new Set(["runLocal", "sendCompute", "acceptCompute", "shareApps", "allowRemoteAdmin"]);
const RUN_LOCAL_KEYS = new Set(["enabled"]);
const SEND_COMPUTE_KEYS = new Set(["enabled", "localOnlyCategories"]);
const ACCEPT_COMPUTE_KEYS = new Set(["enabled", "allowedApps", "allowedDataCategories"]);
const SHARE_APP_ENTRY_KEYS = new Set(["enabled", "app", "libraryId", "allowEdits", "shareGeneration"]);
const ALLOW_REMOTE_ADMIN_KEYS = new Set(["enabled"]);
const TRANSPORT_KEYS = new Set([
  "requireHttps",
  "tailscaleEnabled",
  "tailscaleOnly",
  "bindAddress",
  "port",
  "tlsCertPath",
  "tlsKeyPath",
]);
const OUTBOUND_PEER_KEYS = new Set([
  "peerId",
  "label",
  "enabled",
  "allowedApps",
  "allowedDataCategories",
  "deniedDataCategories",
  "peerGeneration",
]);

/** Strictly parses and validates a `minnex.security-policy/1` document. */
export function parseSecurityPolicy(value: unknown): SecurityPolicyDocument {
  if (!isPlainObject(value)) {
    throw new Error("security-policy must be a JSON object.");
  }
  assertAllowedKeys(value, POLICY_ROOT_KEYS, "security-policy");
  if (value.format !== SECURITY_POLICY_FORMAT) {
    throw new Error(`security-policy.format must be "${SECURITY_POLICY_FORMAT}".`);
  }
  const policyVersion = assertPositiveInt(value.policyVersion, "security-policy.policyVersion");

  if (!isPlainObject(value.capabilities)) {
    throw new Error("security-policy.capabilities must be an object.");
  }
  const cap = value.capabilities;
  assertAllowedKeys(cap, CAPABILITIES_KEYS, "security-policy.capabilities");

  // runLocal
  if (!isPlainObject(cap.runLocal)) {
    throw new Error("capabilities.runLocal must be an object.");
  }
  assertAllowedKeys(cap.runLocal, RUN_LOCAL_KEYS, "capabilities.runLocal");
  if (cap.runLocal.enabled !== true) {
    throw new Error("capabilities.runLocal.enabled must be true.");
  }

  // sendCompute
  if (!isPlainObject(cap.sendCompute)) {
    throw new Error("capabilities.sendCompute must be an object.");
  }
  assertAllowedKeys(cap.sendCompute, SEND_COMPUTE_KEYS, "capabilities.sendCompute");
  if (typeof cap.sendCompute.enabled !== "boolean") {
    throw new Error("capabilities.sendCompute.enabled must be a boolean.");
  }
  const localOnlyCategories = parseUniqueCategoryList(
    cap.sendCompute.localOnlyCategories,
    "capabilities.sendCompute.localOnlyCategories",
  );

  // acceptCompute
  if (!isPlainObject(cap.acceptCompute)) {
    throw new Error("capabilities.acceptCompute must be an object.");
  }
  assertAllowedKeys(cap.acceptCompute, ACCEPT_COMPUTE_KEYS, "capabilities.acceptCompute");
  if (typeof cap.acceptCompute.enabled !== "boolean") {
    throw new Error("capabilities.acceptCompute.enabled must be a boolean.");
  }
  const acceptAllowedApps = parseAppAllowlist(
    cap.acceptCompute.allowedApps,
    "capabilities.acceptCompute.allowedApps",
  );
  const acceptAllowedCategories = parseCategoryAllowlist(
    cap.acceptCompute.allowedDataCategories,
    "capabilities.acceptCompute.allowedDataCategories",
  );

  // shareApps
  if (!isPlainObject(cap.shareApps)) {
    throw new Error("capabilities.shareApps must be an object.");
  }
  const shareApps: Record<string, ShareAppEntry> = {};
  for (const [key, rawEntry] of Object.entries(cap.shareApps)) {
    if (RESERVED_RECORD_KEYS.has(key) || !SHARE_KEY_RE.test(key)) {
      throw new Error(`capabilities.shareApps key "${key}" is invalid.`);
    }
    if (!isPlainObject(rawEntry)) {
      throw new Error(`capabilities.shareApps["${key}"] must be an object.`);
    }
    assertAllowedKeys(rawEntry, SHARE_APP_ENTRY_KEYS, `capabilities.shareApps["${key}"]`);
    if (typeof rawEntry.enabled !== "boolean") {
      throw new Error(`capabilities.shareApps["${key}"].enabled must be a boolean.`);
    }
    if (!isValidPolicyAppId(rawEntry.app)) {
      throw new Error(`capabilities.shareApps["${key}"].app must be a valid app ID.`);
    }
    let libraryId: string | null = null;
    if (rawEntry.libraryId !== undefined && rawEntry.libraryId !== null) {
      if (typeof rawEntry.libraryId !== "string" || !LIBRARY_ID_RE.test(rawEntry.libraryId)) {
        throw new Error(`capabilities.shareApps["${key}"].libraryId is invalid.`);
      }
      libraryId = rawEntry.libraryId;
    }
    const expectedKey = libraryId ? `${rawEntry.app}:${libraryId}` : rawEntry.app;
    if (key !== expectedKey) {
      throw new Error(`capabilities.shareApps key "${key}" does not match "${expectedKey}".`);
    }
    if (typeof rawEntry.allowEdits !== "boolean") {
      throw new Error(`capabilities.shareApps["${key}"].allowEdits must be a boolean.`);
    }
    const shareGeneration = assertPositiveInt(
      rawEntry.shareGeneration,
      `capabilities.shareApps["${key}"].shareGeneration`,
    );
    Object.defineProperty(shareApps, key, {
      value: {
        enabled: rawEntry.enabled,
        app: rawEntry.app,
        libraryId,
        allowEdits: rawEntry.allowEdits,
        shareGeneration,
      },
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  // allowRemoteAdmin
  if (!isPlainObject(cap.allowRemoteAdmin)) {
    throw new Error("capabilities.allowRemoteAdmin must be an object.");
  }
  assertAllowedKeys(cap.allowRemoteAdmin, ALLOW_REMOTE_ADMIN_KEYS, "capabilities.allowRemoteAdmin");
  if (typeof cap.allowRemoteAdmin.enabled !== "boolean") {
    throw new Error("capabilities.allowRemoteAdmin.enabled must be a boolean.");
  }

  // transport
  if (!isPlainObject(value.transport)) {
    throw new Error("security-policy.transport must be an object.");
  }
  const tr = value.transport;
  assertAllowedKeys(tr, TRANSPORT_KEYS, "security-policy.transport");
  if (tr.requireHttps !== true) {
    throw new Error("security-policy.transport.requireHttps must be true.");
  }
  if (typeof tr.tailscaleEnabled !== "boolean") {
    throw new Error("security-policy.transport.tailscaleEnabled must be a boolean.");
  }
  if (typeof tr.tailscaleOnly !== "boolean") {
    throw new Error("security-policy.transport.tailscaleOnly must be a boolean.");
  }
  const bindAddress = parseOptionalNullableString(tr.bindAddress, "transport.bindAddress");
  let port: number | null | undefined;
  if (tr.port !== undefined) {
    if (tr.port === null) {
      port = null;
    } else if (typeof tr.port === "number" && Number.isInteger(tr.port) && tr.port >= 1024 && tr.port <= 65535) {
      port = tr.port;
    } else {
      throw new Error("transport.port must be an integer between 1024 and 65535 or null.");
    }
  }
  const tlsCertPath = parseOptionalNullableString(tr.tlsCertPath, "transport.tlsCertPath");
  const tlsKeyPath = parseOptionalNullableString(tr.tlsKeyPath, "transport.tlsKeyPath");

  // outboundPeers
  if (!isPlainObject(value.outboundPeers)) {
    throw new Error("security-policy.outboundPeers must be an object.");
  }
  const outboundPeers: Record<string, OutboundPeerPolicy> = {};
  for (const [key, rawPeer] of Object.entries(value.outboundPeers)) {
    if (RESERVED_RECORD_KEYS.has(key) || !PEER_ID_RE.test(key)) {
      throw new Error(`outboundPeers key "${key}" is invalid.`);
    }
    if (!isPlainObject(rawPeer)) {
      throw new Error(`outboundPeers["${key}"] must be an object.`);
    }
    assertAllowedKeys(rawPeer, OUTBOUND_PEER_KEYS, `outboundPeers["${key}"]`);
    if (
      typeof rawPeer.peerId !== "string" ||
      RESERVED_RECORD_KEYS.has(rawPeer.peerId) ||
      !PEER_ID_RE.test(rawPeer.peerId) ||
      rawPeer.peerId !== key
    ) {
      throw new Error(`outboundPeers["${key}"].peerId must match key "${key}".`);
    }
    if (typeof rawPeer.label !== "string" || rawPeer.label.trim().length === 0 || rawPeer.label.length > 120) {
      throw new Error(`outboundPeers["${key}"].label must be 1..120 characters.`);
    }
    if (typeof rawPeer.enabled !== "boolean") {
      throw new Error(`outboundPeers["${key}"].enabled must be a boolean.`);
    }
    const allowedApps = parseAppAllowlist(rawPeer.allowedApps, `outboundPeers["${key}"].allowedApps`);
    const allowedDataCategories = parseCategoryAllowlist(
      rawPeer.allowedDataCategories,
      `outboundPeers["${key}"].allowedDataCategories`,
    );
    const deniedDataCategories =
      rawPeer.deniedDataCategories === undefined
        ? undefined
        : parseUniqueCategoryList(rawPeer.deniedDataCategories, `outboundPeers["${key}"].deniedDataCategories`);
    const peerGeneration = assertPositiveInt(rawPeer.peerGeneration, `outboundPeers["${key}"].peerGeneration`);
    Object.defineProperty(outboundPeers, key, {
      value: {
        peerId: rawPeer.peerId,
        label: rawPeer.label,
        enabled: rawPeer.enabled,
        allowedApps,
        allowedDataCategories,
        ...(deniedDataCategories !== undefined ? { deniedDataCategories } : {}),
        peerGeneration,
      },
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  return {
    format: SECURITY_POLICY_FORMAT,
    policyVersion,
    capabilities: {
      runLocal: { enabled: true },
      sendCompute: {
        enabled: cap.sendCompute.enabled,
        localOnlyCategories,
      },
      acceptCompute: {
        enabled: cap.acceptCompute.enabled,
        allowedApps: acceptAllowedApps,
        allowedDataCategories: acceptAllowedCategories,
      },
      shareApps,
      allowRemoteAdmin: { enabled: cap.allowRemoteAdmin.enabled },
    },
    transport: {
      requireHttps: true,
      tailscaleEnabled: tr.tailscaleEnabled,
      tailscaleOnly: tr.tailscaleOnly,
      ...(bindAddress !== undefined ? { bindAddress } : {}),
      ...(port !== undefined ? { port } : {}),
      ...(tlsCertPath !== undefined ? { tlsCertPath } : {}),
      ...(tlsKeyPath !== undefined ? { tlsKeyPath } : {}),
    },
    outboundPeers,
  };
}

const PATCH_ROOT_KEYS = new Set(["expectedPolicyVersion", "capabilities", "transport", "outboundPeers"]);
const PATCH_CAPABILITIES_KEYS = new Set(["sendCompute", "acceptCompute", "shareApps", "allowRemoteAdmin"]);

function asStrictPatchObject(value: unknown, context: string, field?: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new SecurityPolicyError(`${context} must be a JSON object.`, { field: field ?? context });
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new SecurityPolicyError(`${context} must be a plain JSON object.`, { field: field ?? context });
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.getOwnPropertyNames(record)) {
    if (RESERVED_RECORD_KEYS.has(key)) {
      throw new SecurityPolicyError(`${context}: forbidden property "${key}".`, {
        field: field ? `${field}.${key}` : key,
      });
    }
  }
  return record;
}

function assertPatchAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  context: string,
  fieldPrefix?: string,
): void {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (RESERVED_RECORD_KEYS.has(key) || !allowed.has(key)) {
      throw new SecurityPolicyError(`${context}: unexpected property "${key}".`, {
        field: fieldPrefix ? `${fieldPrefix}.${key}` : key,
      });
    }
  }
}

function assertPatchPositiveInt(value: unknown, context: string, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new SecurityPolicyError(`${context} must be a positive integer.`, { field });
  }
  return value;
}

function cloneAllowlist<T extends string>(list: "*" | readonly T[]): "*" | T[] {
  return list === "*" ? "*" : [...list];
}

function sameStringSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const setA = new Set(a);
  const setB = new Set(b);
  if (setA.size !== setB.size) return false;
  for (const item of setB) {
    if (!setA.has(item)) return false;
  }
  return true;
}

function sameAllowlist(a: "*" | readonly string[], b: "*" | readonly string[]): boolean {
  if (a === "*" || b === "*") return a === b;
  return sameStringSet(a, b);
}

/**
 * Pure in-memory scoped merge applying a `SecurityPolicyPatch` onto `current` without mutating
 * `current` or clobbering unmentioned `capabilities.shareApps`, `outboundPeers`, or `transport` keys.
 *
 * - Rejects unknown keys and `__proto__`/`constructor`/`prototype` fail-closed with `SecurityPolicyError` (400).
 * - Enforces `expectedPolicyVersion` optimistic concurrency (`409 policy_version_conflict`); callers must
 *   serialize read-patch-commit under a single host lock or supply `expectedPolicyVersion`.
 * - Auto-increments `shareGeneration` and `peerGeneration` when permissions change on an existing entry
 *   without an explicit higher generation, and preserves an existing peer's `deniedDataCategories` when
 *   omitted in the patch (pass `[]` explicitly to clear). Newly created or re-added entries default their
 *   generation to `1` when omitted; consumers caching generations across deletes must also key on `policyVersion`.
 * - Validates and returns the merged `minnex.security-policy/1` document at `policyVersion: current.policyVersion + 1`.
 */
export function applySecurityPolicyPatch(current: SecurityPolicy, rawPatch: unknown): SecurityPolicy {
  let base: SecurityPolicyDocument;
  try {
    base = parseSecurityPolicy(current);
  } catch (error) {
    throw new SecurityPolicyError(
      error instanceof Error ? error.message : String(error),
      { code: "invalid_policy", status: 400 },
    );
  }
  if (!Number.isSafeInteger(base.policyVersion + 1)) {
    throw new SecurityPolicyError("security-policy.policyVersion exceeds safe integer bounds.", {
      code: "invalid_policy",
      status: 400,
      field: "policyVersion",
    });
  }

  const patch = asStrictPatchObject(rawPatch, "security-policy patch");
  assertPatchAllowedKeys(patch, PATCH_ROOT_KEYS, "security-policy patch");

  if (patch.expectedPolicyVersion !== undefined) {
    const expected = assertPatchPositiveInt(
      patch.expectedPolicyVersion,
      "security-policy patch expectedPolicyVersion",
      "expectedPolicyVersion",
    );
    if (expected !== base.policyVersion) {
      throw new SecurityPolicyError(
        `Stale security policy version ${expected}; current policyVersion is ${base.policyVersion}.`,
        {
          code: "policy_version_conflict",
          status: 409,
          field: "expectedPolicyVersion",
        },
      );
    }
  }

  // Clone base capabilities deeply enough so `current` is never mutated.
  let nextSendCompute: unknown = {
    enabled: base.capabilities.sendCompute.enabled,
    localOnlyCategories: [...base.capabilities.sendCompute.localOnlyCategories],
  };
  let nextAcceptCompute: unknown = {
    enabled: base.capabilities.acceptCompute.enabled,
    allowedApps: cloneAllowlist(base.capabilities.acceptCompute.allowedApps),
    allowedDataCategories: cloneAllowlist(base.capabilities.acceptCompute.allowedDataCategories),
  };
  const nextShareApps: Record<string, unknown> = {};
  for (const [k, entry] of Object.entries(base.capabilities.shareApps)) {
    Object.defineProperty(nextShareApps, k, {
      value: { ...entry },
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  let nextAllowRemoteAdmin: unknown = { enabled: base.capabilities.allowRemoteAdmin.enabled };

  if (patch.capabilities !== undefined) {
    const capPatch = asStrictPatchObject(patch.capabilities, "capabilities", "capabilities");
    assertPatchAllowedKeys(capPatch, PATCH_CAPABILITIES_KEYS, "capabilities", "capabilities");

    if (capPatch.sendCompute !== undefined) {
      const scPatch = asStrictPatchObject(capPatch.sendCompute, "capabilities.sendCompute", "capabilities.sendCompute");
      assertPatchAllowedKeys(scPatch, SEND_COMPUTE_KEYS, "capabilities.sendCompute", "capabilities.sendCompute");
      nextSendCompute = {
        enabled: scPatch.enabled !== undefined ? scPatch.enabled : base.capabilities.sendCompute.enabled,
        localOnlyCategories:
          scPatch.localOnlyCategories !== undefined
            ? scPatch.localOnlyCategories
            : [...base.capabilities.sendCompute.localOnlyCategories],
      };
    }

    if (capPatch.acceptCompute !== undefined) {
      const acPatch = asStrictPatchObject(
        capPatch.acceptCompute,
        "capabilities.acceptCompute",
        "capabilities.acceptCompute",
      );
      assertPatchAllowedKeys(acPatch, ACCEPT_COMPUTE_KEYS, "capabilities.acceptCompute", "capabilities.acceptCompute");
      nextAcceptCompute = {
        enabled: acPatch.enabled !== undefined ? acPatch.enabled : base.capabilities.acceptCompute.enabled,
        allowedApps:
          acPatch.allowedApps !== undefined
            ? acPatch.allowedApps
            : cloneAllowlist(base.capabilities.acceptCompute.allowedApps),
        allowedDataCategories:
          acPatch.allowedDataCategories !== undefined
            ? acPatch.allowedDataCategories
            : cloneAllowlist(base.capabilities.acceptCompute.allowedDataCategories),
      };
    }

    if (capPatch.shareApps !== undefined) {
      const sharesPatch = asStrictPatchObject(capPatch.shareApps, "capabilities.shareApps", "capabilities.shareApps");
      for (const shareKey of Object.getOwnPropertyNames(sharesPatch)) {
        if (RESERVED_RECORD_KEYS.has(shareKey) || !SHARE_KEY_RE.test(shareKey)) {
          throw new SecurityPolicyError(`capabilities.shareApps key "${shareKey}" is invalid.`, {
            field: `capabilities.shareApps.${shareKey}`,
          });
        }
        const rawEntry = sharesPatch[shareKey];
        if (rawEntry === null) {
          delete nextShareApps[shareKey];
          continue;
        }
        const entryObj = asStrictPatchObject(
          rawEntry,
          `capabilities.shareApps["${shareKey}"]`,
          `capabilities.shareApps.${shareKey}`,
        );
        assertPatchAllowedKeys(
          entryObj,
          SHARE_APP_ENTRY_KEYS,
          `capabilities.shareApps["${shareKey}"]`,
          `capabilities.shareApps.${shareKey}`,
        );
        const requestedGen =
          entryObj.shareGeneration !== undefined
            ? assertPatchPositiveInt(
                entryObj.shareGeneration,
                `capabilities.shareApps["${shareKey}"].shareGeneration`,
                `capabilities.shareApps.${shareKey}.shareGeneration`,
              )
            : undefined;
        const prevEntry = Object.hasOwn(base.capabilities.shareApps, shareKey)
          ? base.capabilities.shareApps[shareKey]
          : undefined;
        let resolvedGen: number;
        if (
          prevEntry !== undefined &&
          (prevEntry.enabled !== entryObj.enabled || prevEntry.allowEdits !== entryObj.allowEdits) &&
          (requestedGen === undefined || requestedGen <= prevEntry.shareGeneration)
        ) {
          resolvedGen = prevEntry.shareGeneration + 1;
        } else if (prevEntry !== undefined) {
          resolvedGen = Math.max(requestedGen ?? prevEntry.shareGeneration, prevEntry.shareGeneration);
        } else {
          resolvedGen = requestedGen ?? 1;
        }

        Object.defineProperty(nextShareApps, shareKey, {
          value: {
            enabled: entryObj.enabled,
            app: entryObj.app,
            ...(entryObj.libraryId !== undefined ? { libraryId: entryObj.libraryId } : {}),
            allowEdits: entryObj.allowEdits,
            shareGeneration: resolvedGen,
          },
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }

    if (capPatch.allowRemoteAdmin !== undefined) {
      const araPatch = asStrictPatchObject(
        capPatch.allowRemoteAdmin,
        "capabilities.allowRemoteAdmin",
        "capabilities.allowRemoteAdmin",
      );
      assertPatchAllowedKeys(
        araPatch,
        ALLOW_REMOTE_ADMIN_KEYS,
        "capabilities.allowRemoteAdmin",
        "capabilities.allowRemoteAdmin",
      );
      nextAllowRemoteAdmin = { enabled: araPatch.enabled };
    }
  }

  // Merge transport cleanly: preserve omitted fields, allow `null` to clear nullable fields, reject `requireHttps: false`.
  const nextTransport: Record<string, unknown> = { ...base.transport };
  if (patch.transport !== undefined) {
    const trPatch = asStrictPatchObject(patch.transport, "transport", "transport");
    assertPatchAllowedKeys(trPatch, TRANSPORT_KEYS, "transport", "transport");
    if (trPatch.requireHttps !== undefined && trPatch.requireHttps !== true) {
      throw new SecurityPolicyError("security-policy.transport.requireHttps must be true.", {
        code: "https_required",
        status: 400,
        field: "transport.requireHttps",
      });
    }
    if (trPatch.tailscaleEnabled !== undefined) nextTransport.tailscaleEnabled = trPatch.tailscaleEnabled;
    if (trPatch.tailscaleOnly !== undefined) nextTransport.tailscaleOnly = trPatch.tailscaleOnly;
    if (trPatch.bindAddress !== undefined) nextTransport.bindAddress = trPatch.bindAddress;
    if (trPatch.port !== undefined) nextTransport.port = trPatch.port;
    if (trPatch.tlsCertPath !== undefined) nextTransport.tlsCertPath = trPatch.tlsCertPath;
    if (trPatch.tlsKeyPath !== undefined) nextTransport.tlsKeyPath = trPatch.tlsKeyPath;
  }

  // Merge outboundPeers cleanly: `null` deletes a peer; existing peers auto-bump `peerGeneration` when permissions change.
  const nextOutboundPeers: Record<string, unknown> = {};
  for (const [peerId, peer] of Object.entries(base.outboundPeers)) {
    Object.defineProperty(nextOutboundPeers, peerId, {
      value: {
        ...peer,
        allowedApps: cloneAllowlist(peer.allowedApps),
        allowedDataCategories: cloneAllowlist(peer.allowedDataCategories),
        ...(peer.deniedDataCategories !== undefined ? { deniedDataCategories: [...peer.deniedDataCategories] } : {}),
      },
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }

  if (patch.outboundPeers !== undefined) {
    const peersPatch = asStrictPatchObject(patch.outboundPeers, "outboundPeers", "outboundPeers");
    for (const peerId of Object.getOwnPropertyNames(peersPatch)) {
      if (RESERVED_RECORD_KEYS.has(peerId) || !PEER_ID_RE.test(peerId)) {
        throw new SecurityPolicyError(`outboundPeers key "${peerId}" is invalid.`, {
          field: `outboundPeers.${peerId}`,
        });
      }
      const rawPeer = peersPatch[peerId];
      if (rawPeer === null) {
        delete nextOutboundPeers[peerId];
        continue;
      }
      const peerObj = asStrictPatchObject(rawPeer, `outboundPeers["${peerId}"]`, `outboundPeers.${peerId}`);
      assertPatchAllowedKeys(peerObj, OUTBOUND_PEER_KEYS, `outboundPeers["${peerId}"]`, `outboundPeers.${peerId}`);
      const requestedGen =
        peerObj.peerGeneration !== undefined
          ? assertPatchPositiveInt(
              peerObj.peerGeneration,
              `outboundPeers["${peerId}"].peerGeneration`,
              `outboundPeers.${peerId}.peerGeneration`,
            )
          : undefined;
      const prevPeer = Object.hasOwn(base.outboundPeers, peerId) ? base.outboundPeers[peerId] : undefined;
      const effectiveDeniedCategories =
        peerObj.deniedDataCategories !== undefined
          ? peerObj.deniedDataCategories
          : prevPeer?.deniedDataCategories !== undefined
            ? [...prevPeer.deniedDataCategories]
            : undefined;

      let resolvedPeerGen: number;
      if (prevPeer !== undefined) {
        const nextAllowedApps = peerObj.allowedApps;
        const nextAllowedCats = peerObj.allowedDataCategories;
        const nextDeniedCats = Array.isArray(effectiveDeniedCategories)
          ? (effectiveDeniedCategories as string[])
          : [];
        const permissionsChanged =
          prevPeer.enabled !== peerObj.enabled ||
          !(
            (nextAllowedApps === "*" || (Array.isArray(nextAllowedApps) && nextAllowedApps.every((x) => typeof x === "string"))) &&
            sameAllowlist(prevPeer.allowedApps, nextAllowedApps as "*" | string[])
          ) ||
          !(
            (nextAllowedCats === "*" || (Array.isArray(nextAllowedCats) && nextAllowedCats.every((x) => typeof x === "string"))) &&
            sameAllowlist(prevPeer.allowedDataCategories, nextAllowedCats as "*" | string[])
          ) ||
          !sameStringSet(prevPeer.deniedDataCategories ?? [], nextDeniedCats);

        if (permissionsChanged && (requestedGen === undefined || requestedGen <= prevPeer.peerGeneration)) {
          resolvedPeerGen = prevPeer.peerGeneration + 1;
        } else {
          resolvedPeerGen = Math.max(requestedGen ?? prevPeer.peerGeneration, prevPeer.peerGeneration);
        }
      } else {
        resolvedPeerGen = requestedGen ?? 1;
      }

      Object.defineProperty(nextOutboundPeers, peerId, {
        value: {
          ...peerObj,
          ...(effectiveDeniedCategories !== undefined ? { deniedDataCategories: effectiveDeniedCategories } : {}),
          peerGeneration: resolvedPeerGen,
        },
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }

  try {
    return parseSecurityPolicy({
      format: SECURITY_POLICY_FORMAT,
      policyVersion: base.policyVersion + 1,
      capabilities: {
        runLocal: { enabled: true },
        sendCompute: nextSendCompute,
        acceptCompute: nextAcceptCompute,
        shareApps: nextShareApps,
        allowRemoteAdmin: nextAllowRemoteAdmin,
      },
      transport: nextTransport,
      outboundPeers: nextOutboundPeers,
    });
  } catch (error) {
    if (error instanceof SecurityPolicyError) throw error;
    throw new SecurityPolicyError(
      error instanceof Error ? error.message : String(error),
      { code: "invalid_policy", status: 400 },
    );
  }
}

const DEVICE_GRANTS_ROOT_KEYS = new Set(["format", "devices"]);
const DEVICE_RECORD_KEYS = new Set([
  "id",
  "label",
  "kind",
  "tokenSha256",
  "generation",
  "migrationState",
  "createdAt",
  "lastActiveAt",
  "grants",
]);
const APP_TARGET_APP_KEYS = new Set(["kind", "app", "libraryId"]);
const APP_TARGET_SUITE_KEYS = new Set(["kind", "includeFutureApps", "grantedAppsSnapshot"]);
const APP_GRANT_KEYS = new Set(["grantId", "type", "target", "generation", "grantedAt", "grantedByInviteId", "expiresAt"]);
const COMPUTE_GRANT_KEYS = new Set([
  "grantId",
  "type",
  "allowedApps",
  "allowedDataCategories",
  "generation",
  "grantedAt",
  "grantedByInviteId",
  "expiresAt",
]);
const ADMIN_GRANT_KEYS = new Set([
  "grantId",
  "type",
  "scope",
  "generation",
  "grantedAt",
  "grantedByInviteId",
  "expiresAt",
]);

function parseAppGrantTarget(value: unknown, context: string): AppGrantTarget {
  if (!isPlainObject(value)) {
    throw new Error(`${context} must be an object.`);
  }
  if (value.kind === "app") {
    assertAllowedKeys(value, APP_TARGET_APP_KEYS, context);
    if (!isValidPolicyAppId(value.app)) {
      throw new Error(`${context}.app must be a valid app ID.`);
    }
    let libraryId: string | null | undefined;
    if (value.libraryId !== undefined) {
      if (value.libraryId === null) {
        libraryId = null;
      } else if (typeof value.libraryId === "string" && LIBRARY_ID_RE.test(value.libraryId)) {
        libraryId = value.libraryId;
      } else {
        throw new Error(`${context}.libraryId is invalid.`);
      }
    }
    return {
      kind: "app",
      app: value.app,
      ...(libraryId !== undefined ? { libraryId } : {}),
    };
  }
  if (value.kind === "suite") {
    assertAllowedKeys(value, APP_TARGET_SUITE_KEYS, context);
    if (typeof value.includeFutureApps !== "boolean") {
      throw new Error(`${context}.includeFutureApps must be a boolean.`);
    }
    const snapshot =
      value.grantedAppsSnapshot === undefined
        ? undefined
        : parseUniqueAppList(value.grantedAppsSnapshot, `${context}.grantedAppsSnapshot`);
    if (!value.includeFutureApps && snapshot === undefined) {
      throw new Error(`${context}.grantedAppsSnapshot is required when includeFutureApps is false.`);
    }
    return {
      kind: "suite",
      includeFutureApps: value.includeFutureApps,
      ...(snapshot !== undefined ? { grantedAppsSnapshot: snapshot } : {}),
    };
  }
  throw new Error(`${context}.kind must be "app" or "suite".`);
}

function parseDeviceGrant(value: unknown, context: string): DeviceGrant {
  if (!isPlainObject(value)) {
    throw new Error(`${context} must be an object.`);
  }
  if (typeof value.grantId !== "string" || !GRANT_ID_RE.test(value.grantId)) {
    throw new Error(`${context}.grantId must match ^grt_[0-9a-f]{16}$.`);
  }
  const generation = assertPositiveInt(value.generation, `${context}.generation`);
  const grantedAt = assertIsoDateTime(value.grantedAt, `${context}.grantedAt`);
  const grantedByInviteId = parseOptionalNullableString(value.grantedByInviteId, `${context}.grantedByInviteId`);
  const expiresAt =
    value.expiresAt === undefined || value.expiresAt === null
      ? value.expiresAt
      : assertIsoDateTime(value.expiresAt, `${context}.expiresAt`);

  const common = {
    grantId: value.grantId,
    generation,
    grantedAt,
    ...(grantedByInviteId !== undefined ? { grantedByInviteId } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  };

  if (value.type === "app:view" || value.type === "app:edit") {
    assertAllowedKeys(value, APP_GRANT_KEYS, context);
    const target = parseAppGrantTarget(value.target, `${context}.target`);
    return { ...common, type: value.type, target };
  }
  if (value.type === "compute:submit") {
    assertAllowedKeys(value, COMPUTE_GRANT_KEYS, context);
    const allowedApps = parseAppAllowlist(value.allowedApps, `${context}.allowedApps`);
    const allowedDataCategories = parseCategoryAllowlist(
      value.allowedDataCategories,
      `${context}.allowedDataCategories`,
    );
    return { ...common, type: "compute:submit", allowedApps, allowedDataCategories };
  }
  if (value.type === "admin:update") {
    assertAllowedKeys(value, ADMIN_GRANT_KEYS, context);
    if (value.scope !== "node") {
      throw new Error(`${context}.scope must be "node".`);
    }
    return { ...common, type: "admin:update", scope: "node" };
  }
  throw new Error(`${context}.type is unsupported: ${String(value.type)}.`);
}

/** Strictly parses and validates one paired device record for `minnex.device-grants/1`. */
export function parsePairedDeviceRecord(value: unknown, context = "device"): PairedDeviceRecord {
  if (!isPlainObject(value)) {
    throw new Error(`${context} must be an object.`);
  }
  assertAllowedKeys(value, DEVICE_RECORD_KEYS, context);
  if (typeof value.id !== "string" || !DEVICE_ID_RE.test(value.id)) {
    throw new Error(`${context}.id must match ^dev_[0-9a-f]{16}$.`);
  }
  if (typeof value.label !== "string" || value.label.trim().length === 0 || value.label.length > 64) {
    throw new Error(`${context}.label must be 1..64 characters.`);
  }
  if (typeof value.kind !== "string" || !DEVICE_KIND_SET.has(value.kind)) {
    throw new Error(`${context}.kind must be one of ${DEVICE_KINDS.join(", ")}.`);
  }
  if (typeof value.tokenSha256 !== "string" || !TOKEN_SHA256_RE.test(value.tokenSha256)) {
    throw new Error(`${context}.tokenSha256 must be 64 lowercase hex characters.`);
  }
  const generation = assertPositiveInt(value.generation, `${context}.generation`);
  if (typeof value.migrationState !== "string" || !MIGRATION_STATE_SET.has(value.migrationState)) {
    throw new Error(`${context}.migrationState is invalid.`);
  }
  const createdAt = assertIsoDateTime(value.createdAt, `${context}.createdAt`);
  const lastActiveAt = assertIsoDateTime(value.lastActiveAt, `${context}.lastActiveAt`);
  if (!Array.isArray(value.grants)) {
    throw new Error(`${context}.grants must be an array.`);
  }
  const grants = value.grants.map((g, idx) => parseDeviceGrant(g, `${context}.grants[${idx}]`));
  return {
    id: value.id,
    label: value.label,
    kind: value.kind as DeviceKind,
    tokenSha256: value.tokenSha256,
    generation,
    migrationState: value.migrationState as DeviceMigrationState,
    createdAt,
    lastActiveAt,
    grants,
  };
}

/** Strictly parses and validates a `minnex.device-grants/1` document. */
export function parseDeviceGrants(value: unknown): DeviceGrantsDocument {
  if (!isPlainObject(value)) {
    throw new Error("device-grants must be a JSON object.");
  }
  assertAllowedKeys(value, DEVICE_GRANTS_ROOT_KEYS, "device-grants");
  if (value.format !== DEVICE_GRANTS_FORMAT) {
    throw new Error(`device-grants.format must be "${DEVICE_GRANTS_FORMAT}".`);
  }
  if (!Array.isArray(value.devices)) {
    throw new Error("device-grants.devices must be an array.");
  }
  const seenIds = new Set<string>();
  const devices = value.devices.map((d, idx) => {
    const parsed = parsePairedDeviceRecord(d, `device-grants.devices[${idx}]`);
    if (seenIds.has(parsed.id)) {
      throw new Error(`device-grants.devices contains duplicate device id "${parsed.id}".`);
    }
    seenIds.add(parsed.id);
    return parsed;
  });
  return { format: DEVICE_GRANTS_FORMAT, devices };
}

// ---------- Derived Listener & Residency Invariant (Decision Z2) ----------

/**
 * Pure derived listener predicate: the shared HTTPS listener runs iff at least one inbound capability
 * (`acceptCompute`, any `shareApps[*].enabled`, or `allowRemoteAdmin`) is enabled.
 * `runLocal` and `sendCompute` (including Ollama / external LLM providers) NEVER open inbound ports.
 */
export function shouldRunHttpsListener(policy: Pick<SecurityPolicyDocument, "capabilities">): boolean {
  if (policy.capabilities.acceptCompute.enabled) return true;
  if (policy.capabilities.allowRemoteAdmin.enabled) return true;
  for (const entry of Object.values(policy.capabilities.shareApps)) {
    if (entry.enabled) return true;
  }
  return false;
}

/** Pure derived residency predicate: identical to `shouldRunHttpsListener`. */
export function keepsNodeResidentForNetwork(policy: Pick<SecurityPolicyDocument, "capabilities">): boolean {
  return shouldRunHttpsListener(policy);
}

// ---------- Dual-Boundary Inbound Request Authorization (Decision Z3) ----------

export type InboundAuthMethod = "local-cookie" | "app-cookie" | "suite-cookie" | "bearer" | "none";
export type InboundBoundary = "gateway" | "app";

export interface InboundRequestContext {
  /** Which boundary is evaluating the request: "gateway" (Minnex.Node) or "app" (Photos/Study sidecar). Defaults to "gateway". */
  boundary?: InboundBoundary;
  isLoopback?: boolean;
  isHttps?: boolean;
  forwardedProto?: string | null;
  hasGatewayDeviceHeader?: boolean;
  hasValidLocalLaunchCredential?: boolean;
  isDraining?: boolean;
  peerListenerPaused?: boolean;
  expectedDeviceGeneration?: number | null;
  authMethod?: InboundAuthMethod;
  method: string;
  app: string;
  libraryId?: string | null;
  subPath: string;
  sourceApp?: string | null;
  dataCategory?: string | null;
}

export type PairedDeviceAuthContext = Pick<
  PairedDeviceRecord,
  "id" | "label" | "kind" | "generation" | "migrationState" | "grants"
>;

export type InboundDenyCode =
  | "https_required"
  | "draining"
  | "node_update_required"
  | "unauthorized"
  | "legacy_confirmation_required"
  | "device_scope_forbidden"
  | "admin_remote_disabled"
  | "capability_disabled"
  | "invalid_input"
  | "compute_app_forbidden"
  | "compute_category_forbidden"
  | "grant_missing"
  | "library_sharing_disabled"
  | "app_sharing_disabled"
  | "app_edit_disabled"
  | "edit_grant_required";

export type InboundAuthorizationDecision =
  | {
      allowed: true;
      scope: "runLocal" | "app:view" | "app:edit" | "compute:submit" | "admin:update";
      grantId?: string;
      grantGeneration?: number;
      shareKey?: string;
      shareGeneration?: number;
    }
  | {
      allowed: false;
      status: 400 | 401 | 403 | 503;
      code: InboundDenyCode;
    };

function canonicalizeSubPath(rawSubPath: unknown): { ok: true; path: string } | { ok: false } {
  if (typeof rawSubPath !== "string") return { ok: false };
  // Reject raw NUL or ASCII control characters anywhere in the path input.
  if (CONTROL_CHAR_RE.test(rawSubPath)) return { ok: false };
  const trimmed = rawSubPath.trim();
  const hashIdx = trimmed.indexOf("#");
  const withoutHash = hashIdx >= 0 ? trimmed.slice(0, hashIdx) : trimmed;
  const queryIdx = withoutHash.indexOf("?");
  const rawPath = queryIdx >= 0 ? withoutHash.slice(0, queryIdx) : withoutHash;

  if (CONTROL_OR_BACKSLASH_RE.test(rawPath)) return { ok: false };
  if (!rawPath) return { ok: true, path: "/" };

  // Pass 0: validate wire percent-encoding strictly before decoding once.
  if (MALFORMED_PERCENT_RE.test(rawPath)) return { ok: false };
  let decoded = rawPath;
  if (PERCENT_ESCAPE_RE.test(decoded)) {
    try {
      decoded = decodeURIComponent(decoded);
    } catch {
      return { ok: false };
    }
    if (CONTROL_OR_BACKSLASH_RE.test(decoded)) return { ok: false };
  }

  // Subsequent passes: decode only contiguous %XX byte runs as strict UTF-8 so benign decoded
  // literal "%" characters (e.g. "100%25-complete.md" -> "100%-complete.md") remain valid while
  // double-encoded bypasses (%2561, %2500, %255c, %25c0%25af) are still caught and fail closed.
  const MAX_DECODE_PASSES = 3;
  for (let pass = 1; pass < MAX_DECODE_PASSES; pass++) {
    if (!PERCENT_ESCAPE_RE.test(decoded)) break;
    let failed = false;
    const next = decoded.replace(PERCENT_ESCAPE_RUN_RE, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        failed = true;
        return run;
      }
    });
    if (failed) return { ok: false };
    if (CONTROL_OR_BACKSLASH_RE.test(next)) return { ok: false };
    if (next === decoded) break;
    decoded = next;
  }
  if (PERCENT_ESCAPE_RE.test(decoded)) {
    return { ok: false };
  }
  if (CONTROL_OR_BACKSLASH_RE.test(decoded)) return { ok: false };

  const collapsed = decoded.replace(/\/{2,}/g, "/");
  const segments: string[] = [];
  for (const segment of collapsed.split("/")) {
    if (segment === "" || segment === ".") continue;
    if (segment === "..") {
      segments.pop();
      continue;
    }
    segments.push(segment);
  }
  return { ok: true, path: segments.length === 0 ? "/" : `/${segments.join("/")}` };
}

function pathStartsWithSegment(pathValue: string, segment: string): boolean {
  const lowerPath = pathValue.toLowerCase();
  const lowerSeg = segment.toLowerCase();
  return lowerPath === lowerSeg || lowerPath.startsWith(`${lowerSeg}/`);
}

function isSafeHttpMethod(method: string): boolean {
  const upper = method.toUpperCase();
  return upper === "GET" || upper === "HEAD" || upper === "OPTIONS";
}

function isAllowedWhileDraining(app: string, method: string, subPath: string): boolean {
  if (app !== "node") return false;
  const upper = method.toUpperCase();
  const lower = subPath.toLowerCase();
  if ((upper === "GET" || upper === "HEAD") && (lower === "/health" || lower === "/v1/status")) return true;
  if (upper === "POST" && lower === "/v1/drain") return true;
  if (pathStartsWithSegment(lower, "/v1/leases")) return true;
  return false;
}

function isAllowedWhilePeerListenerPaused(app: string, method: string, subPath: string): boolean {
  if (app !== "node") return false;
  const upper = method.toUpperCase();
  const lower = subPath.toLowerCase();
  if ((upper === "GET" || upper === "HEAD") && (lower === "/health" || lower === "/v1/status")) return true;
  if (upper === "POST" && lower === "/v1/admin/update") return true;
  return false;
}

function isHostAdminCanonicalPath(app: string, method: string, normalizedPath: string): boolean {
  const lower = normalizedPath.toLowerCase();
  const upper = method.toUpperCase();
  const safe = upper === "GET" || upper === "HEAD" || upper === "OPTIONS";

  if (app === "photos") {
    return (
      lower === "/api/app/runtime/shutdown" ||
      pathStartsWithSegment(lower, "/api/app/host") ||
      (pathStartsWithSegment(lower, "/api/app/apps") && (!safe || lower !== "/api/app/apps")) ||
      (pathStartsWithSegment(lower, "/api/app/library-folders") && (!safe || lower !== "/api/app/library-folders")) ||
      lower === "/api/app/setup/locations" ||
      pathStartsWithSegment(lower, "/api/app/setup/backends") ||
      pathStartsWithSegment(lower, "/api/app/setup/functions") ||
      pathStartsWithSegment(lower, "/api/app/setup/routes") ||
      lower === "/api/app/network/access" ||
      lower === "/api/app/network/computer-name" ||
      lower === "/api/app/network/pair" ||
      pathStartsWithSegment(lower, "/api/app/network/devices") ||
      pathStartsWithSegment(lower, "/api/app/network/nodes") ||
      pathStartsWithSegment(lower, "/api/app/network/compute") ||
      pathStartsWithSegment(lower, "/api/app/about/updates")
    );
  }

  if (app === "study") {
    if (safe) return false;
    return (
      lower === "/api/network/settings" ||
      lower === "/api/network/computer-name" ||
      lower === "/api/network/pair" ||
      pathStartsWithSegment(lower, "/api/network/devices") ||
      lower === "/api/storage/clear-tile-cache" ||
      lower === "/api/storage/delete-migration-backups" ||
      lower === "/api/storage/locations" ||
      pathStartsWithSegment(lower, "/api/app-updates") ||
      /^\/api\/apps\/[^/]+\/open$/i.test(normalizedPath)
    );
  }

  // Generic host-admin guard for all future Minnex apps.
  if (
    lower === "/api/app/runtime/shutdown" ||
    pathStartsWithSegment(lower, "/api/app/host") ||
    lower === "/api/app/network/access" ||
    lower === "/api/app/network/computer-name" ||
    lower === "/api/app/network/pair" ||
    pathStartsWithSegment(lower, "/api/app/network/devices") ||
    pathStartsWithSegment(lower, "/api/app/network/nodes") ||
    pathStartsWithSegment(lower, "/api/app/network/compute") ||
    pathStartsWithSegment(lower, "/api/app/about/updates")
  ) {
    return true;
  }
  if (
    !safe &&
    (lower === "/api/network/settings" ||
      lower === "/api/network/computer-name" ||
      lower === "/api/network/pair" ||
      pathStartsWithSegment(lower, "/api/network/devices") ||
      lower === "/api/storage/locations" ||
      pathStartsWithSegment(lower, "/api/app-updates"))
  ) {
    return true;
  }
  return false;
}

/**
 * Determines whether `(app, method, subPath)` is a host-administration route that remote viewers
 * must NEVER reach even when holding an `app:edit` grant.
 * Fails closed (`true`) if `subPath` contains malformed percent-encoding, NUL/control characters, or backslashes.
 */
export function isHostAdminPath(app: string, method: string, subPath: string): boolean {
  const canonical = canonicalizeSubPath(subPath);
  if (!canonical.ok) return true;
  return isHostAdminCanonicalPath(app, method, canonical.path);
}

function isGrantActive(grant: { expiresAt?: string | null }, nowMs: number): boolean {
  if (grant.expiresAt === undefined || grant.expiresAt === null) return true;
  const expiryMs = Date.parse(grant.expiresAt);
  if (Number.isNaN(expiryMs)) return false;
  return expiryMs > nowMs;
}

function allowsApp(allowlist: AppAllowlist, app: string): boolean {
  return allowlist === "*" || allowlist.includes(app);
}

function allowsCategory(allowlist: CategoryAllowlist, category: DataCategory): boolean {
  return allowlist === "*" || allowlist.includes(category);
}

function matchesAppTarget(target: AppGrantTarget, app: string, libraryId: string | null): boolean {
  if (target.kind === "suite") {
    if (target.includeFutureApps) return true;
    return Array.isArray(target.grantedAppsSnapshot) && target.grantedAppsSnapshot.includes(app);
  }
  if (target.app !== app) return false;
  const targetLibrary = target.libraryId ?? null;
  if (libraryId !== null) {
    return targetLibrary === libraryId;
  }
  return targetLibrary === null;
}

function resolveNowMs(now?: Date | string | number): number {
  if (now === undefined) return Date.now();
  if (now instanceof Date) return now.getTime();
  if (typeof now === "number") return now;
  const parsed = Date.parse(now);
  if (Number.isNaN(parsed)) {
    throw new Error(`Invalid timestamp for authorization evaluation: ${String(now)}`);
  }
  return parsed;
}

/**
 * Deterministic 7-step dual-boundary inbound authorization evaluator (`M-zero-trust-capabilities-and-lifecycle` §3.5).
 * Evaluated identically at both the Minnex.Node HTTPS gateway and every app boundary.
 */
export function authorizeInboundRequest(
  ctx: InboundRequestContext,
  hostPolicy: Pick<SecurityPolicyDocument, "capabilities">,
  device: PairedDeviceAuthContext | null,
  now?: Date | string | number,
): InboundAuthorizationDecision {
  const boundary: InboundBoundary = ctx.boundary ?? "gateway";
  const method = String(ctx.method ?? "GET").toUpperCase();

  // Step 0 — Local desktop bypass check (App Boundary only):
  // Host-local desktop sessions stay functional even when every remote sharing toggle is OFF.
  if (
    boundary === "app" &&
    ctx.isLoopback === true &&
    !ctx.hasGatewayDeviceHeader &&
    ctx.hasValidLocalLaunchCredential === true
  ) {
    return { allowed: true, scope: "runLocal" };
  }

  // Canonicalize subPath strictly before evaluating drain, circuit-breaker, or route/host-admin rules.
  const canonicalPath = canonicalizeSubPath(ctx.subPath);
  if (!canonicalPath.ok) {
    return { allowed: false, status: 400, code: "invalid_input" };
  }
  const subPath = canonicalPath.path;

  // Step 1 — Mandatory HTTPS transport check:
  if (boundary === "app") {
    if ((ctx.forwardedProto ?? "").toLowerCase() !== "https") {
      return { allowed: false, status: 403, code: "https_required" };
    }
  } else {
    if (ctx.isHttps !== true) {
      return { allowed: false, status: 403, code: "https_required" };
    }
  }

  // Step 2 — Unified NodeDrain check:
  if (ctx.isDraining === true && !isAllowedWhileDraining(ctx.app, method, subPath)) {
    return { allowed: false, status: 503, code: "draining" };
  }

  // Step 3 — Peer listener security circuit-breaker check:
  if (ctx.peerListenerPaused === true && !isAllowedWhilePeerListenerPaused(ctx.app, method, subPath)) {
    return { allowed: false, status: 503, code: "node_update_required" };
  }

  // Step 4 — Identity & monotonic device generation check:
  if (
    device === null ||
    typeof device.generation !== "number" ||
    !Number.isInteger(device.generation) ||
    device.generation < 1 ||
    (ctx.expectedDeviceGeneration !== undefined &&
      ctx.expectedDeviceGeneration !== null &&
      ctx.expectedDeviceGeneration !== device.generation)
  ) {
    return { allowed: false, status: 401, code: "unauthorized" };
  }

  // Step 5 — Explicit migrationState allowlist (fail closed on legacy-pending-confirmation or unknown values):
  if (device.migrationState !== "explicit" && device.migrationState !== "legacy-migrated") {
    return { allowed: false, status: 403, code: "legacy_confirmation_required" };
  }

  const nowMs = resolveNowMs(now);
  const activeGrants = device.grants.filter((g) => isGrantActive(g, nowMs));

  // Step 6 — Route-class authorization:
  if (ctx.app === "node") {
    const lowerSubPath = subPath.toLowerCase();

    // Case A — Remote Admin (POST /node/v1/admin/update and /node/v1/admin/*)
    if (lowerSubPath === "/v1/admin/update" || pathStartsWithSegment(lowerSubPath, "/v1/admin")) {
      if (ctx.authMethod !== "bearer" || (device.kind !== "desktop" && device.kind !== "node")) {
        return { allowed: false, status: 403, code: "device_scope_forbidden" };
      }
      if (!hostPolicy.capabilities.allowRemoteAdmin.enabled) {
        return { allowed: false, status: 403, code: "admin_remote_disabled" };
      }
      const adminGrant = activeGrants.find(
        (g): g is AdminUpdateGrant => g.type === "admin:update" && g.scope === "node",
      );
      if (!adminGrant) {
        return { allowed: false, status: 403, code: "grant_missing" };
      }
      return {
        allowed: true,
        scope: "admin:update",
        grantId: adminGrant.grantId,
        grantGeneration: adminGrant.generation,
      };
    }

    // Case C — Node Status / Health (/node/health, /node/v1/status)
    if ((lowerSubPath === "/health" || lowerSubPath === "/v1/status") && (method === "GET" || method === "HEAD")) {
      if (ctx.authMethod !== "bearer") {
        return { allowed: false, status: 403, code: "device_scope_forbidden" };
      }
      if (hostPolicy.capabilities.acceptCompute.enabled) {
        const computeGrant = activeGrants.find((g): g is ComputeSubmitGrant => g.type === "compute:submit");
        if (computeGrant) {
          return {
            allowed: true,
            scope: "compute:submit",
            grantId: computeGrant.grantId,
            grantGeneration: computeGrant.generation,
          };
        }
      }
      if (hostPolicy.capabilities.allowRemoteAdmin.enabled) {
        const adminGrant = activeGrants.find(
          (g): g is AdminUpdateGrant => g.type === "admin:update" && g.scope === "node",
        );
        if (adminGrant) {
          return {
            allowed: true,
            scope: "admin:update",
            grantId: adminGrant.grantId,
            grantGeneration: adminGrant.generation,
          };
        }
      }
      return { allowed: false, status: 403, code: "grant_missing" };
    }

    // Case B — Compute Submission (POST /node/v1/library/analyze, /node/v1/packs*, /node/v1/compute/*)
    if (
      lowerSubPath === "/v1/library/analyze" ||
      pathStartsWithSegment(lowerSubPath, "/v1/packs") ||
      pathStartsWithSegment(lowerSubPath, "/v1/compute")
    ) {
      if (ctx.authMethod !== "bearer") {
        return { allowed: false, status: 403, code: "device_scope_forbidden" };
      }
      if (!hostPolicy.capabilities.acceptCompute.enabled) {
        return { allowed: false, status: 403, code: "capability_disabled" };
      }
      if (!isValidPolicyAppId(ctx.sourceApp) || !isDataCategory(ctx.dataCategory)) {
        return { allowed: false, status: 400, code: "invalid_input" };
      }
      const sourceApp: string = ctx.sourceApp;
      const dataCategory: DataCategory = ctx.dataCategory;
      if (!allowsApp(hostPolicy.capabilities.acceptCompute.allowedApps, sourceApp)) {
        return { allowed: false, status: 403, code: "compute_app_forbidden" };
      }
      if (!allowsCategory(hostPolicy.capabilities.acceptCompute.allowedDataCategories, dataCategory)) {
        return { allowed: false, status: 403, code: "compute_category_forbidden" };
      }
      const computeGrants = activeGrants.filter((g): g is ComputeSubmitGrant => g.type === "compute:submit");
      if (computeGrants.length === 0) {
        return { allowed: false, status: 403, code: "grant_missing" };
      }
      const exactMatch = computeGrants.find(
        (g) => allowsApp(g.allowedApps, sourceApp) && allowsCategory(g.allowedDataCategories, dataCategory),
      );
      if (exactMatch) {
        return {
          allowed: true,
          scope: "compute:submit",
          grantId: exactMatch.grantId,
          grantGeneration: exactMatch.generation,
        };
      }
      const appMatched = computeGrants.some((g) => allowsApp(g.allowedApps, sourceApp));
      return {
        allowed: false,
        status: 403,
        code: appMatched ? "compute_category_forbidden" : "compute_app_forbidden",
      };
    }

    // Fail closed on unknown /node/* routes.
    return { allowed: false, status: 403, code: "device_scope_forbidden" };
  }

  // Case D — App / Library Access (/<app>/*)
  if (!isValidPolicyAppId(ctx.app)) {
    return { allowed: false, status: 400, code: "invalid_input" };
  }
  const libraryId = ctx.libraryId ?? null;
  const shareKey = libraryId ? `${ctx.app}:${libraryId}` : ctx.app;
  const shareEntry = Object.hasOwn(hostPolicy.capabilities.shareApps, shareKey)
    ? hostPolicy.capabilities.shareApps[shareKey]
    : undefined;
  if (!shareEntry || !shareEntry.enabled) {
    return {
      allowed: false,
      status: 403,
      code: libraryId ? "library_sharing_disabled" : "app_sharing_disabled",
    };
  }
  if (isHostAdminCanonicalPath(ctx.app, method, subPath)) {
    return { allowed: false, status: 403, code: "device_scope_forbidden" };
  }

  const matchingEdit = activeGrants.find(
    (g): g is AppEditGrant => g.type === "app:edit" && matchesAppTarget(g.target, ctx.app, libraryId),
  );
  const matchingView = activeGrants.find(
    (g): g is AppViewGrant => g.type === "app:view" && matchesAppTarget(g.target, ctx.app, libraryId),
  );

  if (!isSafeHttpMethod(method)) {
    if (!matchingEdit && !matchingView) {
      return { allowed: false, status: 403, code: "grant_missing" };
    }
    if (!shareEntry.allowEdits) {
      return { allowed: false, status: 403, code: "app_edit_disabled" };
    }
    if (!matchingEdit) {
      return { allowed: false, status: 403, code: "edit_grant_required" };
    }
    return {
      allowed: true,
      scope: "app:edit",
      shareKey,
      shareGeneration: shareEntry.shareGeneration,
      grantId: matchingEdit.grantId,
      grantGeneration: matchingEdit.generation,
    };
  }

  const readGrant = matchingView ?? matchingEdit;
  if (!readGrant) {
    return { allowed: false, status: 403, code: "grant_missing" };
  }
  return {
    allowed: true,
    scope: readGrant.type,
    shareKey,
    shareGeneration: shareEntry.shareGeneration,
    grantId: readGrant.grantId,
    grantGeneration: readGrant.generation,
  };
}

// ---------- Pre-Serialization Outbound Compute Privacy Gate (Decision Z4) ----------

export type OutboundComputeDenyCode =
  | "send_compute_disabled"
  | "invalid_app_id"
  | "unknown_data_category"
  | "category_local_only"
  | "peer_disabled"
  | "peer_category_denied"
  | "peer_app_not_allowed"
  | "peer_category_not_allowed";

export type OutboundComputeDecision =
  | { allowed: true }
  | { allowed: false; code: OutboundComputeDenyCode };

/**
 * Mandatory 9-step pre-serialization outbound compute privacy gate (`M-zero-trust-capabilities-and-lifecycle` §4.3).
 * Must execute before serializing payloads or opening an outbound network socket.
 */
export function authorizeOutboundCompute(
  hostPolicy: { capabilities: Pick<SecurityPolicyCapabilities, "sendCompute"> },
  peerPolicy: OutboundPeerPolicy | null | undefined,
  jobApp: string,
  jobDataCategory: string,
): OutboundComputeDecision {
  // 1. Global sendCompute toggle
  if (!hostPolicy.capabilities.sendCompute.enabled) {
    return { allowed: false, code: "send_compute_disabled" };
  }
  // 2. Valid app ID
  if (!isValidPolicyAppId(jobApp)) {
    return { allowed: false, code: "invalid_app_id" };
  }
  // 3. Canonical DataCategory
  if (!isDataCategory(jobDataCategory)) {
    return { allowed: false, code: "unknown_data_category" };
  }
  // 4. Host local-only categories (health_medical by default)
  if (hostPolicy.capabilities.sendCompute.localOnlyCategories.includes(jobDataCategory)) {
    return { allowed: false, code: "category_local_only" };
  }
  // 5. Peer enabled check
  if (!peerPolicy || !peerPolicy.enabled) {
    return { allowed: false, code: "peer_disabled" };
  }
  // 6. Peer explicit category deny override
  if (peerPolicy.deniedDataCategories?.includes(jobDataCategory)) {
    return { allowed: false, code: "peer_category_denied" };
  }
  // 7. Peer app allowlist
  if (!allowsApp(peerPolicy.allowedApps, jobApp)) {
    return { allowed: false, code: "peer_app_not_allowed" };
  }
  // 8. Peer category allowlist
  if (!allowsCategory(peerPolicy.allowedDataCategories, jobDataCategory)) {
    return { allowed: false, code: "peer_category_not_allowed" };
  }
  // 9. Allowed
  return { allowed: true };
}

// ---------- Invite Cookies & Safe Pairing QR URL Discipline (Part 3.6 & Part 5.1) ----------

export interface IssuedGatewayCookieSpec {
  name: string;
  path: string;
  secure: true;
  httpOnly: true;
  sameSite: "Lax";
}

export interface ResolveInviteCookiesResult {
  cookiesIssued: IssuedGatewayCookieSpec[];
  suiteCookieIssued: boolean;
}

export interface InviteGrantLike {
  type: GrantType;
  target?: AppGrantTarget;
  expiresAt?: string | null;
}

/**
 * Computes the exact set of `Secure; HttpOnly; SameSite=Lax` gateway cookies to issue for a device
 * or invite grant list.
 * - Single-app grants issue ONLY `minnex_<app>_gw` (`Path=/<app>/`), NEVER `minnex_gw`.
 * - Explicit `suite` grants issue the landing app cookie plus `minnex_gw` (`Path=/`).
 * - Compute/admin grants (`node`) NEVER receive browser cookies.
 */
export function resolveInviteCookies(
  deviceOrGrants: { grants: ReadonlyArray<InviteGrantLike> } | ReadonlyArray<InviteGrantLike>,
  landingApp?: string | null,
  now?: Date | string | number,
): ResolveInviteCookiesResult {
  const rawGrants: ReadonlyArray<InviteGrantLike> = Array.isArray(deviceOrGrants)
    ? deviceOrGrants
    : (deviceOrGrants as { grants: ReadonlyArray<InviteGrantLike> }).grants;
  const nowMs = resolveNowMs(now);
  const activeAppGrants = rawGrants.filter(
    (g) => (g.type === "app:view" || g.type === "app:edit") && g.target !== undefined && isGrantActive(g, nowMs),
  );

  let targetApp: string | null = null;
  if (landingApp !== undefined && landingApp !== null && landingApp !== "") {
    if (!isValidPolicyAppId(landingApp) || landingApp === "node") {
      return { cookiesIssued: [], suiteCookieIssued: false };
    }
    targetApp = landingApp;
  } else {
    for (const grant of activeAppGrants) {
      if (grant.target?.kind === "app" && grant.target.app !== "node") {
        targetApp = grant.target.app;
        break;
      }
      if (grant.target?.kind === "suite" && grant.target.grantedAppsSnapshot?.length) {
        const first = grant.target.grantedAppsSnapshot.find((app) => app !== "node");
        if (first) {
          targetApp = first;
          break;
        }
      }
    }
  }

  const hasSuiteGrant = activeAppGrants.some((g) => {
    if (g.target?.kind !== "suite") return false;
    if (!targetApp) return true;
    return g.target.includeFutureApps || (g.target.grantedAppsSnapshot?.includes(targetApp) ?? false);
  });

  const hasDirectAppGrant =
    targetApp !== null &&
    activeAppGrants.some((g) => g.target?.kind === "app" && g.target.app === targetApp);

  const cookiesIssued: IssuedGatewayCookieSpec[] = [];
  if (targetApp !== null && (hasDirectAppGrant || hasSuiteGrant)) {
    cookiesIssued.push({
      name: `minnex_${targetApp}_gw`,
      path: targetApp === "home" ? "/" : `/${targetApp}/`,
      secure: true,
      httpOnly: true,
      sameSite: "Lax",
    });
  }
  if (hasSuiteGrant) {
    cookiesIssued.push({
      name: "minnex_gw",
      path: "/",
      secure: true,
      httpOnly: true,
      sameSite: "Lax",
    });
  }

  return {
    cookiesIssued,
    suiteCookieIssued: hasSuiteGrant,
  };
}

export interface BuildSafePairingQrUrlInput {
  /** Base HTTPS origin (e.g. `https://workstation.local:24810`) OR provide `host` + optional `port`. */
  origin?: string;
  host?: string;
  port?: number;
  app: string;
  inviteId: string;
  /** Optional pairing code placed strictly in the RFC 3986 URL fragment (`#code=...`), NEVER in query string. */
  code?: string | null;
}

/**
 * Builds a zero-leak HTTPS pairing QR URL:
 * `https://<host>:<port>/pair?app=<app>&invite=<inviteId>#code=<XXXX-XXXX>`
 * Rejects non-HTTPS origins and guarantees `?code=` never appears in the HTTP query string.
 */
export function buildSafePairingQrUrl(input: BuildSafePairingQrUrlInput): string {
  if (!isValidPolicyAppId(input.app) || input.app === "node") {
    throw new Error(`Invalid app ID for pairing QR URL: ${String(input.app)}`);
  }
  const inviteId = String(input.inviteId ?? "").trim();
  if (!inviteId || /[\s/?#&=%\x00-\x1f\x7f]/.test(inviteId)) {
    throw new Error("Pairing QR URL requires a safe inviteId.");
  }

  let baseOrigin: string;
  if (input.origin !== undefined) {
    let parsed: URL;
    try {
      parsed = new URL(input.origin);
    } catch {
      throw new Error(`Invalid HTTPS origin for pairing QR URL: ${input.origin}`);
    }
    if (parsed.protocol !== "https:" || parsed.username || parsed.password || !parsed.hostname) {
      throw new Error("Pairing QR URL must use https:// without embedded credentials.");
    }
    baseOrigin = parsed.origin;
  } else {
    const rawHost = String(input.host ?? "").trim();
    if (!rawHost || /[\s/?#@\x00-\x1f\x7f]/.test(rawHost)) {
      throw new Error("Pairing QR URL requires a valid host.");
    }
    const formattedHost = rawHost.includes(":") && !rawHost.startsWith("[") ? `[${rawHost}]` : rawHost;
    if (input.port !== undefined) {
      if (!Number.isInteger(input.port) || input.port < 1 || input.port > 65535) {
        throw new Error("Pairing QR URL port must be between 1 and 65535.");
      }
      baseOrigin = `https://${formattedHost}:${input.port}`;
    } else {
      baseOrigin = `https://${formattedHost}`;
    }
  }

  const url = new URL("/pair", baseOrigin);
  url.searchParams.set("app", input.app);
  url.searchParams.set("invite", inviteId);

  if (input.code !== undefined && input.code !== null && input.code.trim() !== "") {
    const cleaned = input.code.trim();
    if (/[\s\x00-\x1f\x7f]/.test(cleaned)) {
      throw new Error("Pairing code contains invalid characters.");
    }
    url.hash = `code=${encodeURIComponent(cleaned)}`;
  }

  return url.toString();
}

export interface PairingUrlInspection {
  scheme: string;
  queryContainsCode: boolean;
  fragmentContainsCode: boolean;
}

/** Inspects a pairing URL to verify HTTPS scheme and zero `?code=` secret leakage in the query string. */
export function inspectPairingUrl(rawUrl: string): PairingUrlInspection {
  const parsed = new URL(rawUrl);
  let queryContainsCode = false;
  for (const key of parsed.searchParams.keys()) {
    if (SECRET_QUERY_PARAMS.has(key.toLowerCase())) {
      queryContainsCode = true;
      break;
    }
  }
  const hash = parsed.hash.startsWith("#") ? parsed.hash.slice(1) : parsed.hash;
  const hashParams = new URLSearchParams(hash);
  const fragmentContainsCode = Boolean(hashParams.get("code")?.trim());
  return {
    scheme: parsed.protocol.replace(/:$/, "").toLowerCase(),
    queryContainsCode,
    fragmentContainsCode,
  };
}

/**
 * Strips pairing codes, tokens, and URL fragments from absolute or relative URLs so pairing secrets
 * never enter HTTP redirect targets, server access logs, browser history, or diagnostic exports.
 */
export function stripPairingSecretsFromUrl(rawUrl: string): string {
  const trimmed = String(rawUrl ?? "").trim();
  if (!trimmed) return trimmed;
  const isRelative = trimmed.startsWith("/");
  let parsed: URL;
  try {
    parsed = isRelative ? new URL(trimmed, "https://minnex.invalid") : new URL(trimmed);
  } catch {
    // Fallback text scrub if URL is malformed.
    return trimmed
      .replace(/#.*$/, "")
      .replace(/([?&])(code|token|secret|pairingcode|pairing_code)=[^&]*/gi, "$1")
      .replace(/[?&]+$/, "");
  }
  const toDelete: string[] = [];
  for (const key of parsed.searchParams.keys()) {
    if (SECRET_QUERY_PARAMS.has(key.toLowerCase())) {
      toDelete.push(key);
    }
  }
  for (const key of toDelete) {
    parsed.searchParams.delete(key);
  }
  parsed.hash = "";
  if (isRelative) {
    const query = parsed.searchParams.toString();
    return query ? `${parsed.pathname}?${query}` : parsed.pathname;
  }
  return parsed.toString();
}

// ---------- Deterministic Legacy Migration (Part 3.7, LM-001..LM-004) ----------

export interface LegacyDeviceV1 {
  id: string;
  label: string;
  kind: string;
  tokenSha256: string;
  createdAt: string;
  lastActiveAt: string;
}

export interface LegacyNetworkStateV1 {
  format?: string;
  devices?: ReadonlyArray<LegacyDeviceV1>;
}

function deterministicLegacyGrantId(deviceId: string, grantType: string): string {
  const hex = createHash("sha256").update(`minnex-legacy-migrate:${deviceId}:${grantType}`).digest("hex").slice(0, 16);
  return `grt_${hex}`;
}

/** Deterministically migrates a single legacy `network-state/1` device record without privilege escalation. */
export function migrateLegacyDeviceV1(legacy: LegacyDeviceV1): PairedDeviceRecord {
  const kind: DeviceKind = DEVICE_KIND_SET.has(legacy.kind) ? (legacy.kind as DeviceKind) : "browser";
  const base = {
    id: legacy.id,
    label: legacy.label,
    kind,
    tokenSha256: legacy.tokenSha256,
    generation: 1,
    createdAt: legacy.createdAt,
    lastActiveAt: legacy.lastActiveAt,
  };

  if (kind === "node") {
    return parsePairedDeviceRecord({
      ...base,
      migrationState: "legacy-migrated",
      grants: [
        {
          grantId: deterministicLegacyGrantId(legacy.id, "compute:submit"),
          type: "compute:submit",
          allowedApps: ["photos"],
          allowedDataCategories: ["media_vision"],
          generation: 1,
          grantedAt: legacy.createdAt,
          grantedByInviteId: null,
          expiresAt: null,
        },
      ],
    });
  }

  return parsePairedDeviceRecord({
    ...base,
    migrationState: "legacy-pending-confirmation",
    grants: [],
  });
}

/**
 * Deterministically migrates a legacy `minnex.node.network-state/1` device list to `minnex.device-grants/1`.
 * - `kind: "node"` -> `legacy-migrated` with `compute:submit` (`photos`, `media_vision`) ONLY.
 * - `browser` / `mobile-browser` / `desktop` -> `legacy-pending-confirmation` with `grants: []` (fail closed).
 */
export function migrateLegacyNetworkStateV1(legacyState: LegacyNetworkStateV1): DeviceGrantsDocument {
  const devices = (legacyState.devices ?? []).map((device) => migrateLegacyDeviceV1(device));
  return parseDeviceGrants({
    format: DEVICE_GRANTS_FORMAT,
    devices,
  });
}

export interface LegacyNetworkSettings {
  enabled?: boolean;
  remoteCompute?: boolean;
  requireHttps?: boolean;
  httpGatewayPort?: number | null;
  tailscaleEnabled?: boolean;
  tailscaleOnly?: boolean;
  bindAddress?: string | null;
  port?: number | null;
  tlsCertPath?: string | null;
  tlsKeyPath?: string | null;
}

export interface LegacyNetworkSettingsMigrationResult {
  policy: SecurityPolicyDocument;
  httpGatewayPortRemoved: boolean;
  clearedConflictingBindAddress: boolean;
  autoEnabledUnsharedApps: string[];
}

/**
 * Deterministically migrates pre-zero-trust `network` settings to `minnex.security-policy/1`:
 * - Enforces `requireHttps = true` and drops `httpGatewayPort`.
 * - Clears non-Tailscale / wildcard `bindAddress` (`0.0.0.0`, `::`, LAN IP) to `null` when `tailscaleOnly` is true.
 * - Preserves `remoteCompute: true` strictly as `acceptCompute` (`photos`, `media_vision`).
 * - Never auto-enables unshared apps from legacy `network.enabled: true`.
 */
export function migrateLegacyNetworkSettings(
  legacy: LegacyNetworkSettings,
): LegacyNetworkSettingsMigrationResult {
  const policy = defaultSecurityPolicy();
  const tailscaleOnly = Boolean(legacy.tailscaleOnly);
  const tailscaleEnabled = Boolean(legacy.tailscaleEnabled) || tailscaleOnly;
  const httpGatewayPortRemoved = legacy.httpGatewayPort !== undefined && legacy.httpGatewayPort !== null;

  if (legacy.remoteCompute === true) {
    policy.capabilities.acceptCompute = {
      enabled: true,
      allowedApps: ["photos"],
      allowedDataCategories: ["media_vision"],
    };
  }

  let bindAddress: string | null =
    typeof legacy.bindAddress === "string" && legacy.bindAddress.trim().length > 0
      ? legacy.bindAddress.trim()
      : null;
  let clearedConflictingBindAddress = false;
  if (tailscaleOnly && bindAddress !== null && !isTailscaleIp(bindAddress)) {
    bindAddress = null;
    clearedConflictingBindAddress = true;
  }

  const port =
    typeof legacy.port === "number" && Number.isInteger(legacy.port) && legacy.port >= 1024 && legacy.port <= 65535
      ? legacy.port
      : null;

  policy.transport = {
    requireHttps: true,
    tailscaleEnabled,
    tailscaleOnly,
    bindAddress,
    port,
    tlsCertPath: typeof legacy.tlsCertPath === "string" && legacy.tlsCertPath.trim() ? legacy.tlsCertPath.trim() : null,
    tlsKeyPath: typeof legacy.tlsKeyPath === "string" && legacy.tlsKeyPath.trim() ? legacy.tlsKeyPath.trim() : null,
  };

  return {
    policy: parseSecurityPolicy(policy),
    httpGatewayPortRemoved,
    clearedConflictingBindAddress,
    autoEnabledUnsharedApps: [],
  };
}

// ---------- Strict Tailscale-Only Socket Bind Resolution (Part 5.2 & Part 9.4, TB-001..TB-007) ----------

/** Returns true iff `ip` is in Tailscale's CGNAT IPv4 range `100.64.0.0/10`. */
export function isTailscaleIpv4(ip: string): boolean {
  const trimmed = ip.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 4) return false;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return false;
    octets.push(n);
  }
  return octets[0] === 100 && octets[1]! >= 64 && octets[1]! <= 127;
}

function expandIpv6Groups(ip: string): number[] | null {
  const stripped = ip.trim().replace(/^\[|\]$/g, "").split("%")[0]!.toLowerCase();
  if (!stripped.includes(":")) return null;
  const doubleColonParts = stripped.split("::");
  if (doubleColonParts.length > 2) return null;
  const parseHalf = (half: string): number[] | null => {
    if (half === "") return [];
    const segs = half.split(":");
    const nums: number[] = [];
    for (const seg of segs) {
      if (!/^[0-9a-f]{1,4}$/.test(seg)) return null;
      nums.push(Number.parseInt(seg, 16));
    }
    return nums;
  };
  if (doubleColonParts.length === 1) {
    const groups = parseHalf(doubleColonParts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }
  const left = parseHalf(doubleColonParts[0]!);
  const right = parseHalf(doubleColonParts[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

/** Returns true iff `ip` is in Tailscale's ULA IPv6 prefix `fd7a:115c:a1e0::/48`. */
export function isTailscaleIpv6(ip: string): boolean {
  const groups = expandIpv6Groups(ip);
  if (!groups) return false;
  return groups[0] === 0xfd7a && groups[1] === 0x115c && groups[2] === 0xa1e0;
}

/** Returns true iff `ip` is a verified Tailscale IPv4 (`100.64.0.0/10`) or IPv6 (`fd7a:115c:a1e0::/48`) address. */
export function isTailscaleIp(ip: string): boolean {
  return isTailscaleIpv4(ip) || isTailscaleIpv6(ip);
}

/** Returns true when `address` represents a wildcard bind (`0.0.0.0`, `::`, `*`). */
export function isWildcardBindAddress(address: string | null | undefined): boolean {
  if (!address) return true;
  const trimmed = address.trim().replace(/^\[|\]$/g, "");
  return trimmed === "" || trimmed === "0.0.0.0" || trimmed === "::" || trimmed === "*";
}

function normalizeIpForComparison(ip: string): string {
  const trimmed = ip.trim().replace(/^\[|\]$/g, "").split("%")[0]!.toLowerCase();
  const groups = expandIpv6Groups(trimmed);
  if (groups) {
    return groups.map((g) => g.toString(16).padStart(4, "0")).join(":");
  }
  return trimmed;
}

export interface ActiveNetworkInterface {
  address: string;
  kind?: "lan" | "tailscale" | "loopback" | "other";
}

export type TailscaleBindResolution =
  | {
      ok: true;
      boundAddress: string;
      advertisesLan: boolean;
    }
  | {
      ok: false;
      status: 400 | 503;
      code: "invalid_bind_conflict" | "tailscale_interface_unavailable";
      boundAddress: null;
      listening: false;
      reason: string;
    };

/**
 * Resolves and validates the socket bind address before listener start (`TB-001..TB-005`).
 * - Rejects wildcard (`0.0.0.0`, `::`) or LAN bind addresses when `tailscaleOnly` is true (`400 invalid_bind_conflict`).
 * - Prefers active Tailscale IPv4 (`100.64.0.0/10`), then Tailscale IPv6 (`fd7a:115c:a1e0::/48`).
 * - Fails closed (`503 tailscale_interface_unavailable`) with zero bound sockets when no Tailscale interface is active.
 */
export function resolveTailscaleOnlyBind(
  transport: Pick<TransportPolicy, "tailscaleOnly" | "bindAddress">,
  activeInterfaces: ReadonlyArray<ActiveNetworkInterface>,
): TailscaleBindResolution {
  const rawBind =
    typeof transport.bindAddress === "string" && transport.bindAddress.trim().length > 0
      ? transport.bindAddress.trim().replace(/^\[|\]$/g, "")
      : null;

  if (!transport.tailscaleOnly) {
    const boundAddress = rawBind ?? "0.0.0.0";
    return {
      ok: true,
      boundAddress,
      advertisesLan: !isTailscaleIp(boundAddress),
    };
  }

  const tailscaleCandidates = activeInterfaces
    .filter((iface) => {
      if (iface.kind !== undefined && iface.kind !== "tailscale") return false;
      return isTailscaleIp(iface.address);
    })
    .map((iface) => iface.address.trim().replace(/^\[|\]$/g, ""));

  if (rawBind !== null) {
    if (!isTailscaleIp(rawBind)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_bind_conflict",
        boundAddress: null,
        listening: false,
        reason: "Tailscale-only mode cannot bind to a non-Tailscale or wildcard address.",
      };
    }
    const normalizedRequested = normalizeIpForComparison(rawBind);
    const activeMatch = tailscaleCandidates.find(
      (candidate) => normalizeIpForComparison(candidate) === normalizedRequested,
    );
    if (!activeMatch) {
      return {
        ok: false,
        status: 503,
        code: "tailscale_interface_unavailable",
        boundAddress: null,
        listening: false,
        reason: "The requested Tailscale interface address is not active.",
      };
    }
    return {
      ok: true,
      boundAddress: activeMatch,
      advertisesLan: false,
    };
  }

  const ipv4 = tailscaleCandidates.find((addr) => isTailscaleIpv4(addr));
  if (ipv4) {
    return {
      ok: true,
      boundAddress: ipv4,
      advertisesLan: false,
    };
  }
  const ipv6 = tailscaleCandidates.find((addr) => isTailscaleIpv6(addr));
  if (ipv6) {
    return {
      ok: true,
      boundAddress: ipv6,
      advertisesLan: false,
    };
  }

  return {
    ok: false,
    status: 503,
    code: "tailscale_interface_unavailable",
    boundAddress: null,
    listening: false,
    reason: "No active Tailscale interface is available.",
  };
}

/**
 * Classifies whether a listener/policy transition is a security restriction (Finding 11, `TB-006`):
 * a failed restriction MUST fail closed and NEVER silently restart a broader previous listener.
 */
export function isRestrictionTransition(
  previous: {
    tailscaleOnly?: boolean;
    boundAddress?: string | null;
    policy?: Pick<SecurityPolicyDocument, "capabilities">;
  },
  requested: {
    tailscaleOnly?: boolean;
    bindAddress?: string | null;
    policy?: Pick<SecurityPolicyDocument, "capabilities">;
  },
): boolean {
  if (!previous.tailscaleOnly && requested.tailscaleOnly === true) return true;
  if (isWildcardBindAddress(previous.boundAddress) && requested.bindAddress && !isWildcardBindAddress(requested.bindAddress)) {
    return true;
  }
  if (previous.policy && requested.policy) {
    if (shouldRunHttpsListener(previous.policy) && !shouldRunHttpsListener(requested.policy)) return true;
    if (previous.policy.capabilities.acceptCompute.enabled && !requested.policy.capabilities.acceptCompute.enabled) return true;
    if (previous.policy.capabilities.allowRemoteAdmin.enabled && !requested.policy.capabilities.allowRemoteAdmin.enabled) return true;
    for (const [key, prevShare] of Object.entries(previous.policy.capabilities.shareApps)) {
      if (!prevShare.enabled) continue;
      const nextShare = requested.policy.capabilities.shareApps[key];
      if (!nextShare || !nextShare.enabled) return true;
      if (prevShare.allowEdits && !nextShare.allowEdits) return true;
    }
  }
  return false;
}
