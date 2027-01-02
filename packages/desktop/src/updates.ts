import { createHash } from "node:crypto";
import { accessSync, constants as fsConstants, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { DesktopTarget } from "./builder.js";
import { packageManagerUpgradeCommand, type BinaryInstallKind } from "./prev-binary.js";
import { checkHostVersionAlignment, type RemoteHostCompatibility } from "./remote.js";
import { SMOKE_ENV } from "./smoke.js";
import { verifyFeed, verifyRevocationList, verifyUpdateTimestamp } from "./update-crypto.js";
import {
  COMPILED_COLD_ROOT_KEYS,
  DEFAULT_REVOCATIONS_URL,
  defaultSignedFeedManifestUrl,
  defaultTimestampUrl,
  defaultUpdateFeedUrl,
  type ColdRootTrustAnchor,
} from "./update-keys.js";
import {
  CLOCK_SKEW_TOLERANCE_MS,
  UPDATE_SETTINGS_SCHEMA_V1,
  UPDATE_SETTINGS_SCHEMA_V2,
  compareSemver,
  defaultUpdateSettingsV2,
  parseSemver,
  parseUpdatePolicy,
  parseUpdateSettingsV2,
  type FeedArtifactEntry,
  type KeyRevocationList,
  type PausedSurfaceRecord,
  type ReleaseManifest,
  type ReleaseMigrationMeta,
  type RolledBackVersionRecord,
  type SecurityScope,
  type UpdateCategory,
  type UpdateFeedDocument,
  type UpdatePolicyDocument,
  type UpdateSettingsV2,
  type UpdateTimestampDocument,
} from "./update-schemas.js";

/**
 * Update feeds, 5-category urgency resolution, signed artifact verification, and 24-hour polling.
 * The app checks `https://minnex.app/updates/<app>` (or a configured feed) once on startup and then
 * every 24 hours plus uniform random jitter in [0, 30 min], respecting Offline-only mode and
 * user preferences persisted in `<state>/updates.json` (`minnex.updates/2`).
 */

export type UpdateChannel = "latest" | "beta";

/** Where the releases are. The GitHub form takes the releases of one repository; host and protocol are for a test server. */
export type UpdateFeed =
  | { provider: "github"; owner: string; repo: string; host?: string; protocol?: "https" | "http" }
  | { provider: "generic"; url: string };

export interface UpdateSettings {
  enabled: boolean;
  channel: UpdateChannel;
}

export type UpdateState =
  | { status: "off" }
  | { status: "idle"; checkedAt?: string }
  | { status: "checking" }
  | { status: "downloading"; version: string }
  | { status: "ready"; version: string }
  | { status: "error"; message: string; checkedAt?: string };

/** The part of electron-updater's AppUpdater that the controller uses. */
export interface UpdaterLike {
  autoDownload: boolean;
  autoInstallOnAppQuit: boolean;
  allowPrerelease: boolean;
  allowDowngrade: boolean;
  requestHeaders?: Record<string, string> | null;
  setFeedURL(feed: unknown): void;
  checkForUpdates(): Promise<{ isUpdateAvailable?: boolean; updateInfo: { version: string } } | null>;
  downloadUpdate(): Promise<unknown>;
  quitAndInstall(isSilent?: boolean, isForceRunAfter?: boolean): void;
  on(event: "error", listener: (error: Error) => void): unknown;
  on(event: "update-downloaded", listener: (info: { version?: string; downloadedFile?: string }) => void): unknown;
}

export interface UpdateSupport {
  supported: boolean;
  installKind?: BinaryInstallKind;
  reason?: string;
}

/** Legacy v1 schema constant retained for backward compatibility with existing tests and callers. */
export const UPDATE_SETTINGS_SCHEMA = UPDATE_SETTINGS_SCHEMA_V1;
export const UPDATE_SETTINGS_V2_SCHEMA = UPDATE_SETTINGS_SCHEMA_V2;
/** 24-hour polling interval (Spec §2.5). */
export const UPDATE_INTERVAL_MS = 24 * 60 * 60 * 1000;
/** Uniform random jitter window [0, 30 min] added to each 24-hour interval (Spec §2.5). */
export const UPDATE_JITTER_MAX_MS = 30 * 60 * 1000;
export const UPDATE_FIRST_CHECK_DELAY_MS = 30 * 1000;
/** Set to "off" to start an app with updates turned off for this run (the settings file is not changed). */
export const UPDATES_ENV = "MINNEX_DESKTOP_UPDATES";

const GITHUB_NAME = /^[A-Za-z0-9._-]+$/;

/** Builds the default generic update feed (`https://minnex.app/updates/<app>`) for a Minnex app. */
export function defaultUpdateFeed(app: string): UpdateFeed {
  return { provider: "generic", url: defaultUpdateFeedUrl(app) };
}

/** The channel a version belongs to: a version with a prerelease part (1.0.0-rc.2) is beta. */
export function channelOfVersion(version: string): UpdateChannel {
  return /^\d+\.\d+\.\d+-[0-9A-Za-z]/.test(version) ? "beta" : "latest";
}

/** Checks a feed. A feed from the app's own code is trusted; this only catches mistakes. */
export function parseUpdateFeed(value: unknown): UpdateFeed {
  const feed = value as Partial<Record<string, unknown>> | null;
  if (feed && feed.provider === "github") {
    const { owner, repo, host, protocol } = feed;
    if (typeof owner !== "string" || !GITHUB_NAME.test(owner)) throw new Error("The update feed needs a GitHub owner.");
    if (typeof repo !== "string" || !GITHUB_NAME.test(repo)) throw new Error("The update feed needs a GitHub repository.");
    if (host !== undefined && (typeof host !== "string" || !/^[A-Za-z0-9.:-]+$/.test(host))) throw new Error("The update feed host is not valid.");
    if (protocol !== undefined && protocol !== "https" && protocol !== "http") throw new Error("The update feed protocol must be https or http.");
    return { provider: "github", owner, repo, ...(host === undefined ? {} : { host }), ...(protocol === undefined ? {} : { protocol }) };
  }
  if (feed && feed.provider === "generic") {
    if (typeof feed.url !== "string") throw new Error("The update feed needs a url.");
    const url = new URL(feed.url);
    if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("The update feed url must be https or http.");
    return { provider: "generic", url: url.href };
  }
  throw new Error("The update feed must be github or generic.");
}

export interface UpdateSupportInput {
  platform: string;
  env: Record<string, string | undefined>;
  packaged: boolean;
  /** macOS: true when the running .app carries a verified Developer ID signature (non-ad-hoc). */
  macSigned?: boolean;
  /** macOS: running .app bundle path (used to detect /Volumes/* DMG or AppTranslocation). */
  bundlePath?: string;
  /** macOS: explicit override for whether the bundle parent folder is writable (tested against fs when omitted and bundlePath exists). */
  bundleWritable?: boolean;
  /** Optional Offline-only mode flag; forces update checks and self-updates off. */
  offlineOnly?: boolean;
}

function isMacReadOnlyOrTranslocated(bundlePath: string): boolean {
  const normalized = bundlePath.replaceAll("\\", "/");
  return normalized.startsWith("/Volumes/") || normalized.includes("/AppTranslocation/");
}

function isPathParentWritable(targetPath: string): boolean {
  const parent = path.dirname(targetPath);
  try {
    accessSync(parent, fsConstants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Determines whether this installation can self-update:
 * - Windows NSIS installs self-update (`nsis`).
 * - Linux AppImage installs self-update (`appimage`); OS packages (.deb/.rpm/.pkg.tar.zst) update via package manager.
 * - macOS Developer ID signed `.app` bundles in a writable folder (not mounted DMG or AppTranslocation) self-update via `.zip`+`.blockmap` (`mac-zip`).
 */
export function updateSupport(input: UpdateSupportInput): UpdateSupport {
  if (!input.packaged) return { supported: false, reason: "The app is not installed." };
  if (input.offlineOnly) return { supported: false, reason: "Offline-only mode is enabled." };
  if (input.env[SMOKE_ENV]) return { supported: false, reason: "The app runs in smoke-test mode." };
  if (input.env[UPDATES_ENV]?.toLowerCase() === "off") return { supported: false, reason: `${UPDATES_ENV} is off.` };
  if (input.platform === "win32") return { supported: true, installKind: "nsis" };
  if (input.platform === "linux") {
    return input.env.APPIMAGE
      ? { supported: true, installKind: "appimage" }
      : { supported: false, reason: "Only an AppImage updates itself; a deb is updated with the package manager." };
  }
  if (input.platform === "darwin") {
    if (input.macSigned !== true) {
      return { supported: false, installKind: "dmg-readonly", reason: "An unsigned macOS build cannot install updates." };
    }
    if (input.bundlePath && isMacReadOnlyOrTranslocated(input.bundlePath)) {
      return {
        supported: false,
        installKind: "dmg-readonly",
        reason: "Move the macOS app to Applications to enable automatic updates.",
      };
    }
    const writable =
      input.bundleWritable !== undefined
        ? input.bundleWritable
        : input.bundlePath && existsSync(path.dirname(input.bundlePath))
          ? isPathParentWritable(input.bundlePath)
          : true;
    if (!writable) {
      return {
        supported: false,
        installKind: "dmg-readonly",
        reason: "The macOS app bundle folder is not writable. Move it to Applications to enable automatic updates.",
      };
    }
    return { supported: true, installKind: "mac-zip" };
  }
  return { supported: false, reason: `Updates are not available on ${input.platform}.` };
}

/** Alias for updateSupport matching Spec §2.5 naming (`canSelfUpdate`). */
export function canSelfUpdate(input: UpdateSupportInput): UpdateSupport {
  return updateSupport(input);
}

// ---------------------------------------------------------------------------------------------------------------
// Update Settings Persistence (`minnex.updates/2` with clean `minnex.updates/1` migration)

/** Reads `<state>/updates.json` (`minnex.updates/2`, migrating `minnex.updates/1` cleanly). */
export function readUpdateStateFile(
  file: string,
  version: string,
  log: (line: string) => void = () => {},
): UpdateSettingsV2 {
  const defaults = defaultUpdateSettingsV2(version);
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    return defaults;
  }
  try {
    return parseUpdateSettingsV2(JSON.parse(text), version);
  } catch (error) {
    log(`The update settings could not be read and are ignored: ${error instanceof Error ? error.message : String(error)}`);
    return defaults;
  }
}

/** Atomically persists `<state>/updates.json` in `minnex.updates/2` format. */
export function writeUpdateStateFile(file: string, state: UpdateSettingsV2): void {
  mkdirSync(path.dirname(file), { recursive: true });
  const temporary = `${file}.${process.pid}.tmp`;
  writeFileSync(temporary, `${JSON.stringify({ ...state, schema: UPDATE_SETTINGS_SCHEMA_V2 }, null, 2)}\n`);
  renameSync(temporary, file);
}

/**
 * Backward-compatible reader returning `{ enabled, channel }` while supporting both
 * `minnex.updates/1` and `minnex.updates/2` on disk.
 */
export function readUpdateSettings(file: string, version: string, log: (line: string) => void = () => {}): UpdateSettings {
  const state = readUpdateStateFile(file, version, log);
  return { enabled: state.enabled, channel: state.channel };
}

/**
 * Atomically writes `{ enabled, channel }` to `<state>/updates.json` in `minnex.updates/2` format,
 * preserving any existing v2 fields (`rolledBackVersions`, `lastFeedSequence`, etc.) when present.
 */
export function writeUpdateSettings(file: string, settings: UpdateSettings): void {
  let base = defaultUpdateSettingsV2(settings.channel === "beta" ? "1.0.0-rc.1" : "1.0.0");
  if (existsSync(file)) {
    try {
      base = parseUpdateSettingsV2(JSON.parse(readFileSync(file, "utf8")), "1.0.0");
    } catch {
      // overwrite invalid file cleanly
    }
  }
  writeUpdateStateFile(file, {
    ...base,
    schema: UPDATE_SETTINGS_SCHEMA_V2,
    enabled: settings.enabled,
    channel: settings.channel,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Signed Artifact Digest Verification (closes unsigned-YAML bypass before launch/install)

/**
 * Recomputes SHA-256 (and SHA-512 when specified in the signed feed) of a staged downloaded
 * update artifact. Deletes the staged file immediately and returns `{ ok: false }` on any mismatch.
 */
export function verifyDownloadedArtifact(
  filePath: string,
  expected: Pick<FeedArtifactEntry, "sha256" | "sha512" | "sizeBytes">,
): { ok: true } | { ok: false; reason: string } {
  let bytes: Buffer;
  try {
    bytes = readFileSync(filePath);
  } catch (error) {
    return { ok: false, reason: `Could not read staged update file: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (bytes.length !== expected.sizeBytes) {
    rmSync(filePath, { force: true });
    return { ok: false, reason: `Staged update size mismatch (${bytes.length} != ${expected.sizeBytes}); deleted staged file.` };
  }
  const actualSha256 = createHash("sha256").update(bytes).digest("hex");
  if (actualSha256 !== expected.sha256) {
    rmSync(filePath, { force: true });
    return { ok: false, reason: `Staged update SHA-256 mismatch against signed feed; deleted staged file.` };
  }
  if (expected.sha512) {
    const actualSha512 = createHash("sha512").update(bytes).digest("base64");
    if (actualSha512 !== expected.sha512) {
      rmSync(filePath, { force: true });
      return { ok: false, reason: `Staged update SHA-512 mismatch against signed feed; deleted staged file.` };
    }
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------------------------------------------
// 5-Category Effective Urgency Resolver (Spec §2.3 & §2.4)

export const UPDATE_CATEGORY_RANK: Readonly<Record<UpdateCategory, number>> = Object.freeze({
  silent: 1,
  recommended: 2,
  migration: 3,
  security: 4,
  manual: 5,
});

function maxCategory(a: UpdateCategory, b: UpdateCategory): UpdateCategory {
  return UPDATE_CATEGORY_RANK[b] > UPDATE_CATEGORY_RANK[a] ? b : a;
}

export interface UpdateCapabilitiesContext {
  networkGatewayEnabled?: boolean;
  onlineEnabled?: boolean;
  nodePairedOrListening?: boolean;
}

export interface UpdateResolutionContext {
  installedVersion: string;
  installedWireProtocolVersion?: number;
  channel: UpdateChannel;
  target: DesktopTarget;
  installKind: BinaryInstallKind;
  /** OS package name for Linux package managers (defaults to `minnex-<app>`). */
  packageName?: string;
  capabilities?: UpdateCapabilitiesContext;
  rolledBackVersions?: Readonly<Record<string, RolledBackVersionRecord>>;
  remoteHost?: RemoteHostCompatibility | null;
  macBundleReadOnly?: boolean;
  offlineOnly?: boolean;
}

export interface MergedMigrationMeta {
  fromSchemaVersions: Record<string, number>;
  toSchemaVersions: Record<string, number>;
  estimatedDurationSeconds: number;
  descriptions: string[];
  downgradeSupported: false;
}

export type ResolvedUpdatePlan =
  | {
      action: "offline_disabled";
      installedVersion: string;
    }
  | {
      action: "up_to_date";
      installedVersion: string;
      targetVersion: string;
    }
  | {
      action: "suppressed_rolled_back";
      installedVersion: string;
      targetVersion: string;
      rolledBackVersion: string;
      record: RolledBackVersionRecord;
      pauseSurfaces: SecurityScope[];
      advisoryId: string | null;
      securityRequiredVersion: string | null;
    }
  | {
      action: "deferred_for_host";
      installedVersion: string;
      targetVersion: string;
      hostName: string;
      hostVersion: string;
      message: string;
      pauseSurfaces: SecurityScope[];
      advisoryId: string | null;
      securityRequiredVersion: string | null;
    }
  | {
      action: "update_available";
      installedVersion: string;
      targetVersion: string;
      effectiveCategory: UpdateCategory;
      rank: number;
      applicableReleases: ReleaseManifest[];
      requiresMigrationSnapshot: boolean;
      requiresPrevBinaryRetention: boolean;
      autoInstallOnAppQuit: boolean;
      requireUserConfirmBeforeInstall: boolean;
      pauseSurfaces: SecurityScope[];
      advisoryId: string | null;
      securityRequiredVersion: string | null;
      migrationMeta: MergedMigrationMeta | null;
      manualReason: string | null;
      manualCommand: string | null;
      artifact: FeedArtifactEntry | null;
      hostAheadPrompt?: { hostName: string; hostVersion: string; message: string };
    };

function mergeMigrationMeta(current: MergedMigrationMeta | null, next: ReleaseMigrationMeta): MergedMigrationMeta {
  if (!current) {
    return {
      fromSchemaVersions: { ...next.fromSchemaVersions },
      toSchemaVersions: { ...next.toSchemaVersions },
      estimatedDurationSeconds: next.estimatedDurationSeconds,
      descriptions: [next.description],
      downgradeSupported: false,
    };
  }
  const fromSchemaVersions = { ...current.fromSchemaVersions };
  for (const [db, ver] of Object.entries(next.fromSchemaVersions)) {
    if (fromSchemaVersions[db] === undefined) fromSchemaVersions[db] = ver;
  }
  const toSchemaVersions = { ...current.toSchemaVersions, ...next.toSchemaVersions };
  return {
    fromSchemaVersions,
    toSchemaVersions,
    estimatedDurationSeconds: current.estimatedDurationSeconds + next.estimatedDurationSeconds,
    descriptions: [...current.descriptions, next.description],
    downgradeSupported: false,
  };
}

/**
 * Merges active security pause state into persisted `updates.json` records.
 * NEVER clears an active security pause on rollback suppression, host deferral, offline mode,
 * or failed network check (`plan === null`) until `compareSemver(installedVersion, requiredVersion) >= 0`
 * (or a strictly higher-sequence verified feed removes the advisory).
 */
export function mergePersistedPausedSurfaces(
  existing: readonly PausedSurfaceRecord[],
  plan: ResolvedUpdatePlan | null,
  installedVersion: string,
  options: { verifiedFeedSequenceAdvanced?: boolean } = {},
): PausedSurfaceRecord[] {
  const activeFromPlan = new Map<"network" | "node", PausedSurfaceRecord>();
  if (
    plan &&
    (plan.action === "update_available" ||
      plan.action === "suppressed_rolled_back" ||
      plan.action === "deferred_for_host")
  ) {
    const reqVersion = plan.securityRequiredVersion ?? plan.targetVersion;
    for (const scope of plan.pauseSurfaces) {
      const concreteScopes: Array<"network" | "node"> =
        scope === "always" ? ["network", "node"] : [scope];
      for (const concrete of concreteScopes) {
        if (compareSemver(installedVersion, reqVersion) < 0) {
          activeFromPlan.set(concrete, {
            scope: concrete,
            requiredVersion: reqVersion,
            ...(plan.advisoryId ? { advisoryId: plan.advisoryId } : {}),
          });
        }
      }
    }
  }

  const merged = new Map<"network" | "node", PausedSurfaceRecord>();
  const canClearViaHigherVerifiedFeed =
    options.verifiedFeedSequenceAdvanced === true &&
    plan !== null &&
    (plan.action === "update_available" || plan.action === "up_to_date");

  for (const record of existing) {
    if (compareSemver(installedVersion, record.requiredVersion) >= 0) {
      continue;
    }
    if (canClearViaHigherVerifiedFeed && !activeFromPlan.has(record.scope)) {
      continue;
    }
    merged.set(record.scope, { ...record });
  }

  for (const [scope, incoming] of activeFromPlan) {
    const prev = merged.get(scope);
    if (!prev || compareSemver(incoming.requiredVersion, prev.requiredVersion) >= 0) {
      merged.set(scope, incoming);
    }
  }

  return [...merged.values()].sort((a, b) => (a.scope < b.scope ? -1 : a.scope > b.scope ? 1 : 0));
}

/**
 * Resolves the effective update plan across all skipped releases `(installedVersion, targetVersion]`
 * for a dual-signed `minnex.update-feed/1` document (Spec §2.4).
 */
export function resolveEffectiveUpdatePlan(
  feed: UpdateFeedDocument,
  context: UpdateResolutionContext,
): ResolvedUpdatePlan {
  if (context.offlineOnly) {
    return { action: "offline_disabled", installedVersion: context.installedVersion };
  }

  // Select channel head: on beta channel, choose whichever of latest or beta has higher semver.
  let channelHead = feed.channels.latest;
  if (context.channel === "beta" && feed.channels.beta) {
    if (compareSemver(feed.channels.beta.version, channelHead.version) > 0) {
      channelHead = feed.channels.beta;
    }
  }
  const targetVersion = channelHead.version;

  if (compareSemver(targetVersion, context.installedVersion) <= 0) {
    return {
      action: "up_to_date",
      installedVersion: context.installedVersion,
      targetVersion,
    };
  }

  // Collect releases in (installedVersion, targetVersion] sorted ascending by semver.
  // On the stable `latest` channel, exclude prerelease manifests (e.g. beta trials between two stables).
  const range = feed.releases
    .filter((r) => {
      if (compareSemver(r.version, context.installedVersion) <= 0) return false;
      if (compareSemver(r.version, targetVersion) > 0) return false;
      if (context.channel === "latest" && parseSemver(r.version).prerelease.length > 0) return false;
      return true;
    })
    .sort((a, b) => compareSemver(a.version, b.version));

  // Pre-compute active security pause surfaces across applicable releases BEFORE any early returns
  // (`suppressed_rolled_back`, `deferred_for_host`) so security restrictions survive rollbacks & deferrals.
  const cap = context.capabilities ?? {};
  const pauseSurfaces = new Set<SecurityScope>();
  let advisoryId: string | null = null;
  let securityRequiredVersion: string | null = null;

  for (const r of range) {
    const platformApplies = r.platforms.includes("all") || r.platforms.includes(context.target);
    if (!platformApplies) continue;
    if (r.security != null) {
      const scope = r.security.scope;
      const active =
        scope === "always" ||
        (scope === "network" && Boolean(cap.networkGatewayEnabled || cap.onlineEnabled)) ||
        (scope === "node" && Boolean(cap.nodePairedOrListening));
      if (active && r.security.pauseSurfaceUntilUpdated) {
        pauseSurfaces.add(scope);
        if (r.security.advisoryId) advisoryId = r.security.advisoryId;
        if (securityRequiredVersion === null || compareSemver(r.version, securityRequiredVersion) > 0) {
          securityRequiredVersion = r.version;
        }
      }
    }
  }
  const activePauseList = [...pauseSurfaces];

  // Skip rolledBackVersions unless a newer release strictly > max(rolledBackVersions) exists.
  const rolledBackEntries = Object.entries(context.rolledBackVersions ?? {});
  if (rolledBackEntries.length > 0) {
    let maxRolledBack = rolledBackEntries[0]!;
    for (const entry of rolledBackEntries.slice(1)) {
      if (compareSemver(entry[0], maxRolledBack[0]) > 0) {
        maxRolledBack = entry;
      }
    }
    if (compareSemver(targetVersion, maxRolledBack[0]) <= 0) {
      return {
        action: "suppressed_rolled_back",
        installedVersion: context.installedVersion,
        targetVersion,
        rolledBackVersion: maxRolledBack[0],
        record: maxRolledBack[1],
        pauseSurfaces: activePauseList,
        advisoryId,
        securityRequiredVersion,
      };
    }
  }

  const targetRelease = range.find((r) => r.version === targetVersion) ?? range[range.length - 1] ?? null;

  // Thin-client remote host version alignment (Spec §2.6).
  let hostAheadPrompt: { hostName: string; hostVersion: string; message: string } | undefined;
  if (context.remoteHost) {
    const alignment = checkHostVersionAlignment({
      localVersion: context.installedVersion,
      localWireProtocolVersion: context.installedWireProtocolVersion,
      targetRelease,
      host: context.remoteHost,
    });
    if (!alignment.aligned && alignment.direction === "client_ahead_of_host") {
      return {
        action: "deferred_for_host",
        installedVersion: context.installedVersion,
        targetVersion,
        hostName: alignment.hostName,
        hostVersion: alignment.hostVersion,
        message: alignment.message,
        pauseSurfaces: activePauseList,
        advisoryId,
        securityRequiredVersion,
      };
    }
    if (!alignment.aligned && alignment.direction === "host_ahead_of_client") {
      hostAheadPrompt = {
        hostName: alignment.hostName,
        hostVersion: alignment.hostVersion,
        message: alignment.message,
      };
    }
  }

  let effectiveCategory: UpdateCategory = "silent";
  let requiresMigrationSnapshot = false;
  let requiresPrevBinaryRetention = false;
  let migrationMeta: MergedMigrationMeta | null = null;
  let manualReason: string | null = null;
  let manualCommand: string | null = null;
  const applicableReleases: ReleaseManifest[] = [];

  const isOsManaged = context.installKind === "deb" || context.installKind === "rpm" || context.installKind === "pacman";
  const pkgName = context.packageName ?? (feed.app === "home" ? "minnex" : `minnex-${feed.app}`);
  if (isOsManaged) {
    effectiveCategory = maxCategory(effectiveCategory, "manual");
    manualCommand = packageManagerUpgradeCommand(context.installKind, pkgName);
    manualReason = `Installed via the system package manager (${context.installKind}).`;
  } else if (context.macBundleReadOnly || context.installKind === "dmg-readonly") {
    effectiveCategory = maxCategory(effectiveCategory, "manual");
    manualReason = `Move Minnex to Applications to enable automatic updates.`;
  }

  for (const r of range) {
    // Platform filter MUST run BEFORE release-specific rules like manualInstallBelowVersion.
    const platformApplies = r.platforms.includes("all") || r.platforms.includes(context.target);
    if (!platformApplies) continue;
    applicableReleases.push(r);

    if (r.manualInstallBelowVersion != null && compareSemver(context.installedVersion, r.manualInstallBelowVersion) < 0) {
      effectiveCategory = maxCategory(effectiveCategory, "manual");
      if (r.manualReason) manualReason = r.manualReason;
    }

    // Any applicable release carrying migration metadata ALWAYS requires migration snapshot & .prev retention,
    // regardless of whether its UI category is "manual", "security", or "migration".
    if (r.category === "migration" || r.migration != null) {
      requiresMigrationSnapshot = true;
      requiresPrevBinaryRetention = true;
      if (r.migration) {
        migrationMeta = mergeMigrationMeta(migrationMeta, r.migration);
      }
      if (r.category === "migration") {
        effectiveCategory = maxCategory(effectiveCategory, "migration");
      }
    }

    if (r.security != null) {
      const scope = r.security.scope;
      const active =
        scope === "always" ||
        (scope === "network" && Boolean(cap.networkGatewayEnabled || cap.onlineEnabled)) ||
        (scope === "node" && Boolean(cap.nodePairedOrListening));
      if (active) {
        effectiveCategory = maxCategory(effectiveCategory, "security");
      } else {
        effectiveCategory = maxCategory(effectiveCategory, "recommended");
      }
    } else if (r.category === "recommended") {
      effectiveCategory = maxCategory(effectiveCategory, "recommended");
    }
  }

  // Sticky safety rule: migration snapshot + .prev retention disable autoInstallOnAppQuit even when combined with security.
  if (effectiveCategory === "migration") {
    requiresMigrationSnapshot = true;
    requiresPrevBinaryRetention = true;
  }
  const autoInstallOnAppQuit =
    !requiresMigrationSnapshot &&
    effectiveCategory !== "manual" &&
    effectiveCategory !== "silent";
  const requireUserConfirmBeforeInstall =
    requiresMigrationSnapshot || effectiveCategory === "manual";

  const artifactKey = `${context.target}:${context.installKind}`;
  const artifact = channelHead.artifacts[artifactKey] ?? null;

  return {
    action: "update_available",
    installedVersion: context.installedVersion,
    targetVersion,
    effectiveCategory,
    rank: UPDATE_CATEGORY_RANK[effectiveCategory],
    applicableReleases,
    requiresMigrationSnapshot,
    requiresPrevBinaryRetention,
    autoInstallOnAppQuit,
    requireUserConfirmBeforeInstall,
    pauseSurfaces: activePauseList,
    advisoryId,
    securityRequiredVersion,
    migrationMeta,
    manualReason,
    manualCommand,
    artifact,
    ...(hostAheadPrompt ? { hostAheadPrompt } : {}),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Unified Signed Authorization Pipeline (Revocations -> TUF Timestamp -> Dual-Signed Feed -> Plan)

const MAX_UPDATE_METADATA_BYTES = 10 * 1024 * 1024; // 10 MiB
const MAX_REDIRECT_HOPS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "127.0.0.1" || lower === "localhost" || lower === "::1" || lower === "[::1]";
}

function validatePinnedUpdateUrl(urlString: string, allowLoopbackHttp: boolean): URL {
  const parsed = new URL(urlString);
  if (parsed.protocol === "https:") return parsed;
  if (parsed.protocol === "http:" && allowLoopbackHttp && isLoopbackHost(parsed.hostname)) {
    return parsed;
  }
  throw Object.assign(
    new Error(`Refusing insecure update metadata URL "${urlString}": HTTPS is required.`),
    { code: "insecure_url" },
  );
}

interface FetchedPinnedDocument {
  rawBytes: Buffer;
  sha256: string;
  sizeBytes: number;
  json: unknown;
}

async function fetchPinnedUpdateDocument(
  urlString: string,
  options: {
    fetchFn?: typeof fetch;
    allowLoopbackHttp?: boolean;
    timeoutMs?: number;
    initialRequestHeaders?: Readonly<Record<string, string>>;
  } = {},
): Promise<{ ok: true; doc: FetchedPinnedDocument } | { ok: false; code: string; reason: string }> {
  const allowLoopbackHttp = options.allowLoopbackHttp === true;
  let initialUrl: URL;
  try {
    initialUrl = validatePinnedUpdateUrl(urlString, allowLoopbackHttp);
  } catch (error) {
    return {
      ok: false,
      code: (error as { code?: string }).code ?? "invalid_url",
      reason: error instanceof Error ? error.message : String(error),
    };
  }

  const fetchFn = options.fetchFn ?? globalThis.fetch;
  let currentUrl = initialUrl;

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 15_000);
    let response: Response;
    try {
      response = await fetchFn(currentUrl.href, {
        method: "GET",
        redirect: "manual",
        headers: { accept: "application/json", ...(hop === 0 ? options.initialRequestHeaders : {}) },
        signal: controller.signal,
      });
    } catch (error) {
      return {
        ok: false,
        code: "network_error",
        reason: `Failed to fetch ${currentUrl.href}: ${error instanceof Error ? error.message : String(error)}`,
      };
    } finally {
      clearTimeout(timer);
    }

    if (REDIRECT_STATUSES.has(response.status)) {
      if (hop >= MAX_REDIRECT_HOPS) {
        return { ok: false, code: "too_many_redirects", reason: `Too many redirects fetching ${initialUrl.href}.` };
      }
      const location = response.headers.get("location");
      if (!location) {
        return { ok: false, code: "invalid_redirect", reason: `Redirect missing Location header from ${currentUrl.href}.` };
      }
      let nextUrl: URL;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        return { ok: false, code: "invalid_redirect", reason: `Invalid redirect Location "${location}".` };
      }
      if (currentUrl.protocol === "https:" && nextUrl.protocol !== "https:") {
        return {
          ok: false,
          code: "redirect_protocol_downgrade",
          reason: `Refusing HTTPS-to-${nextUrl.protocol} redirect from ${currentUrl.href} to ${nextUrl.href}.`,
        };
      }
      if (nextUrl.origin !== initialUrl.origin) {
        return {
          ok: false,
          code: "redirect_cross_origin",
          reason: `Refusing cross-origin redirect from ${initialUrl.origin} to ${nextUrl.origin}.`,
        };
      }
      try {
        validatePinnedUpdateUrl(nextUrl.href, allowLoopbackHttp);
      } catch (error) {
        return {
          ok: false,
          code: "insecure_redirect",
          reason: error instanceof Error ? error.message : String(error),
        };
      }
      currentUrl = nextUrl;
      continue;
    }

    if (!response.ok) {
      return {
        ok: false,
        code: `http_status_${response.status}`,
        reason: `Update metadata endpoint ${currentUrl.href} returned HTTP ${response.status}.`,
      };
    }

    let rawBytes: Buffer;
    try {
      rawBytes = Buffer.from(await response.arrayBuffer());
    } catch (error) {
      return {
        ok: false,
        code: "read_body_failed",
        reason: `Failed to read response body from ${currentUrl.href}: ${error instanceof Error ? error.message : String(error)}`,
      };
    }
    if (rawBytes.length === 0 || rawBytes.length > MAX_UPDATE_METADATA_BYTES) {
      return {
        ok: false,
        code: "metadata_size_out_of_bounds",
        reason: `Update metadata size (${rawBytes.length} bytes) from ${currentUrl.href} is out of bounds.`,
      };
    }
    let json: unknown;
    try {
      json = JSON.parse(rawBytes.toString("utf8"));
    } catch {
      return { ok: false, code: "invalid_json", reason: `Update metadata from ${currentUrl.href} is not valid JSON.` };
    }
    const sha256 = createHash("sha256").update(rawBytes).digest("hex");
    return {
      ok: true,
      doc: { rawBytes, sha256, sizeBytes: rawBytes.length, json },
    };
  }

  return { ok: false, code: "too_many_redirects", reason: `Too many redirects fetching ${initialUrl.href}.` };
}

export interface SignedUpdateControllerOptions {
  app: string;
  /** Baked-in release policy (`minnex.update-policy/1`). When stage === 0, zero network calls occur. */
  policy?: UpdatePolicyDocument;
  /** Pinned minnex-update.json URL (used when policy is omitted). */
  feedUrl?: string;
  /** Pinned revocations.json URL (used when policy is omitted; never taken from an untrusted feed). */
  revocationsUrl?: string;
  /** Pinned timestamp.json URL (used when policy is omitted). */
  timestampUrl?: string;
  /** Compiled or test-injected Cold Root trust anchors. Defaults to COMPILED_COLD_ROOT_KEYS. */
  trustAnchors?: readonly ColdRootTrustAnchor[];
  target: DesktopTarget;
  installKind: BinaryInstallKind;
  /** Self-update support descriptor for this installation. */
  support?: UpdateSupport;
  packageName?: string;
  capabilities?: UpdateCapabilitiesContext | (() => UpdateCapabilitiesContext);
  remoteHost?: RemoteHostCompatibility | null | (() => RemoteHostCompatibility | null);
  installedWireProtocolVersion?: number;
  macBundleReadOnly?: boolean;
  /** Custom fetch implementation (e.g. Electron net.fetch or unit-test mock). */
  fetch?: typeof fetch;
  /** Permits http:// strictly to loopback addresses (127.0.0.1 / localhost / ::1) for local tests. Default false. */
  allowLoopbackHttp?: boolean;
  clockSkewToleranceMs?: number;
  /** Called right after verified revocations are persisted, before timestamp/feed verification. */
  onRevocationsPersisted?: (state: UpdateSettingsV2) => void;
  /** Called after a verified feed produces an effective update plan. */
  onPlanResolved?: (plan: ResolvedUpdatePlan, feed: UpdateFeedDocument) => void;
  /** Called in installNow() right before quitAndInstall when .prev binary retention / migration prep is required. */
  beforeMigrationInstall?: (plan: Extract<ResolvedUpdatePlan, { action: "update_available" }>) => Promise<void>;
}

export interface AuthorizeSignedDesktopUpdateInput {
  version: string;
  channel: UpdateChannel;
  offlineOnly?: boolean;
  stateFile: UpdateSettingsV2;
  persistState: (next: UpdateSettingsV2) => void;
  signed: SignedUpdateControllerOptions;
  now?: Date;
}

export type AuthorizeSignedDesktopUpdateResult =
  | {
      ok: true;
      feed: UpdateFeedDocument;
      timestamp: UpdateTimestampDocument;
      revocations: KeyRevocationList;
      plan: ResolvedUpdatePlan;
      stateFile: UpdateSettingsV2;
    }
  | {
      ok: false;
      code: string;
      reason: string;
      stateFile: UpdateSettingsV2;
    };

/**
 * Executes the unified fail-closed desktop signed update authorization chain:
 * 1. Fetches pinned `revocations.json`, verifies dual Cold Root signatures + monotonic sequence + anti-equivocation,
 *    and IMMEDIATELY persists revocations state BEFORE evaluating timestamp or feed.
 * 2. Fetches pinned `timestamp.json`, verifies wall-clock freshness & bindings to `revocations.json` raw bytes/sequence.
 * 3. Fetches pinned `minnex-update.json`, verifies raw bytes/sequence against `timestamp.json`, verifies dual signatures
 *    and feed freshness, unwraps `verified.value.feed`, resolves `resolveEffectiveUpdatePlan(...)`, and persists state
 *    while preserving active `pausedSurfaces`.
 */
export async function authorizeSignedDesktopUpdate(
  input: AuthorizeSignedDesktopUpdateInput,
): Promise<AuthorizeSignedDesktopUpdateResult> {
  const { version, channel, offlineOnly, signed } = input;
  const now = input.now ?? new Date();
  let currentState: UpdateSettingsV2 = {
    ...input.stateFile,
    cachedRevokedKeyIds: [...input.stateFile.cachedRevokedKeyIds],
    pausedSurfaces: input.stateFile.pausedSurfaces.map((p) => ({ ...p })),
  };

  let policy: UpdatePolicyDocument | undefined;
  if (signed.policy !== undefined) {
    try {
      policy = parseUpdatePolicy(signed.policy);
    } catch (error) {
      return {
        ok: false,
        code: "invalid_update_policy",
        reason: error instanceof Error ? error.message : String(error),
        stateFile: currentState,
      };
    }
    if (policy.app !== signed.app) {
      return {
        ok: false,
        code: "policy_app_mismatch",
        reason: `Update policy app "${policy.app}" does not match "${signed.app}".`,
        stateFile: currentState,
      };
    }
    if (policy.stage === 0) {
      return {
        ok: false,
        code: "stage_0_disabled",
        reason: "Baked-in Stage 0 policy disables update network checks.",
        stateFile: currentState,
      };
    }
  }

  if (offlineOnly) {
    return {
      ok: false,
      code: "offline_disabled",
      reason: "Offline-only mode is enabled.",
      stateFile: currentState,
    };
  }

  const revocationsUrl = policy?.revocationsUrl ?? signed.revocationsUrl ?? DEFAULT_REVOCATIONS_URL;
  const timestampUrl = policy?.timestampUrl ?? signed.timestampUrl ?? defaultTimestampUrl(signed.app);
  const feedUrl = policy?.feedUrl ?? signed.feedUrl ?? defaultSignedFeedManifestUrl(signed.app);
  const trustAnchors = signed.trustAnchors ?? COMPILED_COLD_ROOT_KEYS;
  const clockSkewToleranceMs = signed.clockSkewToleranceMs ?? CLOCK_SKEW_TOLERANCE_MS;
  const fetchOpts = { fetchFn: signed.fetch, allowLoopbackHttp: signed.allowLoopbackHttp };

  // Step 1: Fetch & verify pinned revocations.json FIRST; fail closed on HTTP 5xx / network / signature errors.
  const revFetch = await fetchPinnedUpdateDocument(revocationsUrl, fetchOpts);
  if (!revFetch.ok) {
    return {
      ok: false,
      code: `revocations_${revFetch.code}`,
      reason: revFetch.reason,
      stateFile: currentState,
    };
  }

  const revVerify = verifyRevocationList(revFetch.doc.json, {
    trustAnchors,
    minSequence: currentState.lastRevocationSequence > 0 ? currentState.lastRevocationSequence : undefined,
    now,
    clockSkewToleranceMs,
  });
  if (!revVerify.ok) {
    return { ok: false, code: revVerify.code, reason: revVerify.reason, stateFile: currentState };
  }

  if (
    revVerify.value.sequence === currentState.lastRevocationSequence &&
    currentState.lastRevocationSha256 !== null &&
    revFetch.doc.sha256 !== currentState.lastRevocationSha256
  ) {
    return {
      ok: false,
      code: "revocation_equivocation",
      reason: `Conflicting revocations.json content observed at sequence ${revVerify.value.sequence}.`,
      stateFile: currentState,
    };
  }

  const revokedKeySet = new Set<string>(currentState.cachedRevokedKeyIds);
  for (const entry of revVerify.value.revokedKeys) {
    revokedKeySet.add(entry.keyId);
  }

  // Persist verified revocations IMMEDIATELY before evaluating timestamp or feed so revocations survive feed rejection!
  currentState = {
    ...currentState,
    lastRevocationSequence: revVerify.value.sequence,
    lastRevocationSha256: revFetch.doc.sha256,
    cachedRevokedKeyIds: [...revokedKeySet].sort(),
    cachedRevocationsVerifiedAt: now.toISOString(),
  };
  input.persistState(currentState);
  signed.onRevocationsPersisted?.(currentState);

  // Step 2: Fetch & verify pinned timestamp.json against trusted wall-clock `now` and `revokedKeyIds`.
  const tsFetch = await fetchPinnedUpdateDocument(timestampUrl, fetchOpts);
  if (!tsFetch.ok) {
    return {
      ok: false,
      code: `timestamp_${tsFetch.code}`,
      reason: tsFetch.reason,
      stateFile: currentState,
    };
  }

  const tsVerify = verifyUpdateTimestamp(tsFetch.doc.json, {
    expectedApp: signed.app,
    trustAnchors,
    cachedRevokedKeyIds: revokedKeySet,
    minTimestampSequence: currentState.lastTimestampSequence > 0 ? currentState.lastTimestampSequence : undefined,
    now,
    clockSkewToleranceMs,
  });
  if (!tsVerify.ok) {
    return { ok: false, code: tsVerify.code, reason: tsVerify.reason, stateFile: currentState };
  }

  if (
    tsVerify.value.timestampSequence === currentState.lastTimestampSequence &&
    currentState.lastTimestampSha256 !== null &&
    tsFetch.doc.sha256 !== currentState.lastTimestampSha256
  ) {
    return {
      ok: false,
      code: "timestamp_equivocation",
      reason: `Conflicting timestamp.json content observed at sequence ${tsVerify.value.timestampSequence}.`,
      stateFile: currentState,
    };
  }

  if (
    revVerify.value.sequence !== tsVerify.value.revocations.sequence ||
    revFetch.doc.sizeBytes !== tsVerify.value.revocations.sizeBytes ||
    revFetch.doc.sha256 !== tsVerify.value.revocations.sha256
  ) {
    return {
      ok: false,
      code: "timestamp_revocations_mismatch",
      reason: `revocations.json (seq ${revVerify.value.sequence}, ${revFetch.doc.sizeBytes} bytes) does not match signed timestamp binding (seq ${tsVerify.value.revocations.sequence}, ${tsVerify.value.revocations.sizeBytes} bytes).`,
      stateFile: currentState,
    };
  }

  // Step 3: Fetch pinned minnex-update.json and bind exact raw bytes + sequence to timestamp.json.
  const feedFetch = await fetchPinnedUpdateDocument(feedUrl, {
    ...fetchOpts,
    initialRequestHeaders: {
      "x-minnex-version": input.version,
      "x-minnex-target": signed.target,
      "x-minnex-initial": currentState.initialCheckSent ? "0" : "1",
    },
  });
  if (!feedFetch.ok) {
    return {
      ok: false,
      code: `feed_${feedFetch.code}`,
      reason: feedFetch.reason,
      stateFile: currentState,
    };
  }

  if (
    feedFetch.doc.sizeBytes !== tsVerify.value.feed.sizeBytes ||
    feedFetch.doc.sha256 !== tsVerify.value.feed.sha256
  ) {
    return {
      ok: false,
      code: "timestamp_feed_mismatch",
      reason: `minnex-update.json bytes do not match signed timestamp feed digest/size binding.`,
      stateFile: currentState,
    };
  }

  const feedVerify = verifyFeed(feedFetch.doc.json, {
    expectedApp: signed.app,
    trustAnchors,
    revocations: revVerify.value,
    cachedRevokedKeyIds: revokedKeySet,
    minFeedSequence: currentState.lastFeedSequence > 0 ? currentState.lastFeedSequence : undefined,
    minRevocationSequence: currentState.lastRevocationSequence > 0 ? currentState.lastRevocationSequence : undefined,
    now,
    clockSkewToleranceMs,
  });
  if (!feedVerify.ok) {
    return { ok: false, code: feedVerify.code, reason: feedVerify.reason, stateFile: currentState };
  }

  // Unwrap `verified.value.feed` consistently!
  const verifiedFeed = feedVerify.value.feed;
  if (verifiedFeed.feedSequence !== tsVerify.value.feed.sequence) {
    return {
      ok: false,
      code: "timestamp_feed_sequence_mismatch",
      reason: `Feed sequence ${verifiedFeed.feedSequence} disagrees with timestamp sequence binding ${tsVerify.value.feed.sequence}.`,
      stateFile: currentState,
    };
  }

  if (
    verifiedFeed.feedSequence === currentState.lastFeedSequence &&
    currentState.lastFeedSha256 !== null &&
    feedFetch.doc.sha256 !== currentState.lastFeedSha256
  ) {
    return {
      ok: false,
      code: "feed_equivocation",
      reason: `Conflicting minnex-update.json content observed at sequence ${verifiedFeed.feedSequence}.`,
      stateFile: currentState,
    };
  }

  const feedAdvanced = verifiedFeed.feedSequence > currentState.lastFeedSequence;
  const capabilities = typeof signed.capabilities === "function" ? signed.capabilities() : signed.capabilities;
  const remoteHost = typeof signed.remoteHost === "function" ? signed.remoteHost() : signed.remoteHost;
  const plan = resolveEffectiveUpdatePlan(verifiedFeed, {
    installedVersion: version,
    installedWireProtocolVersion: signed.installedWireProtocolVersion,
    channel,
    target: signed.target,
    installKind: signed.installKind,
    packageName: signed.packageName,
    capabilities,
    rolledBackVersions: currentState.rolledBackVersions,
    remoteHost,
    macBundleReadOnly: signed.macBundleReadOnly,
    offlineOnly,
  });

  const nextPausedSurfaces = mergePersistedPausedSurfaces(currentState.pausedSurfaces, plan, version, {
    verifiedFeedSequenceAdvanced: feedAdvanced,
  });

  currentState = {
    ...currentState,
    lastCheckedAt: now.toISOString(),
    initialCheckSent: true,
    lastFeedSequence: verifiedFeed.feedSequence,
    lastFeedSha256: feedFetch.doc.sha256,
    lastTimestampSequence: tsVerify.value.timestampSequence,
    lastTimestampSha256: tsFetch.doc.sha256,
    pausedSurfaces: nextPausedSurfaces,
  };
  input.persistState(currentState);
  signed.onPlanResolved?.(plan, verifiedFeed);

  return {
    ok: true,
    feed: verifiedFeed,
    timestamp: tsVerify.value,
    revocations: revVerify.value,
    plan,
    stateFile: currentState,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// UpdateController (Unified Signed Trust Pipeline + 24h Budget + Artifact Verification)

export interface UpdateCheckOptions {
  /** True when triggered explicitly by user action rather than background polling. */
  userInitiated?: boolean;
  /** Explicitly authorizes downloading an update whose effectiveCategory is "migration" (autoInstallOnAppQuit remains false). */
  approveMigrationDownload?: boolean;
}

export interface UpdateControllerOptions {
  updater: UpdaterLike;
  feed: UpdateFeed;
  /** The installed version. */
  version: string;
  /** Where the settings are kept. */
  settingsFile: string;
  /** Baked-in release policy (`minnex.update-policy/1`). Stage 0 guarantees zero network calls. */
  policy?: UpdatePolicyDocument;
  /** Unified signed update authorization options (mandatory in production). */
  signed?: SignedUpdateControllerOptions;
  /** Test-only escape hatch for legacy unsigned provider tests; forbidden in production. */
  allowUnsignedProviderForTests?: boolean;
  /** Optional custom resolver for locating the downloaded artifact file after updater.downloadUpdate(). */
  resolveDownloadedArtifactPath?: (params: {
    downloadResult: unknown;
    downloadedFileFromEvent: string | null;
    expectedArtifact: FeedArtifactEntry;
  }) => string | null;
  log?: (line: string) => void;
  onState?: (state: UpdateState, settings: UpdateSettings) => void;
  intervalMs?: number;
  /** Maximum uniform random jitter added to intervalMs. Defaults to UPDATE_JITTER_MAX_MS (30 min). */
  jitterMaxMs?: number;
  /** Injectable PRNG in [0, 1) for deterministic jitter tests. Defaults to Math.random. */
  random?: () => number;
  firstCheckDelayMs?: number;
  /** Forces update polling and downloads off when true (Offline-only mode). */
  offlineOnly?: boolean;
  setTimer?: (callback: () => void, ms: number) => unknown;
  clearTimer?: (timer: unknown) => void;
  now?: () => Date;
  /** Runs before the installer starts for "Restart to Update": the shell stops its server here, so that no program of the app still runs. */
  beforeInstall?: () => Promise<void>;
}

function defaultSupportForInstallKind(installKind: BinaryInstallKind): UpdateSupport {
  if (installKind === "nsis" || installKind === "appimage" || installKind === "mac-zip") {
    return { supported: true, installKind };
  }
  return { supported: false, installKind, reason: `Install kind "${installKind}" does not support self-update.` };
}

function artifactExtension(filename: string): string {
  const lower = filename.toLowerCase();
  for (const compound of [".pkg.tar.zst", ".tar.gz", ".tar.xz"]) {
    if (lower.endsWith(compound)) return compound;
  }
  return path.extname(lower);
}

function locateDownloadedArtifactPath(params: {
  downloadResult: unknown;
  downloadedFileFromEvent: string | null;
  expectedArtifact: FeedArtifactEntry;
}): string | null {
  const candidates: string[] = [];
  const push = (value: unknown) => {
    if (typeof value === "string" && value.trim().length > 0 && !candidates.includes(value)) {
      candidates.push(value);
    }
  };
  push(params.downloadedFileFromEvent);
  if (Array.isArray(params.downloadResult)) {
    for (const item of params.downloadResult) push(item);
  } else {
    push(params.downloadResult);
  }
  if (candidates.length === 0) return null;

  const expectedExt = artifactExtension(params.expectedArtifact.filename);
  const nonMetadata = candidates.filter((file) => {
    const lower = file.toLowerCase();
    if (expectedExt !== ".blockmap" && lower.endsWith(".blockmap")) return false;
    if (expectedExt !== ".yml" && expectedExt !== ".yaml" && (lower.endsWith(".yml") || lower.endsWith(".yaml"))) return false;
    return true;
  });
  const pool = nonMetadata.length > 0 ? nonMetadata : candidates;

  const exactMatch = pool.find((file) => path.basename(file) === params.expectedArtifact.filename && existsSync(file));
  if (exactMatch) return exactMatch;

  if (expectedExt.length > 0) {
    const extMatch = pool.find((file) => file.toLowerCase().endsWith(expectedExt) && existsSync(file));
    if (extMatch) return extMatch;
  }

  return pool.find((file) => existsSync(file)) ?? null;
}

/**
 * Unified signed update controller enforcing:
 * - Baked-in Stage 0 / Stage 1 policy (`stage: 0` guarantees zero network calls).
 * - `autoInstallOnAppQuit = false` until signed authorization AND downloaded artifact SHA-256/SHA-512 verification pass.
 * - Persisted 24-hour (+ [0, 30m] jitter) automatic check budget surviving restarts.
 * - Re-verification on `handleBeforeQuit()` and `installNow()` before handing control to the installer.
 */
export class UpdateController {
  private readonly options: UpdateControllerOptions;
  private readonly effectivePolicy: UpdatePolicyDocument | null;
  private readonly effectiveSigned: SignedUpdateControllerOptions | null;
  private readonly log: (line: string) => void;
  private current: UpdateSettings;
  private stateFile: UpdateSettingsV2;
  private currentState: UpdateState;
  private offlineOnly: boolean;
  private timer: unknown = null;
  private running: Promise<UpdateState> | null = null;
  private started = false;
  private readyVersion: string | null = null;
  private _lastPlan: ResolvedUpdatePlan | null = null;
  private _lastFeed: UpdateFeedDocument | null = null;
  private _verifiedPlan: Extract<ResolvedUpdatePlan, { action: "update_available" }> | null = null;
  private _verifiedArtifactPath: string | null = null;
  private lastDownloadedFileFromEvent: string | null = null;
  private rerun = false;

  constructor(options: UpdateControllerOptions) {
    const rawPolicy = options.policy ?? options.signed?.policy;
    this.effectivePolicy = rawPolicy !== undefined ? parseUpdatePolicy(rawPolicy) : null;
    this.effectiveSigned = options.signed
      ? {
          ...options.signed,
          ...(this.effectivePolicy ? { policy: this.effectivePolicy } : {}),
        }
      : null;

    const isStage0 = this.effectivePolicy?.stage === 0;
    if (!this.effectiveSigned && !isStage0 && options.allowUnsignedProviderForTests !== true) {
      throw new Error(
        "UpdateController requires signed update verification options (or Stage 0 policy). Unsigned update feeds are forbidden.",
      );
    }

    this.options = { ...options, feed: parseUpdateFeed(options.feed) };
    this.log = options.log ?? (() => {});
    this.offlineOnly = options.offlineOnly === true;
    this.stateFile = readUpdateStateFile(options.settingsFile, options.version, this.log);
    this.current = { enabled: this.stateFile.enabled, channel: this.stateFile.channel };
    this.currentState = this.isEffectivelyEnabled() ? { status: "idle" } : { status: "off" };
    const { updater } = options;
    updater.autoDownload = false;
    // CRITICAL: autoInstallOnAppQuit MUST start false and remain false until all signed & artifact checks pass!
    updater.autoInstallOnAppQuit = false;
    updater.allowDowngrade = false;
    updater.setFeedURL(this.options.feed);
    updater.on("error", (error) => this.log(`updater: ${error.message}`));
    updater.on("update-downloaded", (info) => {
      if (info && typeof info.downloadedFile === "string" && info.downloadedFile.length > 0) {
        this.lastDownloadedFileFromEvent = info.downloadedFile;
      }
    });
  }

  private isStage0(): boolean {
    return this.effectivePolicy?.stage === 0;
  }

  private isEffectivelyEnabled(): boolean {
    return !this.isStage0() && this.current.enabled && !this.offlineOnly;
  }

  private canArmAutoInstallOnQuit(): boolean {
    if (!this.isEffectivelyEnabled() || this.readyVersion === null) return false;
    if (this.effectiveSigned) {
      return (
        this._verifiedPlan !== null &&
        this._verifiedPlan.targetVersion === this.readyVersion &&
        this._verifiedPlan.artifact !== null &&
        this._verifiedArtifactPath !== null &&
        !this._verifiedPlan.requiresMigrationSnapshot &&
        this._verifiedPlan.autoInstallOnAppQuit === true
      );
    }
    return this.options.allowUnsignedProviderForTests === true;
  }

  private clearReadyState(): void {
    this.readyVersion = null;
    this._verifiedPlan = null;
    this._verifiedArtifactPath = null;
    this.options.updater.autoInstallOnAppQuit = false;
  }

  get settings(): UpdateSettings {
    return { ...this.current };
  }

  get state(): UpdateState {
    return this.currentState;
  }

  get isOfflineOnly(): boolean {
    return this.offlineOnly;
  }

  get policy(): UpdatePolicyDocument | null {
    return this.effectivePolicy ? { ...this.effectivePolicy } : null;
  }

  get persistedState(): UpdateSettingsV2 {
    return {
      ...this.stateFile,
      cachedRevokedKeyIds: [...this.stateFile.cachedRevokedKeyIds],
      rolledBackVersions: { ...this.stateFile.rolledBackVersions },
      pausedSurfaces: this.stateFile.pausedSurfaces.map((p) => ({ ...p })),
    };
  }

  get lastPlan(): ResolvedUpdatePlan | null {
    return this._lastPlan;
  }

  get lastFeed(): UpdateFeedDocument | null {
    return this._lastFeed;
  }

  get verifiedPlan(): Extract<ResolvedUpdatePlan, { action: "update_available" }> | null {
    return this._verifiedPlan;
  }

  get verifiedArtifactPath(): string | null {
    return this._verifiedArtifactPath;
  }

  /**
   * Starts the automatic schedule while honoring the persisted 24-hour check budget across restarts.
   * When baked-in Stage 0 policy is active, schedules nothing and makes zero network calls.
   */
  start(): void {
    if (this.started) return;
    this.started = true;
    if (this.isStage0()) {
      this.options.updater.autoInstallOnAppQuit = false;
      this.log("Stage 0 update policy active; automatic polling is disabled (0 network calls).");
      return;
    }
    if (!this.isEffectivelyEnabled()) {
      this.options.updater.autoInstallOnAppQuit = false;
      return;
    }
    this.schedule(this.initialDelayMs());
  }

  stop(): void {
    this.started = false;
    if (this.timer !== null) (this.options.clearTimer ?? clearTimeout)(this.timer as never);
    this.timer = null;
  }

  setOfflineOnly(offlineOnly: boolean): void {
    if (offlineOnly === this.offlineOnly) return;
    this.offlineOnly = offlineOnly;
    if (offlineOnly || this.isStage0()) {
      this.options.updater.autoInstallOnAppQuit = false;
      if (this.options.updater.requestHeaders != null) {
        this.options.updater.requestHeaders = null;
      }
      if (this.timer !== null) (this.options.clearTimer ?? clearTimeout)(this.timer as never);
      this.timer = null;
      this.log("Offline-only mode is on; update polling is disabled.");
      this.setState({ status: "off" });
    } else if (this.current.enabled) {
      this.options.updater.autoInstallOnAppQuit = this.canArmAutoInstallOnQuit();
      this.setState(this.readyVersion ? { status: "ready", version: this.readyVersion } : { status: "idle" });
      if (this.started) this.schedule(0);
    }
  }

  setEnabled(enabled: boolean): void {
    if (enabled === this.current.enabled) return;
    this.current = { ...this.current, enabled };
    this.save();
    this.log(`Updates are ${enabled ? "on" : "off"}.`);
    if (!this.isEffectivelyEnabled()) {
      this.options.updater.autoInstallOnAppQuit = false;
      if (this.timer !== null) (this.options.clearTimer ?? clearTimeout)(this.timer as never);
      this.timer = null;
      this.setState({ status: "off" });
    } else {
      this.options.updater.autoInstallOnAppQuit = this.canArmAutoInstallOnQuit();
      this.setState(this.readyVersion ? { status: "ready", version: this.readyVersion } : { status: "idle" });
      if (this.started) this.schedule(0);
    }
  }

  setChannel(channel: UpdateChannel): void {
    if (channel === this.current.channel) return;
    this.current = { ...this.current, channel };
    this.save();
    this.log(`The update channel is ${channel}.`);
    if (channel === "latest" && this.readyVersion !== null && channelOfVersion(this.readyVersion) === "beta") {
      this.clearReadyState();
      if (this.currentState.status === "ready") this.setState({ status: "idle" });
    }
    this.options.onState?.(this.currentState, this.settings);
    if (!this.isEffectivelyEnabled() || !this.started) return;
    if (this.running) this.rerun = true;
    else this.schedule(0);
  }

  /** One check now. Does nothing while Stage 0, updates-off, or Offline-only mode is active. */
  checkNow(checkOptions: UpdateCheckOptions = {}): Promise<UpdateState> {
    if (!this.isEffectivelyEnabled()) return Promise.resolve(this.currentState);
    if (this.running) return this.running;
    if (this.currentState.status === "ready") return Promise.resolve(this.currentState);
    this.running = this.check(checkOptions).finally(() => {
      this.running = null;
      if (this.rerun) {
        this.rerun = false;
        if (this.started && this.isEffectivelyEnabled()) this.schedule(0);
      }
    });
    return this.running;
  }

  /**
   * Final safety gate invoked on normal app quit (`before-quit`).
   * Re-verifies the authorized plan, rejects implicit installation of migrations, and re-verifies
   * the staged artifact digest right before handoff. Disarms `autoInstallOnAppQuit` on any failure.
   */
  handleBeforeQuit(): { allowAutoInstall: boolean; reason?: string } {
    if (!this.isEffectivelyEnabled() || this.currentState.status !== "ready" || this.readyVersion === null) {
      this.options.updater.autoInstallOnAppQuit = false;
      return { allowAutoInstall: false, reason: "no_ready_update" };
    }
    if (this.effectiveSigned) {
      if (
        !this._verifiedPlan ||
        this._verifiedPlan.targetVersion !== this.readyVersion ||
        !this._verifiedPlan.artifact ||
        !this._verifiedArtifactPath
      ) {
        this.clearReadyState();
        this.setState({
          status: "error",
          message: "missing_verified_plan_or_artifact",
          checkedAt: (this.options.now ?? (() => new Date()))().toISOString(),
        });
        return { allowAutoInstall: false, reason: "missing_verified_plan_or_artifact" };
      }
      if (this._verifiedPlan.requiresMigrationSnapshot || !this._verifiedPlan.autoInstallOnAppQuit) {
        this.options.updater.autoInstallOnAppQuit = false;
        return { allowAutoInstall: false, reason: "migration_or_manual_requires_explicit_install" };
      }
      const recheck = verifyDownloadedArtifact(this._verifiedArtifactPath, this._verifiedPlan.artifact);
      if (!recheck.ok) {
        this.log(`Before-quit artifact re-verification failed: ${recheck.reason}`);
        this.clearReadyState();
        this.setState({
          status: "error",
          message: `artifact_reverify_failed: ${recheck.reason}`,
          checkedAt: (this.options.now ?? (() => new Date()))().toISOString(),
        });
        return { allowAutoInstall: false, reason: "artifact_reverify_failed" };
      }
      this.options.updater.autoInstallOnAppQuit = true;
      return { allowAutoInstall: true };
    }
    this.options.updater.autoInstallOnAppQuit = true;
    return { allowAutoInstall: true };
  }

  /** Quits the app, runs the installer of a verified downloaded update, and starts the app again. */
  async installNow(): Promise<boolean> {
    if (this.currentState.status !== "ready" || !this.isEffectivelyEnabled() || this.readyVersion === null) {
      this.options.updater.autoInstallOnAppQuit = false;
      return false;
    }
    if (this.effectiveSigned) {
      if (
        !this._verifiedPlan ||
        this._verifiedPlan.targetVersion !== this.readyVersion ||
        !this._verifiedPlan.artifact ||
        !this._verifiedArtifactPath
      ) {
        this.log("Refusing installNow(): missing verified signed update plan or artifact path.");
        this.clearReadyState();
        this.setState({
          status: "error",
          message: "missing_verified_plan_or_artifact",
          checkedAt: (this.options.now ?? (() => new Date()))().toISOString(),
        });
        return false;
      }
      const recheck = verifyDownloadedArtifact(this._verifiedArtifactPath, this._verifiedPlan.artifact);
      if (!recheck.ok) {
        this.log(`Refusing installNow(): staged artifact re-verification failed: ${recheck.reason}`);
        this.clearReadyState();
        this.setState({
          status: "error",
          message: `artifact_reverify_failed: ${recheck.reason}`,
          checkedAt: (this.options.now ?? (() => new Date()))().toISOString(),
        });
        return false;
      }
      if (this._verifiedPlan.requiresPrevBinaryRetention || this._verifiedPlan.requiresMigrationSnapshot) {
        await this.effectiveSigned.beforeMigrationInstall?.(this._verifiedPlan);
      }
    }
    this.log(`Restarting to install update ${this.currentState.version}.`);
    await this.options.beforeInstall?.();
    this.options.updater.quitAndInstall(true, true);
    return true;
  }

  private randomJitterMs(): number {
    const jitterMax = this.options.jitterMaxMs ?? UPDATE_JITTER_MAX_MS;
    if (jitterMax <= 0) return 0;
    const r = Math.min(0.9999999, Math.max(0, (this.options.random ?? Math.random)()));
    return Math.floor(r * jitterMax);
  }

  private initialDelayMs(): number {
    const intervalMs = this.options.intervalMs ?? UPDATE_INTERVAL_MS;
    const firstCheckDelayMs = this.options.firstCheckDelayMs ?? UPDATE_FIRST_CHECK_DELAY_MS;
    if (this.stateFile.lastCheckedAt) {
      const lastMs = Date.parse(this.stateFile.lastCheckedAt);
      const nowMs = (this.options.now ?? (() => new Date()))().getTime();
      if (Number.isFinite(lastMs)) {
        const elapsed = nowMs - lastMs;
        if (elapsed >= 0 && elapsed < intervalMs) {
          return intervalMs - elapsed + this.randomJitterMs();
        }
      }
    }
    return firstCheckDelayMs;
  }

  private nextIntervalMs(): number {
    const base = this.options.intervalMs ?? UPDATE_INTERVAL_MS;
    return base + this.randomJitterMs();
  }

  private async check(checkOptions: UpdateCheckOptions): Promise<UpdateState> {
    const { updater } = this.options;
    const now = (this.options.now ?? (() => new Date()))();
    updater.autoInstallOnAppQuit = false;
    this.setState({ status: "checking" });

    if (this.effectiveSigned) {
      return this.checkSigned(this.effectiveSigned, checkOptions, now);
    }
    return this.checkLegacyUnsignedForTests(now);
  }

  private async checkSigned(
    signed: SignedUpdateControllerOptions,
    checkOptions: UpdateCheckOptions,
    now: Date,
  ): Promise<UpdateState> {
    const { updater } = this.options;
    try {
      const auth = await authorizeSignedDesktopUpdate({
        version: this.options.version,
        channel: this.current.channel,
        offlineOnly: this.offlineOnly,
        stateFile: this.stateFile,
        persistState: (next) => {
          this.stateFile = next;
          this.save();
        },
        signed,
        now,
      });
      this.stateFile = auth.stateFile;

      if (!this.isEffectivelyEnabled()) {
        updater.autoInstallOnAppQuit = false;
        return this.currentState;
      }

      if (!auth.ok) {
        this.clearReadyState();
        const message = `${auth.code}: ${auth.reason}`;
        this.log(`Signed update check failed: ${message}`);
        return this.setState({ status: "error", message, checkedAt: now.toISOString() });
      }

      this._lastPlan = auth.plan;
      this._lastFeed = auth.feed;

      if (auth.plan.action !== "update_available") {
        this.log(`Signed update check resolved: ${auth.plan.action}.`);
        updater.autoInstallOnAppQuit = false;
        return this.setState({ status: "idle", checkedAt: now.toISOString() });
      }

      const plan = auth.plan;
      const support = signed.support ?? defaultSupportForInstallKind(signed.installKind);
      if (!support.supported) {
        this.log(`Update ${plan.targetVersion} available, but self-update is unsupported (${support.reason ?? "manual"}).`);
        updater.autoInstallOnAppQuit = false;
        return this.setState({ status: "idle", checkedAt: now.toISOString() });
      }

      const downloadableCategory =
        plan.effectiveCategory === "recommended" ||
        plan.effectiveCategory === "security" ||
        (plan.effectiveCategory === "migration" &&
          (checkOptions.approveMigrationDownload === true || checkOptions.userInitiated === true));

      if (!downloadableCategory) {
        this.log(
          `Signed update ${plan.targetVersion} (${plan.effectiveCategory}) awaits user action; not auto-downloading.`,
        );
        updater.autoInstallOnAppQuit = false;
        return this.setState({ status: "idle", checkedAt: now.toISOString() });
      }

      if (plan.artifact === null) {
        this.clearReadyState();
        const message = `missing_signed_artifact: No signed artifact declared for ${signed.target}:${signed.installKind}.`;
        this.log(message);
        return this.setState({ status: "error", message, checkedAt: now.toISOString() });
      }

      // Query provider and require exact version parity with the signed plan before downloading.
      updater.allowPrerelease = channelOfVersion(plan.targetVersion) === "beta";
      updater.autoInstallOnAppQuit = false;
      if (this.options.updater.requestHeaders != null) {
        this.options.updater.requestHeaders = null;
      }
      const providerResult = await updater.checkForUpdates();
      if (!this.isEffectivelyEnabled()) {
        updater.autoInstallOnAppQuit = false;
        return this.currentState;
      }

      const providerVersion = providerResult?.updateInfo?.version;
      if (!providerResult?.isUpdateAvailable || providerVersion !== plan.targetVersion) {
        this.clearReadyState();
        const message = `provider_version_mismatch: Provider offered "${String(providerVersion ?? "none")}", expected signed plan version "${plan.targetVersion}".`;
        this.log(message);
        return this.setState({ status: "error", message, checkedAt: now.toISOString() });
      }

      this.log(`Signed update ${plan.targetVersion} (${plan.effectiveCategory}) authorized; downloading.`);
      this.setState({ status: "downloading", version: plan.targetVersion });
      // Keep autoInstallOnAppQuit strictly FALSE during download!
      updater.autoInstallOnAppQuit = false;
      this.lastDownloadedFileFromEvent = null;

      if (!this.isEffectivelyEnabled()) {
        updater.autoInstallOnAppQuit = false;
        return this.currentState;
      }
      if (this.effectiveSigned && !this.offlineOnly && !this.isStage0()) {
        this.options.updater.requestHeaders = {
          "x-minnex-from-version": this.options.version,
          "x-minnex-target": this.effectiveSigned.target,
        };
      }

      const downloadResult = await this.options.updater.downloadUpdate();
      if (!this.isEffectivelyEnabled()) {
        updater.autoInstallOnAppQuit = false;
        return this.currentState;
      }

      const stagedPath = this.options.resolveDownloadedArtifactPath
        ? this.options.resolveDownloadedArtifactPath({
            downloadResult,
            downloadedFileFromEvent: this.lastDownloadedFileFromEvent,
            expectedArtifact: plan.artifact,
          })
        : locateDownloadedArtifactPath({
            downloadResult,
            downloadedFileFromEvent: this.lastDownloadedFileFromEvent,
            expectedArtifact: plan.artifact,
          });

      if (!stagedPath) {
        this.clearReadyState();
        const message = `missing_staged_artifact: Could not locate staged download for ${plan.artifact.filename}.`;
        this.log(message);
        return this.setState({ status: "error", message, checkedAt: now.toISOString() });
      }

      const verifiedArtifact = verifyDownloadedArtifact(stagedPath, plan.artifact);
      if (!verifiedArtifact.ok) {
        this.clearReadyState();
        const message = `artifact_verification_failed: ${verifiedArtifact.reason}`;
        this.log(message);
        return this.setState({ status: "error", message, checkedAt: now.toISOString() });
      }

      if (!this.isEffectivelyEnabled()) {
        this.clearReadyState();
        return this.currentState;
      }

      // All trust & digest checks passed! Arm autoInstallOnAppQuit ONLY when plan permits (never for migrations).
      this.readyVersion = plan.targetVersion;
      this._verifiedPlan = plan;
      this._verifiedArtifactPath = stagedPath;
      updater.autoInstallOnAppQuit = plan.requiresMigrationSnapshot ? false : plan.autoInstallOnAppQuit;
      this.log(
        `Update ${plan.targetVersion} verified (${plan.artifact.filename}); autoInstallOnAppQuit=${String(updater.autoInstallOnAppQuit)}.`,
      );
      return this.setState({ status: "ready", version: plan.targetVersion });
    } catch (error) {
      this.clearReadyState();
      const message = error instanceof Error ? (error.message.split("\n")[0] ?? "") : String(error);
      this.log(`The signed update check failed: ${message}`);
      if (!this.isEffectivelyEnabled()) return this.currentState;
      return this.setState({ status: "error", message, checkedAt: now.toISOString() });
    }
  }

  private async checkLegacyUnsignedForTests(now: Date): Promise<UpdateState> {
    const { updater } = this.options;
    try {
      const passes = this.current.channel === "beta" ? [false, true] : [false];
      for (const allowPrerelease of passes) {
        updater.allowPrerelease = allowPrerelease;
        let result: Awaited<ReturnType<UpdaterLike["checkForUpdates"]>>;
        try {
          result = await updater.checkForUpdates();
        } catch (error) {
          if (allowPrerelease || !passes.includes(true)) throw error;
          this.log(`The stable pass failed (${error instanceof Error ? error.message : String(error)}); looking at the release candidates.`);
          continue;
        }
        if (!this.isEffectivelyEnabled()) {
          updater.autoInstallOnAppQuit = false;
          return this.currentState;
        }
        if (result?.isUpdateAvailable) {
          const version = result.updateInfo.version;
          this.log(`Update ${version} found${allowPrerelease ? " (release candidate)" : ""}; downloading.`);
          this.setState({ status: "downloading", version });
          updater.autoInstallOnAppQuit = false;
          await updater.downloadUpdate();
          if (!this.isEffectivelyEnabled()) {
            updater.autoInstallOnAppQuit = false;
            return this.currentState;
          }
          this.log(`Update ${version} is downloaded; it installs when the app quits.`);
          this.readyVersion = version;
          updater.autoInstallOnAppQuit = true;
          this.stateFile = { ...this.stateFile, lastCheckedAt: now.toISOString(), initialCheckSent: true };
          this.save();
          return this.setState({ status: "ready", version });
        }
      }
      this.log("No update found.");
      if (!this.isEffectivelyEnabled()) return this.currentState;
      const checkedAt = now.toISOString();
      this.stateFile = { ...this.stateFile, lastCheckedAt: checkedAt, initialCheckSent: true };
      this.save();
      return this.setState({ status: "idle", checkedAt });
    } catch (error) {
      updater.autoInstallOnAppQuit = false;
      const message = error instanceof Error ? (error.message.split("\n")[0] ?? "") : String(error);
      this.log(`The update check failed: ${message}`);
      if (!this.isEffectivelyEnabled()) return this.currentState;
      return this.setState({ status: "error", message, checkedAt: now.toISOString() });
    }
  }

  private schedule(ms: number): void {
    if (this.timer !== null) (this.options.clearTimer ?? clearTimeout)(this.timer as never);
    this.timer = (this.options.setTimer ?? setTimeout)(() => {
      this.timer = null;
      if (!this.started || !this.isEffectivelyEnabled()) return;
      void this.checkNow().finally(() => {
        if (this.started && this.isEffectivelyEnabled() && this.timer === null) this.schedule(this.nextIntervalMs());
      });
    }, ms);
    (this.timer as { unref?: () => void } | null)?.unref?.();
  }

  private setState(state: UpdateState): UpdateState {
    this.currentState = state;
    this.options.onState?.(state, this.settings);
    return state;
  }

  private save(): void {
    try {
      this.stateFile = {
        ...this.stateFile,
        schema: UPDATE_SETTINGS_SCHEMA_V2,
        enabled: this.current.enabled,
        channel: this.current.channel,
      };
      writeUpdateStateFile(this.options.settingsFile, this.stateFile);
    } catch (error) {
      this.log(`The update settings were not saved: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
}
