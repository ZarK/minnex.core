import { createHash } from "node:crypto";
import { accessSync, constants as fsConstants, existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { DesktopTarget } from "./builder.js";
import { packageManagerUpgradeCommand, type BinaryInstallKind } from "./prev-binary.js";
import { checkHostVersionAlignment, type RemoteHostCompatibility } from "./remote.js";
import { SMOKE_ENV } from "./smoke.js";
import { defaultUpdateFeedUrl } from "./update-keys.js";
import {
  UPDATE_SETTINGS_SCHEMA_V1,
  UPDATE_SETTINGS_SCHEMA_V2,
  compareSemver,
  defaultUpdateSettingsV2,
  parseUpdateSettingsV2,
  type FeedArtifactEntry,
  type ReleaseManifest,
  type ReleaseMigrationMeta,
  type RolledBackVersionRecord,
  type SecurityScope,
  type UpdateCategory,
  type UpdateFeedDocument,
  type UpdateSettingsV2,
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
  setFeedURL(feed: unknown): void;
  checkForUpdates(): Promise<{ isUpdateAvailable?: boolean; updateInfo: { version: string } } | null>;
  downloadUpdate(): Promise<unknown>;
  quitAndInstall(isSilent?: boolean, isForceRunAfter?: boolean): void;
  on(event: "error", listener: (error: Error) => void): unknown;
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
    }
  | {
      action: "deferred_for_host";
      installedVersion: string;
      targetVersion: string;
      hostName: string;
      hostVersion: string;
      message: string;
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
      };
    }
  }

  // Collect releases in (installedVersion, targetVersion] sorted ascending by semver.
  const range = feed.releases
    .filter(
      (r) =>
        compareSemver(r.version, context.installedVersion) > 0 &&
        compareSemver(r.version, targetVersion) <= 0,
    )
    .sort((a, b) => compareSemver(a.version, b.version));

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
  const pauseSurfaces = new Set<SecurityScope>();
  let migrationMeta: MergedMigrationMeta | null = null;
  let manualReason: string | null = null;
  let manualCommand: string | null = null;
  const applicableReleases: ReleaseManifest[] = [];
  const cap = context.capabilities ?? {};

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
    if (r.manualInstallBelowVersion != null && compareSemver(context.installedVersion, r.manualInstallBelowVersion) < 0) {
      effectiveCategory = maxCategory(effectiveCategory, "manual");
      if (r.manualReason) manualReason = r.manualReason;
    }

    const platformApplies = r.platforms.includes("all") || r.platforms.includes(context.target);
    if (!platformApplies) continue;
    applicableReleases.push(r);

    if (r.category === "migration") {
      requiresMigrationSnapshot = true;
      requiresPrevBinaryRetention = true;
      effectiveCategory = maxCategory(effectiveCategory, "migration");
      if (r.migration) {
        migrationMeta = mergeMigrationMeta(migrationMeta, r.migration);
      }
    } else if (r.category === "security" && r.security) {
      const scope = r.security.scope;
      const active =
        scope === "always" ||
        (scope === "network" && Boolean(cap.networkGatewayEnabled || cap.onlineEnabled)) ||
        (scope === "node" && Boolean(cap.nodePairedOrListening));
      if (active) {
        effectiveCategory = maxCategory(effectiveCategory, "security");
        if (r.security.pauseSurfaceUntilUpdated) {
          pauseSurfaces.add(scope);
        }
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
    pauseSurfaces: [...pauseSurfaces],
    migrationMeta,
    manualReason,
    manualCommand,
    artifact,
    ...(hostAheadPrompt ? { hostAheadPrompt } : {}),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// UpdateController (24h + [0, 30m] jitter, Offline-only respect, minnex.updates/2 persistence)

export interface UpdateControllerOptions {
  updater: UpdaterLike;
  feed: UpdateFeed;
  /** The installed version. */
  version: string;
  /** Where the settings are kept. */
  settingsFile: string;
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

/**
 * Checks for updates on a 24-hour (+ [0, 30m] jitter) schedule. One check at a time.
 * Respects Offline-only mode and persists `minnex.updates/2` state cleanly.
 */
export class UpdateController {
  private readonly options: UpdateControllerOptions;
  private readonly log: (line: string) => void;
  private current: UpdateSettings;
  private stateFile: UpdateSettingsV2;
  private currentState: UpdateState;
  private offlineOnly: boolean;
  private timer: unknown = null;
  private running: Promise<UpdateState> | null = null;
  private started = false;
  private readyVersion: string | null = null;
  private rerun = false;

  constructor(options: UpdateControllerOptions) {
    this.options = { ...options, feed: parseUpdateFeed(options.feed) };
    this.log = options.log ?? (() => {});
    this.offlineOnly = options.offlineOnly === true;
    this.stateFile = readUpdateStateFile(options.settingsFile, options.version, this.log);
    this.current = { enabled: this.stateFile.enabled, channel: this.stateFile.channel };
    this.currentState = this.isEffectivelyEnabled() ? { status: "idle" } : { status: "off" };
    const { updater } = options;
    updater.autoDownload = false;
    updater.autoInstallOnAppQuit = this.isEffectivelyEnabled();
    updater.allowDowngrade = false;
    updater.setFeedURL(this.options.feed);
    updater.on("error", (error) => this.log(`updater: ${error.message}`));
  }

  private isEffectivelyEnabled(): boolean {
    return this.current.enabled && !this.offlineOnly;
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

  /** Starts the schedule: a first check soon after the app starts, then every 24 hours + [0, 30m] jitter. */
  start(): void {
    if (this.started) return;
    this.started = true;
    this.schedule(this.options.firstCheckDelayMs ?? UPDATE_FIRST_CHECK_DELAY_MS);
  }

  stop(): void {
    this.started = false;
    if (this.timer !== null) (this.options.clearTimer ?? clearTimeout)(this.timer as never);
    this.timer = null;
  }

  setOfflineOnly(offlineOnly: boolean): void {
    if (offlineOnly === this.offlineOnly) return;
    this.offlineOnly = offlineOnly;
    this.options.updater.autoInstallOnAppQuit = this.isEffectivelyEnabled();
    if (offlineOnly) {
      if (this.timer !== null) (this.options.clearTimer ?? clearTimeout)(this.timer as never);
      this.timer = null;
      this.log("Offline-only mode is on; update polling is disabled.");
      this.setState({ status: "off" });
    } else if (this.current.enabled) {
      this.setState(this.readyVersion ? { status: "ready", version: this.readyVersion } : { status: "idle" });
      if (this.started) this.schedule(0);
    }
  }

  setEnabled(enabled: boolean): void {
    if (enabled === this.current.enabled) return;
    this.current = { ...this.current, enabled };
    this.save();
    this.log(`Updates are ${enabled ? "on" : "off"}.`);
    this.options.updater.autoInstallOnAppQuit = this.isEffectivelyEnabled();
    if (!this.isEffectivelyEnabled()) {
      if (this.timer !== null) (this.options.clearTimer ?? clearTimeout)(this.timer as never);
      this.timer = null;
      this.setState({ status: "off" });
    } else {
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
      this.readyVersion = null;
      this.options.updater.autoInstallOnAppQuit = false;
      if (this.currentState.status === "ready") this.setState({ status: "idle" });
    }
    this.options.onState?.(this.currentState, this.settings);
    if (!this.isEffectivelyEnabled() || !this.started) return;
    if (this.running) this.rerun = true;
    else this.schedule(0);
  }

  /** One check now. Does nothing while updates are off or Offline-only mode is active. */
  checkNow(): Promise<UpdateState> {
    if (!this.isEffectivelyEnabled()) return Promise.resolve(this.currentState);
    if (this.running) return this.running;
    if (this.currentState.status === "ready") return Promise.resolve(this.currentState);
    this.running = this.check().finally(() => {
      this.running = null;
      if (this.rerun) {
        this.rerun = false;
        if (this.started && this.isEffectivelyEnabled()) this.schedule(0);
      }
    });
    return this.running;
  }

  /** Quits the app, runs the installer of a downloaded update and starts the app again. */
  async installNow(): Promise<boolean> {
    if (this.currentState.status !== "ready" || !this.isEffectivelyEnabled()) return false;
    this.log(`Restarting to install update ${this.currentState.version}.`);
    await this.options.beforeInstall?.();
    this.options.updater.quitAndInstall(true, true);
    return true;
  }

  private nextIntervalMs(): number {
    const base = this.options.intervalMs ?? UPDATE_INTERVAL_MS;
    const jitterMax = this.options.jitterMaxMs ?? UPDATE_JITTER_MAX_MS;
    if (jitterMax <= 0) return base;
    const r = Math.min(0.9999999, Math.max(0, (this.options.random ?? Math.random)()));
    return base + Math.floor(r * jitterMax);
  }

  private async check(): Promise<UpdateState> {
    const { updater } = this.options;
    this.setState({ status: "checking" });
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
        if (!this.isEffectivelyEnabled()) return this.currentState;
        if (result?.isUpdateAvailable) {
          const version = result.updateInfo.version;
          this.log(`Update ${version} found${allowPrerelease ? " (release candidate)" : ""}; downloading.`);
          this.setState({ status: "downloading", version });
          updater.autoInstallOnAppQuit = true;
          await updater.downloadUpdate();
          if (!this.isEffectivelyEnabled()) return this.currentState;
          this.log(`Update ${version} is downloaded; it installs when the app quits.`);
          this.readyVersion = version;
          return this.setState({ status: "ready", version });
        }
      }
      this.log("No update found.");
      if (!this.isEffectivelyEnabled()) return this.currentState;
      const checkedAt = (this.options.now ?? (() => new Date()))().toISOString();
      this.stateFile = { ...this.stateFile, lastCheckedAt: checkedAt, initialCheckSent: true };
      return this.setState({ status: "idle", checkedAt });
    } catch (error) {
      const message = error instanceof Error ? (error.message.split("\n")[0] ?? "") : String(error);
      this.log(`The update check failed: ${message}`);
      if (!this.isEffectivelyEnabled()) return this.currentState;
      return this.setState({ status: "error", message, checkedAt: (this.options.now ?? (() => new Date()))().toISOString() });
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
