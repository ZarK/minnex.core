import { execFile as execFileCallback } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { AppLockedError, acquireAppLock, type AppLock, type AppLockOptions } from "./lock.js";
import {
  MIGRATION_JOURNAL_FILENAME,
  MIGRATION_JOURNAL_FORMAT,
  SNAPSHOT_MANIFEST_FORMAT,
  deleteMigrationJournal,
  migrationBackupsDir,
  migrationJournalPath,
  readMigrationJournal,
  readSnapshotManifest,
  snapshotManifestPath,
  writeMigrationJournal,
  writeSnapshotManifest,
  type MigrationJournal,
  type MigrationPhase,
  type SnapshotManifest,
  type SnapshotManifestFile,
  type SnapshotMode,
  type SnapshotPreMigrationInventory,
  type SnapshotSqliteMeta,
} from "./migration-journal.js";
import type { MinnexPaths } from "./paths.js";
import {
  contractSchemaVersions,
  matchRelativeGlob,
  parseStorageContract,
  resolveBackupTargets,
  type ResolvedBackupTarget,
  type StorageContract,
} from "./storage-contract.js";
import { fsyncDirectory, writeFileDurable, type DurableFsOps } from "./write.js";

const execFile = promisify(execFileCallback);

export const DEFAULT_COW_FULL_HASH_THRESHOLD_BYTES = 256 * 1024 * 1024; // 256 MiB
export const DEFAULT_SQLITE_FULL_QUICK_CHECK_THRESHOLD_BYTES = 4 * 1024 * 1024 * 1024; // 4 GiB
export const DEFAULT_RESTORE_HEADROOM_BYTES = 64 * 1024 * 1024; // 64 MiB
export const DEFAULT_STREAMING_CHUNK_BYTES = 4 * 1024 * 1024; // 4 MiB
export const DEFAULT_PROGRESS_INTERVAL_MS = 200;
export const DEFAULT_DISK_SPACE_MULTIPLIER = 1.2;
export const DEFAULT_DISK_SPACE_SAFETY_FLOOR_BYTES = 104_857_600; // 100 MiB
export const DEFAULT_SQLITE_BUSY_TIMEOUT_MS = 10_000;
export const DEFAULT_LOCK_RETRY_DELAYS_MS: readonly number[] = [250, 500, 1000];
export const DEFAULT_AUTO_FALLBACK_BOOT_FAILURES = 2;
export const DEFAULT_MAX_RETAINED_COMMITTED_SNAPSHOTS = 2;
export const DEFAULT_MAX_COMMITTED_SNAPSHOT_AGE_DAYS = 30;

const SQLITE_MAGIC = Buffer.from("SQLite format 3\0", "ascii");
const SQLITE_HEADER_BYTES = 100;
const SAMPLED_BLOCK_BYTES = 65_536; // 64 KiB
const STAGING_PREFIX = ".staging-";
const TX_RESTORE_DIRNAME = ".tx-restore";

export const FAILPOINT_BARRIERS = [
  "FP_BEFORE_WAL_TRUNCATE",
  "FP_AFTER_WAL_TRUNCATE",
  "FP_DURING_SNAPSHOT_COPY",
  "FP_BEFORE_MANIFEST_COMMIT",
  "FP_BEFORE_SNAPSHOT_RENAME",
  "FP_AFTER_SNAPSHOT_READY",
  "FP_DURING_MIGRATION",
  "FP_BEFORE_VERIFY",
  "FP_DURING_ROLLBACK_COPY",
  "FP_BEFORE_ROLLBACK_COMPLETE",
  "FP_BEFORE_COMMIT_CLEANUP",
] as const;

export type FailpointBarrier = (typeof FAILPOINT_BARRIERS)[number];

export interface FailpointContext {
  phase?: MigrationPhase;
  file?: string;
  fileIndex?: number;
  totalFiles?: number;
}

export type FailpointHook = (barrier: FailpointBarrier, context?: FailpointContext) => void | Promise<void>;

export class MigrationLockBusyError extends Error {
  readonly code = "migration_lock_busy" as const;
  readonly databasePath?: string;
  readonly attempts: number;
  override readonly cause?: unknown;
  constructor(message: string, options: { databasePath?: string; attempts: number; cause?: unknown }) {
    super(message);
    this.name = "MigrationLockBusyError";
    this.databasePath = options.databasePath;
    this.attempts = options.attempts;
    this.cause = options.cause;
  }
}

export class MigrationInsufficientDiskSpaceError extends Error {
  readonly code = "migration_insufficient_disk_space" as const;
  readonly requiredBytes: number;
  readonly availableBytes: number;
  readonly shortfallBytes: number;
  constructor(options: { requiredBytes: number; availableBytes: number; shortfallBytes?: number }) {
    const shortfallBytes = options.shortfallBytes ?? Math.max(0, options.requiredBytes - options.availableBytes);
    super(
      `Not enough free disk space for pre-migration snapshot: required ${options.requiredBytes} bytes, available ${options.availableBytes} bytes (short by ${shortfallBytes} bytes).`,
    );
    this.name = "MigrationInsufficientDiskSpaceError";
    this.requiredBytes = options.requiredBytes;
    this.availableBytes = options.availableBytes;
    this.shortfallBytes = shortfallBytes;
  }
}

export class MigrationCancelledError extends Error {
  readonly code = "migration_cancelled" as const;
  constructor(message = "Pre-migration snapshot was cancelled before migration started.") {
    super(message);
    this.name = "MigrationCancelledError";
  }
}

export class MigrationSnapshotCorruptError extends Error {
  readonly code = "migration_snapshot_corrupt" as const;
  readonly relativePath?: string;
  constructor(message: string, relativePath?: string) {
    super(message);
    this.name = "MigrationSnapshotCorruptError";
    this.relativePath = relativePath;
  }
}

export class MigrationVerificationError extends Error {
  readonly code = "migration_verification_failed" as const;
  readonly databasePath?: string;
  constructor(message: string, databasePath?: string) {
    super(message);
    this.name = "MigrationVerificationError";
    this.databasePath = databasePath;
  }
}

export class MigrationFailpointError extends Error {
  readonly code = "migration_failpoint" as const;
  readonly failpoint: FailpointBarrier;
  constructor(failpoint: FailpointBarrier, message = `Injected failpoint triggered: ${failpoint}`) {
    super(message);
    this.name = "MigrationFailpointError";
    this.failpoint = failpoint;
  }
}

export interface MigrationSnapshotProgress {
  phase: "snapshotting";
  mode: "streaming";
  copiedBytes: number;
  totalBytes: number;
  percent: number;
  currentFile: string;
  cancellable: true;
}

export interface SqliteCheckpointOptions {
  busyTimeoutMs: number;
}

export interface SqliteCheckpointResult {
  busy: number;
  log: number;
  checkpointed: number;
}

export type SqliteCheckpointFn = (
  dbPath: string,
  options: SqliteCheckpointOptions,
) => SqliteCheckpointResult | Promise<SqliteCheckpointResult>;

export type SqliteVerifyFn = (dbPath: string) => void | Promise<void>;

export type CowReflinkStrategy = "ficlone" | "darwin-clonefile" | "none";

export interface CowProbeResult {
  supported: boolean;
  strategy: CowReflinkStrategy;
}

export interface MigrationFsOps extends DurableFsOps {
  copyFileFicloneForce(src: string, dst: string): Promise<void>;
  darwinCloneFile(src: string, dst: string): Promise<void>;
  isDarwinApfs(dir: string): Promise<boolean>;
  statfsSync(targetPath: string): { bavail: number | bigint; bsize: number | bigint };
  chmod(filePath: string, mode: number): Promise<void>;
  stat(filePath: string): Promise<fsSync.Stats>;
  lstat(filePath: string): Promise<fsSync.Stats>;
}

export interface MigrationRunContext {
  dataDir: string;
  stateDir: string;
  logsDir: string;
  snapshotDir: string;
  manifest: SnapshotManifest;
}

export interface MigrationVerifyContext {
  dataDir: string;
  stateDir: string;
  snapshotDir: string;
  manifest: SnapshotManifest;
}

export interface CreateMigrationSnapshotOptions {
  app: string;
  dataDir: string;
  contract: StorageContract;
  fromVersion: string;
  toVersion: string;
  snapshotName?: string;
  /** Optional state directory path so control files (journal, locks) are excluded when stateDir coincides with or sits under dataDir. */
  stateDir?: string;
  /** Optional logs directory path so rollback logs are excluded when logsDir coincides with or sits under dataDir. */
  logsDir?: string;
  closeConnections?: () => void | Promise<void>;
  checkpointDatabase?: SqliteCheckpointFn;
  signal?: AbortSignal;
  onProgress?: (progress: MigrationSnapshotProgress) => void;
  onFailpoint?: FailpointHook;
  forceStreamingFallback?: boolean;
  cowFullHashThresholdBytes?: number;
  sqliteFullQuickCheckThresholdBytes?: number;
  streamingChunkBytes?: number;
  progressIntervalMs?: number;
  diskSpaceSafetyMultiplier?: number;
  diskSpaceSafetyFloorBytes?: number;
  sqliteBusyTimeoutMs?: number;
  lockRetryDelaysMs?: readonly number[];
  fsOps?: Partial<MigrationFsOps>;
  now?: () => Date;
}

export interface CreateMigrationSnapshotResult {
  snapshotName: string;
  snapshotDir: string;
  manifest: SnapshotManifest;
  mode: SnapshotMode;
}

export interface RestoreMigrationSnapshotOptions {
  dataDir: string;
  snapshotDir: string;
  /** Optional storage contract overriding or supplementing `manifest.contract` for whole-state rollback cleanup. */
  contract?: StorageContract;
  /** Optional state directory path so control files (journal, locks) are never deleted when stateDir coincides with or sits under dataDir. */
  stateDir?: string;
  /** Optional logs directory path so rollback logs are never deleted when logsDir coincides with or sits under dataDir. */
  logsDir?: string;
  verifySqliteDatabase?: SqliteVerifyFn;
  onFailpoint?: FailpointHook;
  forceStreamingFallback?: boolean;
  /** Threshold above which CoW-restored SQLite databases with verified `sqliteMeta` use fast read-only schema verification instead of full `PRAGMA quick_check` (default 4 GiB). */
  sqliteFullQuickCheckThresholdBytes?: number;
  /** Legacy threshold retained for option compatibility during snapshot creation. */
  cowFullHashThresholdBytes?: number;
  streamingChunkBytes?: number;
  /** Pre-probed CoW capability from the caller, avoiding a redundant write probe during tight-disk rollback. */
  cowProbe?: CowProbeResult;
  fsOps?: Partial<MigrationFsOps>;
}

export interface RestoreMigrationSnapshotResult {
  manifest: SnapshotManifest;
  restoredFiles: string[];
  mode: SnapshotMode;
}

export interface RunGuardedMigrationOptions {
  app: string;
  paths: Pick<MinnexPaths, "data" | "state" | "logs">;
  contract: StorageContract;
  fromVersion: string;
  toVersion: string;
  fromSchemaVersions?: Record<string, number>;
  toSchemaVersions?: Record<string, number>;
  prevBinaryPath?: string | null;
  activeBinaryPath?: string | null;
  migrate: (context: MigrationRunContext) => void | Promise<void>;
  verify?: (context: MigrationVerifyContext) => void | Promise<void>;
  closeConnections?: () => void | Promise<void>;
  checkpointDatabase?: SqliteCheckpointFn;
  verifySqliteDatabase?: SqliteVerifyFn;
  signal?: AbortSignal;
  onProgress?: (progress: MigrationSnapshotProgress) => void;
  onFailpoint?: FailpointHook;
  forceStreamingFallback?: boolean;
  cowFullHashThresholdBytes?: number;
  sqliteFullQuickCheckThresholdBytes?: number;
  streamingChunkBytes?: number;
  progressIntervalMs?: number;
  diskSpaceSafetyMultiplier?: number;
  diskSpaceSafetyFloorBytes?: number;
  sqliteBusyTimeoutMs?: number;
  lockRetryDelaysMs?: readonly number[];
  autoFallbackBootFailureThreshold?: number;
  skipAppLock?: boolean;
  appLockOptions?: Partial<Pick<AppLockOptions, "bootTime" | "readProcess">>;
  fsOps?: Partial<MigrationFsOps>;
  now?: () => Date;
  autoPruneOnCommit?: boolean;
}

export type GuardedMigrationOutcome = "committed" | "rolled_back" | "auto_fallback_prev";

export interface RunGuardedMigrationResult {
  outcome: GuardedMigrationOutcome;
  journal: MigrationJournal;
  manifest: SnapshotManifest;
  snapshotDir: string;
  rollbackLogPath: string | null;
  error?: unknown;
}

export interface RecoverPendingMigrationOptions {
  app: string;
  paths: Pick<MinnexPaths, "data" | "state" | "logs">;
  /** Optional storage contract overriding or supplementing `manifest.contract` for whole-state rollback cleanup. */
  contract?: StorageContract;
  /** Optional currently booting app version; when it differs from a `rolled_back` journal's `toVersion`, the superseded journal is cleared cleanly instead of incrementing bootFailureCount. */
  currentAppVersion?: string;
  verifySqliteDatabase?: SqliteVerifyFn;
  onFailpoint?: FailpointHook;
  forceStreamingFallback?: boolean;
  /** Threshold above which CoW-restored SQLite databases with verified `sqliteMeta` use fast read-only schema verification instead of full `PRAGMA quick_check` (default 4 GiB). */
  sqliteFullQuickCheckThresholdBytes?: number;
  cowFullHashThresholdBytes?: number;
  streamingChunkBytes?: number;
  autoFallbackBootFailureThreshold?: number;
  skipAppLock?: boolean;
  appLockOptions?: Partial<Pick<AppLockOptions, "bootTime" | "readProcess">>;
  fsOps?: Partial<MigrationFsOps>;
  now?: () => Date;
  autoPruneOnCommit?: boolean;
}

export type MigrationRecoveryOutcome =
  | "none"
  | "aborted_pre_migration"
  | "committed"
  | "rolled_back"
  | "auto_fallback_prev";

export interface RecoverPendingMigrationResult {
  outcome: MigrationRecoveryOutcome;
  journal: MigrationJournal | null;
  rollbackLogPath: string | null;
  restoredFiles: string[];
}

export interface MigrationBackupInfo {
  name: string;
  fullPath: string;
  manifest: SnapshotManifest | null;
  manifestValid: boolean;
  createdAt: string | null;
  fromVersion: string | null;
  toVersion: string | null;
  mode: SnapshotMode | null;
  totalBytes: number;
  protected: boolean;
}

export interface PruneCommittedBackupsOptions {
  dataDir: string;
  stateDir: string;
  maxRetained?: number;
  maxAgeDays?: number;
  now?: () => Date;
  fsOps?: Partial<MigrationFsOps>;
}

export interface PruneCommittedBackupsResult {
  deleted: string[];
  kept: string[];
  freedBytes: number;
}

export interface DeleteCommittedBackupsOptions {
  dataDir: string;
  stateDir: string;
  snapshotDirs?: readonly string[];
  fsOps?: Partial<MigrationFsOps>;
}

export interface DeleteCommittedBackupsResult {
  deleted: string[];
  skippedProtected: string[];
  freedBytes: number;
}

const COW_UNSUPPORTED_CODES = new Set(["ENOTSUP", "EOPNOTSUPP", "EXDEV", "EINVAL"]);

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatUtcCompact(date: Date): string {
  const iso = date.toISOString();
  // YYYYMMDDTHHMMSSZ (plus milliseconds when non-zero to avoid collisions within the same second)
  const base = iso.slice(0, 19).replace(/[-:]/g, "") + "Z";
  return base;
}

function sanitizeVersionSegment(version: string): string {
  return version.replace(/[^0-9A-Za-z._-]+/g, "_");
}

function makeDefaultFsOps(overrides?: Partial<MigrationFsOps>): MigrationFsOps {
  return {
    mkdir: overrides?.mkdir ?? fs.mkdir,
    open: overrides?.open ?? fs.open,
    rename: overrides?.rename ?? fs.rename,
    rm: overrides?.rm ?? fs.rm,
    fsyncDirectory: overrides?.fsyncDirectory ?? fsyncDirectory,
    copyFileFicloneForce:
      overrides?.copyFileFicloneForce ??
      (async (src: string, dst: string) => {
        fsSync.copyFileSync(src, dst, fsSync.constants.COPYFILE_FICLONE_FORCE);
      }),
    darwinCloneFile:
      overrides?.darwinCloneFile ??
      (async (src: string, dst: string) => {
        await execFile("/bin/cp", ["-c", "-p", "--", src, dst]);
      }),
    isDarwinApfs: overrides?.isDarwinApfs ?? detectDarwinApfsVolume,
    statfsSync: overrides?.statfsSync ?? ((targetPath: string) => fsSync.statfsSync(targetPath)),
    chmod: overrides?.chmod ?? fs.chmod,
    stat: overrides?.stat ?? fs.stat,
    lstat: overrides?.lstat ?? fs.lstat,
  };
}

function toDurableFsOps(ops: MigrationFsOps): Partial<DurableFsOps> {
  return {
    mkdir: ops.mkdir,
    open: ops.open,
    rename: ops.rename,
    rm: ops.rm,
    fsyncDirectory: ops.fsyncDirectory,
  };
}

/**
 * Checks whether `dir` resides on a macOS APFS volume using `/sbin/mount`.
 * Parses `<device> on <mountpoint> (<fstype>, ...)` safely including mountpoints with spaces.
 */
async function detectDarwinApfsVolume(dir: string): Promise<boolean> {
  if (process.platform !== "darwin") return false;
  let realDir: string;
  try {
    realDir = await fs.realpath(dir);
  } catch {
    return false;
  }
  let stdout: string;
  try {
    ({ stdout } = await execFile("/sbin/mount", []));
  } catch {
    return false;
  }
  let bestMount = "";
  let bestFsType = "";
  for (const line of stdout.split("\n")) {
    const onIndex = line.indexOf(" on ");
    const openParen = line.lastIndexOf(" (");
    if (onIndex < 0 || openParen <= onIndex + 4 || !line.endsWith(")")) continue;
    const mountPoint = line.slice(onIndex + 4, openParen);
    const meta = line.slice(openParen + 2, -1);
    const comma = meta.indexOf(",");
    const fsType = (comma >= 0 ? meta.slice(0, comma) : meta).trim().toLowerCase();
    const matches =
      mountPoint === "/"
        ? realDir.startsWith("/")
        : realDir === mountPoint || realDir.startsWith(`${mountPoint}/`);
    if (matches && mountPoint.length >= bestMount.length) {
      bestMount = mountPoint;
      bestFsType = fsType;
    }
  }
  return bestFsType === "apfs";
}

/**
 * Probes Copy-on-Write reflink support inside `dir` using a 4 KiB temporary probe file.
 * - First attempts `fs.copyFileSync(..., COPYFILE_FICLONE_FORCE)` (native on Linux Btrfs/XFS/bcachefs).
 * - On macOS where libuv returns `ENOSYS` for `COPYFILE_FICLONE_FORCE`, verifies the volume is APFS and clones via `/bin/cp -c -p` (`clonefile(2)`).
 * - Surfaces real I/O or out-of-space errors (`EIO`, `ENOSPC`) instead of masking them.
 */
export async function probeCowReflink(
  dir: string,
  options: { fsOps?: Partial<MigrationFsOps>; forceStreamingFallback?: boolean } = {},
): Promise<CowProbeResult> {
  if (options.forceStreamingFallback) {
    return { supported: false, strategy: "none" };
  }
  const ops = makeDefaultFsOps(options.fsOps);
  await ops.mkdir(dir, { recursive: true });
  const suffix = `${process.pid}-${randomBytes(4).toString("hex")}`;
  const probeSrc = path.join(dir, `.cow-probe-src-${suffix}`);
  const probeDst = path.join(dir, `.cow-probe-dst-${suffix}`);
  try {
    const handle = await ops.open(probeSrc, "wx");
    try {
      await handle.writeFile(Buffer.alloc(4096, 0x4d));
    } finally {
      await handle.close();
    }
    try {
      await ops.copyFileFicloneForce(probeSrc, probeDst);
      return { supported: true, strategy: "ficlone" };
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== undefined && COW_UNSUPPORTED_CODES.has(code)) {
        return { supported: false, strategy: "none" };
      }
      if (code === "ENOSYS") {
        if (process.platform === "darwin" && (await ops.isDarwinApfs(dir))) {
          await ops.rm(probeDst, { force: true }).catch(() => undefined);
          await ops.darwinCloneFile(probeSrc, probeDst);
          const [srcStat, dstStat] = await Promise.all([ops.stat(probeSrc), ops.stat(probeDst)]);
          if (srcStat.dev === dstStat.dev && dstStat.size === 4096) {
            return { supported: true, strategy: "darwin-clonefile" };
          }
        }
        return { supported: false, strategy: "none" };
      }
      throw error;
    }
  } finally {
    await Promise.all([
      ops.rm(probeSrc, { force: true }).catch(() => undefined),
      ops.rm(probeDst, { force: true }).catch(() => undefined),
    ]);
  }
}

async function fsyncFile(filePath: string, ops: MigrationFsOps): Promise<void> {
  let handle: fs.FileHandle;
  try {
    handle = await ops.open(filePath, "r+");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== "EACCES" && code !== "EPERM") throw error;
    handle = await ops.open(filePath, "r");
  }
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function safeChmod(filePath: string, mode: number, ops: MigrationFsOps): Promise<void> {
  if (process.platform === "win32") return;
  try {
    await ops.chmod(filePath, mode & 0o777);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOTSUP" || code === "EOPNOTSUPP" || code === "EINVAL" || code === "EPERM") return;
    throw error;
  }
}

async function renameWithRetry(oldPath: string, newPath: string, ops: MigrationFsOps): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      await ops.rename(oldPath, newPath);
      return;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (attempt >= 4 || (code !== "EPERM" && code !== "EBUSY" && code !== "EACCES")) throw error;
      await sleep(25 * (attempt + 1));
    }
  }
}

async function readExactRange(handle: fs.FileHandle, offset: number, length: number): Promise<Buffer> {
  if (length <= 0) return Buffer.alloc(0);
  const buffer = Buffer.allocUnsafe(length);
  let total = 0;
  while (total < length) {
    const { bytesRead } = await handle.read(buffer, total, length - total, offset + total);
    if (bytesRead === 0) break;
    total += bytesRead;
  }
  return total === length ? buffer : buffer.subarray(0, total);
}

/**
 * Reads the 100-byte SQLite header metadata and computes `headerSha256` and `sampledBlocksSha256`
 * (SHA-256 over first 64 KiB + middle 64 KiB + last 64 KiB). Returns null if the file is not a SQLite database.
 */
export async function readSqliteFileMeta(
  filePath: string,
  knownSizeBytes?: number,
  options: { fsOps?: Partial<MigrationFsOps> } = {},
): Promise<SnapshotSqliteMeta | null> {
  const ops = makeDefaultFsOps(options.fsOps);
  const sizeBytes = knownSizeBytes ?? (await ops.stat(filePath)).size;
  if (sizeBytes < SQLITE_HEADER_BYTES) return null;

  const handle = await ops.open(filePath, "r");
  try {
    const header = await readExactRange(handle, 0, SQLITE_HEADER_BYTES);
    if (header.length < SQLITE_HEADER_BYTES || !header.subarray(0, 16).equals(SQLITE_MAGIC)) {
      return null;
    }
    const rawPageSize = header.readUInt16BE(16);
    const pageSize = rawPageSize === 1 ? 65_536 : rawPageSize;
    const changeCounter = header.readUInt32BE(24);
    const pageCount = header.readUInt32BE(28);
    const userVersion = header.readUInt32BE(60);
    const headerSha256 = createHash("sha256").update(header).digest("hex");

    const firstLen = Math.min(SAMPLED_BLOCK_BYTES, sizeBytes);
    const midOffset = Math.max(0, Math.floor((sizeBytes - SAMPLED_BLOCK_BYTES) / 2));
    const midLen = Math.min(SAMPLED_BLOCK_BYTES, Math.max(0, sizeBytes - midOffset));
    const lastOffset = Math.max(0, sizeBytes - SAMPLED_BLOCK_BYTES);
    const lastLen = Math.min(SAMPLED_BLOCK_BYTES, sizeBytes - lastOffset);

    const sampleHash = createHash("sha256");
    sampleHash.update(await readExactRange(handle, 0, firstLen));
    sampleHash.update(await readExactRange(handle, midOffset, midLen));
    sampleHash.update(await readExactRange(handle, lastOffset, lastLen));

    return {
      userVersion,
      pageSize,
      pageCount,
      changeCounter,
      headerSha256,
      sampledBlocksSha256: sampleHash.digest("hex"),
    };
  } finally {
    await handle.close();
  }
}

/** Computes a streaming SHA-256 hex digest using fixed-size chunks without loading the whole file into memory. */
export async function computeFileSha256(
  filePath: string,
  options: { chunkBytes?: number; signal?: AbortSignal; fsOps?: Partial<MigrationFsOps> } = {},
): Promise<string> {
  const ops = makeDefaultFsOps(options.fsOps);
  const chunkBytes = Math.max(4096, options.chunkBytes ?? DEFAULT_STREAMING_CHUNK_BYTES);
  const hash = createHash("sha256");
  const buffer = Buffer.allocUnsafe(chunkBytes);
  const handle = await ops.open(filePath, "r");
  try {
    let position = 0;
    for (;;) {
      if (options.signal?.aborted) throw new MigrationCancelledError();
      const { bytesRead } = await handle.read(buffer, 0, chunkBytes, position);
      if (bytesRead === 0) break;
      hash.update(buffer.subarray(0, bytesRead));
      position += bytesRead;
    }
    return hash.digest("hex");
  } finally {
    await handle.close();
  }
}

function isSqliteLockError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const errWithCode = error as Error & { errcode?: number; code?: string };
  if (errWithCode.errcode === 5 || errWithCode.errcode === 6) return true;
  if (errWithCode.code === "SQLITE_BUSY" || errWithCode.code === "SQLITE_LOCKED") return true;
  return /database is locked|database table is locked|SQLITE_BUSY|SQLITE_LOCKED/i.test(error.message);
}

/**
 * Default built-in SQLite WAL checkpoint using Node's built-in `node:sqlite` (lazily imported).
 * Opens an exclusive connection, sets busy_timeout and locking_mode = EXCLUSIVE, runs PRAGMA wal_checkpoint(TRUNCATE),
 * and closes cleanly.
 */
async function defaultCheckpointDatabase(
  dbPath: string,
  options: SqliteCheckpointOptions,
): Promise<SqliteCheckpointResult> {
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(dbPath);
  try {
    const busyTimeout = Math.max(0, Math.trunc(options.busyTimeoutMs));
    db.exec(`PRAGMA busy_timeout = ${busyTimeout};`);
    db.exec("PRAGMA locking_mode = EXCLUSIVE;");
    const row = db.prepare("PRAGMA wal_checkpoint(TRUNCATE)").get() as
      | Record<string, number | bigint>
      | undefined;
    if (!row) {
      throw new Error(`PRAGMA wal_checkpoint(TRUNCATE) returned no row for ${dbPath}`);
    }
    return {
      busy: Number(row.busy),
      log: Number(row.log),
      checkpointed: Number(row.checkpointed),
    };
  } finally {
    db.close();
  }
}

/**
 * Default built-in SQLite integrity verifier running `PRAGMA quick_check` via lazy `node:sqlite`.
 */
async function defaultVerifySqliteDatabase(dbPath: string): Promise<void> {
  const { DatabaseSync } = await import("node:sqlite");
  let db: InstanceType<typeof DatabaseSync> | undefined;
  try {
    db = new DatabaseSync(dbPath, { readOnly: true });
    const rows = db.prepare("PRAGMA quick_check").all() as Array<Record<string, unknown>>;
    const results = rows.map((row) => String(Object.values(row)[0] ?? ""));
    if (results.length !== 1 || results[0] !== "ok") {
      throw new MigrationVerificationError(
        `SQLite PRAGMA quick_check failed for ${path.basename(dbPath)}: ${results.join("; ") || "empty result"}`,
        dbPath,
      );
    }
  } catch (error) {
    if (error instanceof MigrationVerificationError || isSqliteLockError(error)) {
      throw error;
    }
    const err = error as Error & { errcode?: number };
    if (err?.errcode === 10 /* SQLITE_IOERR */ || err?.errcode === 13 /* SQLITE_FULL */) {
      throw error;
    }
    throw new MigrationVerificationError(
      `SQLite PRAGMA quick_check failed for ${path.basename(dbPath)}: ${error instanceof Error ? error.message : String(error)}`,
      dbPath,
    );
  } finally {
    db?.close();
  }
}

/**
 * Fast (< 10 ms) read-only SQLite verifier for large (> cowFullHashThresholdBytes) restored databases
 * whose header and sampled blocks were already verified against `sqliteMeta`: parses `sqlite_schema`
 * and asserts `PRAGMA user_version` matches `expectedUserVersion`.
 */
async function defaultVerifySqliteFastSchema(dbPath: string, expectedUserVersion: number): Promise<void> {
  const { DatabaseSync } = await import("node:sqlite");
  let db: InstanceType<typeof DatabaseSync> | undefined;
  try {
    db = new DatabaseSync(dbPath, { readOnly: true });
    const schemaRow = db.prepare("SELECT count(*) AS count FROM sqlite_schema").get() as
      | Record<string, unknown>
      | undefined;
    const schemaCount = schemaRow === undefined ? Number.NaN : Number(Object.values(schemaRow)[0]);
    if (!Number.isSafeInteger(schemaCount) || schemaCount < 0) {
      throw new MigrationVerificationError(
        `SQLite fast schema check failed for ${path.basename(dbPath)}: unexpected sqlite_schema count`,
        dbPath,
      );
    }

    const versionRow = db.prepare("PRAGMA user_version").get() as Record<string, unknown> | undefined;
    const actualUserVersion = versionRow === undefined ? Number.NaN : Number(Object.values(versionRow)[0]);
    if (!Number.isSafeInteger(actualUserVersion)) {
      throw new MigrationVerificationError(
        `SQLite fast schema check failed for ${path.basename(dbPath)}: unexpected PRAGMA user_version`,
        dbPath,
      );
    }

    const userVersionMatches =
      actualUserVersion === expectedUserVersion ||
      (actualUserVersion < 0 && actualUserVersion >>> 0 === expectedUserVersion);
    if (!userVersionMatches) {
      throw new MigrationVerificationError(
        `SQLite fast schema check failed for ${path.basename(dbPath)}: PRAGMA user_version returned ${actualUserVersion}, expected ${expectedUserVersion}`,
        dbPath,
      );
    }
  } catch (error) {
    if (error instanceof MigrationVerificationError || isSqliteLockError(error)) {
      throw error;
    }
    const err = error as Error & { errcode?: number };
    if (err?.errcode === 10 /* SQLITE_IOERR */ || err?.errcode === 13 /* SQLITE_FULL */) {
      throw error;
    }
    throw new MigrationVerificationError(
      `SQLite fast schema check failed for ${path.basename(dbPath)}: ${error instanceof Error ? error.message : String(error)}`,
      dbPath,
    );
  } finally {
    db?.close();
  }
}

async function walFileIsEmptyOrAbsent(dbPath: string, ops: MigrationFsOps): Promise<boolean> {
  try {
    const stat = await ops.stat(`${dbPath}-wal`);
    return stat.size === 0;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return true;
    throw error;
  }
}

/**
 * Phase A helper: exclusively folds a SQLite database's WAL file with `PRAGMA wal_checkpoint(TRUNCATE)`,
 * verifying `(busy === 0, log === 0, checkpointed === 0)` (or non-WAL `(0, -1, -1)`) and `<db>-wal` absent or size 0,
 * with 3 bounded retries (`250ms, 500ms, 1000ms`). Aborts with `MigrationLockBusyError` and zero mutations on contention.
 */
export async function checkpointSqliteDatabase(
  dbPath: string,
  options: {
    checkpointDatabase?: SqliteCheckpointFn;
    busyTimeoutMs?: number;
    retryDelaysMs?: readonly number[];
    fsOps?: Partial<MigrationFsOps>;
  } = {},
): Promise<SqliteCheckpointResult> {
  const ops = makeDefaultFsOps(options.fsOps);
  const checkpoint = options.checkpointDatabase ?? defaultCheckpointDatabase;
  const busyTimeoutMs = options.busyTimeoutMs ?? DEFAULT_SQLITE_BUSY_TIMEOUT_MS;
  const retryDelaysMs = options.retryDelaysMs ?? DEFAULT_LOCK_RETRY_DELAYS_MS;
  const maxAttempts = retryDelaysMs.length + 1;

  let lastCause: unknown;
  let lastResult: SqliteCheckpointResult | undefined;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    let busyDetected = false;
    try {
      const result = await checkpoint(dbPath, { busyTimeoutMs });
      lastResult = result;
      const checkpointClean =
        result.busy === 0 &&
        ((result.log === 0 && result.checkpointed === 0) || (result.log === -1 && result.checkpointed === -1));
      if (checkpointClean && (await walFileIsEmptyOrAbsent(dbPath, ops))) {
        return result;
      }
      busyDetected = true;
    } catch (error) {
      if (!isSqliteLockError(error)) {
        throw error;
      }
      lastCause = error;
      busyDetected = true;
    }

    if (busyDetected && attempt < maxAttempts) {
      await sleep(retryDelaysMs[attempt - 1]!);
    }
  }

  const detail = lastResult
    ? `checkpoint returned (busy=${lastResult.busy}, log=${lastResult.log}, checkpointed=${lastResult.checkpointed})`
    : lastCause instanceof Error
      ? lastCause.message
      : "database lock remained held";

  throw new MigrationLockBusyError(
    `Could not acquire exclusive SQLite lock for WAL truncate on ${path.basename(dbPath)} after ${maxAttempts} attempts: ${detail}`,
    { databasePath: dbPath, attempts: maxAttempts, cause: lastCause },
  );
}

/**
 * Copies a single file in streaming chunks while computing SHA-256 in the same pass,
 * checking AbortSignal between chunks and reporting throttled progress.
 */
async function streamCopyWithSha256(params: {
  src: string;
  dst: string;
  mode: number;
  relativePath: string;
  chunkBytes: number;
  signal?: AbortSignal;
  ops: MigrationFsOps;
  onChunk?: (deltaBytes: number, relativePath: string) => void;
}): Promise<{ sha256: string; bytesCopied: number }> {
  const { src, dst, mode, relativePath, chunkBytes, signal, ops, onChunk } = params;
  const hash = createHash("sha256");
  const buffer = Buffer.allocUnsafe(Math.max(4096, chunkBytes));
  let srcHandle: fs.FileHandle | undefined;
  let dstHandle: fs.FileHandle | undefined;
  let completed = false;
  try {
    srcHandle = await ops.open(src, "r");
    dstHandle = await ops.open(dst, "w", mode);
    let offset = 0;
    for (;;) {
      if (signal?.aborted) throw new MigrationCancelledError();
      const { bytesRead } = await srcHandle.read(buffer, 0, buffer.length, offset);
      if (bytesRead === 0) break;
      const slice = buffer.subarray(0, bytesRead);
      hash.update(slice);
      let written = 0;
      while (written < bytesRead) {
        if (signal?.aborted) throw new MigrationCancelledError();
        const result = await dstHandle.write(slice, written, bytesRead - written, offset + written);
        written += result.bytesWritten;
      }
      offset += bytesRead;
      onChunk?.(bytesRead, relativePath);
    }
    await dstHandle.sync();
    completed = true;
    return { sha256: hash.digest("hex"), bytesCopied: offset };
  } finally {
    await dstHandle?.close().catch(() => undefined);
    await srcHandle?.close().catch(() => undefined);
    if (!completed) {
      await ops.rm(dst, { force: true }).catch(() => undefined);
    }
  }
}

async function cloneFileCow(
  src: string,
  dst: string,
  mode: number,
  strategy: CowReflinkStrategy,
  ops: MigrationFsOps,
): Promise<void> {
  if (strategy === "ficlone") {
    await ops.copyFileFicloneForce(src, dst);
    await safeChmod(dst, mode, ops);
  } else if (strategy === "darwin-clonefile") {
    await ops.darwinCloneFile(src, dst);
    await safeChmod(dst, mode, ops);
  } else {
    throw new Error(`Cannot CoW-clone with strategy "${strategy}"`);
  }
  await fsyncFile(dst, ops);
}

function buildSnapshotName(fromVersion: string, toVersion: string, now: Date, backupsDir: string): string {
  const base = `pre-v${sanitizeVersionSegment(fromVersion)}-to-v${sanitizeVersionSegment(toVersion)}-${formatUtcCompact(now)}`;
  if (!fsSync.existsSync(path.join(backupsDir, base))) return base;
  return `${base}-${randomBytes(2).toString("hex")}`;
}

function assertNotCancelled(signal?: AbortSignal): void {
  if (signal?.aborted) throw new MigrationCancelledError();
}

async function removeSqliteSidecars(dbPath: string, ops: MigrationFsOps): Promise<void> {
  for (const suffix of ["-wal", "-shm", "-journal"]) {
    await ops.rm(`${dbPath}${suffix}`, { force: true });
  }
}

async function sweepTxRestoreDirectory(backupsDir: string, ops: MigrationFsOps): Promise<void> {
  const txRestoreDir = path.join(backupsDir, TX_RESTORE_DIRNAME);
  try {
    await ops.lstat(txRestoreDir);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }
  await ops.rm(txRestoreDir, { recursive: true, force: true }).catch(() => undefined);
  await ops.fsyncDirectory?.(backupsDir).catch(() => undefined);
}

function isDeclaredSqliteSidecar(relativePath: string, sqlitePaths: ReadonlySet<string>): boolean {
  for (const dbPath of sqlitePaths) {
    if (relativePath === `${dbPath}-wal` || relativePath === `${dbPath}-shm` || relativePath === `${dbPath}-journal`) {
      return true;
    }
  }
  return false;
}

interface ProtectedControlDirs {
  stateDir?: string;
  logsDir?: string;
}

function canonicalizePathForCompare(target: string): string {
  const abs = path.resolve(target);
  try {
    return fsSync.realpathSync(abs);
  } catch {
    const parent = path.dirname(abs);
    if (parent === abs) return abs;
    return path.join(canonicalizePathForCompare(parent), path.basename(abs));
  }
}

function buildProtectedControlMatcher(
  absDataDir: string,
  protectedDirs?: ProtectedControlDirs,
): { isProtectedFile(rel: string): boolean; isProtectedDir(rel: string): boolean } {
  const canonicalDataDir = canonicalizePathForCompare(absDataDir);
  const protectedSubtrees: string[] = [];
  const protectedAncestorDirs = new Set<string>();
  let stateSameAsData = false;
  let logsSameAsData = false;

  const registerDir = (dirPath: string | undefined, kind: "state" | "logs") => {
    if (!dirPath) return;
    const canonicalTarget = canonicalizePathForCompare(dirPath);
    const relRaw = path.relative(canonicalDataDir, canonicalTarget);
    if (relRaw === "") {
      if (kind === "state") stateSameAsData = true;
      else logsSameAsData = true;
      return;
    }
    if (relRaw.startsWith("..") || path.isAbsolute(relRaw)) return;
    const relPosix = relRaw.replace(/\\/g, "/");
    protectedSubtrees.push(relPosix);
    const parts = relPosix.split("/");
    for (let len = 1; len <= parts.length; len++) {
      protectedAncestorDirs.add(parts.slice(0, len).join("/"));
    }
  };

  registerDir(protectedDirs?.stateDir, "state");
  registerDir(protectedDirs?.logsDir, "logs");

  const isInProtectedSubtree = (rel: string): boolean =>
    protectedSubtrees.some((prefix) => rel === prefix || rel.startsWith(`${prefix}/`));

  const isReservedControlFile = (rel: string): boolean =>
    rel === MIGRATION_JOURNAL_FILENAME ||
    rel.startsWith(`${MIGRATION_JOURNAL_FILENAME}.`) ||
    rel === "migration.lock" ||
    /^locks\/[0-9a-f]{16}\.lock(?:\.stale-.*)?$/.test(rel);

  const isProtectedFile = (rel: string): boolean => {
    if (isReservedControlFile(rel)) return true;
    if (isInProtectedSubtree(rel)) return true;
    if (logsSameAsData && /^migration-rollback-.*\.log$/.test(rel)) return true;
    return false;
  };

  const isProtectedDir = (rel: string): boolean => {
    if (protectedAncestorDirs.has(rel) || isInProtectedSubtree(rel)) return true;
    if (stateSameAsData && rel === "locks") return true;
    return false;
  };

  return { isProtectedFile, isProtectedDir };
}

/**
 * Captures the complete non-excluded file and directory inventory of `dataDir` at snapshot time
 * (excluding `.backups/**`, symlinks, `contract.excludeGlobs`, reserved migration control files, and declared SQLite sidecars).
 * Preserves pre-existing empty directories and pre-existing non-backed-up files while allowing
 * whole-state rollback to remove every file/directory created anywhere inside `dataDir` by a failed migration.
 */
async function capturePreMigrationInventory(
  dataDir: string,
  contract: StorageContract,
  protectedDirs?: ProtectedControlDirs,
): Promise<SnapshotPreMigrationInventory> {
  const validated = parseStorageContract(contract);
  const sqliteSet = new Set(validated.sqliteDatabases.map((db) => db.path));
  const absDataDir = path.resolve(dataDir);
  const control = buildProtectedControlMatcher(absDataDir, protectedDirs);
  const files: string[] = [];
  const dirs: string[] = [];

  async function walk(absDir: string, relPrefix: string): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(absDir, { withFileTypes: true });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const rel = relPrefix.length === 0 ? entry.name : `${relPrefix}/${entry.name}`;
      if (rel === ".backups" || rel.startsWith(".backups/")) continue;
      const abs = path.join(absDir, entry.name);
      if (entry.isDirectory()) {
        if (control.isProtectedDir(rel)) continue;
        if (validated.excludeGlobs.some((g) => matchRelativeGlob(rel, g) || matchRelativeGlob(`${rel}/`, g))) continue;
        dirs.push(rel);
        await walk(abs, rel);
      } else if (entry.isFile()) {
        if (control.isProtectedFile(rel)) continue;
        if (isDeclaredSqliteSidecar(rel, sqliteSet)) continue;
        if (validated.excludeGlobs.some((g) => matchRelativeGlob(rel, g))) continue;
        files.push(rel);
      }
    }
  }

  await walk(absDataDir, "");
  files.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  dirs.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return { files, dirs };
}

async function removeExtraneousFromInventory(
  dataDir: string,
  inventory: SnapshotPreMigrationInventory,
  contract: StorageContract | undefined,
  manifest: SnapshotManifest,
  ops: MigrationFsOps,
  protectedDirs?: ProtectedControlDirs,
): Promise<void> {
  const absDataDir = path.resolve(dataDir);
  const control = buildProtectedControlMatcher(absDataDir, protectedDirs);
  const validated = contract ? parseStorageContract(contract) : undefined;
  const excludeGlobs = validated?.excludeGlobs ?? [".backups/**"];
  const sqliteSet = new Set<string>(validated?.sqliteDatabases.map((db) => db.path) ?? []);
  for (const entry of manifest.files) {
    if (entry.kind === "sqlite") sqliteSet.add(entry.relativePath);
  }

  for (const dbRel of sqliteSet) {
    const dbPath = path.join(absDataDir, ...dbRel.split("/"));
    await removeSqliteSidecars(dbPath, ops).catch(() => undefined);
  }

  const allowedFiles = new Set<string>(inventory.files);
  const allowedDirs = new Set<string>(inventory.dirs);
  for (const file of manifest.files) {
    allowedFiles.add(file.relativePath);
    const parts = file.relativePath.split("/");
    for (let len = 1; len < parts.length; len++) {
      allowedDirs.add(parts.slice(0, len).join("/"));
    }
  }

  const dirtyParentAbsDirs = new Set<string>();
  const extraneousDirs: Array<{ rel: string; abs: string }> = [];

  async function walk(absDir: string, relPrefix: string): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(absDir, { withFileTypes: true });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const rel = relPrefix.length === 0 ? entry.name : `${relPrefix}/${entry.name}`;
      if (rel === ".backups" || rel.startsWith(".backups/")) continue;
      const abs = path.join(absDir, entry.name);
      if (entry.isDirectory()) {
        if (control.isProtectedDir(rel)) continue;
        if (excludeGlobs.some((g) => matchRelativeGlob(rel, g) || matchRelativeGlob(`${rel}/`, g))) continue;
        await walk(abs, rel);
        if (!allowedDirs.has(rel)) {
          extraneousDirs.push({ rel, abs });
        }
      } else if (entry.isFile()) {
        if (control.isProtectedFile(rel)) continue;
        if (isDeclaredSqliteSidecar(rel, sqliteSet)) {
          await ops.rm(abs, { force: true }).catch(() => undefined);
          continue;
        }
        if (excludeGlobs.some((g) => matchRelativeGlob(rel, g))) continue;
        if (!allowedFiles.has(rel)) {
          await ops.rm(abs, { force: true });
          dirtyParentAbsDirs.add(path.dirname(abs));
        }
      }
    }
  }

  await walk(absDataDir, "");

  // Remove extraneous directories deepest-first; pre-existing empty dirs in allowedDirs are 100% preserved.
  extraneousDirs.sort((a, b) => b.rel.split("/").length - a.rel.split("/").length || (a.rel < b.rel ? -1 : 1));
  for (const dir of extraneousDirs) {
    try {
      await fs.rmdir(dir.abs);
      dirtyParentAbsDirs.add(path.dirname(dir.abs));
      dirtyParentAbsDirs.delete(dir.abs);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOTEMPTY" && code !== "EEXIST" && code !== "ENOENT") {
        throw error;
      }
    }
  }

  for (const dirRel of inventory.dirs) {
    const absDir = path.join(absDataDir, ...dirRel.split("/"));
    await ops.mkdir(absDir, { recursive: true });
    dirtyParentAbsDirs.add(path.dirname(absDir));
  }

  for (const dir of dirtyParentAbsDirs) {
    await ops.fsyncDirectory?.(dir).catch(() => undefined);
  }
}

async function removeExtraneousManagedEntries(
  dataDir: string,
  contract: StorageContract,
  manifest: SnapshotManifest,
  ops: MigrationFsOps,
  protectedDirs?: ProtectedControlDirs,
): Promise<void> {
  const validated = parseStorageContract(contract);
  const absDataDir = path.resolve(dataDir);
  const control = buildProtectedControlMatcher(absDataDir, protectedDirs);

  // Clean sidecars of every declared SQLite DB (including any newly created by the failed migration).
  for (const dbEntry of validated.sqliteDatabases) {
    const dbPath = path.join(absDataDir, ...dbEntry.path.split("/"));
    await removeSqliteSidecars(dbPath, ops).catch(() => undefined);
  }

  const manifestFileSet = new Set(manifest.files.map((f) => f.relativePath));
  const manifestDirSet = new Set<string>();
  for (const file of manifest.files) {
    const parts = file.relativePath.split("/");
    for (let len = 1; len < parts.length; len++) {
      manifestDirSet.add(parts.slice(0, len).join("/"));
    }
  }

  const currentTargets = await resolveBackupTargets(absDataDir, validated);
  const deletedParentRelDirs = new Set<string>();
  const dirtyParentAbsDirs = new Set<string>();

  for (const target of currentTargets) {
    if (manifestFileSet.has(target.relativePath)) continue;
    if (control.isProtectedFile(target.relativePath)) continue;
    if (target.kind === "sqlite") {
      await removeSqliteSidecars(target.absolutePath, ops).catch(() => undefined);
    }
    await ops.rm(target.absolutePath, { force: true });
    dirtyParentAbsDirs.add(path.dirname(target.absolutePath));
    const parts = target.relativePath.split("/");
    for (let len = 1; len < parts.length; len++) {
      deletedParentRelDirs.add(parts.slice(0, len).join("/"));
    }
  }

  // Prune any newly created empty managed subdirectories under dataDir that did not exist in the snapshot.
  const allSubdirs: Array<{ rel: string; abs: string }> = [];
  async function collectDirs(absDir: string, relPrefix: string): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(absDir, { withFileTypes: true });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink() || !entry.isDirectory()) continue;
      const rel = relPrefix.length === 0 ? entry.name : `${relPrefix}/${entry.name}`;
      if (rel === ".backups" || rel.startsWith(".backups/")) continue;
      if (control.isProtectedDir(rel)) continue;
      if (validated.excludeGlobs.some((g) => matchRelativeGlob(rel, g) || matchRelativeGlob(`${rel}/`, g))) continue;
      const abs = path.join(absDir, entry.name);
      allSubdirs.push({ rel, abs });
      await collectDirs(abs, rel);
    }
  }
  await collectDirs(absDataDir, "");

  // Deepest-first so nested newly-created empty folders prune cleanly.
  allSubdirs.sort((a, b) => b.rel.split("/").length - a.rel.split("/").length || (a.rel < b.rel ? -1 : 1));
  for (const dir of allSubdirs) {
    if (manifestDirSet.has(dir.rel)) continue;
    const isManagedDir =
      deletedParentRelDirs.has(dir.rel) ||
      validated.backupGlobs.some((g) => matchRelativeGlob(dir.rel, g));
    if (!isManagedDir) continue;
    try {
      await fs.rmdir(dir.abs);
      dirtyParentAbsDirs.add(path.dirname(dir.abs));
      dirtyParentAbsDirs.delete(dir.abs);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOTEMPTY" && code !== "EEXIST" && code !== "ENOENT") {
        throw error;
      }
    }
  }

  for (const dir of dirtyParentAbsDirs) {
    await ops.fsyncDirectory?.(dir).catch(() => undefined);
  }
}

async function sweepStagingDirectories(backupsDir: string, ops: MigrationFsOps): Promise<void> {
  let entries;
  try {
    entries = await fs.readdir(backupsDir, { withFileTypes: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }
  let removedAny = false;
  for (const entry of entries) {
    if (entry.isDirectory() && entry.name.startsWith(STAGING_PREFIX)) {
      await ops.rm(path.join(backupsDir, entry.name), { recursive: true, force: true }).catch(() => undefined);
      removedAny = true;
    }
  }
  if (removedAny) {
    await ops.fsyncDirectory?.(backupsDir).catch(() => undefined);
  }
}

function sanitizeErrorReason(error: unknown): string {
  const raw = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
  const singleLine = raw.replace(/[\r\n\t]+/g, " ").replace(/\s+/g, " ").trim();
  // Scrub absolute filesystem paths to avoid leaking usernames or home directories in logs.
  const scrubbed = singleLine
    .replace(/[A-Za-z]:\\[^\s'"]+/g, "<path>")
    .replace(/\/(?:Users|home|private|var|tmp|opt|Volumes)\/[^\s'"]+/g, "<path>");
  return scrubbed.length > 240 ? `${scrubbed.slice(0, 237)}...` : scrubbed;
}

function extractErrorCode(error: unknown): string {
  if (typeof error === "object" && error !== null) {
    const obj = error as { code?: unknown; errcode?: unknown };
    if (typeof obj.code === "string" && obj.code.length > 0) return obj.code;
    if (typeof obj.errcode === "number") return `SQLITE_${obj.errcode}`;
  }
  if (error instanceof Error) return error.name;
  return "unknown_error";
}

async function writeSanitizedRollbackLog(params: {
  logsDir: string;
  journal: MigrationJournal;
  failedPhase: MigrationPhase;
  error: unknown;
  restoredFiles: readonly string[];
  restoredSqliteDatabases: readonly string[];
  now: Date;
  ops: MigrationFsOps;
}): Promise<string | null> {
  const { logsDir, journal, failedPhase, error, restoredFiles, restoredSqliteDatabases, now, ops } = params;
  const baseName = `migration-rollback-${formatUtcCompact(now)}`;
  const filename = fsSync.existsSync(path.join(logsDir, `${baseName}.log`))
    ? `${baseName}-${randomBytes(2).toString("hex")}.log`
    : `${baseName}.log`;
  const logPath = path.join(logsDir, filename);
  const lines = [
    `timestamp=${now.toISOString()}`,
    `app=${journal.app}`,
    `fromVersion=${journal.fromVersion}`,
    `toVersion=${journal.toVersion}`,
    `fromSchemaVersions=${JSON.stringify(journal.fromSchemaVersions)}`,
    `toSchemaVersions=${JSON.stringify(journal.toSchemaVersions)}`,
    `failedPhase=${failedPhase}`,
    `bootFailureCount=${journal.bootFailureCount}`,
    `snapshotDir=${journal.snapshotDir}`,
    `snapshotMode=${journal.snapshotMode ?? "unknown"}`,
    `errorCode=${extractErrorCode(error)}`,
    `reason=${sanitizeErrorReason(error)}`,
    `restoredFileCount=${restoredFiles.length}`,
    `restoredSqliteDatabases=${JSON.stringify(restoredSqliteDatabases)}`,
    "",
  ].join("\n");
  try {
    await writeFileDurable(logPath, lines, { fsOps: toDurableFsOps(ops) });
    return logPath;
  } catch {
    return null;
  }
}

async function runPhaseAWalFold(
  dataDir: string,
  contract: StorageContract,
  options: {
    closeConnections?: () => void | Promise<void>;
    checkpointDatabase?: SqliteCheckpointFn;
    sqliteBusyTimeoutMs?: number;
    lockRetryDelaysMs?: readonly number[];
    onFailpoint?: FailpointHook;
    fsOps: MigrationFsOps;
  },
): Promise<void> {
  await options.closeConnections?.();
  await options.onFailpoint?.("FP_BEFORE_WAL_TRUNCATE", { phase: "snapshotting" });

  for (const dbEntry of contract.sqliteDatabases) {
    const dbPath = path.join(dataDir, ...dbEntry.path.split("/"));
    let stat: fsSync.Stats;
    try {
      stat = await options.fsOps.lstat(dbPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
      throw error;
    }
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new Error(`Declared SQLite database ${dbEntry.path} is not a regular file.`);
    }
    await checkpointSqliteDatabase(dbPath, {
      checkpointDatabase: options.checkpointDatabase,
      busyTimeoutMs: options.sqliteBusyTimeoutMs,
      retryDelaysMs: options.lockRetryDelaysMs,
      fsOps: options.fsOps,
    });
  }

  await options.onFailpoint?.("FP_AFTER_WAL_TRUNCATE", { phase: "snapshotting" });
}

interface InternalSnapshotBuildResult {
  snapshotName: string;
  snapshotDir: string;
  stagingDir: string;
  manifest: SnapshotManifest;
  mode: SnapshotMode;
}

async function executeSnapshotPhasesBCD(params: {
  app: string;
  dataDir: string;
  contract: StorageContract;
  targets: readonly ResolvedBackupTarget[];
  fromVersion: string;
  toVersion: string;
  snapshotName: string;
  mode: SnapshotMode;
  cowStrategy: CowReflinkStrategy;
  signal?: AbortSignal;
  onProgress?: (progress: MigrationSnapshotProgress) => void;
  onFailpoint?: FailpointHook;
  cowFullHashThresholdBytes: number;
  streamingChunkBytes: number;
  progressIntervalMs: number;
  ops: MigrationFsOps;
  now: Date;
  stateDir?: string;
  logsDir?: string;
}): Promise<InternalSnapshotBuildResult> {
  const {
    app,
    dataDir,
    contract,
    targets,
    fromVersion,
    toVersion,
    snapshotName,
    mode,
    cowStrategy,
    signal,
    onProgress,
    onFailpoint,
    cowFullHashThresholdBytes,
    streamingChunkBytes,
    progressIntervalMs,
    ops,
    now,
    stateDir,
    logsDir,
  } = params;

  const backupsDir = migrationBackupsDir(dataDir);
  const stagingDir = path.join(backupsDir, `${STAGING_PREFIX}${snapshotName}-${randomBytes(2).toString("hex")}`);
  const finalSnapshotDir = path.join(backupsDir, snapshotName);

  await ops.mkdir(stagingDir, { recursive: true });

  const totalBytes = targets.reduce((sum, t) => sum + t.sizeBytes, 0);
  let copiedBytes = 0;
  let lastProgressAt = 0;

  const emitProgress = (currentFile: string, force = false) => {
    if (!onProgress || mode !== "streaming-copy") return;
    const nowMs = Date.now();
    if (!force && nowMs - lastProgressAt < progressIntervalMs) return;
    lastProgressAt = nowMs;
    const percent = totalBytes === 0 ? 100 : Math.min(100, Math.floor((copiedBytes / totalBytes) * 100));
    onProgress({
      phase: "snapshotting",
      mode: "streaming",
      copiedBytes,
      totalBytes,
      percent,
      currentFile,
      cancellable: true,
    });
  };

  const stagedSubdirs = new Set<string>([stagingDir]);
  const manifestFiles: SnapshotManifestFile[] = [];
  const preMigrationInventory = await capturePreMigrationInventory(dataDir, contract, { stateDir, logsDir });

  try {
    for (let i = 0; i < targets.length; i++) {
      assertNotCancelled(signal);
      const target = targets[i]!;
      const relParts = target.relativePath.split("/");
      const dstPath = path.join(stagingDir, ...relParts);
      const dstParent = path.dirname(dstPath);
      if (!stagedSubdirs.has(dstParent)) {
        await ops.mkdir(dstParent, { recursive: true });
        stagedSubdirs.add(dstParent);
      }

      if (mode === "cow-reflink") {
        await cloneFileCow(target.absolutePath, dstPath, target.mode, cowStrategy, ops);
        let sha256: string | null = null;
        let sqliteMeta: SnapshotSqliteMeta | null = null;

        if (target.kind === "sqlite" && target.sizeBytes > cowFullHashThresholdBytes) {
          sqliteMeta = await readSqliteFileMeta(dstPath, target.sizeBytes, { fsOps: ops });
          sha256 = null;
        } else {
          sha256 = await computeFileSha256(dstPath, { chunkBytes: streamingChunkBytes, signal, fsOps: ops });
          if (target.kind === "sqlite" && target.sizeBytes >= SQLITE_HEADER_BYTES) {
            sqliteMeta = await readSqliteFileMeta(dstPath, target.sizeBytes, { fsOps: ops });
          }
        }

        const entry: SnapshotManifestFile = {
          relativePath: target.relativePath,
          kind: target.kind,
          sizeBytes: target.sizeBytes,
          mode: target.mode,
          sha256,
          cowReflink: true,
        };
        if (sqliteMeta !== null) entry.sqliteMeta = sqliteMeta;
        manifestFiles.push(entry);
      } else {
        emitProgress(target.relativePath, i === 0);
        const { sha256 } = await streamCopyWithSha256({
          src: target.absolutePath,
          dst: dstPath,
          mode: target.mode,
          relativePath: target.relativePath,
          chunkBytes: streamingChunkBytes,
          signal,
          ops,
          onChunk: (delta, file) => {
            copiedBytes += delta;
            emitProgress(file, false);
          },
        });
        await safeChmod(dstPath, target.mode, ops);
        const entry: SnapshotManifestFile = {
          relativePath: target.relativePath,
          kind: target.kind,
          sizeBytes: target.sizeBytes,
          mode: target.mode,
          sha256,
          cowReflink: false,
        };
        if (target.kind === "sqlite" && target.sizeBytes >= SQLITE_HEADER_BYTES) {
          const sqliteMeta = await readSqliteFileMeta(dstPath, target.sizeBytes, { fsOps: ops });
          if (sqliteMeta !== null) entry.sqliteMeta = sqliteMeta;
        }
        manifestFiles.push(entry);
        emitProgress(target.relativePath, i === targets.length - 1);
      }

      await onFailpoint?.("FP_DURING_SNAPSHOT_COPY", {
        phase: "snapshotting",
        file: target.relativePath,
        fileIndex: i,
        totalFiles: targets.length,
      });
    }

    // Sync every staging subdirectory deepest-first.
    const sortedDirs = [...stagedSubdirs].sort((a, b) => b.length - a.length);
    for (const dir of sortedDirs) {
      await ops.fsyncDirectory?.(dir);
    }

    assertNotCancelled(signal);

    const manifest: SnapshotManifest = {
      format: SNAPSHOT_MANIFEST_FORMAT,
      app,
      fromVersion,
      toVersion,
      createdAt: now.toISOString(),
      mode,
      totalBytes,
      files: manifestFiles,
      contract,
      preMigrationInventory,
    };

    await onFailpoint?.("FP_BEFORE_MANIFEST_COMMIT", { phase: "snapshotting" });
    await writeSnapshotManifest(snapshotManifestPath(stagingDir), manifest, { fsOps: toDurableFsOps(ops) });
    await ops.fsyncDirectory?.(stagingDir);

    assertNotCancelled(signal);

    await onFailpoint?.("FP_BEFORE_SNAPSHOT_RENAME", { phase: "snapshotting" });
    await renameWithRetry(stagingDir, finalSnapshotDir, ops);
    await ops.fsyncDirectory?.(backupsDir);

    return {
      snapshotName,
      snapshotDir: finalSnapshotDir,
      stagingDir,
      manifest,
      mode,
    };
  } catch (error) {
    // Do NOT clean up staging on simulated hard crash (failpoint) so crash recovery sees the true on-disk state.
    if (!(error instanceof MigrationFailpointError)) {
      await ops.rm(stagingDir, { recursive: true, force: true }).catch(() => undefined);
    }
    throw error;
  }
}

function checkPreFlightDiskSpace(params: {
  dataDir: string;
  totalBackupBytes: number;
  maxSingleFileBytes: number;
  explicitMultiplier: number | undefined;
  floorBytes: number;
  ops: MigrationFsOps;
}): void {
  const { dataDir, totalBackupBytes, maxSingleFileBytes, explicitMultiplier, floorBytes, ops } = params;
  const statfs = ops.statfsSync(dataDir);
  const availableBig = BigInt(statfs.bavail) * BigInt(statfs.bsize);
  const availableBytes = availableBig > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(availableBig);
  const requiredBytes =
    explicitMultiplier !== undefined
      ? Math.ceil(totalBackupBytes * explicitMultiplier) + floorBytes
      : totalBackupBytes + maxSingleFileBytes + Math.max(Math.ceil(totalBackupBytes * 0.2), floorBytes);
  if (availableBytes < requiredBytes) {
    throw new MigrationInsufficientDiskSpaceError({
      requiredBytes,
      availableBytes,
      shortfallBytes: requiredBytes - availableBytes,
    });
  }
}

/**
 * Executes Phases A, B/C, and D to produce a verified, immutable pre-migration snapshot inside `dataDir/.backups/`.
 */
export async function createMigrationSnapshot(
  options: CreateMigrationSnapshotOptions,
): Promise<CreateMigrationSnapshotResult> {
  const contract = parseStorageContract(options.contract);
  const ops = makeDefaultFsOps(options.fsOps);
  const now = (options.now ?? (() => new Date()))();

  assertNotCancelled(options.signal);

  await runPhaseAWalFold(options.dataDir, contract, {
    closeConnections: options.closeConnections,
    checkpointDatabase: options.checkpointDatabase,
    sqliteBusyTimeoutMs: options.sqliteBusyTimeoutMs,
    lockRetryDelaysMs: options.lockRetryDelaysMs,
    onFailpoint: options.onFailpoint,
    fsOps: ops,
  });

  assertNotCancelled(options.signal);

  const control = buildProtectedControlMatcher(path.resolve(options.dataDir), {
    stateDir: options.stateDir,
    logsDir: options.logsDir,
  });
  const targets = (await resolveBackupTargets(options.dataDir, contract)).filter(
    (t) => !control.isProtectedFile(t.relativePath),
  );
  const totalBytes = targets.reduce((sum, t) => sum + t.sizeBytes, 0);
  const maxSingleFileBytes = targets.reduce((max, t) => Math.max(max, t.sizeBytes), 0);
  const backupsDir = migrationBackupsDir(options.dataDir);
  await ops.mkdir(backupsDir, { recursive: true });

  const cowProbe = await probeCowReflink(backupsDir, {
    fsOps: ops,
    forceStreamingFallback: options.forceStreamingFallback,
  });
  const mode: SnapshotMode = cowProbe.supported ? "cow-reflink" : "streaming-copy";

  if (mode === "streaming-copy") {
    checkPreFlightDiskSpace({
      dataDir: options.dataDir,
      totalBackupBytes: totalBytes,
      maxSingleFileBytes,
      explicitMultiplier: options.diskSpaceSafetyMultiplier,
      floorBytes: options.diskSpaceSafetyFloorBytes ?? DEFAULT_DISK_SPACE_SAFETY_FLOOR_BYTES,
      ops,
    });
  }

  const snapshotName =
    options.snapshotName ?? buildSnapshotName(options.fromVersion, options.toVersion, now, backupsDir);

  const result = await executeSnapshotPhasesBCD({
    app: options.app,
    dataDir: options.dataDir,
    contract,
    targets,
    fromVersion: options.fromVersion,
    toVersion: options.toVersion,
    snapshotName,
    mode,
    cowStrategy: cowProbe.strategy,
    signal: options.signal,
    onProgress: options.onProgress,
    onFailpoint: options.onFailpoint,
    cowFullHashThresholdBytes: options.cowFullHashThresholdBytes ?? DEFAULT_COW_FULL_HASH_THRESHOLD_BYTES,
    streamingChunkBytes: options.streamingChunkBytes ?? DEFAULT_STREAMING_CHUNK_BYTES,
    progressIntervalMs: options.progressIntervalMs ?? DEFAULT_PROGRESS_INTERVAL_MS,
    ops,
    now,
    stateDir: options.stateDir,
    logsDir: options.logsDir,
  });

  return {
    snapshotName: result.snapshotName,
    snapshotDir: result.snapshotDir,
    manifest: result.manifest,
    mode: result.mode,
  };
}

function sqliteMetaMatches(actual: SnapshotSqliteMeta, expected: SnapshotSqliteMeta): boolean {
  return (
    actual.headerSha256 === expected.headerSha256 &&
    actual.sampledBlocksSha256 === expected.sampledBlocksSha256 &&
    actual.userVersion === expected.userVersion &&
    actual.pageSize === expected.pageSize &&
    actual.pageCount === expected.pageCount &&
    actual.changeCounter === expected.changeCounter
  );
}

async function verifyRestoredFile(
  restoringPath: string,
  entry: SnapshotManifestFile,
  chunkBytes: number,
  ops: MigrationFsOps,
): Promise<void> {
  const stat = await ops.stat(restoringPath);
  if (stat.size !== entry.sizeBytes) {
    throw new MigrationSnapshotCorruptError(
      `Restored size mismatch for ${entry.relativePath}: expected ${entry.sizeBytes}, got ${stat.size}`,
      entry.relativePath,
    );
  }
  if (entry.sha256 != null) {
    const actualSha = await computeFileSha256(restoringPath, { chunkBytes, fsOps: ops });
    if (actualSha !== entry.sha256) {
      throw new MigrationSnapshotCorruptError(
        `Restored SHA-256 mismatch for ${entry.relativePath}: expected ${entry.sha256}, got ${actualSha}`,
        entry.relativePath,
      );
    }
  }
  if (entry.sqliteMeta != null) {
    const actualMeta = await readSqliteFileMeta(restoringPath, stat.size, { fsOps: ops });
    if (actualMeta === null || !sqliteMetaMatches(actualMeta, entry.sqliteMeta)) {
      throw new MigrationSnapshotCorruptError(
        `Restored SQLite header/sampled-block mismatch for ${entry.relativePath}`,
        entry.relativePath,
      );
    }
  }
}

/**
 * Idempotently restores every file from an immutable snapshot directory back into `dataDir`.
 * NEVER moves or mutates files inside `snapshotDir`: removes extraneous managed files created
 * during the failed migration (when a storage contract is available), stages all restore temporaries
 * inside `.backups/.tx-restore/` on the same volume, verifies digest/SQLite metadata, fsyncs,
 * atomically renames over `<target>`, removes stale `-wal`/`-shm`/`-journal`, and fsyncs parent
 * directories. Safe to replay after arbitrary mid-rollback crashes.
 */
export async function restoreMigrationSnapshot(
  options: RestoreMigrationSnapshotOptions,
): Promise<RestoreMigrationSnapshotResult> {
  const ops = makeDefaultFsOps(options.fsOps);
  const chunkBytes = options.streamingChunkBytes ?? DEFAULT_STREAMING_CHUNK_BYTES;
  const manifest = await readSnapshotManifest(snapshotManifestPath(options.snapshotDir));
  const effectiveContract = options.contract
    ? parseStorageContract(options.contract)
    : manifest.contract
      ? parseStorageContract(manifest.contract)
      : undefined;
  const backupsDir = migrationBackupsDir(options.dataDir);
  const txRestoreRoot = path.join(backupsDir, TX_RESTORE_DIRNAME);
  let cowProbe: CowProbeResult;
  if (options.forceStreamingFallback) {
    cowProbe = { supported: false, strategy: "none" };
  } else if (options.cowProbe !== undefined) {
    cowProbe = options.cowProbe;
  } else if (manifest.mode === "cow-reflink" && process.platform === "darwin" && (await ops.isDarwinApfs(backupsDir))) {
    // Zero-write APFS detection during boot rollback so recovery succeeds even when the volume hit ENOSPC.
    cowProbe = { supported: true, strategy: "darwin-clonefile" };
  } else {
    try {
      cowProbe = await probeCowReflink(backupsDir, {
        fsOps: ops,
        forceStreamingFallback: options.forceStreamingFallback,
      });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOSPC" && manifest.mode === "cow-reflink") {
        cowProbe = { supported: true, strategy: "ficlone" };
      } else {
        throw error;
      }
    }
  }
  const restoreMode: SnapshotMode = cowProbe.supported ? "cow-reflink" : "streaming-copy";
  const sqliteQuickCheckThresholdBytes =
    options.sqliteFullQuickCheckThresholdBytes ?? DEFAULT_SQLITE_FULL_QUICK_CHECK_THRESHOLD_BYTES;
  const customVerifySqlite = options.verifySqliteDatabase;

  const restoredFiles: string[] = [];
  const sqliteToVerify: Array<{ dbPath: string; entry: SnapshotManifestFile }> = [];

  // Reclaim stale SQLite sidecars (-wal/-shm/-journal) from the aborted migration BEFORE restoring any file.
  // On a disk-full volume (for example after SQLITE_FULL during migration), removing the failed WAL frees
  // blocks immediately so atomic restore steps succeed even from 0 free bytes.
  for (const entry of manifest.files) {
    if (entry.kind === "sqlite") {
      const dstPath = path.join(options.dataDir, ...entry.relativePath.split("/"));
      await removeSqliteSidecars(dstPath, ops).catch(() => undefined);
    }
  }
  await sweepTxRestoreDirectory(backupsDir, ops).catch(() => undefined);

  // Whole-state rollback: delete every newly created file and directory absent from preMigrationInventory
  // (preserving pre-existing empty directories, untouched pre-existing non-backed-up files, and control files).
  // Falls back to contract-based managed cleanup for legacy manifests without preMigrationInventory.
  const protectedDirs: ProtectedControlDirs = { stateDir: options.stateDir, logsDir: options.logsDir };
  const restoreControl = buildProtectedControlMatcher(path.resolve(options.dataDir), protectedDirs);
  if (manifest.preMigrationInventory !== undefined) {
    await removeExtraneousFromInventory(
      options.dataDir,
      manifest.preMigrationInventory,
      effectiveContract,
      manifest,
      ops,
      protectedDirs,
    );
  } else if (effectiveContract !== undefined) {
    await removeExtraneousManagedEntries(options.dataDir, effectiveContract, manifest, ops, protectedDirs);
  }

  for (let i = 0; i < manifest.files.length; i++) {
    const entry = manifest.files[i]!;
    if (restoreControl.isProtectedFile(entry.relativePath)) continue;
    const relParts = entry.relativePath.split("/");
    const srcPath = path.join(options.snapshotDir, ...relParts);
    const dstPath = path.join(options.dataDir, ...relParts);
    const dstParent = path.dirname(dstPath);
    const restoringPath = path.join(txRestoreRoot, ...relParts);
    const restoringParent = path.dirname(restoringPath);

    await ops.mkdir(dstParent, { recursive: true });
    await ops.mkdir(restoringParent, { recursive: true });
    // Remove any leftover transaction temp file from a previous interrupted rollback attempt.
    await ops.rm(restoringPath, { force: true }).catch(() => undefined);

    let renamed = false;
    try {
      if (restoreMode === "cow-reflink") {
        await cloneFileCow(srcPath, restoringPath, entry.mode, cowProbe.strategy, ops);
        await verifyRestoredFile(restoringPath, entry, chunkBytes, ops);
      } else {
        // Bounded-peak 2x streaming restore: when free space is tighter than entry.sizeBytes + 64 MiB
        // and dstPath already exists, verify the immutable snapshot source first, then unlink live
        // dstPath to reclaim its disk blocks before streaming into .backups/.tx-restore/.
        let availableBytes = Number.MAX_SAFE_INTEGER;
        try {
          const statfs = ops.statfsSync(options.dataDir);
          const availBig = BigInt(statfs.bavail) * BigInt(statfs.bsize);
          availableBytes = availBig > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(availBig);
        } catch {
          // Proceed with standard staged copy when statfs is unavailable.
        }
        if (availableBytes < entry.sizeBytes + DEFAULT_RESTORE_HEADROOM_BYTES) {
          let dstExists = false;
          try {
            const dstStat = await ops.lstat(dstPath);
            dstExists = dstStat.isFile() || dstStat.isSymbolicLink();
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
          }
          if (dstExists) {
            await verifyRestoredFile(srcPath, entry, chunkBytes, ops);
            if (entry.kind === "sqlite") {
              await removeSqliteSidecars(dstPath, ops);
            }
            await ops.rm(dstPath, { force: true });
            await ops.fsyncDirectory?.(dstParent);
          }
        }

        const { sha256, bytesCopied } = await streamCopyWithSha256({
          src: srcPath,
          dst: restoringPath,
          mode: entry.mode,
          relativePath: entry.relativePath,
          chunkBytes,
          ops,
        });
        if (bytesCopied !== entry.sizeBytes) {
          throw new MigrationSnapshotCorruptError(
            `Restored size mismatch for ${entry.relativePath}: expected ${entry.sizeBytes}, got ${bytesCopied}`,
            entry.relativePath,
          );
        }
        if (entry.sha256 != null && sha256 !== entry.sha256) {
          throw new MigrationSnapshotCorruptError(
            `Restored SHA-256 mismatch for ${entry.relativePath}: expected ${entry.sha256}, got ${sha256}`,
            entry.relativePath,
          );
        }
        if (entry.sqliteMeta != null) {
          await verifyRestoredFile(restoringPath, { ...entry, sha256: null }, chunkBytes, ops);
        }
        await safeChmod(restoringPath, entry.mode, ops);
      }

      await options.onFailpoint?.("FP_DURING_ROLLBACK_COPY", {
        phase: "rolling_back",
        file: entry.relativePath,
        fileIndex: i,
        totalFiles: manifest.files.length,
      });

      if (entry.kind === "sqlite") {
        await removeSqliteSidecars(dstPath, ops);
      }

      await renameWithRetry(restoringPath, dstPath, ops);
      renamed = true;

      if (entry.kind === "sqlite") {
        await removeSqliteSidecars(dstPath, ops);
        if (entry.sizeBytes >= SQLITE_HEADER_BYTES) {
          sqliteToVerify.push({ dbPath: dstPath, entry });
        }
      }

      await ops.fsyncDirectory?.(dstParent);
      restoredFiles.push(entry.relativePath);
    } catch (error) {
      if (!renamed && !(error instanceof MigrationFailpointError)) {
        await ops.rm(restoringPath, { force: true }).catch(() => undefined);
      }
      throw error;
    }
  }

  await sweepTxRestoreDirectory(backupsDir, ops);

  for (const { dbPath, entry } of sqliteToVerify) {
    let actualSize = -1;
    try {
      actualSize = (await ops.stat(dbPath)).size;
    } catch {
      actualSize = -1;
    }
    const meta =
      actualSize >= SQLITE_HEADER_BYTES
        ? await readSqliteFileMeta(dbPath, actualSize, { fsOps: ops })
        : null;
    if (meta === null) {
      if (entry.sqliteMeta != null) {
        throw new MigrationVerificationError(
          `Restored SQLite header missing or corrupted for ${entry.relativePath}`,
          dbPath,
        );
      }
      continue;
    }

    if (entry.sqliteMeta != null) {
      if (actualSize !== entry.sizeBytes || !sqliteMetaMatches(meta, entry.sqliteMeta)) {
        throw new MigrationVerificationError(
          `Restored SQLite header/sampled-block mismatch for ${entry.relativePath}`,
          dbPath,
        );
      }
    }

    if (customVerifySqlite !== undefined) {
      await customVerifySqlite(dbPath);
    } else if (
      restoreMode === "cow-reflink" &&
      entry.sizeBytes > sqliteQuickCheckThresholdBytes &&
      entry.sqliteMeta != null
    ) {
      await defaultVerifySqliteFastSchema(dbPath, entry.sqliteMeta.userVersion);
    } else {
      await defaultVerifySqliteDatabase(dbPath);
    }

    // Read-only SQLite checks on WAL-mode databases can recreate an empty -shm/-wal sidecar pair;
    // remove empty sidecars so the restored directory tree matches the clean pre-migration state.
    if (await walFileIsEmptyOrAbsent(dbPath, ops)) {
      await removeSqliteSidecars(dbPath, ops).catch(() => undefined);
    }
  }

  await options.onFailpoint?.("FP_BEFORE_ROLLBACK_COMPLETE", { phase: "rolling_back" });

  return {
    manifest,
    restoredFiles,
    mode: restoreMode,
  };
}

async function acquireMigrationLockIfNeeded(
  app: string,
  paths: Pick<MinnexPaths, "data" | "state">,
  skipAppLock: boolean | undefined,
  appLockOptions: Partial<Pick<AppLockOptions, "bootTime" | "readProcess">> | undefined,
): Promise<AppLock | null> {
  if (skipAppLock) return null;
  try {
    return await acquireAppLock({
      app,
      data: paths.data,
      state: paths.state,
      ...appLockOptions,
    });
  } catch (error) {
    if (error instanceof AppLockedError) {
      throw new MigrationLockBusyError(error.message, { attempts: 1, cause: error });
    }
    throw error;
  }
}

/**
 * Runs a crash-safe, guarded Category 4 schema/data migration:
 * Phase A (lock + WAL fold) -> Phase B/C (CoW or streaming snapshot) -> Phase D (atomic commit) ->
 * migrating -> verifying (PRAGMA quick_check + app invariants) -> committed (or atomic idempotent rollback).
 */
export async function runGuardedMigration(options: RunGuardedMigrationOptions): Promise<RunGuardedMigrationResult> {
  const contract = parseStorageContract(options.contract);
  const ops = makeDefaultFsOps(options.fsOps);
  const nowFn = options.now ?? (() => new Date());
  const journalFile = migrationJournalPath(options.paths.state);
  const backupsDir = migrationBackupsDir(options.paths.data);
  const autoFallbackThreshold = options.autoFallbackBootFailureThreshold ?? DEFAULT_AUTO_FALLBACK_BOOT_FAILURES;
  const verifySqlite = options.verifySqliteDatabase ?? defaultVerifySqliteDatabase;

  const lock = await acquireMigrationLockIfNeeded(options.app, options.paths, options.skipAppLock, options.appLockOptions);
  try {
    assertNotCancelled(options.signal);

    // Never overwrite an active uncommitted migration journal; recover it first.
    // Exception: if a prior `rolled_back` journal belongs to an older/different `toVersion`
    // (for example failed 0.9.8 followed by fixed 0.9.9), clear the superseded journal so the
    // new target version starts a clean guarded migration instead of escalating the old version's bootFailureCount.
    const existingJournal = await readMigrationJournal(journalFile);
    if (existingJournal !== null && existingJournal.phase !== "committed") {
      if (existingJournal.phase === "rolled_back" && existingJournal.toVersion !== options.toVersion) {
        await deleteMigrationJournal(journalFile, { fsOps: toDurableFsOps(ops) });
      } else {
        const recovered = await recoverPendingMigrationOnBoot({
          app: options.app,
          paths: options.paths,
          contract,
          verifySqliteDatabase: options.verifySqliteDatabase,
          onFailpoint: options.onFailpoint,
          forceStreamingFallback: options.forceStreamingFallback,
          cowFullHashThresholdBytes: options.cowFullHashThresholdBytes,
          sqliteFullQuickCheckThresholdBytes: options.sqliteFullQuickCheckThresholdBytes,
          streamingChunkBytes: options.streamingChunkBytes,
          autoFallbackBootFailureThreshold: autoFallbackThreshold,
          skipAppLock: true,
          fsOps: ops,
          now: nowFn,
          autoPruneOnCommit: options.autoPruneOnCommit,
        });
        if (recovered.outcome === "rolled_back" || recovered.outcome === "auto_fallback_prev") {
          const snapshotFullPath = path.join(backupsDir, recovered.journal!.snapshotDir);
          const manifest = await readSnapshotManifest(snapshotManifestPath(snapshotFullPath));
          return {
            outcome: recovered.outcome,
            journal: recovered.journal!,
            manifest,
            snapshotDir: snapshotFullPath,
            rollbackLogPath: recovered.rollbackLogPath,
          };
        }
      }
    }

    // Phase A: close connections & fold WAL cleanly before touching anything else.
    await runPhaseAWalFold(options.paths.data, contract, {
      closeConnections: options.closeConnections,
      checkpointDatabase: options.checkpointDatabase,
      sqliteBusyTimeoutMs: options.sqliteBusyTimeoutMs,
      lockRetryDelaysMs: options.lockRetryDelaysMs,
      onFailpoint: options.onFailpoint,
      fsOps: ops,
    });

    assertNotCancelled(options.signal);

    // Resolve targets and compute pre-migration schema versions, excluding live control files
    // (migration-journal.json, locks/<hash>.lock, stateDir/**, logsDir/**) so rollback never overwrites them.
    const control = buildProtectedControlMatcher(path.resolve(options.paths.data), {
      stateDir: options.paths.state,
      logsDir: options.paths.logs,
    });
    const targets = (await resolveBackupTargets(options.paths.data, contract)).filter(
      (t) => !control.isProtectedFile(t.relativePath),
    );
    const totalBytes = targets.reduce((sum, t) => sum + t.sizeBytes, 0);
    const maxSingleFileBytes = targets.reduce((max, t) => Math.max(max, t.sizeBytes), 0);

    const detectedFromSchemas: Record<string, number> = {};
    for (const dbEntry of contract.sqliteDatabases) {
      const dbPath = path.join(options.paths.data, ...dbEntry.path.split("/"));
      try {
        const meta = await readSqliteFileMeta(dbPath, undefined, { fsOps: ops });
        if (meta !== null) detectedFromSchemas[dbEntry.path] = meta.userVersion;
      } catch {
        // Missing DB file before migration.
      }
    }
    const fromSchemaVersions = options.fromSchemaVersions ?? detectedFromSchemas;
    const toSchemaVersions = options.toSchemaVersions ?? contractSchemaVersions(contract);

    await ops.mkdir(backupsDir, { recursive: true });
    const cowProbe = await probeCowReflink(backupsDir, {
      fsOps: ops,
      forceStreamingFallback: options.forceStreamingFallback,
    });
    const mode: SnapshotMode = cowProbe.supported ? "cow-reflink" : "streaming-copy";

    if (mode === "streaming-copy") {
      checkPreFlightDiskSpace({
        dataDir: options.paths.data,
        totalBackupBytes: totalBytes,
        maxSingleFileBytes,
        explicitMultiplier: options.diskSpaceSafetyMultiplier,
        floorBytes: options.diskSpaceSafetyFloorBytes ?? DEFAULT_DISK_SPACE_SAFETY_FLOOR_BYTES,
        ops,
      });
    }

    const startTime = nowFn();
    const snapshotName = buildSnapshotName(options.fromVersion, options.toVersion, startTime, backupsDir);

    let journal: MigrationJournal = {
      format: MIGRATION_JOURNAL_FORMAT,
      app: options.app,
      phase: "snapshotting",
      fromVersion: options.fromVersion,
      toVersion: options.toVersion,
      fromSchemaVersions,
      toSchemaVersions,
      snapshotDir: snapshotName,
      prevBinaryPath: options.prevBinaryPath ?? null,
      activeBinaryPath: options.activeBinaryPath ?? null,
      snapshotMode: mode,
      startedAt: startTime.toISOString(),
      updatedAt: startTime.toISOString(),
      bootFailureCount: 0,
      failureReason: null,
      rollbackLogPath: null,
    };

    const persistJournal = async (patch: Partial<MigrationJournal>): Promise<MigrationJournal> => {
      journal = {
        ...journal,
        ...patch,
        updatedAt: nowFn().toISOString(),
      };
      await writeMigrationJournal(journalFile, journal, { fsOps: toDurableFsOps(ops) });
      return journal;
    };

    await writeMigrationJournal(journalFile, journal, { fsOps: toDurableFsOps(ops) });

    // Phases B/C + D: build snapshot into staging, write manifest, atomically commit into .backups/<snapshotName>.
    let snapshotBuild: InternalSnapshotBuildResult;
    try {
      snapshotBuild = await executeSnapshotPhasesBCD({
        app: options.app,
        dataDir: options.paths.data,
        contract,
        targets,
        fromVersion: options.fromVersion,
        toVersion: options.toVersion,
        snapshotName,
        mode,
        cowStrategy: cowProbe.strategy,
        signal: options.signal,
        onProgress: options.onProgress,
        onFailpoint: options.onFailpoint,
        cowFullHashThresholdBytes: options.cowFullHashThresholdBytes ?? DEFAULT_COW_FULL_HASH_THRESHOLD_BYTES,
        streamingChunkBytes: options.streamingChunkBytes ?? DEFAULT_STREAMING_CHUNK_BYTES,
        progressIntervalMs: options.progressIntervalMs ?? DEFAULT_PROGRESS_INTERVAL_MS,
        ops,
        now: startTime,
        stateDir: options.paths.state,
        logsDir: options.paths.logs,
      });

      await persistJournal({ phase: "snapshot_ready" });
      await options.onFailpoint?.("FP_AFTER_SNAPSHOT_READY", { phase: "snapshot_ready" });
      assertNotCancelled(options.signal);
    } catch (error) {
      if (!(error instanceof MigrationFailpointError)) {
        // Pre-migration abort/cancel/ENOSPC/EIO: clean up snapshot + journal, leaving paths.data 100% untouched.
        await ops.rm(path.join(backupsDir, snapshotName), { recursive: true, force: true }).catch(() => undefined);
        await sweepStagingDirectories(backupsDir, ops).catch(() => undefined);
        await deleteMigrationJournal(journalFile, { fsOps: toDurableFsOps(ops) }).catch(() => undefined);
      }
      throw error;
    }

    // Point of no return for cancellation: enter migrating phase.
    await persistJournal({ phase: "migrating" });

    let failedPhase: MigrationPhase = "migrating";
    try {
      await options.onFailpoint?.("FP_DURING_MIGRATION", { phase: "migrating" });
      await options.migrate({
        dataDir: options.paths.data,
        stateDir: options.paths.state,
        logsDir: options.paths.logs,
        snapshotDir: snapshotBuild.snapshotDir,
        manifest: snapshotBuild.manifest,
      });

      failedPhase = "verifying";
      await persistJournal({ phase: "verifying" });
      await options.onFailpoint?.("FP_BEFORE_VERIFY", { phase: "verifying" });

      // Built-in SQLite PRAGMA quick_check on every existing declared SQLite DB.
      for (const dbEntry of contract.sqliteDatabases) {
        const dbPath = path.join(options.paths.data, ...dbEntry.path.split("/"));
        let stat: fsSync.Stats;
        try {
          stat = await ops.stat(dbPath);
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
          throw error;
        }
        if (stat.isFile() && stat.size >= SQLITE_HEADER_BYTES) {
          const meta = await readSqliteFileMeta(dbPath, stat.size, { fsOps: ops });
          if (meta !== null) {
            await verifySqlite(dbPath);
          }
        }
      }

      await options.verify?.({
        dataDir: options.paths.data,
        stateDir: options.paths.state,
        snapshotDir: snapshotBuild.snapshotDir,
        manifest: snapshotBuild.manifest,
      });
    } catch (migrationError) {
      if (migrationError instanceof MigrationFailpointError) {
        throw migrationError;
      }

      // Migration or verification failed: transition to rolling_back and restore from immutable snapshot.
      await persistJournal({
        phase: "rolling_back",
        bootFailureCount: journal.bootFailureCount + 1,
        failureReason: sanitizeErrorReason(migrationError),
      });

      const restored = await restoreMigrationSnapshot({
        dataDir: options.paths.data,
        snapshotDir: snapshotBuild.snapshotDir,
        contract,
        stateDir: options.paths.state,
        logsDir: options.paths.logs,
        verifySqliteDatabase: options.verifySqliteDatabase,
        onFailpoint: options.onFailpoint,
        forceStreamingFallback: options.forceStreamingFallback,
        cowFullHashThresholdBytes: options.cowFullHashThresholdBytes,
        sqliteFullQuickCheckThresholdBytes: options.sqliteFullQuickCheckThresholdBytes,
        streamingChunkBytes: options.streamingChunkBytes,
        cowProbe,
        fsOps: ops,
      });

      const restoredSqlites = snapshotBuild.manifest.files
        .filter((f) => f.kind === "sqlite")
        .map((f) => f.relativePath);
      const rollbackLogPath = await writeSanitizedRollbackLog({
        logsDir: options.paths.logs,
        journal,
        failedPhase,
        error: migrationError,
        restoredFiles: restored.restoredFiles,
        restoredSqliteDatabases: restoredSqlites,
        now: nowFn(),
        ops,
      });

      await persistJournal({
        phase: "rolled_back",
        rollbackLogPath,
      });

      const outcome: GuardedMigrationOutcome =
        journal.bootFailureCount >= autoFallbackThreshold ? "auto_fallback_prev" : "rolled_back";

      return {
        outcome,
        journal,
        manifest: snapshotBuild.manifest,
        snapshotDir: snapshotBuild.snapshotDir,
        rollbackLogPath,
        error: migrationError,
      };
    }

    // Verification passed: commit migration journal!
    await persistJournal({ phase: "committed", failureReason: null });
    await options.onFailpoint?.("FP_BEFORE_COMMIT_CLEANUP", { phase: "committed" });

    if (options.autoPruneOnCommit !== false) {
      await pruneCommittedMigrationBackups({
        dataDir: options.paths.data,
        stateDir: options.paths.state,
        now: nowFn,
        fsOps: ops,
      });
    }

    return {
      outcome: "committed",
      journal,
      manifest: snapshotBuild.manifest,
      snapshotDir: snapshotBuild.snapshotDir,
      rollbackLogPath: null,
    };
  } finally {
    await lock?.release();
  }
}

/**
 * Boot-time crash-recovery entry point. Inspects `paths.state/migration-journal.json` and drives any
 * interrupted migration or rollback deterministically and idempotently to a clean terminal state.
 */
export async function recoverPendingMigrationOnBoot(
  options: RecoverPendingMigrationOptions,
): Promise<RecoverPendingMigrationResult> {
  const ops = makeDefaultFsOps(options.fsOps);
  const nowFn = options.now ?? (() => new Date());
  const journalFile = migrationJournalPath(options.paths.state);
  const backupsDir = migrationBackupsDir(options.paths.data);
  const autoFallbackThreshold = options.autoFallbackBootFailureThreshold ?? DEFAULT_AUTO_FALLBACK_BOOT_FAILURES;

  const lock = await acquireMigrationLockIfNeeded(options.app, options.paths, options.skipAppLock, options.appLockOptions);
  try {
    const existing = await readMigrationJournal(journalFile);
    if (existing === null) {
      await sweepStagingDirectories(backupsDir, ops);
      await sweepTxRestoreDirectory(backupsDir, ops);
      return {
        outcome: "none",
        journal: null,
        rollbackLogPath: null,
        restoredFiles: [],
      };
    }

    let journal: MigrationJournal = { ...existing };

    const persistJournal = async (patch: Partial<MigrationJournal>): Promise<MigrationJournal> => {
      journal = {
        ...journal,
        ...patch,
        updatedAt: nowFn().toISOString(),
      };
      await writeMigrationJournal(journalFile, journal, { fsOps: toDurableFsOps(ops) });
      return journal;
    };

    if (journal.phase === "snapshotting" || journal.phase === "snapshot_ready") {
      // Migration never started: data is completely untouched v_old. Clean up staging/unused snapshot and journal.
      await sweepStagingDirectories(backupsDir, ops);
      await ops.rm(path.join(backupsDir, journal.snapshotDir), { recursive: true, force: true }).catch(() => undefined);
      await ops.fsyncDirectory?.(backupsDir).catch(() => undefined);
      await deleteMigrationJournal(journalFile, { fsOps: toDurableFsOps(ops) });
      return {
        outcome: "aborted_pre_migration",
        journal,
        rollbackLogPath: null,
        restoredFiles: [],
      };
    }

    if (journal.phase === "committed") {
      await sweepStagingDirectories(backupsDir, ops);
      await sweepTxRestoreDirectory(backupsDir, ops);
      if (options.autoPruneOnCommit !== false) {
        await pruneCommittedMigrationBackups({
          dataDir: options.paths.data,
          stateDir: options.paths.state,
          now: nowFn,
          fsOps: ops,
        });
      }
      return {
        outcome: "committed",
        journal,
        rollbackLogPath: null,
        restoredFiles: [],
      };
    }

    if (journal.phase === "rolled_back") {
      if (options.currentAppVersion !== undefined && options.currentAppVersion !== journal.toVersion) {
        await deleteMigrationJournal(journalFile, { fsOps: toDurableFsOps(ops) });
        return {
          outcome: "none",
          journal: null,
          rollbackLogPath: journal.rollbackLogPath ?? null,
          restoredFiles: [],
        };
      }
      await persistJournal({
        bootFailureCount: journal.bootFailureCount + 1,
      });
      return {
        outcome: journal.bootFailureCount >= autoFallbackThreshold ? "auto_fallback_prev" : "rolled_back",
        journal,
        rollbackLogPath: journal.rollbackLogPath ?? null,
        restoredFiles: [],
      };
    }

    // phase is "migrating", "verifying", or "rolling_back" -> perform idempotent rollback from immutable snapshot.
    const failedPhase = journal.phase;
    const reason = journal.failureReason ?? `Process terminated during ${failedPhase}`;
    await persistJournal({
      phase: "rolling_back",
      bootFailureCount: journal.bootFailureCount + 1,
      failureReason: reason,
    });

    const snapshotFullPath = path.join(backupsDir, journal.snapshotDir);
    const restored = await restoreMigrationSnapshot({
      dataDir: options.paths.data,
      snapshotDir: snapshotFullPath,
      contract: options.contract,
      stateDir: options.paths.state,
      logsDir: options.paths.logs,
      verifySqliteDatabase: options.verifySqliteDatabase,
      onFailpoint: options.onFailpoint,
      forceStreamingFallback: options.forceStreamingFallback,
      cowFullHashThresholdBytes: options.cowFullHashThresholdBytes,
      sqliteFullQuickCheckThresholdBytes: options.sqliteFullQuickCheckThresholdBytes,
      streamingChunkBytes: options.streamingChunkBytes,
      fsOps: ops,
    });

    const restoredSqlites = restored.manifest.files.filter((f) => f.kind === "sqlite").map((f) => f.relativePath);
    const rollbackLogPath = await writeSanitizedRollbackLog({
      logsDir: options.paths.logs,
      journal,
      failedPhase,
      error: new Error(reason),
      restoredFiles: restored.restoredFiles,
      restoredSqliteDatabases: restoredSqlites,
      now: nowFn(),
      ops,
    });

    await persistJournal({
      phase: "rolled_back",
      rollbackLogPath,
    });

    return {
      outcome: journal.bootFailureCount >= autoFallbackThreshold ? "auto_fallback_prev" : "rolled_back",
      journal,
      rollbackLogPath,
      restoredFiles: restored.restoredFiles,
    };
  } finally {
    await lock?.release();
  }
}

/**
 * Clears a `rolled_back` journal after the user or launcher has acknowledged rollback / restored `.prev`.
 */
export async function acknowledgeRolledBackMigration(
  stateDir: string,
  options: { fsOps?: Partial<MigrationFsOps> } = {},
): Promise<boolean> {
  const ops = makeDefaultFsOps(options.fsOps);
  const journalFile = migrationJournalPath(stateDir);
  const journal = await readMigrationJournal(journalFile);
  if (journal === null || journal.phase !== "rolled_back") return false;
  await deleteMigrationJournal(journalFile, { fsOps: toDurableFsOps(ops) });
  return true;
}

async function computeDirectoryBytes(dir: string): Promise<number> {
  let total = 0;
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return 0;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      total += await computeDirectoryBytes(full);
    } else if (entry.isFile()) {
      try {
        total += (await fs.lstat(full)).size;
      } catch {
        // Ignore vanished entries.
      }
    }
  }
  return total;
}

/**
 * Lists all migration backup snapshots inside `dataDir/.backups/` (newest first),
 * marking any snapshot referenced by an uncommitted `migration-journal.json` as `protected: true`.
 */
export async function listMigrationBackups(options: {
  dataDir: string;
  stateDir: string;
}): Promise<MigrationBackupInfo[]> {
  const backupsDir = migrationBackupsDir(options.dataDir);
  let entries;
  try {
    entries = await fs.readdir(backupsDir, { withFileTypes: true });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw error;
  }

  let protectedSnapshotDir: string | null = null;
  try {
    const journal = await readMigrationJournal(migrationJournalPath(options.stateDir));
    if (journal !== null && journal.phase !== "committed") {
      protectedSnapshotDir = journal.snapshotDir;
    }
  } catch {
    // If the journal is unreadable, conservatively protect all snapshots until repaired.
    protectedSnapshotDir = "*";
  }

  const results: MigrationBackupInfo[] = [];
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name.startsWith(STAGING_PREFIX) || entry.name === TX_RESTORE_DIRNAME) continue;
    const fullPath = path.join(backupsDir, entry.name);
    let manifest: SnapshotManifest | null = null;
    let manifestValid = false;
    try {
      manifest = await readSnapshotManifest(snapshotManifestPath(fullPath));
      manifestValid = true;
    } catch {
      manifest = null;
      manifestValid = false;
    }

    const totalBytes = manifest ? manifest.totalBytes : await computeDirectoryBytes(fullPath);
    const isProtected = protectedSnapshotDir === "*" || protectedSnapshotDir === entry.name;
    results.push({
      name: entry.name,
      fullPath,
      manifest,
      manifestValid,
      createdAt: manifest?.createdAt ?? null,
      fromVersion: manifest?.fromVersion ?? null,
      toVersion: manifest?.toVersion ?? null,
      mode: manifest?.mode ?? null,
      totalBytes,
      protected: isProtected,
    });
  }

  results.sort((a, b) => {
    const aTime = a.createdAt !== null ? Date.parse(a.createdAt) : 0;
    const bTime = b.createdAt !== null ? Date.parse(b.createdAt) : 0;
    if (bTime !== aTime) return bTime - aTime;
    return a.name < b.name ? 1 : a.name > b.name ? -1 : 0;
  });

  return results;
}

/**
 * Retention hygiene: retains at most `maxRetained` (default 2) most recent committed snapshots
 * and prunes committed snapshots older than `maxAgeDays` (default 30 days).
 * NEVER deletes any snapshot referenced by an active uncommitted migration journal.
 */
export async function pruneCommittedMigrationBackups(
  options: PruneCommittedBackupsOptions,
): Promise<PruneCommittedBackupsResult> {
  const ops = makeDefaultFsOps(options.fsOps);
  const backupsDir = migrationBackupsDir(options.dataDir);
  const maxRetained = Math.max(0, options.maxRetained ?? DEFAULT_MAX_RETAINED_COMMITTED_SNAPSHOTS);
  const maxAgeDays = Math.max(0, options.maxAgeDays ?? DEFAULT_MAX_COMMITTED_SNAPSHOT_AGE_DAYS);
  const nowMs = (options.now ?? (() => new Date()))().getTime();
  const maxAgeMs = maxAgeDays * 86_400_000;

  let activeSnapshotting = false;
  let activeRollingBack = false;
  try {
    const journal = await readMigrationJournal(migrationJournalPath(options.stateDir));
    activeSnapshotting = journal !== null && journal.phase === "snapshotting";
    activeRollingBack = journal !== null && journal.phase === "rolling_back";
  } catch {
    activeSnapshotting = true;
    activeRollingBack = true;
  }
  if (!activeSnapshotting) {
    await sweepStagingDirectories(backupsDir, ops);
  }
  if (!activeRollingBack) {
    await sweepTxRestoreDirectory(backupsDir, ops);
  }

  const backups = await listMigrationBackups({ dataDir: options.dataDir, stateDir: options.stateDir });
  const deleted: string[] = [];
  const kept: string[] = [];
  let freedBytes = 0;
  let committedRetained = 0;

  for (const backup of backups) {
    if (backup.protected) {
      kept.push(backup.name);
      continue;
    }
    const createdMs = backup.createdAt !== null ? Date.parse(backup.createdAt) : Number.NaN;
    const expired = !Number.isNaN(createdMs) && nowMs - createdMs > maxAgeMs;
    if (expired || committedRetained >= maxRetained) {
      await ops.rm(backup.fullPath, { recursive: true, force: true });
      deleted.push(backup.name);
      freedBytes += backup.totalBytes;
    } else {
      committedRetained += 1;
      kept.push(backup.name);
    }
  }

  if (deleted.length > 0) {
    await ops.fsyncDirectory?.(backupsDir).catch(() => undefined);
  }

  return { deleted, kept, freedBytes };
}

/**
 * Deletes committed migration backups for `Settings -> Storage`.
 * Never deletes a snapshot referenced by an active uncommitted migration journal.
 */
export async function deleteCommittedMigrationBackups(
  options: DeleteCommittedBackupsOptions,
): Promise<DeleteCommittedBackupsResult> {
  const ops = makeDefaultFsOps(options.fsOps);
  const backupsDir = migrationBackupsDir(options.dataDir);
  const filter = options.snapshotDirs ? new Set(options.snapshotDirs) : null;
  const backups = await listMigrationBackups({ dataDir: options.dataDir, stateDir: options.stateDir });

  const deleted: string[] = [];
  const skippedProtected: string[] = [];
  let freedBytes = 0;

  for (const backup of backups) {
    if (filter !== null && !filter.has(backup.name)) continue;
    if (backup.protected) {
      skippedProtected.push(backup.name);
      continue;
    }
    await ops.rm(backup.fullPath, { recursive: true, force: true });
    deleted.push(backup.name);
    freedBytes += backup.totalBytes;
  }

  if (deleted.length > 0) {
    await ops.fsyncDirectory?.(backupsDir).catch(() => undefined);
  }

  return { deleted, skippedProtected, freedBytes };
}

/**
 * High-level facade for the Minnex pre-migration snapshot & crash-safe rollback engine.
 */
export class MigrationSnapshot {
  static readonly probeCowReflink = probeCowReflink;
  static readonly checkpointDatabase = checkpointSqliteDatabase;
  static readonly readSqliteMeta = readSqliteFileMeta;
  static readonly computeFileSha256 = computeFileSha256;
  static readonly create = createMigrationSnapshot;
  static readonly restore = restoreMigrationSnapshot;
  static readonly runGuardedMigration = runGuardedMigration;
  static readonly recoverPendingMigrationOnBoot = recoverPendingMigrationOnBoot;
  static readonly acknowledgeRolledBackMigration = acknowledgeRolledBackMigration;
  static readonly listBackups = listMigrationBackups;
  static readonly pruneCommittedBackups = pruneCommittedMigrationBackups;
  static readonly deleteCommittedBackups = deleteCommittedMigrationBackups;
}
