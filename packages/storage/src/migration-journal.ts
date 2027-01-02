import { readFileSync } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { assertSafeRelativePath, parseStorageContract, type StorageContract } from "./storage-contract.js";
import { fsyncDirectory, writeJsonAtomic, type DurableFsOps } from "./write.js";

export const MIGRATION_JOURNAL_FORMAT = "minnex.migration-journal/1" as const;
export const SNAPSHOT_MANIFEST_FORMAT = "minnex.snapshot-manifest/1" as const;
export const MIGRATION_JOURNAL_FILENAME = "migration-journal.json" as const;
export const SNAPSHOT_MANIFEST_FILENAME = "snapshot-manifest.json" as const;
export const MIGRATION_BACKUPS_DIRNAME = ".backups" as const;

export const MIGRATION_PHASES = [
  "snapshotting",
  "snapshot_ready",
  "migrating",
  "verifying",
  "rolling_back",
  "rolled_back",
  "committed",
] as const;

export type MigrationPhase = (typeof MIGRATION_PHASES)[number];

export const SNAPSHOT_MODES = ["cow-reflink", "streaming-copy"] as const;
export type SnapshotMode = (typeof SNAPSHOT_MODES)[number];

export const SNAPSHOT_FILE_KINDS = ["sqlite", "plain"] as const;
export type SnapshotFileKind = (typeof SNAPSHOT_FILE_KINDS)[number];

export type MigrationSchemaErrorCode = "invalid-migration-journal" | "invalid-snapshot-manifest";

export class MigrationSchemaError extends Error {
  readonly code: MigrationSchemaErrorCode;
  constructor(code: MigrationSchemaErrorCode, message: string) {
    super(message);
    this.name = "MigrationSchemaError";
    this.code = code;
  }
}

export interface MigrationJournal {
  format: typeof MIGRATION_JOURNAL_FORMAT;
  app: string;
  phase: MigrationPhase;
  fromVersion: string;
  toVersion: string;
  fromSchemaVersions: Record<string, number>;
  toSchemaVersions: Record<string, number>;
  /** Relative single directory name inside paths.data/.backups/. */
  snapshotDir: string;
  prevBinaryPath?: string | null;
  activeBinaryPath?: string | null;
  snapshotMode?: SnapshotMode;
  startedAt: string;
  updatedAt: string;
  bootFailureCount: number;
  failureReason?: string | null;
  rollbackLogPath?: string | null;
}

export interface SnapshotSqliteMeta {
  userVersion: number;
  pageSize: number;
  pageCount: number;
  changeCounter: number;
  headerSha256: string;
  sampledBlocksSha256: string;
}

export interface SnapshotManifestFile {
  relativePath: string;
  kind: SnapshotFileKind;
  sizeBytes: number;
  mode: number;
  sha256?: string | null;
  cowReflink?: boolean;
  sqliteMeta?: SnapshotSqliteMeta | null;
}

export interface SnapshotPreMigrationInventory {
  /** Sorted POSIX relative paths of all non-excluded regular files under dataDir before migration. */
  files: string[];
  /** Sorted POSIX relative paths of all non-excluded subdirectories under dataDir before migration. */
  dirs: string[];
}

export interface SnapshotManifest {
  format: typeof SNAPSHOT_MANIFEST_FORMAT;
  app: string;
  fromVersion: string;
  toVersion: string;
  createdAt: string;
  mode: SnapshotMode;
  totalBytes: number;
  files: SnapshotManifestFile[];
  /** Storage contract active when the snapshot was taken, used for whole-state rollback inventory cleanup. */
  contract?: StorageContract;
  /** Full non-excluded file and directory inventory of dataDir at snapshot time for exact whole-state rollback. */
  preMigrationInventory?: SnapshotPreMigrationInventory;
}

const SHA256_HEX = /^[0-9a-f]{64}$/;
const ISO_DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;

const JOURNAL_ALLOWED_KEYS = new Set([
  "format",
  "app",
  "phase",
  "fromVersion",
  "toVersion",
  "fromSchemaVersions",
  "toSchemaVersions",
  "snapshotDir",
  "prevBinaryPath",
  "activeBinaryPath",
  "snapshotMode",
  "startedAt",
  "updatedAt",
  "bootFailureCount",
  "failureReason",
  "rollbackLogPath",
]);

const MANIFEST_ALLOWED_KEYS = new Set([
  "format",
  "app",
  "fromVersion",
  "toVersion",
  "createdAt",
  "mode",
  "totalBytes",
  "files",
  "contract",
  "preMigrationInventory",
]);

const INVENTORY_ALLOWED_KEYS = new Set(["files", "dirs"]);

const MANIFEST_FILE_ALLOWED_KEYS = new Set([
  "relativePath",
  "kind",
  "sizeBytes",
  "mode",
  "sha256",
  "cowReflink",
  "sqliteMeta",
]);

const SQLITE_META_ALLOWED_KEYS = new Set([
  "userVersion",
  "pageSize",
  "pageCount",
  "changeCounter",
  "headerSha256",
  "sampledBlocksSha256",
]);

const PHASE_SET: ReadonlySet<string> = new Set(MIGRATION_PHASES);
const MODE_SET: ReadonlySet<string> = new Set(SNAPSHOT_MODES);
const KIND_SET: ReadonlySet<string> = new Set(SNAPSHOT_FILE_KINDS);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonNegativeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function assertNonEmptyString(value: unknown, field: string, invalid: (why: string) => Error): string {
  if (typeof value !== "string" || value.length === 0) {
    throw invalid(`${field} must be a non-empty string`);
  }
  return value;
}

function assertIsoDateTime(value: unknown, field: string, invalid: (why: string) => Error): string {
  if (typeof value !== "string" || !ISO_DATE_TIME.test(value) || Number.isNaN(Date.parse(value))) {
    throw invalid(`${field} must be an ISO-8601 date-time string`);
  }
  return value;
}

function assertOptionalNullableString(value: unknown, field: string, invalid: (why: string) => Error): string | null | undefined {
  if (value === undefined || value === null) return value;
  if (typeof value !== "string") throw invalid(`${field} must be a string or null`);
  return value;
}

function assertSchemaVersionMap(value: unknown, field: string, invalid: (why: string) => Error): Record<string, number> {
  if (!isPlainObject(value)) throw invalid(`${field} must be an object`);
  const out: Record<string, number> = {};
  for (const [key, version] of Object.entries(value)) {
    if (!isSafeInt(version)) throw invalid(`${field}.${key} must be an integer`);
    out[key] = version;
  }
  return out;
}

function assertSafeSnapshotDirName(value: unknown, field: string, invalid: (why: string) => Error): string {
  if (typeof value !== "string" || value.length === 0) {
    throw invalid(`${field} must be a non-empty relative directory name`);
  }
  if (value.includes("/") || value.includes("\\") || value.includes("\0") || value === "." || value === "..") {
    throw invalid(`${field} must be a single relative directory name inside paths.data/.backups/: ${value}`);
  }
  return value;
}

/**
 * Strictly validates a parsed migration-journal.json (minnex.migration-journal/1).
 * Throws MigrationSchemaError ("invalid-migration-journal") on any violation.
 */
export function parseMigrationJournal(value: unknown, file: string = MIGRATION_JOURNAL_FILENAME): MigrationJournal {
  const invalid = (why: string) => new MigrationSchemaError("invalid-migration-journal", `${file} is not valid: ${why}`);
  if (!isPlainObject(value)) throw invalid("it is not a JSON object");
  for (const key of Object.keys(value)) {
    if (!JOURNAL_ALLOWED_KEYS.has(key)) throw invalid(`unknown property "${key}"`);
  }
  if (value.format !== MIGRATION_JOURNAL_FORMAT) {
    throw invalid(`format must be "${MIGRATION_JOURNAL_FORMAT}"`);
  }
  const app = assertNonEmptyString(value.app, "app", invalid);
  if (typeof value.phase !== "string" || !PHASE_SET.has(value.phase)) {
    throw invalid(`phase must be one of: ${MIGRATION_PHASES.join(", ")}`);
  }
  const fromVersion = assertNonEmptyString(value.fromVersion, "fromVersion", invalid);
  const toVersion = assertNonEmptyString(value.toVersion, "toVersion", invalid);
  const fromSchemaVersions = assertSchemaVersionMap(value.fromSchemaVersions, "fromSchemaVersions", invalid);
  const toSchemaVersions = assertSchemaVersionMap(value.toSchemaVersions, "toSchemaVersions", invalid);
  const snapshotDir = assertSafeSnapshotDirName(value.snapshotDir, "snapshotDir", invalid);
  const startedAt = assertIsoDateTime(value.startedAt, "startedAt", invalid);
  const updatedAt = assertIsoDateTime(value.updatedAt, "updatedAt", invalid);
  if (!isNonNegativeInt(value.bootFailureCount)) {
    throw invalid("bootFailureCount must be a non-negative integer");
  }

  const prevBinaryPath = assertOptionalNullableString(value.prevBinaryPath, "prevBinaryPath", invalid);
  const activeBinaryPath = assertOptionalNullableString(value.activeBinaryPath, "activeBinaryPath", invalid);
  const failureReason = assertOptionalNullableString(value.failureReason, "failureReason", invalid);
  const rollbackLogPath = assertOptionalNullableString(value.rollbackLogPath, "rollbackLogPath", invalid);

  let snapshotMode: SnapshotMode | undefined;
  if (value.snapshotMode !== undefined) {
    if (typeof value.snapshotMode !== "string" || !MODE_SET.has(value.snapshotMode)) {
      throw invalid(`snapshotMode must be one of: ${SNAPSHOT_MODES.join(", ")}`);
    }
    snapshotMode = value.snapshotMode as SnapshotMode;
  }

  const out: MigrationJournal = {
    format: MIGRATION_JOURNAL_FORMAT,
    app,
    phase: value.phase as MigrationPhase,
    fromVersion,
    toVersion,
    fromSchemaVersions,
    toSchemaVersions,
    snapshotDir,
    startedAt,
    updatedAt,
    bootFailureCount: value.bootFailureCount,
  };
  if (prevBinaryPath !== undefined) out.prevBinaryPath = prevBinaryPath;
  if (activeBinaryPath !== undefined) out.activeBinaryPath = activeBinaryPath;
  if (snapshotMode !== undefined) out.snapshotMode = snapshotMode;
  if (failureReason !== undefined) out.failureReason = failureReason;
  if (rollbackLogPath !== undefined) out.rollbackLogPath = rollbackLogPath;
  return out;
}

function parseSqliteMeta(value: unknown, field: string, invalid: (why: string) => Error): SnapshotSqliteMeta {
  if (!isPlainObject(value)) throw invalid(`${field} must be an object`);
  for (const key of Object.keys(value)) {
    if (!SQLITE_META_ALLOWED_KEYS.has(key)) throw invalid(`${field} has unknown property "${key}"`);
  }
  if (!isSafeInt(value.userVersion)) throw invalid(`${field}.userVersion must be an integer`);
  if (!isNonNegativeInt(value.pageSize)) throw invalid(`${field}.pageSize must be a non-negative integer`);
  if (!isNonNegativeInt(value.pageCount)) throw invalid(`${field}.pageCount must be a non-negative integer`);
  if (!isNonNegativeInt(value.changeCounter)) throw invalid(`${field}.changeCounter must be a non-negative integer`);
  if (typeof value.headerSha256 !== "string" || !SHA256_HEX.test(value.headerSha256)) {
    throw invalid(`${field}.headerSha256 must be a 64-char lowercase hex sha256`);
  }
  if (typeof value.sampledBlocksSha256 !== "string" || !SHA256_HEX.test(value.sampledBlocksSha256)) {
    throw invalid(`${field}.sampledBlocksSha256 must be a 64-char lowercase hex sha256`);
  }
  return {
    userVersion: value.userVersion,
    pageSize: value.pageSize,
    pageCount: value.pageCount,
    changeCounter: value.changeCounter,
    headerSha256: value.headerSha256,
    sampledBlocksSha256: value.sampledBlocksSha256,
  };
}

/**
 * Strictly validates a parsed snapshot-manifest.json (minnex.snapshot-manifest/1).
 * Throws MigrationSchemaError ("invalid-snapshot-manifest") on any violation.
 */
export function parseSnapshotManifest(value: unknown, file: string = SNAPSHOT_MANIFEST_FILENAME): SnapshotManifest {
  const invalid = (why: string) => new MigrationSchemaError("invalid-snapshot-manifest", `${file} is not valid: ${why}`);
  if (!isPlainObject(value)) throw invalid("it is not a JSON object");
  for (const key of Object.keys(value)) {
    if (!MANIFEST_ALLOWED_KEYS.has(key)) throw invalid(`unknown property "${key}"`);
  }
  if (value.format !== SNAPSHOT_MANIFEST_FORMAT) {
    throw invalid(`format must be "${SNAPSHOT_MANIFEST_FORMAT}"`);
  }
  const app = assertNonEmptyString(value.app, "app", invalid);
  const fromVersion = assertNonEmptyString(value.fromVersion, "fromVersion", invalid);
  const toVersion = assertNonEmptyString(value.toVersion, "toVersion", invalid);
  const createdAt = assertIsoDateTime(value.createdAt, "createdAt", invalid);
  if (typeof value.mode !== "string" || !MODE_SET.has(value.mode)) {
    throw invalid(`mode must be one of: ${SNAPSHOT_MODES.join(", ")}`);
  }
  if (!isNonNegativeInt(value.totalBytes)) {
    throw invalid("totalBytes must be a non-negative integer");
  }
  if (!Array.isArray(value.files)) {
    throw invalid("files must be an array");
  }

  const seenPaths = new Set<string>();
  const files: SnapshotManifestFile[] = [];
  for (let i = 0; i < value.files.length; i++) {
    const entry = value.files[i];
    const prefix = `files[${i}]`;
    if (!isPlainObject(entry)) throw invalid(`${prefix} must be an object`);
    for (const key of Object.keys(entry)) {
      if (!MANIFEST_FILE_ALLOWED_KEYS.has(key)) throw invalid(`${prefix} has unknown property "${key}"`);
    }
    const relativePath = assertSafeRelativePath(entry.relativePath, `${prefix}.relativePath`, invalid);
    if (seenPaths.has(relativePath)) throw invalid(`files contains duplicate relativePath "${relativePath}"`);
    seenPaths.add(relativePath);
    if (typeof entry.kind !== "string" || !KIND_SET.has(entry.kind)) {
      throw invalid(`${prefix}.kind must be one of: ${SNAPSHOT_FILE_KINDS.join(", ")}`);
    }
    if (!isNonNegativeInt(entry.sizeBytes)) throw invalid(`${prefix}.sizeBytes must be a non-negative integer`);
    if (!isNonNegativeInt(entry.mode)) throw invalid(`${prefix}.mode must be a non-negative integer`);

    let sha256: string | null | undefined;
    if (entry.sha256 !== undefined) {
      if (entry.sha256 === null) {
        sha256 = null;
      } else if (typeof entry.sha256 === "string" && SHA256_HEX.test(entry.sha256)) {
        sha256 = entry.sha256;
      } else {
        throw invalid(`${prefix}.sha256 must be a 64-char lowercase hex sha256 or null`);
      }
    }

    let cowReflink: boolean | undefined;
    if (entry.cowReflink !== undefined) {
      if (typeof entry.cowReflink !== "boolean") throw invalid(`${prefix}.cowReflink must be a boolean`);
      cowReflink = entry.cowReflink;
    }

    let sqliteMeta: SnapshotSqliteMeta | null | undefined;
    if (entry.sqliteMeta !== undefined) {
      sqliteMeta = entry.sqliteMeta === null ? null : parseSqliteMeta(entry.sqliteMeta, `${prefix}.sqliteMeta`, invalid);
    }

    const fileEntry: SnapshotManifestFile = {
      relativePath,
      kind: entry.kind as SnapshotFileKind,
      sizeBytes: entry.sizeBytes,
      mode: entry.mode,
    };
    if (sha256 !== undefined) fileEntry.sha256 = sha256;
    if (cowReflink !== undefined) fileEntry.cowReflink = cowReflink;
    if (sqliteMeta !== undefined) fileEntry.sqliteMeta = sqliteMeta;
    files.push(fileEntry);
  }

  let contract: StorageContract | undefined;
  if (value.contract !== undefined) {
    try {
      contract = parseStorageContract(value.contract, `${file}.contract`);
    } catch (error) {
      throw invalid(error instanceof Error ? error.message : String(error));
    }
  }

  let preMigrationInventory: SnapshotPreMigrationInventory | undefined;
  if (value.preMigrationInventory !== undefined) {
    if (!isPlainObject(value.preMigrationInventory)) {
      throw invalid("preMigrationInventory must be an object");
    }
    for (const key of Object.keys(value.preMigrationInventory)) {
      if (!INVENTORY_ALLOWED_KEYS.has(key)) {
        throw invalid(`preMigrationInventory has unknown property "${key}"`);
      }
    }
    if (!Array.isArray(value.preMigrationInventory.files)) {
      throw invalid("preMigrationInventory.files must be an array");
    }
    if (!Array.isArray(value.preMigrationInventory.dirs)) {
      throw invalid("preMigrationInventory.dirs must be an array");
    }
    const seenInvFiles = new Set<string>();
    const invFiles: string[] = [];
    for (let i = 0; i < value.preMigrationInventory.files.length; i++) {
      const rel = assertSafeRelativePath(value.preMigrationInventory.files[i], `preMigrationInventory.files[${i}]`, invalid);
      if (rel === ".backups" || rel.startsWith(".backups/")) {
        throw invalid(`preMigrationInventory.files[${i}] must not live inside .backups/`);
      }
      if (seenInvFiles.has(rel)) {
        throw invalid(`preMigrationInventory.files contains duplicate path "${rel}"`);
      }
      seenInvFiles.add(rel);
      invFiles.push(rel);
    }
    const seenInvDirs = new Set<string>();
    const invDirs: string[] = [];
    for (let i = 0; i < value.preMigrationInventory.dirs.length; i++) {
      const rel = assertSafeRelativePath(value.preMigrationInventory.dirs[i], `preMigrationInventory.dirs[${i}]`, invalid);
      if (rel === ".backups" || rel.startsWith(".backups/")) {
        throw invalid(`preMigrationInventory.dirs[${i}] must not live inside .backups/`);
      }
      if (seenInvDirs.has(rel)) {
        throw invalid(`preMigrationInventory.dirs contains duplicate path "${rel}"`);
      }
      seenInvDirs.add(rel);
      invDirs.push(rel);
    }
    preMigrationInventory = { files: invFiles, dirs: invDirs };
  }

  return {
    format: SNAPSHOT_MANIFEST_FORMAT,
    app,
    fromVersion,
    toVersion,
    createdAt,
    mode: value.mode as SnapshotMode,
    totalBytes: value.totalBytes,
    files,
    ...(contract !== undefined ? { contract } : {}),
    ...(preMigrationInventory !== undefined ? { preMigrationInventory } : {}),
  };
}

/** Path to migration-journal.json inside an app's state directory. */
export function migrationJournalPath(stateDir: string): string {
  return path.join(stateDir, MIGRATION_JOURNAL_FILENAME);
}

/** Path to .backups inside an app's data directory. */
export function migrationBackupsDir(dataDir: string): string {
  return path.join(dataDir, MIGRATION_BACKUPS_DIRNAME);
}

/** Path to snapshot-manifest.json inside a snapshot directory. */
export function snapshotManifestPath(snapshotFullPath: string): string {
  return path.join(snapshotFullPath, SNAPSHOT_MANIFEST_FILENAME);
}

function parseJournalText(text: string, file: string): MigrationJournal {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new MigrationSchemaError("invalid-migration-journal", `${file} is not valid: it is not JSON`);
  }
  return parseMigrationJournal(parsed, file);
}

function parseManifestText(text: string, file: string): SnapshotManifest {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new MigrationSchemaError("invalid-snapshot-manifest", `${file} is not valid: it is not JSON`);
  }
  return parseSnapshotManifest(parsed, file);
}

/** Reads migration-journal.json, returning null when the file does not exist. */
export async function readMigrationJournal(file: string): Promise<MigrationJournal | null> {
  let text: string;
  try {
    text = await fs.readFile(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  return parseJournalText(text, file);
}

/** Synchronous variant of readMigrationJournal(). */
export function readMigrationJournalSync(file: string): MigrationJournal | null {
  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  return parseJournalText(text, file);
}

/** Validates and atomically writes migration-journal.json (temp -> fsync -> rename -> fsync parent). */
export async function writeMigrationJournal(
  file: string,
  journal: MigrationJournal,
  options: { fsOps?: Partial<DurableFsOps> } = {},
): Promise<void> {
  const validated = parseMigrationJournal(journal, file);
  await writeJsonAtomic(file, validated, options);
}

/** Removes migration-journal.json and syncs its parent directory. */
export async function deleteMigrationJournal(
  file: string,
  options: { fsOps?: Partial<DurableFsOps> } = {},
): Promise<void> {
  const rm = options.fsOps?.rm ?? fs.rm;
  const syncDir = options.fsOps?.fsyncDirectory ?? fsyncDirectory;
  await rm(file, { force: true });
  await syncDir(path.dirname(file));
}

/** Reads and strictly validates snapshot-manifest.json. */
export async function readSnapshotManifest(file: string): Promise<SnapshotManifest> {
  const text = await fs.readFile(file, "utf8");
  return parseManifestText(text, file);
}

/** Synchronous variant of readSnapshotManifest(). */
export function readSnapshotManifestSync(file: string): SnapshotManifest {
  const text = readFileSync(file, "utf8");
  return parseManifestText(text, file);
}

/** Validates and atomically writes snapshot-manifest.json (temp -> fsync -> rename -> fsync parent). */
export async function writeSnapshotManifest(
  file: string,
  manifest: SnapshotManifest,
  options: { fsOps?: Partial<DurableFsOps> } = {},
): Promise<void> {
  const validated = parseSnapshotManifest(manifest, file);
  await writeJsonAtomic(file, validated, options);
}
