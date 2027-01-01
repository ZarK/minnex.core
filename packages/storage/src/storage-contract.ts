import { readFileSync } from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { writeJsonAtomic, type DurableFsOps } from "./write.js";

export const STORAGE_CONTRACT_FORMAT = "minnex.storage-contract/1" as const;
export const STORAGE_CONTRACT_FILENAME = "storage-contract.json" as const;

export type StorageContractErrorCode = "invalid-storage-contract";

export class StorageContractError extends Error {
  readonly code: StorageContractErrorCode;
  constructor(code: StorageContractErrorCode, message: string) {
    super(message);
    this.name = "StorageContractError";
    this.code = code;
  }
}

export interface StorageContractSqliteDatabase {
  /** Relative POSIX path inside paths.data (for example "photos.sqlite" or "db/library.sqlite"). */
  path: string;
  /** Expected SQLite PRAGMA user_version for this contract. */
  userVersion: number;
}

export interface StorageContract {
  format: typeof STORAGE_CONTRACT_FORMAT;
  app: string;
  dataSchemaVersion: number;
  sqliteDatabases: StorageContractSqliteDatabase[];
  noteFormatVersion: number;
  backupGlobs: string[];
  excludeGlobs: string[];
}

export interface ResolvedBackupTarget {
  /** Relative POSIX path inside paths.data. */
  relativePath: string;
  /** Absolute path on the local OS. */
  absolutePath: string;
  kind: "sqlite" | "plain";
  sizeBytes: number;
  mode: number;
}

const APP_ID_PATTERN = /^[a-z][a-z0-9]*$/;
const ALLOWED_CONTRACT_KEYS = new Set([
  "format",
  "app",
  "dataSchemaVersion",
  "sqliteDatabases",
  "noteFormatVersion",
  "backupGlobs",
  "excludeGlobs",
]);
const ALLOWED_SQLITE_DB_KEYS = new Set(["path", "userVersion"]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonNegativeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/**
 * Validates a relative POSIX path inside paths.data (no leading slash, no backslashes, no ".." or "." segments, no NUL).
 */
export function assertSafeRelativePath(value: unknown, field: string, errorFactory: (why: string) => Error): string {
  if (typeof value !== "string" || value.length === 0) {
    throw errorFactory(`${field} must be a non-empty string`);
  }
  if (value.includes("\0")) throw errorFactory(`${field} must not contain NUL bytes`);
  if (value.includes("\\")) throw errorFactory(`${field} must use POSIX forward slashes`);
  if (value.startsWith("/") || value.endsWith("/") || /^[A-Za-z]:/.test(value)) {
    throw errorFactory(`${field} must be a relative path inside paths.data: ${value}`);
  }
  const parts = value.split("/");
  for (const part of parts) {
    if (part.length === 0 || part === "." || part === "..") {
      throw errorFactory(`${field} contains an invalid path segment: ${value}`);
    }
  }
  return value;
}

function assertSafeGlob(value: unknown, field: string, errorFactory: (why: string) => Error): string {
  if (typeof value !== "string" || value.length === 0) {
    throw errorFactory(`${field} must be a non-empty string`);
  }
  if (value.includes("\0")) throw errorFactory(`${field} must not contain NUL bytes`);
  if (value.includes("\\")) throw errorFactory(`${field} must use POSIX forward slashes`);
  if (value.startsWith("/") || /^[A-Za-z]:/.test(value)) {
    throw errorFactory(`${field} must be a relative glob pattern: ${value}`);
  }
  const parts = value.split("/");
  for (const part of parts) {
    if (part.length === 0 || part === "." || part === "..") {
      throw errorFactory(`${field} contains an invalid segment: ${value}`);
    }
  }
  return value;
}

/**
 * Strictly validates a parsed storage-contract.json (minnex.storage-contract/1).
 * Throws StorageContractError ("invalid-storage-contract") on any violation.
 */
export function parseStorageContract(value: unknown, file: string = STORAGE_CONTRACT_FILENAME): StorageContract {
  const invalid = (why: string) => new StorageContractError("invalid-storage-contract", `${file} is not valid: ${why}`);
  if (!isPlainObject(value)) throw invalid("it is not a JSON object");
  for (const key of Object.keys(value)) {
    if (!ALLOWED_CONTRACT_KEYS.has(key)) throw invalid(`unknown property "${key}"`);
  }
  if (value.format !== STORAGE_CONTRACT_FORMAT) {
    throw invalid(`format must be "${STORAGE_CONTRACT_FORMAT}"`);
  }
  if (typeof value.app !== "string" || !APP_ID_PATTERN.test(value.app)) {
    throw invalid(`app must match ${APP_ID_PATTERN.source}`);
  }
  if (!isNonNegativeInt(value.dataSchemaVersion)) {
    throw invalid("dataSchemaVersion must be a non-negative integer");
  }
  if (!isNonNegativeInt(value.noteFormatVersion)) {
    throw invalid("noteFormatVersion must be a non-negative integer");
  }
  if (!Array.isArray(value.sqliteDatabases)) {
    throw invalid("sqliteDatabases must be an array");
  }
  const seenDbPaths = new Set<string>();
  const sqliteDatabases: StorageContractSqliteDatabase[] = [];
  for (let i = 0; i < value.sqliteDatabases.length; i++) {
    const entry = value.sqliteDatabases[i];
    if (!isPlainObject(entry)) throw invalid(`sqliteDatabases[${i}] must be an object`);
    for (const key of Object.keys(entry)) {
      if (!ALLOWED_SQLITE_DB_KEYS.has(key)) throw invalid(`sqliteDatabases[${i}] has unknown property "${key}"`);
    }
    const dbPath = assertSafeRelativePath(entry.path, `sqliteDatabases[${i}].path`, invalid);
    if (dbPath === ".backups" || dbPath.startsWith(".backups/")) {
      throw invalid(`sqliteDatabases[${i}].path must not live inside .backups/`);
    }
    if (seenDbPaths.has(dbPath)) {
      throw invalid(`sqliteDatabases contains duplicate path "${dbPath}"`);
    }
    seenDbPaths.add(dbPath);
    if (!isNonNegativeInt(entry.userVersion)) {
      throw invalid(`sqliteDatabases[${i}].userVersion must be a non-negative integer`);
    }
    sqliteDatabases.push({ path: dbPath, userVersion: entry.userVersion });
  }

  if (!Array.isArray(value.backupGlobs)) {
    throw invalid("backupGlobs must be an array");
  }
  const backupGlobs = value.backupGlobs.map((glob, i) => assertSafeGlob(glob, `backupGlobs[${i}]`, invalid));

  if (!Array.isArray(value.excludeGlobs)) {
    throw invalid("excludeGlobs must be an array");
  }
  const excludeGlobs = value.excludeGlobs.map((glob, i) => assertSafeGlob(glob, `excludeGlobs[${i}]`, invalid));

  return {
    format: STORAGE_CONTRACT_FORMAT,
    app: value.app,
    dataSchemaVersion: value.dataSchemaVersion,
    sqliteDatabases,
    noteFormatVersion: value.noteFormatVersion,
    backupGlobs,
    excludeGlobs,
  };
}

function parseContractText(text: string, file: string): StorageContract {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new StorageContractError("invalid-storage-contract", `${file} is not valid: it is not JSON`);
  }
  return parseStorageContract(parsed, file);
}

/** Reads and strictly validates storage-contract.json. */
export async function readStorageContract(file: string): Promise<StorageContract> {
  const text = await fs.readFile(file, "utf8");
  return parseContractText(text, file);
}

/** Synchronous variant of readStorageContract(). */
export function readStorageContractSync(file: string): StorageContract {
  const text = readFileSync(file, "utf8");
  return parseContractText(text, file);
}

/** Validates and durably writes storage-contract.json. */
export async function writeStorageContract(
  file: string,
  contract: StorageContract,
  options: { fsOps?: Partial<DurableFsOps> } = {},
): Promise<void> {
  const validated = parseStorageContract(contract, file);
  await writeJsonAtomic(file, validated, options);
}

/** Extracts the schema-version map for migration journals from a storage contract. */
export function contractSchemaVersions(contract: StorageContract): Record<string, number> {
  const out: Record<string, number> = {};
  for (const db of contract.sqliteDatabases) {
    out[db.path] = db.userVersion;
  }
  if (contract.noteFormatVersion > 0) {
    out.noteFormatVersion = contract.noteFormatVersion;
  }
  if (Object.keys(out).length === 0) {
    out.dataSchemaVersion = contract.dataSchemaVersion;
  }
  return out;
}

function compileGlob(pattern: string): RegExp {
  let re = "^";
  let i = 0;
  while (i < pattern.length) {
    if (pattern[i] === "*" && pattern[i + 1] === "*") {
      if (pattern[i + 2] === "/") {
        // "**/" matches zero or more directory prefixes.
        re += "(?:.*/)?";
        i += 3;
      } else {
        re += ".*";
        i += 2;
      }
      continue;
    }
    const ch = pattern[i]!;
    if (ch === "*") {
      re += "[^/]*";
    } else if (ch === "?") {
      re += "[^/]";
    } else if ("\\^$.|+()[]{}".includes(ch)) {
      re += `\\${ch}`;
    } else {
      re += ch;
    }
    i++;
  }
  re += "$";
  return new RegExp(re);
}

/**
 * Matches a POSIX relative path against a relative glob pattern supporting `*`, `?`, and `**`.
 */
export function matchRelativeGlob(relativePath: string, pattern: string): boolean {
  const normalized = relativePath.replace(/\\/g, "/");
  return compileGlob(pattern).test(normalized);
}

function isTransientOrSidecar(relativePath: string, sqlitePaths: ReadonlySet<string>): boolean {
  if (relativePath === ".backups" || relativePath.startsWith(".backups/")) {
    return true;
  }
  if (
    relativePath === "migration-journal.json" ||
    relativePath.startsWith("migration-journal.json.") ||
    relativePath === "migration.lock"
  ) {
    return true;
  }
  for (const dbPath of sqlitePaths) {
    if (relativePath === `${dbPath}-wal` || relativePath === `${dbPath}-shm` || relativePath === `${dbPath}-journal`) {
      return true;
    }
  }
  return false;
}

/**
 * Resolves every regular file inside `dataDir` that belongs in a pre-migration snapshot according to `contract`.
 * Strictly excludes `.backups/**`, symlinks, and declared SQLite `-wal`/`-shm`/`-journal` sidecars.
 * Never excludes user files based on filename suffixes such as `.restoring`, `.tmp`, or `.partial`.
 */
export async function resolveBackupTargets(dataDir: string, contract: StorageContract): Promise<ResolvedBackupTarget[]> {
  const validated = parseStorageContract(contract);
  const sqliteSet = new Set(validated.sqliteDatabases.map((db) => db.path));
  const includeMatchers = validated.backupGlobs.map(compileGlob);
  const excludeMatchers = validated.excludeGlobs.map(compileGlob);

  const results: ResolvedBackupTarget[] = [];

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
      const rel = relPrefix.length === 0 ? entry.name : `${relPrefix}/${entry.name}`;
      // Never recurse into .backups or follow symbolic links.
      if (rel === ".backups" || rel.startsWith(".backups/")) continue;
      if (entry.isSymbolicLink()) continue;

      const abs = path.join(absDir, entry.name);
      if (entry.isDirectory()) {
        if (excludeMatchers.some((m) => m.test(rel) || m.test(`${rel}/`))) continue;
        await walk(abs, rel);
        continue;
      }
      if (!entry.isFile()) continue;
      if (isTransientOrSidecar(rel, sqliteSet)) continue;
      if (excludeMatchers.some((m) => m.test(rel))) continue;

      const isSqlite = sqliteSet.has(rel);
      const matched = isSqlite || includeMatchers.some((m) => m.test(rel));
      if (!matched) continue;

      const stat = await fs.lstat(abs);
      if (stat.isSymbolicLink() || !stat.isFile()) continue;
      results.push({
        relativePath: rel,
        absolutePath: abs,
        kind: isSqlite ? "sqlite" : "plain",
        sizeBytes: stat.size,
        mode: stat.mode & 0o777,
      });
    }
  }

  await walk(path.resolve(dataDir), "");
  results.sort((a, b) => (a.relativePath < b.relativePath ? -1 : a.relativePath > b.relativePath ? 1 : 0));
  return results;
}
