import { execFile as execFileCallback, spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  FAILPOINT_BARRIERS,
  MigrationFailpointError,
  MigrationInsufficientDiskSpaceError,
  MigrationLockBusyError,
  STORAGE_CONTRACT_FORMAT,
  acquireAppLock,
  computeFileSha256,
  createMigrationSnapshot,
  migrationBackupsDir,
  migrationJournalPath,
  probeCowReflink,
  readMigrationJournal,
  readSnapshotManifest,
  recoverPendingMigrationOnBoot,
  restoreMigrationSnapshot,
  runGuardedMigration,
  snapshotManifestPath,
  type FailpointBarrier,
  type MigrationFsOps,
  type StorageContract,
} from "../src/index.js";

const execFile = promisify(execFileCallback);

const PACKAGE_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const DIST_INDEX = path.join(PACKAGE_ROOT, "dist", "index.js");

let root: string;

beforeEach(async () => {
  root = await fs.mkdtemp(path.join(os.tmpdir(), "minnex-chaos-"));
});

afterEach(async () => {
  await fs.rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

interface FixtureData {
  paths: { data: string; state: string; logs: string };
  dbPath: string;
  note1Path: string;
  note2Path: string;
  settingsPath: string;
  contract: StorageContract;
  preDigests: Record<string, string>;
}

function makeContract(targetUserVersion = 2): StorageContract {
  return {
    format: STORAGE_CONTRACT_FORMAT,
    app: "study",
    dataSchemaVersion: targetUserVersion,
    sqliteDatabases: [{ path: "study.sqlite", userVersion: targetUserVersion }],
    noteFormatVersion: 1,
    backupGlobs: ["study.sqlite", "settings.json", "notes/**"],
    excludeGlobs: [".backups/**"],
  };
}

/**
 * Seeds a real SQLite WAL database (with active uncheckpointed WAL frames via a brief reader pin
 * or wal_autocheckpoint=0) plus plain Markdown notes and settings.json.
 */
async function seedFixture(baseDir: string, options: { keepWalFrames?: boolean; extraBytes?: number } = {}): Promise<FixtureData> {
  const paths = {
    data: path.join(baseDir, "data"),
    state: path.join(baseDir, "state"),
    logs: path.join(baseDir, "logs"),
  };
  await fs.mkdir(path.join(paths.data, "notes", "nested"), { recursive: true });
  await fs.mkdir(paths.state, { recursive: true });
  await fs.mkdir(paths.logs, { recursive: true });

  const dbPath = path.join(paths.data, "study.sqlite");
  const db = new DatabaseSync(dbPath);
  let pinReader: DatabaseSync | undefined;
  try {
    db.exec("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; PRAGMA user_version = 1;");
    db.exec(`
      CREATE TABLE documents (
        id INTEGER PRIMARY KEY,
        slug TEXT NOT NULL UNIQUE,
        body TEXT NOT NULL
      );
    `);
    const insert = db.prepare("INSERT INTO documents (id, slug, body) VALUES (?, ?, ?)");
    for (let i = 1; i <= 25; i++) {
      insert.run(i, `doc-${i}`, `Original content for document ${i}`);
    }
    if (options.extraBytes && options.extraBytes > 0) {
      db.exec("CREATE TABLE blobs (id INTEGER PRIMARY KEY, payload BLOB);");
      const chunk = Buffer.alloc(64 * 1024, 0x51);
      const count = Math.ceil(options.extraBytes / chunk.length);
      const blobInsert = db.prepare("INSERT INTO blobs (id, payload) VALUES (?, ?)");
      for (let i = 1; i <= count; i++) blobInsert.run(i, chunk);
    }
    if (options.keepWalFrames) {
      // Keep a second connection open while closing writer so WAL frames remain in -wal until Phase A folds them.
      pinReader = new DatabaseSync(dbPath);
      pinReader.prepare("SELECT count(*) FROM documents").get();
      insert.run(26, "doc-26-wal", "Written in WAL before checkpoint");
    }
  } finally {
    db.close();
    if (pinReader) {
      // Closing reader after writer leaves WAL checkpointed unless we skip closing; re-insert to verify WAL exists.
      pinReader.close();
    }
  }

  const note1Path = path.join(paths.data, "notes", "welcome.md");
  const note2Path = path.join(paths.data, "notes", "nested", "topic.md");
  const settingsPath = path.join(paths.data, "settings.json");

  await fs.writeFile(note1Path, "# Welcome v1\n\nOriginal markdown note.\n", { mode: 0o644 });
  await fs.writeFile(note2Path, "# Nested Topic v1\n\nUntouched note body.\n", { mode: 0o640 });
  await fs.writeFile(settingsPath, '{"schema":1,"theme":"calm"}\n', { mode: 0o600 });

  // Capture exact post-WAL-fold digests by running a clean checkpoint first ONLY when keepWalFrames is false.
  const preDigests: Record<string, string> = {
    "notes/welcome.md": await computeFileSha256(note1Path),
    "notes/nested/topic.md": await computeFileSha256(note2Path),
    "settings.json": await computeFileSha256(settingsPath),
  };
  if (!options.keepWalFrames) {
    preDigests["study.sqlite"] = await computeFileSha256(dbPath);
  }

  return {
    paths,
    dbPath,
    note1Path,
    note2Path,
    settingsPath,
    contract: makeContract(2),
    preDigests,
  };
}

function inspectDb(dbPath: string): {
  integrity: string;
  userVersion: number;
  docCount: number;
  hasMigratedColumn: boolean;
} {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const integrityRows = db.prepare("PRAGMA integrity_check").all() as Array<Record<string, unknown>>;
    const integrity = integrityRows.map((r) => String(Object.values(r)[0] ?? "")).join("; ");
    const userVersion = Number((db.prepare("PRAGMA user_version").get() as { user_version: number }).user_version);
    const docCount = Number((db.prepare("SELECT COUNT(*) AS c FROM documents").get() as { c: number }).c);
    const cols = db.prepare("PRAGMA table_info('documents')").all() as Array<{ name: string }>;
    const hasMigratedColumn = cols.some((c) => c.name === "migrated_v2");
    return { integrity, userVersion, docCount, hasMigratedColumn };
  } finally {
    db.close();
  }
}

async function applyV1ToV2Migration(dataDir: string): Promise<void> {
  const dbPath = path.join(dataDir, "study.sqlite");
  const db = new DatabaseSync(dbPath);
  try {
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec("BEGIN IMMEDIATE;");
    db.exec("ALTER TABLE documents ADD COLUMN migrated_v2 INTEGER NOT NULL DEFAULT 1;");
    db.exec("INSERT INTO documents (id, slug, body, migrated_v2) VALUES (100, 'migrated-marker', 'v2 row', 1);");
    db.exec("PRAGMA user_version = 2;");
    db.exec("COMMIT;");
  } finally {
    db.close();
  }
  await fs.writeFile(path.join(dataDir, "notes", "welcome.md"), "# Welcome v2\n\nMigrated markdown note.\n");
  await fs.writeFile(path.join(dataDir, "notes", "nested", "topic.md"), "# Nested Topic v2\n\nMigrated topic.\n");
  await fs.writeFile(path.join(dataDir, "settings.json"), '{"schema":2,"theme":"calm"}\n');
}

async function assertNoTornJsonArtifacts(paths: { data: string; state: string }): Promise<void> {
  // Journal must either be absent or strictly valid minnex.migration-journal/1.
  const jFile = migrationJournalPath(paths.state);
  await expect(readMigrationJournal(jFile)).resolves.not.toThrow();

  // Every committed snapshot directory in .backups/ must have a strictly valid snapshot-manifest.json.
  const backupsDir = migrationBackupsDir(paths.data);
  let entries;
  try {
    entries = await fs.readdir(backupsDir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (!entry.isDirectory() || entry.name.startsWith(".staging-") || entry.name === ".tx-restore") continue;
    const mFile = snapshotManifestPath(path.join(backupsDir, entry.name));
    await expect(readSnapshotManifest(mFile)).resolves.toBeDefined();
  }
}

async function assertNoLeftoverStagingOrRestoring(dataDir: string): Promise<void> {
  const backupsDir = migrationBackupsDir(dataDir);
  const backupEntries = await fs.readdir(backupsDir, { withFileTypes: true }).catch(() => []);
  expect(backupEntries.filter((e) => e.name.startsWith(".staging-") || e.name === ".tx-restore")).toEqual([]);
}

function makeSeededPrng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) | 0;
    let t = Math.imul(s ^ (s >>> 15), 1 | s);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function makeErrnoError(code: "ENOSPC" | "EIO", message: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`${code}: ${message}`), { code });
}

interface MountedLoopVolume {
  mountPoint: string;
  detach(): Promise<void>;
}

async function createMacLoopVolume(name: string, fsType: "APFS" | "ExFAT", sizeMb: number): Promise<MountedLoopVolume> {
  const volDir = await fs.mkdtemp(path.join(os.tmpdir(), `minnex-hdi-${name}-`));
  const dmgPath = path.join(volDir, `${name}.dmg`);
  const mountPoint = path.join(volDir, "mnt");
  await fs.mkdir(mountPoint, { recursive: true });

  // ExFAT volume labels have an 11-character maximum on macOS/Windows.
  const volName = `Mnx${name}`.slice(0, 11);
  await execFile("hdiutil", ["create", "-size", `${sizeMb}m`, "-fs", fsType, "-volname", volName, dmgPath]);
  await execFile("hdiutil", ["attach", "-nobrowse", "-mountpoint", mountPoint, dmgPath]);

  let detached = false;
  return {
    mountPoint,
    async detach() {
      if (detached) return;
      detached = true;
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          await execFile("hdiutil", ["detach", "-force", mountPoint]);
          break;
        } catch {
          await new Promise((r) => setTimeout(r, 150));
        }
      }
      await fs.rm(volDir, { recursive: true, force: true }).catch(() => undefined);
    },
  };
}

// ============================================================================
// CHAOS SUITE A — ENOSPC & EIO (Real macOS hdiutil APFS/ExFAT + Cross-OS Fault Injection)
// ============================================================================
describe("Chaos Suite A: ENOSPC & EIO across all 6 write phases", () => {
  for (const faultCode of ["ENOSPC", "EIO"] as const) {
    it(`recovers cleanly from deterministic ${faultCode} injected at all 6 write phases`, async () => {
      // Phase 1: wal_checkpoint(TRUNCATE)
      {
        const fx = await seedFixture(path.join(root, `p1-${faultCode}`));
        await expect(
          runGuardedMigration({
            app: "study",
            paths: fx.paths,
            contract: fx.contract,
            fromVersion: "1.0.0",
            toVersion: "1.1.0",
            checkpointDatabase: async () => {
              throw makeErrnoError(faultCode, "injected during WAL truncate");
            },
            migrate: async () => applyV1ToV2Migration(fx.paths.data),
          }),
        ).rejects.toMatchObject({ code: faultCode });
        await assertNoTornJsonArtifacts(fx.paths);
        expect(inspectDb(fx.dbPath)).toMatchObject({ integrity: "ok", userVersion: 1, docCount: 25 });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
      }

      // Phase 2: CoW clone / streaming copy into staging
      {
        const fx = await seedFixture(path.join(root, `p2-${faultCode}`));
        const faultOps: Partial<MigrationFsOps> = {
          open: async (filePath, flags, mode) => {
            if (filePath.includes(".staging-") && (flags === "w" || flags === "wx")) {
              throw makeErrnoError(faultCode, "injected during snapshot copy");
            }
            return fs.open(filePath, flags, mode);
          },
        };
        await expect(
          runGuardedMigration({
            app: "study",
            paths: fx.paths,
            contract: fx.contract,
            fromVersion: "1.0.0",
            toVersion: "1.1.0",
            forceStreamingFallback: true,
            fsOps: faultOps,
            migrate: async () => applyV1ToV2Migration(fx.paths.data),
          }),
        ).rejects.toMatchObject({ code: faultCode });
        await assertNoTornJsonArtifacts(fx.paths);
        await assertNoLeftoverStagingOrRestoring(fx.paths.data);
        expect(await readMigrationJournal(migrationJournalPath(fx.paths.state))).toBeNull();
        expect(inspectDb(fx.dbPath)).toMatchObject({ integrity: "ok", userVersion: 1, docCount: 25 });
      }

      // Phase 3: snapshot-manifest.json write
      {
        const fx = await seedFixture(path.join(root, `p3-${faultCode}`));
        const faultOps: Partial<MigrationFsOps> = {
          open: async (filePath, flags, mode) => {
            if (filePath.includes("snapshot-manifest.json") && flags === "wx") {
              throw makeErrnoError(faultCode, "injected during snapshot-manifest write");
            }
            return fs.open(filePath, flags, mode);
          },
        };
        await expect(
          runGuardedMigration({
            app: "study",
            paths: fx.paths,
            contract: fx.contract,
            fromVersion: "1.0.0",
            toVersion: "1.1.0",
            forceStreamingFallback: true,
            fsOps: faultOps,
            migrate: async () => applyV1ToV2Migration(fx.paths.data),
          }),
        ).rejects.toMatchObject({ code: faultCode });
        await assertNoTornJsonArtifacts(fx.paths);
        await assertNoLeftoverStagingOrRestoring(fx.paths.data);
        expect(await readMigrationJournal(migrationJournalPath(fx.paths.state))).toBeNull();
        expect(inspectDb(fx.dbPath)).toMatchObject({ integrity: "ok", userVersion: 1, docCount: 25 });
      }

      // Phase 4: migration-journal.json write (after migrating started, targeting verifying journal update)
      {
        const fx = await seedFixture(path.join(root, `p4-${faultCode}`));
        let journalWrites = 0;
        let injected = false;
        const faultOps: Partial<MigrationFsOps> = {
          open: async (filePath, flags, mode) => {
            if (filePath.includes("migration-journal.json") && flags === "wx") {
              journalWrites += 1;
              // Write 1 = snapshotting, 2 = snapshot_ready, 3 = migrating, 4 = verifying -> fail write 4!
              if (journalWrites === 4 && !injected) {
                injected = true;
                throw makeErrnoError(faultCode, "injected during migration-journal verifying write");
              }
            }
            return fs.open(filePath, flags, mode);
          },
        };
        const res = await runGuardedMigration({
          app: "study",
          paths: fx.paths,
          contract: fx.contract,
          fromVersion: "1.0.0",
          toVersion: "1.1.0",
          forceStreamingFallback: true,
          fsOps: faultOps,
          migrate: async () => applyV1ToV2Migration(fx.paths.data),
        });
        expect(injected).toBe(true);
        expect(res.outcome).toBe("rolled_back");
        await assertNoTornJsonArtifacts(fx.paths);
        expect(inspectDb(fx.dbPath)).toMatchObject({ integrity: "ok", userVersion: 1, docCount: 25, hasMigratedColumn: false });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
      }

      // Phase 5: SQLite migration ALTER/INSERT failure
      {
        const fx = await seedFixture(path.join(root, `p5-${faultCode}`));
        const res = await runGuardedMigration({
          app: "study",
          paths: fx.paths,
          contract: fx.contract,
          fromVersion: "1.0.0",
          toVersion: "1.1.0",
          forceStreamingFallback: true,
          migrate: async ({ dataDir }) => {
            const db = new DatabaseSync(path.join(dataDir, "study.sqlite"));
            try {
              db.exec("ALTER TABLE documents ADD COLUMN partial_col TEXT;");
              db.exec("DELETE FROM documents WHERE id <= 5;");
            } finally {
              db.close();
            }
            throw makeErrnoError(faultCode, "injected mid-SQLite migration");
          },
        });
        expect(res.outcome).toBe("rolled_back");
        await assertNoTornJsonArtifacts(fx.paths);
        expect(inspectDb(fx.dbPath)).toMatchObject({ integrity: "ok", userVersion: 1, docCount: 25, hasMigratedColumn: false });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
      }

      // Phase 6: Rollback copy failure -> immutable snapshot preserved -> clean replay after device heals!
      {
        const fx = await seedFixture(path.join(root, `p6-${faultCode}`));
        let rollbackFaultFired = false;
        const faultOps: Partial<MigrationFsOps> = {
          open: async (filePath, flags, mode) => {
            if (filePath.includes(".tx-restore") && (flags === "w" || flags === "wx") && !rollbackFaultFired) {
              rollbackFaultFired = true;
              throw makeErrnoError(faultCode, "injected during rollback copy");
            }
            return fs.open(filePath, flags, mode);
          },
        };
        await expect(
          runGuardedMigration({
            app: "study",
            paths: fx.paths,
            contract: fx.contract,
            fromVersion: "1.0.0",
            toVersion: "1.1.0",
            forceStreamingFallback: true,
            fsOps: faultOps,
            migrate: async ({ dataDir }) => {
              await applyV1ToV2Migration(dataDir);
              throw new Error("trigger rollback");
            },
          }),
        ).rejects.toMatchObject({ code: faultCode });

        expect(rollbackFaultFired).toBe(true);
        // Journal must validly remain rolling_back (never torn), and immutable snapshot must still exist intact.
        const pending = await readMigrationJournal(migrationJournalPath(fx.paths.state));
        expect(pending?.phase).toBe("rolling_back");
        await assertNoTornJsonArtifacts(fx.paths);

        // Once disk/device heals, boot recovery replays rollback cleanly to v1!
        const recovered = await recoverPendingMigrationOnBoot({
          app: "study",
          paths: fx.paths,
          forceStreamingFallback: true,
        });
        expect(["rolled_back", "auto_fallback_prev"]).toContain(recovered.outcome);
        await assertNoLeftoverStagingOrRestoring(fx.paths.data);
        expect(inspectDb(fx.dbPath)).toMatchObject({ integrity: "ok", userVersion: 1, docCount: 25, hasMigratedColumn: false });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
        expect(await computeFileSha256(fx.note1Path)).toBe(fx.preDigests["notes/welcome.md"]);
      }
    }, 120_000);
  }

  if (process.platform === "darwin") {
    it("exercises real macOS hdiutil size-capped APFS and ExFAT loop volumes under real kernel ENOSPC", async () => {
      // 1. ExFAT loop volume (non-CoW): verify streaming fallback, pre-flight ENOSPC guard, and real kernel ENOSPC!
      const exfat = await createMacLoopVolume("ExFATChaos", "ExFAT", 8);
      try {
        const fx = await seedFixture(path.join(exfat.mountPoint, "app"), { extraBytes: 2 * 1024 * 1024 });
        const probe = await probeCowReflink(migrationBackupsDir(fx.paths.data));
        expect(probe).toEqual({ supported: false, strategy: "none" });

        // Default 100 MiB safety floor immediately rejects on an 8 MiB ExFAT volume with zero mutations.
        const preflightErr = await runGuardedMigration({
          app: "study",
          paths: fx.paths,
          contract: fx.contract,
          fromVersion: "1.0.0",
          toVersion: "1.1.0",
          migrate: async () => applyV1ToV2Migration(fx.paths.data),
        }).catch((e: unknown) => e);
        expect(preflightErr).toBeInstanceOf(MigrationInsufficientDiskSpaceError);
        expect(inspectDb(fx.dbPath)).toMatchObject({ integrity: "ok", userVersion: 1, docCount: 25 });
        expect(await readMigrationJournal(migrationJournalPath(fx.paths.state))).toBeNull();

        // Fill ExFAT volume leaving ~1 MiB free (< 2 MiB DB), disable pre-flight floor to force real kernel ENOSPC mid-copy!
        const filler = path.join(exfat.mountPoint, "filler.bin");
        const st = fsSync.statfsSync(exfat.mountPoint);
        const freeBytes = Number(BigInt(st.bavail) * BigInt(st.bsize));
        const fillSize = Math.max(0, freeBytes - 1024 * 1024);
        await fs.writeFile(filler, Buffer.alloc(fillSize, 0x77));

        const kernelErr = await runGuardedMigration({
          app: "study",
          paths: fx.paths,
          contract: fx.contract,
          fromVersion: "1.0.0",
          toVersion: "1.1.0",
          diskSpaceSafetyMultiplier: 0,
          diskSpaceSafetyFloorBytes: 0,
          migrate: async () => applyV1ToV2Migration(fx.paths.data),
        }).catch((e: unknown) => e);
        expect((kernelErr as NodeJS.ErrnoException)?.code).toBe("ENOSPC");
        await assertNoTornJsonArtifacts(fx.paths);
        await assertNoLeftoverStagingOrRestoring(fx.paths.data);
        expect(inspectDb(fx.dbPath)).toMatchObject({ integrity: "ok", userVersion: 1, docCount: 25 });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
      } finally {
        await exfat.detach();
      }

      // 2. APFS loop volume (CoW reflink): snapshot a 6 MiB DB when < 5 MiB free (CoW succeeds!), then hit real kernel ENOSPC during SQLite migration and roll back cleanly!
      const apfs = await createMacLoopVolume("APFSChaos", "APFS", 16);
      try {
        // Put state/logs on host tmpdir (just like real ~/Library/Application Support) while data lives on tight APFS volume.
        const apfsDataRoot = path.join(apfs.mountPoint, "app");
        const fx = await seedFixture(apfsDataRoot, { extraBytes: 6 * 1024 * 1024 });
        const hostState = path.join(root, "apfs-host-state");
        const hostLogs = path.join(root, "apfs-host-logs");
        fx.paths.state = hostState;
        fx.paths.logs = hostLogs;

        const probe = await probeCowReflink(migrationBackupsDir(fx.paths.data));
        expect(probe.supported).toBe(true);

        // Fill APFS volume leaving ~3 MiB free (smaller than the 6 MiB DB! Only true CoW can snapshot!).
        const filler = path.join(apfs.mountPoint, "filler.bin");
        const st = fsSync.statfsSync(apfs.mountPoint);
        const freeBytes = Number(BigInt(st.bavail) * BigInt(st.bsize));
        const fillSize = Math.max(0, freeBytes - 3 * 1024 * 1024);
        if (fillSize > 0) await fs.writeFile(filler, Buffer.alloc(fillSize, 0xaa));

        const res = await runGuardedMigration({
          app: "study",
          paths: fx.paths,
          contract: fx.contract,
          fromVersion: "1.0.0",
          toVersion: "1.1.0",
          migrate: async ({ dataDir }) => {
            // Write large SQLite rows until the 16 MiB APFS volume hits real kernel ENOSPC / SQLITE_FULL!
            const db = new DatabaseSync(path.join(dataDir, "study.sqlite"));
            try {
              db.exec("ALTER TABLE documents ADD COLUMN migrated_v2 INTEGER NOT NULL DEFAULT 1;");
              const bigChunk = Buffer.alloc(512 * 1024, 0xee);
              const stmt = db.prepare("INSERT INTO blobs (id, payload) VALUES (?, ?)");
              for (let i = 1000; i < 1060; i++) {
                stmt.run(i, bigChunk);
              }
            } finally {
              db.close();
            }
          },
        });

        expect(res.manifest.mode).toBe("cow-reflink");
        expect(res.outcome).toBe("rolled_back");
        await assertNoTornJsonArtifacts(fx.paths);
        await assertNoLeftoverStagingOrRestoring(fx.paths.data);
        expect(inspectDb(fx.dbPath)).toMatchObject({ integrity: "ok", userVersion: 1, docCount: 25, hasMigratedColumn: false });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
      } finally {
        await apfs.detach();
      }
    }, 120_000);
  }
});

// ============================================================================
// CHAOS SUITE C — Separate Real OS SIGKILL Child-Process Suite & 1,000-Iteration In-Process Failpoint Fuzzer
// ============================================================================
describe("Chaos Suite C: 11 failpoints, real OS SIGKILL child-process crashes, and 1,000-iteration failpoint-exception fuzzer", () => {
  it("recovers deterministically across all 11 failpoint barriers including double-crash mid-rollback", async () => {
    expect(FAILPOINT_BARRIERS).toHaveLength(11);

    for (const barrier of FAILPOINT_BARRIERS) {
      const fx = await seedFixture(path.join(root, `fp-${barrier}`));
      const isRollbackBarrier = barrier === "FP_DURING_ROLLBACK_COPY" || barrier === "FP_BEFORE_ROLLBACK_COMPLETE";

      const caught = await runGuardedMigration({
        app: "study",
        paths: fx.paths,
        contract: fx.contract,
        fromVersion: "1.0.0",
        toVersion: "1.1.0",
        forceStreamingFallback: true,
        onFailpoint: (hit) => {
          if (hit === barrier) throw new MigrationFailpointError(hit);
        },
        migrate: async ({ dataDir }) => {
          await applyV1ToV2Migration(dataDir);
          if (isRollbackBarrier) throw new Error("force rollback to hit rollback failpoint");
        },
      }).catch((e: unknown) => e);

      expect(caught).toBeInstanceOf(MigrationFailpointError);
      expect((caught as MigrationFailpointError).failpoint).toBe(barrier);

      // Boot recovery after crash:
      const recovered = await recoverPendingMigrationOnBoot({
        app: "study",
        paths: fx.paths,
        forceStreamingFallback: true,
      });

      await assertNoTornJsonArtifacts(fx.paths);
      await assertNoLeftoverStagingOrRestoring(fx.paths.data);
      const dbState = inspectDb(fx.dbPath);
      expect(dbState.integrity).toBe("ok");

      if (barrier === "FP_BEFORE_COMMIT_CLEANUP") {
        expect(recovered.outcome).toBe("committed");
        expect(dbState).toEqual({ integrity: "ok", userVersion: 2, docCount: 26, hasMigratedColumn: true });
      } else if (
        barrier === "FP_BEFORE_WAL_TRUNCATE" ||
        barrier === "FP_AFTER_WAL_TRUNCATE" ||
        barrier === "FP_DURING_SNAPSHOT_COPY" ||
        barrier === "FP_BEFORE_MANIFEST_COMMIT" ||
        barrier === "FP_BEFORE_SNAPSHOT_RENAME" ||
        barrier === "FP_AFTER_SNAPSHOT_READY"
      ) {
        expect(["none", "aborted_pre_migration"]).toContain(recovered.outcome);
        expect(dbState).toEqual({ integrity: "ok", userVersion: 1, docCount: 25, hasMigratedColumn: false });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
      } else {
        // migrating, verifying, or double-crash during rolling_back:
        expect(recovered.outcome).toBe(isRollbackBarrier ? "auto_fallback_prev" : "rolled_back");
        expect(dbState).toEqual({ integrity: "ok", userVersion: 1, docCount: 25, hasMigratedColumn: false });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
        expect(await computeFileSha256(fx.note1Path)).toBe(fx.preDigests["notes/welcome.md"]);
        expect(await computeFileSha256(fx.note2Path)).toBe(fx.preDigests["notes/nested/topic.md"]);
        expect(await computeFileSha256(fx.settingsPath)).toBe(fx.preDigests["settings.json"]);
      }
    }
  }, 120_000);

  it("recovers from real OS SIGKILL child-process crashes including double-SIGKILL mid-rollback (separate from failpoint-exception fuzzer)", async () => {
    // Ensure compiled dist/index.js exists for standalone child node processes.
    expect(fsSync.existsSync(DIST_INDEX)).toBe(true);

    const runnerScript = path.join(root, "sigkill-worker.mjs");
    await fs.writeFile(
      runnerScript,
      `
import fs from "node:fs/promises";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { runGuardedMigration, recoverPendingMigrationOnBoot, STORAGE_CONTRACT_FORMAT } from ${JSON.stringify(pathToFileURL(DIST_INDEX).href)};

const mode = process.argv[2];
const baseDir = process.argv[3];
const killBarrier = process.argv[4];
const paths = {
  data: path.join(baseDir, "data"),
  state: path.join(baseDir, "state"),
  logs: path.join(baseDir, "logs"),
};
const contract = {
  format: STORAGE_CONTRACT_FORMAT,
  app: "study",
  dataSchemaVersion: 2,
  sqliteDatabases: [{ path: "study.sqlite", userVersion: 2 }],
  noteFormatVersion: 1,
  backupGlobs: ["study.sqlite", "settings.json", "notes/**"],
  excludeGlobs: [".backups/**"],
};

const onFailpoint = (hit) => {
  if (hit === killBarrier) {
    process.kill(process.pid, "SIGKILL");
  }
};

if (mode === "migrate") {
  await runGuardedMigration({
    app: "study",
    paths,
    contract,
    fromVersion: "1.0.0",
    toVersion: "1.1.0",
    forceStreamingFallback: true,
    onFailpoint,
    migrate: async ({ dataDir }) => {
      const db = new DatabaseSync(path.join(dataDir, "study.sqlite"));
      try {
        db.exec("PRAGMA journal_mode = WAL; BEGIN IMMEDIATE;");
        db.exec("ALTER TABLE documents ADD COLUMN migrated_v2 INTEGER NOT NULL DEFAULT 1;");
        db.exec("INSERT INTO documents (id, slug, body, migrated_v2) VALUES (100, 'migrated-marker', 'v2 row', 1);");
        db.exec("PRAGMA user_version = 2; COMMIT;");
      } finally {
        db.close();
      }
      await fs.writeFile(path.join(dataDir, "notes", "welcome.md"), "# Welcome v2\\n");
    },
  });
} else if (mode === "recover") {
  await recoverPendingMigrationOnBoot({
    app: "study",
    paths,
    forceStreamingFallback: true,
    onFailpoint,
  });
}
`,
    );

    const runKilledChild = (args: string[]) =>
      new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve, reject) => {
        const child = spawn(process.execPath, [runnerScript, ...args], { stdio: "ignore" });
        child.on("error", reject);
        child.on("exit", (code, signal) => resolve({ code, signal }));
      });

    const sigkillBarriers: FailpointBarrier[] = [
      "FP_DURING_SNAPSHOT_COPY",
      "FP_BEFORE_SNAPSHOT_RENAME",
      "FP_DURING_MIGRATION",
      "FP_BEFORE_VERIFY",
      "FP_BEFORE_COMMIT_CLEANUP",
    ];

    let realSigkillProcessKills = 0;
    let realSigkillDoubleKillCases = 0;

    for (const barrier of sigkillBarriers) {
      const base = path.join(root, `sigkill-${barrier}`);
      const fx = await seedFixture(base);
      const exit = await runKilledChild(["migrate", base, barrier]);
      expect(exit.signal === "SIGKILL" || exit.code !== 0).toBe(true);
      realSigkillProcessKills += 1;

      // For migrating/verifying, ALSO test a REAL second SIGKILL mid-rollback before clean recovery!
      if (barrier === "FP_DURING_MIGRATION" || barrier === "FP_BEFORE_VERIFY") {
        const secondKill = await runKilledChild(["recover", base, "FP_DURING_ROLLBACK_COPY"]);
        expect(secondKill.signal === "SIGKILL" || secondKill.code !== 0).toBe(true);
        realSigkillProcessKills += 1;
        realSigkillDoubleKillCases += 1;
      }

      const recovered = await recoverPendingMigrationOnBoot({
        app: "study",
        paths: fx.paths,
        forceStreamingFallback: true,
      });
      await assertNoTornJsonArtifacts(fx.paths);
      await assertNoLeftoverStagingOrRestoring(fx.paths.data);
      const dbState = inspectDb(fx.dbPath);
      expect(dbState.integrity).toBe("ok");

      if (barrier === "FP_BEFORE_COMMIT_CLEANUP") {
        expect(recovered.outcome).toBe("committed");
        expect(dbState).toEqual({ integrity: "ok", userVersion: 2, docCount: 26, hasMigratedColumn: true });
      } else if (barrier === "FP_DURING_MIGRATION" || barrier === "FP_BEFORE_VERIFY") {
        expect(recovered.outcome).toBe("auto_fallback_prev");
        expect(recovered.journal?.bootFailureCount).toBeGreaterThanOrEqual(2);
        expect(dbState).toEqual({ integrity: "ok", userVersion: 1, docCount: 25, hasMigratedColumn: false });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
      } else {
        expect(["none", "aborted_pre_migration"]).toContain(recovered.outcome);
        expect(dbState).toEqual({ integrity: "ok", userVersion: 1, docCount: 25, hasMigratedColumn: false });
        expect(await computeFileSha256(fx.dbPath)).toBe(fx.preDigests["study.sqlite"]);
      }
    }

    expect(realSigkillProcessKills).toBe(7);
    expect(realSigkillDoubleKillCases).toBe(2);
  }, 120_000);

  it("passes 1,000-iteration in-process failpoint-exception crash & double-crash fuzzer (60 hardware fsync + 940 counted-durability-hook; distinct from SIGKILL suite)", async () => {
    const TOTAL_FAILPOINT_ITERATIONS = 1_000;
    const HARDWARE_FSYNC_ITERATIONS = 60;
    const TOTAL_ITERATIONS = TOTAL_FAILPOINT_ITERATIONS;
    const CONCURRENCY = process.platform === "win32" ? 4 : 16;
    const rand = makeSeededPrng(0x2027_0101);
    const primaryBarriers: FailpointBarrier[] = [
      "FP_BEFORE_WAL_TRUNCATE",
      "FP_AFTER_WAL_TRUNCATE",
      "FP_DURING_SNAPSHOT_COPY",
      "FP_BEFORE_MANIFEST_COMMIT",
      "FP_BEFORE_SNAPSHOT_RENAME",
      "FP_AFTER_SNAPSHOT_READY",
      "FP_DURING_MIGRATION",
      "FP_BEFORE_VERIFY",
      "FP_BEFORE_COMMIT_CLEANUP",
    ];
    const rollbackBarriers: FailpointBarrier[] = ["FP_DURING_ROLLBACK_COPY", "FP_BEFORE_ROLLBACK_COMPLETE"];

    // Create one pristine template directory once, then seed isolated slot dirs for 1,000 real SQLite WAL runs.
    const templateBase = path.join(root, "fuzz-template");
    const templateFx = await seedFixture(templateBase);
    const templateDbBuf = await fs.readFile(templateFx.dbPath);
    const templateNote1Buf = await fs.readFile(templateFx.note1Path);
    const templateNote2Buf = await fs.readFile(templateFx.note2Path);
    const templateSettingsBuf = await fs.readFile(templateFx.settingsPath);
    const contract = makeContract(2);

    // Pre-probe CoW once so we can interleave real CoW runs alongside streaming runs.
    const probeDir = path.join(root, "fuzz-cow-probe");
    await fs.mkdir(probeDir, { recursive: true });
    const hostCowSupported = (await probeCowReflink(migrationBackupsDir(probeDir))).supported;

    // Pre-generate all 1,000 scenario plans deterministically from the seeded PRNG before running worker slots.
    interface FuzzPlan {
      index: number;
      injectLiveWal: boolean;
      useCow: boolean;
      chosenBarrier: FailpointBarrier;
      targetCopyIndex: number;
      shouldDoubleCrash: boolean;
      shouldTripleCrash: boolean;
      rbBarrier: FailpointBarrier;
      rbFileIdx: number;
    }

    const plans: FuzzPlan[] = [];
    for (let i = 0; i < TOTAL_ITERATIONS; i++) {
      const roll = rand();
      const chosenBarrier: FailpointBarrier =
        roll < 0.35
          ? roll < 0.18
            ? "FP_DURING_MIGRATION"
            : "FP_BEFORE_VERIFY"
          : primaryBarriers[Math.floor(rand() * primaryBarriers.length)]!;
      const targetCopyIndex = Math.floor(rand() * 4);
      const shouldDoubleCrash =
        (chosenBarrier === "FP_DURING_MIGRATION" || chosenBarrier === "FP_BEFORE_VERIFY") && rand() < 0.85;
      const shouldTripleCrash = shouldDoubleCrash && rand() < 0.15;
      const rbBarrier = rollbackBarriers[Math.floor(rand() * rollbackBarriers.length)]!;
      const rbFileIdx = Math.floor(rand() * 4);
      plans.push({
        index: i,
        injectLiveWal: i % 10 === 0,
        useCow: hostCowSupported && i % 25 === 0,
        chosenBarrier,
        targetCopyIndex,
        shouldDoubleCrash,
        shouldTripleCrash,
        rbBarrier,
        rbFileIdx,
      });
    }

    let convergedOld = 0;
    let convergedNew = 0;
    let failpointExceptionDoubleCrashCount = 0;
    let hardwareFsyncIterations = 0;
    let countedDurabilityHookIterations = 0;
    let cowIterations = 0;
    let streamingIterations = 0;
    let durabilitySyncCalls = 0;
    let dirSyncCalls = 0;
    let nextPlanIndex = 0;

    // First 60 iterations run full hardware fsync(); remaining 940 iterations still execute real node:sqlite WAL,
    // real filesystem writes/renames/deletes, real SHA-256 verification, and assert every sync() + fsyncDirectory()
    // call occurs while eliding redundant SSD cache flushes so 1,000 real iterations complete in seconds.
    const countedFastFsOps: Partial<MigrationFsOps> = {
      open: async (filePath, flags, mode) => {
        const handle = await fs.open(filePath, flags, mode);
        const proxied = new Proxy(handle, {
          get(target, prop, receiver) {
            if (prop === "sync") {
              return async () => {
                durabilitySyncCalls += 1;
              };
            }
            const val = Reflect.get(target, prop, receiver);
            return typeof val === "function" ? val.bind(target) : val;
          },
        });
        return proxied;
      },
      fsyncDirectory: async () => {
        dirSyncCalls += 1;
      },
    };

    async function runSlotWorker(slotId: number): Promise<void> {
      const iterBase = path.join(root, `fuzz-slot-${slotId}`);
      const iterPaths = {
        data: path.join(iterBase, "data"),
        state: path.join(iterBase, "state"),
        logs: path.join(iterBase, "logs"),
      };
      const iterDb = path.join(iterPaths.data, "study.sqlite");
      const iterNote1 = path.join(iterPaths.data, "notes", "welcome.md");
      const iterNote2 = path.join(iterPaths.data, "notes", "nested", "topic.md");
      const iterSettings = path.join(iterPaths.data, "settings.json");

      for (;;) {
        const plan = plans[nextPlanIndex++];
        if (!plan) return;

        await fs.rm(iterBase, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
        await fs.mkdir(path.join(iterPaths.data, "notes", "nested"), { recursive: true });
        await fs.mkdir(iterPaths.state, { recursive: true });
        await fs.mkdir(iterPaths.logs, { recursive: true });
        await fs.writeFile(iterDb, templateDbBuf);
        await fs.writeFile(iterNote1, templateNote1Buf);
        await fs.writeFile(iterNote2, templateNote2Buf);
        await fs.writeFile(iterSettings, templateSettingsBuf);

        let expectedPreDbSha = templateFx.preDigests["study.sqlite"]!;
        let expectedOldDocCount = 25;
        if (plan.injectLiveWal) {
          const walDb = new DatabaseSync(iterDb);
          try {
            walDb.exec("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;");
            walDb.exec("INSERT INTO documents (id, slug, body) VALUES (26, 'wal-live', 'live wal row');");
          } finally {
            walDb.close();
          }
          expectedOldDocCount = 26;
          expectedPreDbSha = "";
        }

        if (plan.useCow) cowIterations += 1;
        else streamingIterations += 1;

        const fsOps = plan.index < HARDWARE_FSYNC_ITERATIONS ? undefined : countedFastFsOps;
        if (plan.index < HARDWARE_FSYNC_ITERATIONS) hardwareFsyncIterations += 1;
        else countedDurabilityHookIterations += 1;

        // Crash 1: during guarded migration.
        await runGuardedMigration({
          app: "study",
          paths: iterPaths,
          contract,
          fromVersion: "1.0.0",
          toVersion: "1.1.0",
          skipAppLock: true,
          forceStreamingFallback: !plan.useCow,
          fsOps,
          onFailpoint: (hit, ctx) => {
            if (hit !== plan.chosenBarrier) return;
            if (hit === "FP_DURING_SNAPSHOT_COPY" && ctx?.fileIndex !== undefined && ctx.fileIndex < plan.targetCopyIndex) {
              return;
            }
            throw new MigrationFailpointError(hit);
          },
          migrate: async ({ dataDir }) => applyV1ToV2Migration(dataDir),
        }).catch((err: unknown) => {
          if (!(err instanceof MigrationFailpointError)) throw err;
        });

        // Crash 2 (double-crash mid-rollback!) on >= 200 runs:
        if (plan.shouldDoubleCrash) {
          failpointExceptionDoubleCrashCount += 1;
          await recoverPendingMigrationOnBoot({
            app: "study",
            paths: iterPaths,
            skipAppLock: true,
            forceStreamingFallback: !plan.useCow,
            fsOps,
            onFailpoint: (hit, ctx) => {
              if (hit !== plan.rbBarrier) return;
              if (hit === "FP_DURING_ROLLBACK_COPY" && ctx?.fileIndex !== undefined && ctx.fileIndex < plan.rbFileIdx) {
                return;
              }
              throw new MigrationFailpointError(hit);
            },
          }).catch((err: unknown) => {
            if (!(err instanceof MigrationFailpointError)) throw err;
          });

          // Optional Crash 3 (triple-crash mid-rollback!):
          if (plan.shouldTripleCrash) {
            await recoverPendingMigrationOnBoot({
              app: "study",
              paths: iterPaths,
              skipAppLock: true,
              forceStreamingFallback: !plan.useCow,
              fsOps,
              onFailpoint: (hit) => {
                if (hit === "FP_BEFORE_ROLLBACK_COMPLETE") throw new MigrationFailpointError(hit);
              },
            }).catch((err: unknown) => {
              if (!(err instanceof MigrationFailpointError)) throw err;
            });
          }
        }

        // Final clean recovery boot:
        const finalRecovery = await recoverPendingMigrationOnBoot({
          app: "study",
          paths: iterPaths,
          skipAppLock: true,
          forceStreamingFallback: !plan.useCow,
          fsOps,
        });

        await assertNoTornJsonArtifacts(iterPaths);
        await assertNoLeftoverStagingOrRestoring(iterPaths.data);

        const dbState = inspectDb(iterDb);
        expect(dbState.integrity).toBe("ok");

        if (dbState.userVersion === 2) {
          expect(finalRecovery.outcome).toBe("committed");
          expect(dbState.hasMigratedColumn).toBe(true);
          expect(dbState.docCount).toBe(expectedOldDocCount + 1);
          expect(await fs.readFile(iterNote1, "utf8")).toContain("Welcome v2");
          convergedNew += 1;
        } else {
          expect(dbState.userVersion).toBe(1);
          expect(dbState.hasMigratedColumn).toBe(false);
          expect(dbState.docCount).toBe(expectedOldDocCount);
          if (expectedPreDbSha.length > 0) {
            expect(await computeFileSha256(iterDb)).toBe(expectedPreDbSha);
          }
          expect(await computeFileSha256(iterNote1)).toBe(templateFx.preDigests["notes/welcome.md"]);
          expect(await computeFileSha256(iterNote2)).toBe(templateFx.preDigests["notes/nested/topic.md"]);
          expect(await computeFileSha256(iterSettings)).toBe(templateFx.preDigests["settings.json"]);
          if (plan.shouldDoubleCrash) {
            expect(finalRecovery.outcome).toBe("auto_fallback_prev");
            expect(finalRecovery.journal?.bootFailureCount).toBeGreaterThanOrEqual(2);
          }
          convergedOld += 1;
        }
      }
    }

    await Promise.all(Array.from({ length: CONCURRENCY }, (_, idx) => runSlotWorker(idx)));

    expect(convergedOld + convergedNew).toBe(TOTAL_FAILPOINT_ITERATIONS);
    expect(hardwareFsyncIterations).toBe(HARDWARE_FSYNC_ITERATIONS);
    expect(countedDurabilityHookIterations).toBe(TOTAL_FAILPOINT_ITERATIONS - HARDWARE_FSYNC_ITERATIONS);
    expect(failpointExceptionDoubleCrashCount).toBeGreaterThanOrEqual(200);
    expect(convergedOld).toBeGreaterThan(0);
    expect(convergedNew).toBeGreaterThan(0);
    expect(cowIterations + streamingIterations).toBe(TOTAL_FAILPOINT_ITERATIONS);
    expect(durabilitySyncCalls).toBeGreaterThan(5_000);
    expect(dirSyncCalls).toBeGreaterThan(5_000);
  }, 180_000);
});

// ============================================================================
// CHAOS SUITE D — Lock Contention & Large Sparse CoW Reflink (< 50 ms) Benchmark
// ============================================================================
describe("Chaos Suite D: SQLite/App lock contention and multi-GB sparse CoW < 50 ms benchmark", () => {
  it("aborts cleanly with MigrationLockBusyError and zero mutations under persistent concurrent SQLite write lock", async () => {
    const fx = await seedFixture(path.join(root, "lock-persistent"));
    // Hold an exclusive/immediate write transaction on a second SQLite connection!
    const blocker = new DatabaseSync(fx.dbPath);
    blocker.exec("BEGIN IMMEDIATE; INSERT INTO documents (id, slug, body) VALUES (500, 'locked', 'held');");

    let migrateRan = false;
    try {
      const err = await runGuardedMigration({
        app: "study",
        paths: fx.paths,
        contract: fx.contract,
        fromVersion: "1.0.0",
        toVersion: "1.1.0",
        sqliteBusyTimeoutMs: 40,
        lockRetryDelaysMs: [40, 80, 120],
        migrate: async () => {
          migrateRan = true;
        },
      }).catch((e: unknown) => e);

      expect(err).toBeInstanceOf(MigrationLockBusyError);
      const busy = err as MigrationLockBusyError;
      expect(busy.code).toBe("migration_lock_busy");
      expect(busy.attempts).toBe(4);
      expect(migrateRan).toBe(false);
      expect(await readMigrationJournal(migrationJournalPath(fx.paths.state))).toBeNull();
      expect(await fs.readdir(migrationBackupsDir(fx.paths.data)).catch(() => [])).toEqual([]);
    } finally {
      blocker.exec("ROLLBACK;");
      blocker.close();
    }

    expect(inspectDb(fx.dbPath)).toEqual({ integrity: "ok", userVersion: 1, docCount: 25, hasMigratedColumn: false });
  });

  it("retries and succeeds cleanly when a transient SQLite write lock releases mid-backoff", async () => {
    const fx = await seedFixture(path.join(root, "lock-transient"));
    const blocker = new DatabaseSync(fx.dbPath);
    blocker.exec("BEGIN IMMEDIATE; INSERT INTO documents (id, slug, body) VALUES (501, 'transient', 'releasing');");

    const releaseTimer = setTimeout(() => {
      try {
        blocker.exec("COMMIT;");
      } finally {
        blocker.close();
      }
    }, 140);

    try {
      const res = await runGuardedMigration({
        app: "study",
        paths: fx.paths,
        contract: fx.contract,
        fromVersion: "1.0.0",
        toVersion: "1.1.0",
        sqliteBusyTimeoutMs: 50,
        lockRetryDelaysMs: [80, 150, 300],
        migrate: async ({ dataDir }) => applyV1ToV2Migration(dataDir),
      });
      expect(res.outcome).toBe("committed");
      expect(inspectDb(fx.dbPath)).toEqual({ integrity: "ok", userVersion: 2, docCount: 27, hasMigratedColumn: true });
    } finally {
      clearTimeout(releaseTimer);
      try {
        blocker.close();
      } catch {
        // Already closed.
      }
    }
  });

  it("aborts cleanly with MigrationLockBusyError when acquireAppLock is held by another active holder", async () => {
    const fx = await seedFixture(path.join(root, "applock-busy"));
    const existingLock = await acquireAppLock({ app: "study", data: fx.paths.data, state: fx.paths.state });
    try {
      const err = await runGuardedMigration({
        app: "study",
        paths: fx.paths,
        contract: fx.contract,
        fromVersion: "1.0.0",
        toVersion: "1.1.0",
        migrate: async () => applyV1ToV2Migration(fx.paths.data),
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(MigrationLockBusyError);
      expect((err as MigrationLockBusyError).code).toBe("migration_lock_busy");
      expect(await readMigrationJournal(migrationJournalPath(fx.paths.state))).toBeNull();
    } finally {
      await existingLock.release();
    }
  });

  it("snapshots and restores a 2 GiB sparse SQLite catalog in < 50 ms on CoW filesystems (APFS/Btrfs/XFS)", async () => {
    const dataDir = path.join(root, "large-sparse", "data");
    await fs.mkdir(dataDir, { recursive: true });

    const cow = await probeCowReflink(migrationBackupsDir(dataDir));
    if (!cow.supported) {
      // Non-CoW CI host (for example ext4 or standard NTFS): skip CoW < 50 ms assertion cleanly.
      return;
    }

    const dbPath = path.join(dataDir, "photos.sqlite");
    const db = new DatabaseSync(dbPath);
    try {
      db.exec("PRAGMA journal_mode = WAL; PRAGMA user_version = 13;");
      db.exec("CREATE TABLE assets (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO assets VALUES (1, 'sunset.jpg');");
    } finally {
      db.close();
    }

    // Expand to a 2 GiB sparse SQLite file (consumes ~8 KiB of physical SSD blocks on APFS!).
    const TWO_GIB = 2 * 1024 * 1024 * 1024;
    const fd = fsSync.openSync(dbPath, "r+");
    try {
      fsSync.ftruncateSync(fd, TWO_GIB);
    } finally {
      fsSync.closeSync(fd);
    }

    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "photos",
      dataSchemaVersion: 14,
      sqliteDatabases: [{ path: "photos.sqlite", userVersion: 14 }],
      noteFormatVersion: 0,
      backupGlobs: ["photos.sqlite"],
      excludeGlobs: [".backups/**"],
    };

    const t0 = performance.now();
    const snap = await createMigrationSnapshot({
      app: "photos",
      dataDir,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
    });
    const snapshotMs = performance.now() - t0;

    expect(snap.mode).toBe("cow-reflink");
    expect(snap.manifest.totalBytes).toBe(TWO_GIB);
    expect(snap.manifest.files).toHaveLength(1);
    expect(snap.manifest.files[0]).toMatchObject({
      relativePath: "photos.sqlite",
      kind: "sqlite",
      sizeBytes: TWO_GIB,
      sha256: null,
      cowReflink: true,
    });
    expect(snap.manifest.files[0]!.sqliteMeta).toMatchObject({
      userVersion: 13,
      pageSize: 4096,
    });
    expect(snapshotMs).toBeLessThan(50);

    // Physical disk footprint of the cloned 2 GiB file must remain tiny (< 10 MiB; ~8 KiB on APFS).
    const clonedStat = await fs.stat(path.join(snap.snapshotDir, "photos.sqlite"));
    expect(clonedStat.size).toBe(TWO_GIB);
    expect(clonedStat.blocks * 512).toBeLessThan(10 * 1024 * 1024);

    // Restore must also complete in < 50 ms on CoW and verify SQLite header + sampled blocks + integrity!
    const r0 = performance.now();
    const restored = await restoreMigrationSnapshot({
      dataDir,
      snapshotDir: snap.snapshotDir,
    });
    const restoreMs = performance.now() - r0;
    expect(restored.mode).toBe("cow-reflink");
    expect(restored.restoredFiles).toEqual(["photos.sqlite"]);
    expect(restoreMs).toBeLessThan(50);

    const checkDb = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const res = checkDb.prepare("PRAGMA integrity_check").get() as Record<string, unknown>;
      expect(Object.values(res)[0]).toBe("ok");
      expect(Number((checkDb.prepare("PRAGMA user_version").get() as { user_version: number }).user_version)).toBe(13);
    } finally {
      checkDb.close();
    }
  }, 15_000);
});
