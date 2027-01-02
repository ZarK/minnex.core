import { DatabaseSync } from "node:sqlite";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  DEFAULT_SQLITE_FULL_QUICK_CHECK_THRESHOLD_BYTES,
  MIGRATION_JOURNAL_FORMAT,
  MigrationCancelledError,
  MigrationFailpointError,
  MigrationInsufficientDiskSpaceError,
  MigrationSchemaError,
  MigrationSnapshot,
  MigrationSnapshotCorruptError,
  MigrationVerificationError,
  SNAPSHOT_MANIFEST_FORMAT,
  STORAGE_CONTRACT_FORMAT,
  StorageContractError,
  acknowledgeRolledBackMigration,
  checkpointSqliteDatabase,
  computeFileSha256,
  contractSchemaVersions,
  createMigrationSnapshot,
  deleteCommittedMigrationBackups,
  deleteMigrationJournal,
  fsyncDirectory,
  listMigrationBackups,
  matchRelativeGlob,
  migrationBackupsDir,
  migrationJournalPath,
  parseMigrationJournal,
  parseSnapshotManifest,
  parseStorageContract,
  probeCowReflink,
  pruneCommittedMigrationBackups,
  readMigrationJournal,
  readMigrationJournalSync,
  readSnapshotManifest,
  readSnapshotManifestSync,
  readSqliteFileMeta,
  readStorageContract,
  readStorageContractSync,
  recoverPendingMigrationOnBoot,
  resolveBackupTargets,
  restoreMigrationSnapshot,
  runGuardedMigration,
  snapshotManifestPath,
  writeFileDurable,
  writeJsonAtomic,
  writeMigrationJournal,
  writeSnapshotManifest,
  writeStorageContract,
  type MigrationFsOps,
  type MigrationJournal,
  type MigrationSnapshotProgress,
  type SnapshotManifest,
  type StorageContract,
} from "../src/index.js";

let root: string;

beforeEach(async () => {
  root = await fs.mkdtemp(path.join(os.tmpdir(), "minnex-mig-unit-"));
});

afterEach(async () => {
  await fs.rm(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
});

function makePaths(sub = "app") {
  const base = path.join(root, sub);
  return {
    data: path.join(base, "data"),
    state: path.join(base, "state"),
    logs: path.join(base, "logs"),
  };
}

function createSampleWalDb(dbPath: string, userVersion: number, rows: Array<[number, string]>): void {
  fsSync.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`PRAGMA journal_mode = WAL; PRAGMA user_version = ${userVersion};`);
    db.exec("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, title TEXT NOT NULL);");
    const stmt = db.prepare("INSERT OR REPLACE INTO notes (id, title) VALUES (?, ?)");
    for (const [id, title] of rows) stmt.run(id, title);
  } finally {
    db.close();
  }
}

function readDbState(dbPath: string): { userVersion: number; integrity: string; rows: Array<{ id: number; title: string }> } {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const uv = Number((db.prepare("PRAGMA user_version").get() as { user_version: number }).user_version);
    const ic = String(Object.values(db.prepare("PRAGMA integrity_check").get() as Record<string, unknown>)[0]);
    const rows = db.prepare("SELECT id, title FROM notes ORDER BY id").all() as Array<{ id: number; title: string }>;
    return { userVersion: uv, integrity: ic, rows };
  } finally {
    db.close();
  }
}

describe("wire schemas and durable atomic JSON writes", () => {
  it("validates and round-trips minnex.storage-contract/1", async () => {
    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "photos",
      dataSchemaVersion: 14,
      sqliteDatabases: [{ path: "photos.sqlite", userVersion: 14 }],
      noteFormatVersion: 0,
      backupGlobs: ["photos.sqlite", "settings.json", "notes/**"],
      excludeGlobs: [".backups/**"],
    };
    const file = path.join(root, "storage-contract.json");
    await writeStorageContract(file, contract);
    expect(await readStorageContract(file)).toEqual(contract);
    expect(readStorageContractSync(file)).toEqual(contract);
    expect(contractSchemaVersions(contract)).toEqual({ "photos.sqlite": 14 });

    expect(() => parseStorageContract({ ...contract, extra: true })).toThrow(StorageContractError);
    expect(() => parseStorageContract({ ...contract, format: "wrong/1" })).toThrow(StorageContractError);
    expect(() => parseStorageContract({ ...contract, app: "Photos-Bad" })).toThrow(StorageContractError);
    expect(() => parseStorageContract({ ...contract, dataSchemaVersion: -1 })).toThrow(StorageContractError);
    expect(() => parseStorageContract({ ...contract, sqliteDatabases: [{ path: "../escape.sqlite", userVersion: 1 }] })).toThrow(
      StorageContractError,
    );
    expect(() => parseStorageContract({ ...contract, sqliteDatabases: [{ path: "/abs.sqlite", userVersion: 1 }] })).toThrow(
      StorageContractError,
    );
    expect(() =>
      parseStorageContract({
        ...contract,
        sqliteDatabases: [
          { path: "dup.sqlite", userVersion: 1 },
          { path: "dup.sqlite", userVersion: 2 },
        ],
      }),
    ).toThrow(StorageContractError);
  });

  it("validates and round-trips minnex.migration-journal/1 and minnex.snapshot-manifest/1", async () => {
    const journal: MigrationJournal = {
      format: MIGRATION_JOURNAL_FORMAT,
      app: "study",
      phase: "migrating",
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      fromSchemaVersions: { "study.sqlite": 4 },
      toSchemaVersions: { "study.sqlite": 5 },
      snapshotDir: "pre-v0.9.7-to-v0.9.8-20270115T180000Z",
      prevBinaryPath: "/Applications/.Minnex Study.app.prev",
      activeBinaryPath: "/Applications/Minnex Study.app",
      snapshotMode: "cow-reflink",
      startedAt: "2027-01-15T18:00:00.000Z",
      updatedAt: "2027-01-15T18:00:01.000Z",
      bootFailureCount: 0,
      failureReason: null,
      rollbackLogPath: null,
    };

    const jFile = migrationJournalPath(path.join(root, "state"));
    expect(await readMigrationJournal(jFile)).toBeNull();
    expect(readMigrationJournalSync(jFile)).toBeNull();
    await writeMigrationJournal(jFile, journal);
    expect(await readMigrationJournal(jFile)).toEqual(journal);
    expect(readMigrationJournalSync(jFile)).toEqual(journal);
    await deleteMigrationJournal(jFile);
    expect(await readMigrationJournal(jFile)).toBeNull();

    expect(() => parseMigrationJournal({ ...journal, extra: 1 })).toThrow(MigrationSchemaError);
    expect(() => parseMigrationJournal({ ...journal, phase: "unknown" })).toThrow(MigrationSchemaError);
    expect(() => parseMigrationJournal({ ...journal, snapshotDir: "../outside" })).toThrow(MigrationSchemaError);
    expect(() => parseMigrationJournal({ ...journal, bootFailureCount: -1 })).toThrow(MigrationSchemaError);
    expect(() => parseMigrationJournal({ ...journal, startedAt: "not-a-date" })).toThrow(MigrationSchemaError);

    const manifest: SnapshotManifest = {
      format: SNAPSHOT_MANIFEST_FORMAT,
      app: "study",
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      createdAt: "2027-01-15T18:00:00.000Z",
      mode: "cow-reflink",
      totalBytes: 4096,
      files: [
        {
          relativePath: "study.sqlite",
          kind: "sqlite",
          sizeBytes: 4096,
          mode: 0o644,
          sha256: "a".repeat(64),
          cowReflink: true,
          sqliteMeta: {
            userVersion: 4,
            pageSize: 4096,
            pageCount: 1,
            changeCounter: 2,
            headerSha256: "b".repeat(64),
            sampledBlocksSha256: "c".repeat(64),
          },
        },
      ],
    };
    const mFile = snapshotManifestPath(path.join(root, "snap"));
    await writeSnapshotManifest(mFile, manifest);
    expect(await readSnapshotManifest(mFile)).toEqual(manifest);
    expect(readSnapshotManifestSync(mFile)).toEqual(manifest);

    expect(() => parseSnapshotManifest({ ...manifest, bogus: 1 })).toThrow(MigrationSchemaError);
    expect(() =>
      parseSnapshotManifest({
        ...manifest,
        files: [{ ...manifest.files[0], sha256: "NOT_HEX" }],
      }),
    ).toThrow(MigrationSchemaError);
    expect(() =>
      parseSnapshotManifest({
        ...manifest,
        files: [{ ...manifest.files[0], relativePath: "../bad.sqlite" }],
      }),
    ).toThrow(MigrationSchemaError);
  });

  it("matches relative globs and resolves backup targets while excluding .backups, symlinks, and sidecars", async () => {
    expect(matchRelativeGlob("notes/welcome.md", "notes/**")).toBe(true);
    expect(matchRelativeGlob("notes/a/b/c.md", "notes/**")).toBe(true);
    expect(matchRelativeGlob("a.md", "**/*.md")).toBe(true);
    expect(matchRelativeGlob("dir/a.md", "**/*.md")).toBe(true);
    expect(matchRelativeGlob("collections/x/meta.json", "collections/*/meta.json")).toBe(true);
    expect(matchRelativeGlob("collections/x/y/meta.json", "collections/*/meta.json")).toBe(false);
    expect(matchRelativeGlob("file1.txt", "file?.txt")).toBe(true);
    expect(matchRelativeGlob("dir/a+b(1).json", "dir/a+b(1).json")).toBe(true);

    const dataDir = path.join(root, "data");
    createSampleWalDb(path.join(dataDir, "study.sqlite"), 1, [[1, "alpha"]]);
    await fs.writeFile(path.join(dataDir, "study.sqlite-wal"), "stale-sidecar");
    await fs.writeFile(path.join(dataDir, "study.sqlite-shm"), "stale-shm");
    await fs.writeFile(path.join(dataDir, "settings.json"), '{"theme":"light"}\n');
    await fs.mkdir(path.join(dataDir, "notes", "sub"), { recursive: true });
    await fs.writeFile(path.join(dataDir, "notes", "sub", "one.md"), "# Note 1\n");
    await fs.writeFile(path.join(dataDir, "notes", "sub", "one.md.restoring"), "temp");
    await fs.mkdir(path.join(dataDir, ".backups", "old"), { recursive: true });
    await fs.writeFile(path.join(dataDir, ".backups", "old", "study.sqlite"), "old-backup");
    if (process.platform === "win32") {
      await fs.mkdir(path.join(root, "outside-dir"), { recursive: true });
      await fs.writeFile(path.join(root, "outside-dir", "escape.md"), "secret");
      await fs.symlink(path.join(root, "outside-dir"), path.join(dataDir, "notes", "escape-dir"), "junction");
    } else {
      await fs.writeFile(path.join(root, "outside.md"), "secret");
      await fs.symlink(path.join(root, "outside.md"), path.join(dataDir, "notes", "escape.md"));
    }

    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 1,
      sqliteDatabases: [{ path: "study.sqlite", userVersion: 1 }],
      noteFormatVersion: 1,
      backupGlobs: ["study.sqlite", "settings.json", "notes/**"],
      excludeGlobs: [".backups/**"],
    };

    const targets = await resolveBackupTargets(dataDir, contract);
    expect(targets.map((t) => ({ path: t.relativePath, kind: t.kind }))).toEqual([
      { path: "notes/sub/one.md", kind: "plain" },
      { path: "notes/sub/one.md.restoring", kind: "plain" },
      { path: "settings.json", kind: "plain" },
      { path: "study.sqlite", kind: "sqlite" },
    ]);
  });

  it("writes files durably without leaving temp artifacts and handles directory fsync errors cleanly", async () => {
    const target = path.join(root, "durable", "doc.json");
    await writeJsonAtomic(target, { ok: true });
    expect(JSON.parse(await fs.readFile(target, "utf8"))).toEqual({ ok: true });
    expect(await fs.readdir(path.dirname(target))).toEqual(["doc.json"]);
    await expect(fsyncDirectory(path.dirname(target))).resolves.toBeUndefined();

    // Verify failed write cleans up temp file and preserves prior intact target.
    await expect(
      writeFileDurable(target, "corrupt", {
        fsOps: {
          open: async () => {
            const err = Object.assign(new Error("ENOSPC"), { code: "ENOSPC" });
            throw err;
          },
        },
      }),
    ).rejects.toMatchObject({ code: "ENOSPC" });
    expect(JSON.parse(await fs.readFile(target, "utf8"))).toEqual({ ok: true });
  });
});

describe("MigrationSnapshot engine: Phase B/C, cancellation, rollback, and retention", () => {
  it("runs a full guarded migration from v1 to v2 and commits cleanly", async () => {
    const paths = makePaths("happy");
    const dbPath = path.join(paths.data, "study.sqlite");
    createSampleWalDb(dbPath, 1, [
      [1, "Intro"],
      [2, "Chapter 1"],
    ]);
    await fs.mkdir(path.join(paths.data, "notes"), { recursive: true });
    await fs.writeFile(path.join(paths.data, "notes", "a.md"), "Hello v1\n", { mode: 0o640 });
    await fs.writeFile(path.join(paths.data, "readonly.json"), '{"v":1}\n', {
      mode: process.platform === "win32" ? 0o644 : 0o444,
    });

    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 2,
      sqliteDatabases: [{ path: "study.sqlite", userVersion: 2 }],
      noteFormatVersion: 1,
      backupGlobs: ["study.sqlite", "notes/**", "readonly.json"],
      excludeGlobs: [".backups/**"],
    };

    const result = await MigrationSnapshot.runGuardedMigration({
      app: "study",
      paths,
      contract,
      fromVersion: "0.9.1",
      toVersion: "0.9.2",
      migrate: async ({ dataDir }) => {
        const db = new DatabaseSync(path.join(dataDir, "study.sqlite"));
        try {
          db.exec("ALTER TABLE notes ADD COLUMN migrated INTEGER NOT NULL DEFAULT 1;");
          db.exec("INSERT INTO notes (id, title, migrated) VALUES (3, 'Added in v2', 1);");
          db.exec("PRAGMA user_version = 2;");
        } finally {
          db.close();
        }
        await fs.writeFile(path.join(dataDir, "notes", "a.md"), "Hello v2\n");
      },
      verify: async ({ dataDir }) => {
        const state = readDbState(path.join(dataDir, "study.sqlite"));
        expect(state.userVersion).toBe(2);
        expect(state.rows).toHaveLength(3);
      },
    });

    expect(result.outcome).toBe("committed");
    expect(result.journal.phase).toBe("committed");
    expect(result.journal.fromSchemaVersions).toEqual({ "study.sqlite": 1 });
    expect(result.journal.toSchemaVersions).toEqual({ "study.sqlite": 2, noteFormatVersion: 1 });
    expect(result.rollbackLogPath).toBeNull();
    expect(readDbState(dbPath)).toEqual({
      userVersion: 2,
      integrity: "ok",
      rows: [
        { id: 1, title: "Intro" },
        { id: 2, title: "Chapter 1" },
        { id: 3, title: "Added in v2" },
      ],
    });
    expect(await fs.readFile(path.join(paths.data, "notes", "a.md"), "utf8")).toBe("Hello v2\n");
  });

  it("enforces Phase C pre-flight free space check with zero mutations when insufficient", async () => {
    const paths = makePaths("nospace");
    const dbPath = path.join(paths.data, "photos.sqlite");
    createSampleWalDb(dbPath, 13, [[1, "photo-1"]]);
    const preSha = await computeFileSha256(dbPath);
    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "photos",
      dataSchemaVersion: 14,
      sqliteDatabases: [{ path: "photos.sqlite", userVersion: 14 }],
      noteFormatVersion: 0,
      backupGlobs: ["photos.sqlite"],
      excludeGlobs: [".backups/**"],
    };

    const err = await runGuardedMigration({
      app: "photos",
      paths,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      forceStreamingFallback: true,
      fsOps: {
        statfsSync: () => ({ bavail: 1024, bsize: 4096 }), // 4 MiB available < 100 MiB floor
      },
      migrate: async () => {
        throw new Error("migrate must never run on insufficient disk space");
      },
    }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(MigrationInsufficientDiskSpaceError);
    const spaceErr = err as MigrationInsufficientDiskSpaceError;
    expect(spaceErr.code).toBe("migration_insufficient_disk_space");
    expect(spaceErr.availableBytes).toBe(4 * 1024 * 1024);
    expect(spaceErr.requiredBytes).toBeGreaterThan(104_857_600);
    expect(spaceErr.shortfallBytes).toBe(spaceErr.requiredBytes - spaceErr.availableBytes);
    expect(await readMigrationJournal(migrationJournalPath(paths.state))).toBeNull();
    expect(await computeFileSha256(dbPath)).toBe(preSha);
  });

  it("emits streaming progress events and cancels cleanly before migrating with zero mutations", async () => {
    const paths = makePaths("cancel");
    await fs.mkdir(paths.data, { recursive: true });
    const bigFile = path.join(paths.data, "notes.bin");
    // 1 MiB file copied in 64 KiB chunks so AbortSignal triggers reliably mid-stream.
    const payload = Buffer.alloc(1024 * 1024, 0x33);
    await fs.writeFile(bigFile, payload);
    const preSha = await computeFileSha256(bigFile);
    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 2,
      sqliteDatabases: [],
      noteFormatVersion: 2,
      backupGlobs: ["notes.bin"],
      excludeGlobs: [".backups/**"],
    };

    const controller = new AbortController();
    const events: MigrationSnapshotProgress[] = [];
    let migrateCalled = false;

    const err = await runGuardedMigration({
      app: "study",
      paths,
      contract,
      fromVersion: "0.9.1",
      toVersion: "0.9.2",
      forceStreamingFallback: true,
      streamingChunkBytes: 64 * 1024,
      progressIntervalMs: 0,
      signal: controller.signal,
      onProgress: (progress) => {
        events.push(progress);
        if (progress.copiedBytes >= 256 * 1024) controller.abort();
      },
      migrate: async () => {
        migrateCalled = true;
      },
    }).catch((e: unknown) => e);

    expect(err).toBeInstanceOf(MigrationCancelledError);
    expect((err as MigrationCancelledError).code).toBe("migration_cancelled");
    expect(migrateCalled).toBe(false);
    expect(events.length).toBeGreaterThanOrEqual(2);
    expect(events[0]).toMatchObject({
      phase: "snapshotting",
      mode: "streaming",
      currentFile: "notes.bin",
      cancellable: true,
    });
    expect(await readMigrationJournal(migrationJournalPath(paths.state))).toBeNull();
    const backupsEntries = await fs.readdir(migrationBackupsDir(paths.data)).catch(() => []);
    expect(backupsEntries).toEqual([]);
    expect(await computeFileSha256(bigFile)).toBe(preSha);
  });

  it("rolls back atomically on migration or verification failure, writes sanitized logs, and escalates to auto_fallback_prev", async () => {
    const paths = makePaths("rollback");
    const dbPath = path.join(paths.data, "study.sqlite");
    createSampleWalDb(dbPath, 3, [
      [1, "My Secret Private Diary"],
      [2, "Second row"],
    ]);
    await fs.writeFile(path.join(paths.data, "settings.json"), '{"v":3}\n', { mode: 0o600 });
    const preDbSha = await computeFileSha256(dbPath);
    const preSettingsSha = await computeFileSha256(path.join(paths.data, "settings.json"));

    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 4,
      sqliteDatabases: [{ path: "study.sqlite", userVersion: 4 }],
      noteFormatVersion: 0,
      backupGlobs: ["study.sqlite", "settings.json"],
      excludeGlobs: [".backups/**"],
    };

    const res = await runGuardedMigration({
      app: "study",
      paths,
      contract,
      fromVersion: "0.9.3",
      toVersion: "0.9.4",
      prevBinaryPath: "/Applications/.Minnex Study.app.prev",
      activeBinaryPath: "/Applications/Minnex Study.app",
      migrate: async ({ dataDir }) => {
        const db = new DatabaseSync(path.join(dataDir, "study.sqlite"));
        try {
          db.exec("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;");
          db.exec("DELETE FROM notes; INSERT INTO notes VALUES (99, 'corrupted'); PRAGMA user_version = 4;");
        } finally {
          db.close();
        }
        await fs.writeFile(path.join(dataDir, "settings.json"), '{"v":4}\n');
        throw new Error(`Simulated failure at ${path.join(dataDir, "study.sqlite")}`);
      },
    });

    expect(res.outcome).toBe("rolled_back");
    expect(res.journal.phase).toBe("rolled_back");
    expect(res.journal.bootFailureCount).toBe(1);
    expect(res.rollbackLogPath).not.toBeNull();
    const logText = await fs.readFile(res.rollbackLogPath!, "utf8");
    expect(logText).toContain("app=study");
    expect(logText).toContain("failedPhase=migrating");
    expect(logText).not.toContain("My Secret Private Diary");
    expect(logText).not.toContain(root); // absolute path scrubbed

    // Data must match exact pre-migration state and mode bits.
    expect(await computeFileSha256(dbPath)).toBe(preDbSha);
    expect(await computeFileSha256(path.join(paths.data, "settings.json"))).toBe(preSettingsSha);
    expect(readDbState(dbPath)).toEqual({
      userVersion: 3,
      integrity: "ok",
      rows: [
        { id: 1, title: "My Secret Private Diary" },
        { id: 2, title: "Second row" },
      ],
    });
    if (process.platform !== "win32") {
      expect((await fs.stat(path.join(paths.data, "settings.json"))).mode & 0o777).toBe(0o600);
    }

    // Second boot without acknowledging rolled_back escalates to auto_fallback_prev (bootFailureCount >= 2).
    const boot2 = await recoverPendingMigrationOnBoot({ app: "study", paths });
    expect(boot2.outcome).toBe("auto_fallback_prev");
    expect(boot2.journal?.bootFailureCount).toBe(2);

    expect(await acknowledgeRolledBackMigration(paths.state)).toBe(true);
    expect(await readMigrationJournal(migrationJournalPath(paths.state))).toBeNull();
  });

  it("refuses rollback if snapshot file is tampered before restore without overwriting target", async () => {
    const paths = makePaths("tamper");
    const dbPath = path.join(paths.data, "study.sqlite");
    createSampleWalDb(dbPath, 1, [[1, "original"]]);
    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 2,
      sqliteDatabases: [{ path: "study.sqlite", userVersion: 2 }],
      noteFormatVersion: 0,
      backupGlobs: ["study.sqlite"],
      excludeGlobs: [".backups/**"],
    };

    const snap = await createMigrationSnapshot({
      app: "study",
      dataDir: paths.data,
      contract,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      forceStreamingFallback: true,
    });

    // Tamper with snapshot copy.
    const snapDb = path.join(snap.snapshotDir, "study.sqlite");
    const bytes = await fs.readFile(snapDb);
    bytes[bytes.length - 1] = (bytes[bytes.length - 1]! ^ 0xff) & 0xff;
    await fs.writeFile(snapDb, bytes);

    await expect(
      restoreMigrationSnapshot({
        dataDir: paths.data,
        snapshotDir: snap.snapshotDir,
        forceStreamingFallback: true,
      }),
    ).rejects.toBeInstanceOf(MigrationSnapshotCorruptError);

    // Original target DB was never overwritten by the corrupt file.
    expect(readDbState(dbPath).integrity).toBe("ok");
  });

  it("retains at most 2 committed snapshots, prunes > 30 days, and never deletes uncommitted-journal snapshots", async () => {
    const paths = makePaths("retention");
    const dbPath = path.join(paths.data, "photos.sqlite");
    createSampleWalDb(dbPath, 10, [[1, "img"]]);
    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "photos",
      dataSchemaVersion: 11,
      sqliteDatabases: [{ path: "photos.sqlite", userVersion: 11 }],
      noteFormatVersion: 0,
      backupGlobs: ["photos.sqlite"],
      excludeGlobs: [".backups/**"],
    };

    const dayMs = 86_400_000;
    const baseTime = Date.parse("2027-03-01T12:00:00.000Z");

    const sOldExpired = await createMigrationSnapshot({
      app: "photos",
      dataDir: paths.data,
      contract,
      fromVersion: "0.9.1",
      toVersion: "0.9.2",
      now: () => new Date(baseTime - 45 * dayMs),
    });
    const s3 = await createMigrationSnapshot({
      app: "photos",
      dataDir: paths.data,
      contract,
      fromVersion: "0.9.2",
      toVersion: "0.9.3",
      now: () => new Date(baseTime - 10 * dayMs),
    });
    const s2 = await createMigrationSnapshot({
      app: "photos",
      dataDir: paths.data,
      contract,
      fromVersion: "0.9.3",
      toVersion: "0.9.4",
      now: () => new Date(baseTime - 5 * dayMs),
    });
    const s1 = await createMigrationSnapshot({
      app: "photos",
      dataDir: paths.data,
      contract,
      fromVersion: "0.9.4",
      toVersion: "0.9.5",
      now: () => new Date(baseTime - 1 * dayMs),
    });

    // Reference sOldExpired from an uncommitted journal to prove protection.
    await writeMigrationJournal(migrationJournalPath(paths.state), {
      format: MIGRATION_JOURNAL_FORMAT,
      app: "photos",
      phase: "rolling_back",
      fromVersion: "0.9.1",
      toVersion: "0.9.2",
      fromSchemaVersions: { "photos.sqlite": 10 },
      toSchemaVersions: { "photos.sqlite": 11 },
      snapshotDir: sOldExpired.snapshotName,
      startedAt: new Date(baseTime - 45 * dayMs).toISOString(),
      updatedAt: new Date(baseTime).toISOString(),
      bootFailureCount: 1,
    });

    const listed = await listMigrationBackups({ dataDir: paths.data, stateDir: paths.state });
    expect(listed).toHaveLength(4);
    expect(listed.find((b) => b.name === sOldExpired.snapshotName)?.protected).toBe(true);
    expect(listed.find((b) => b.name === s1.snapshotName)?.protected).toBe(false);

    // Prune: sOldExpired MUST be kept (protected), s1 & s2 kept (2 newest committed), s3 deleted!
    const pruned = await pruneCommittedMigrationBackups({
      dataDir: paths.data,
      stateDir: paths.state,
      now: () => new Date(baseTime),
    });
    expect(pruned.deleted).toEqual([s3.snapshotName]);
    expect(pruned.kept).toEqual([s1.snapshotName, s2.snapshotName, sOldExpired.snapshotName]);

    // Settings -> Storage deleteCommittedMigrationBackups deletes s1 & s2, skips protected sOldExpired!
    const manualDel = await deleteCommittedMigrationBackups({ dataDir: paths.data, stateDir: paths.state });
    expect(manualDel.deleted).toEqual([s1.snapshotName, s2.snapshotName]);
    expect(manualDel.skippedProtected).toEqual([sOldExpired.snapshotName]);

    // Once committed, sOldExpired (> 30 days) is pruned cleanly!
    await writeMigrationJournal(migrationJournalPath(paths.state), {
      format: MIGRATION_JOURNAL_FORMAT,
      app: "photos",
      phase: "committed",
      fromVersion: "0.9.1",
      toVersion: "0.9.2",
      fromSchemaVersions: { "photos.sqlite": 10 },
      toSchemaVersions: { "photos.sqlite": 11 },
      snapshotDir: sOldExpired.snapshotName,
      startedAt: new Date(baseTime - 45 * dayMs).toISOString(),
      updatedAt: new Date(baseTime).toISOString(),
      bootFailureCount: 0,
    });
    const finalPrune = await pruneCommittedMigrationBackups({
      dataDir: paths.data,
      stateDir: paths.state,
      now: () => new Date(baseTime),
    });
    expect(finalPrune.deleted).toEqual([sOldExpired.snapshotName]);
    expect(await listMigrationBackups({ dataDir: paths.data, stateDir: paths.state })).toEqual([]);
  });

  it("extracts accurate SQLite 100-byte header and sampled block hashes", async () => {
    const dbPath = path.join(root, "meta.sqlite");
    createSampleWalDb(dbPath, 42, [[1, "meta"]]);
    const meta = await readSqliteFileMeta(dbPath);
    expect(meta).not.toBeNull();
    expect(meta!.userVersion).toBe(42);
    expect(meta!.pageSize).toBe(4096);
    expect(meta!.pageCount).toBeGreaterThanOrEqual(2);
    expect(meta!.headerSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(meta!.sampledBlocksSha256).toMatch(/^[0-9a-f]{64}$/);

    const plainPath = path.join(root, "plain.txt");
    await fs.writeFile(plainPath, "not sqlite");
    expect(await readSqliteFileMeta(plainPath)).toBeNull();
  });

  async function writeSparseCloneForNonCowHost(src: string, dst: string): Promise<void> {
    const sampleBytes = 65_536;
    const srcHandle = await fs.open(src, "r");
    const dstHandle = await fs.open(dst, "w+");
    try {
      const { size: totalSize } = await srcHandle.stat();
      if (totalSize === 0) return;

      const copyRange = async (offset: number, len: number, skipIfAllZero: boolean) => {
        if (len <= 0) return;
        const buf = Buffer.allocUnsafe(len);
        let total = 0;
        while (total < len) {
          const { bytesRead } = await srcHandle.read(buf, total, len - total, offset + total);
          if (bytesRead === 0) break;
          total += bytesRead;
        }
        if (total === 0) return;
        const slice = buf.subarray(0, total);
        if (skipIfAllZero && !slice.some((b) => b !== 0)) return;
        await dstHandle.write(slice, 0, total, offset);
      };

      const headLen = Math.min(128 * 1024, totalSize);
      await copyRange(0, headLen, false);

      const midOffset = Math.max(0, Math.floor((totalSize - sampleBytes) / 2));
      if (midOffset >= headLen) {
        await copyRange(midOffset, Math.min(sampleBytes, totalSize - midOffset), true);
      }

      const lastOffset = Math.max(0, totalSize - sampleBytes);
      if (lastOffset >= headLen) {
        await copyRange(lastOffset, Math.min(sampleBytes, totalSize - lastOffset), true);
      }

      await dstHandle.truncate(totalSize);
    } finally {
      await dstHandle.close();
      await srcHandle.close();
    }
  }

  async function createSparseLargeSqliteDb(dbPath: string, totalSizeBytes: number, userVersion: number): Promise<void> {
    createSampleWalDb(dbPath, userVersion, [
      [1, "sunset.jpg"],
      [2, "mountain.jpg"],
    ]);
    await checkpointSqliteDatabase(dbPath);
    const fd = fsSync.openSync(dbPath, "r+");
    try {
      fsSync.ftruncateSync(fd, totalSizeBytes);
    } finally {
      fsSync.closeSync(fd);
    }
  }

  function flipByteAt(filePath: string, offset: number, explicitValue?: number): void {
    const fd = fsSync.openSync(filePath, "r+");
    try {
      const buf = Buffer.alloc(1);
      expect(fsSync.readSync(fd, buf, 0, 1, offset)).toBe(1);
      buf[0] = explicitValue !== undefined ? explicitValue : (buf[0]! ^ 0xff) & 0xff;
      fsSync.writeSync(fd, buf, 0, 1, offset);
    } finally {
      fsSync.closeSync(fd);
    }
  }

  it("restores a sparse 300 MiB SQLite DB in < 250 ms and fails closed on header, sampled block, and sqlite_schema corruption", async () => {
    const SPARSE_SIZE_BYTES = 300 * 1024 * 1024; // > 256 MiB default threshold
    const paths = makePaths("large-300m");
    const dbPath = path.join(paths.data, "photos.sqlite");
    await createSparseLargeSqliteDb(dbPath, SPARSE_SIZE_BYTES, 13);

    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "photos",
      dataSchemaVersion: 14,
      sqliteDatabases: [{ path: "photos.sqlite", userVersion: 14 }],
      noteFormatVersion: 0,
      backupGlobs: ["photos.sqlite"],
      excludeGlobs: [".backups/**"],
    };

    const nativeCow = await probeCowReflink(migrationBackupsDir(paths.data));
    const fsOps: Partial<MigrationFsOps> | undefined = nativeCow.supported
      ? undefined
      : {
          copyFileFicloneForce: (src, dst) => writeSparseCloneForNonCowHost(src, dst),
        };

    const snap = await createMigrationSnapshot({
      app: "photos",
      dataDir: paths.data,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      fsOps,
    });

    expect(snap.mode).toBe("cow-reflink");
    expect(snap.manifest.files).toHaveLength(1);
    expect(snap.manifest.files[0]).toMatchObject({
      relativePath: "photos.sqlite",
      sizeBytes: SPARSE_SIZE_BYTES,
      sha256: null,
      cowReflink: true,
    });
    expect(snap.manifest.files[0]!.sqliteMeta?.userVersion).toBe(13);

    // (a) Restore completes in < 250 ms using fast read-only schema check instead of full quick_check.
    const r0 = performance.now();
    const restored = await restoreMigrationSnapshot({
      dataDir: paths.data,
      snapshotDir: snap.snapshotDir,
      fsOps,
    });
    const restoreMs = performance.now() - r0;

    expect(restored.mode).toBe("cow-reflink");
    expect(restored.restoredFiles).toEqual(["photos.sqlite"]);
    expect(restoreMs).toBeLessThan(250);
    expect(readDbState(dbPath).userVersion).toBe(13);

    const snapDb = path.join(snap.snapshotDir, "photos.sqlite");
    const midSampleOffset = Math.floor((SPARSE_SIZE_BYTES - 65_536) / 2) + 128;

    // (b1) Corrupting the 100-byte SQLite header fails closed:
    //      - in snapshot before restore -> MigrationSnapshotCorruptError
    //      - post-copy before rename    -> MigrationVerificationError
    flipByteAt(snapDb, 0);
    try {
      await expect(
        restoreMigrationSnapshot({
          dataDir: paths.data,
          snapshotDir: snap.snapshotDir,
          fsOps,
        }),
      ).rejects.toBeInstanceOf(MigrationSnapshotCorruptError);
    } finally {
      flipByteAt(snapDb, 0);
    }

    await expect(
      restoreMigrationSnapshot({
        dataDir: paths.data,
        snapshotDir: snap.snapshotDir,
        fsOps,
        onFailpoint: (fp) => {
          if (fp === "FP_DURING_ROLLBACK_COPY") {
            flipByteAt(path.join(migrationBackupsDir(paths.data), ".tx-restore", "photos.sqlite"), 0);
          }
        },
      }),
    ).rejects.toBeInstanceOf(MigrationVerificationError);

    // (b2) Corrupting a sampled block (middle 64 KiB at ~150 MiB) fails closed:
    //      - in snapshot before restore -> MigrationSnapshotCorruptError
    //      - post-copy before rename    -> MigrationVerificationError
    flipByteAt(snapDb, midSampleOffset);
    try {
      await expect(
        restoreMigrationSnapshot({
          dataDir: paths.data,
          snapshotDir: snap.snapshotDir,
          fsOps,
        }),
      ).rejects.toBeInstanceOf(MigrationSnapshotCorruptError);
    } finally {
      flipByteAt(snapDb, midSampleOffset);
    }

    await expect(
      restoreMigrationSnapshot({
        dataDir: paths.data,
        snapshotDir: snap.snapshotDir,
        fsOps,
        onFailpoint: (fp) => {
          if (fp === "FP_DURING_ROLLBACK_COPY") {
            flipByteAt(path.join(migrationBackupsDir(paths.data), ".tx-restore", "photos.sqlite"), midSampleOffset);
          }
        },
      }),
    ).rejects.toBeInstanceOf(MigrationVerificationError);

    // (b3) Corrupting sqlite_schema root page (page 1, offset 100 = B-tree page flag byte) fails closed:
    //      even when manifest sqliteMeta matches the corrupted page 1, SELECT count(*) FROM sqlite_schema
    //      catches the corruption and throws MigrationVerificationError.
    const schemaPaths = makePaths("large-300m-corrupt-schema");
    const schemaDbPath = path.join(schemaPaths.data, "photos.sqlite");
    await createSparseLargeSqliteDb(schemaDbPath, SPARSE_SIZE_BYTES, 13);
    const schemaSnap = await createMigrationSnapshot({
      app: "photos",
      dataDir: schemaPaths.data,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      fsOps,
    });
    const schemaSnapDb = path.join(schemaSnap.snapshotDir, "photos.sqlite");
    flipByteAt(schemaSnapDb, 100, 0xff);
    const updatedMeta = await readSqliteFileMeta(schemaSnapDb, SPARSE_SIZE_BYTES);
    expect(updatedMeta).not.toBeNull();
    await writeSnapshotManifest(snapshotManifestPath(schemaSnap.snapshotDir), {
      ...schemaSnap.manifest,
      files: [{ ...schemaSnap.manifest.files[0]!, sqliteMeta: updatedMeta }],
    });

    await expect(
      restoreMigrationSnapshot({
        dataDir: schemaPaths.data,
        snapshotDir: schemaSnap.snapshotDir,
        fsOps,
      }),
    ).rejects.toBeInstanceOf(MigrationVerificationError);
  });

  it("runs full PRAGMA quick_check at or below threshold or without sqliteMeta and skips it above threshold", async () => {
    const paths = makePaths("threshold-quick-check");
    const dbPath = path.join(paths.data, "catalog.sqlite");
    await fs.mkdir(paths.data, { recursive: true });

    // Seed ~612 KiB (~153 pages of 4 KiB) with 1,500-byte rows so every leaf page has zero overflow
    // and interior pages [20..50] lie strictly outside the first, middle, and last 64 KiB sampled windows.
    const db = new DatabaseSync(dbPath);
    try {
      db.exec("PRAGMA page_size = 4096; PRAGMA journal_mode = WAL; PRAGMA user_version = 7;");
      db.exec("CREATE TABLE blobs (id INTEGER PRIMARY KEY, payload TEXT NOT NULL);");
      const payload = "x".repeat(1500);
      db.exec("BEGIN IMMEDIATE;");
      const insert = db.prepare("INSERT INTO blobs (id, payload) VALUES (?, ?)");
      for (let i = 1; i <= 300; i++) insert.run(i, payload);
      db.exec("COMMIT;");
    } finally {
      db.close();
    }

    await checkpointSqliteDatabase(dbPath);
    const dbSize = (await fs.stat(dbPath)).size;
    expect(dbSize).toBeGreaterThan(400_000);

    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "photos",
      dataSchemaVersion: 8,
      sqliteDatabases: [{ path: "catalog.sqlite", userVersion: 8 }],
      noteFormatVersion: 0,
      backupGlobs: ["catalog.sqlite"],
      excludeGlobs: [".backups/**"],
    };

    const loweredThreshold = 256 * 1024;
    const snap = await createMigrationSnapshot({
      app: "photos",
      dataDir: paths.data,
      contract,
      fromVersion: "1.0.0",
      toVersion: "1.1.0",
      cowFullHashThresholdBytes: loweredThreshold,
    });

    const snapDb = path.join(snap.snapshotDir, "catalog.sqlite");
    const raw = await fs.readFile(snapDb);
    const midOffset = Math.floor((dbSize - 65_536) / 2);
    let targetPageOffset = -1;
    for (let off = 20 * 4096; off + 4096 <= midOffset; off += 4096) {
      if (raw[off] === 0x0d) {
        targetPageOffset = off;
        break;
      }
    }
    expect(targetPageOffset).toBeGreaterThan(65_536);

    // Corrupt the unsampled user-table B-tree page header (0x0D -> 0xFF).
    // Header & sampled 64 KiB blocks remain identical, while PRAGMA quick_check detects the page corruption.
    raw[targetPageOffset] = 0xff;
    await fs.writeFile(snapDb, raw);

    const postCorruptMeta = await readSqliteFileMeta(snapDb, dbSize);
    expect(postCorruptMeta).toEqual(snap.manifest.files[0]!.sqliteMeta);

    const updatedEntry =
      snap.manifest.files[0]!.sha256 != null
        ? { ...snap.manifest.files[0]!, sha256: await computeFileSha256(snapDb) }
        : { ...snap.manifest.files[0]! };
    await writeSnapshotManifest(snapshotManifestPath(snap.snapshotDir), {
      ...snap.manifest,
      files: [updatedEntry],
    });

    expect(DEFAULT_SQLITE_FULL_QUICK_CHECK_THRESHOLD_BYTES).toBe(4 * 1024 * 1024 * 1024);

    // (c) Database <= sqliteFullQuickCheckThresholdBytes STILL runs full PRAGMA quick_check and fails closed!
    const quickCheckErr = await restoreMigrationSnapshot({
      dataDir: paths.data,
      snapshotDir: snap.snapshotDir,
      sqliteFullQuickCheckThresholdBytes: dbSize, // sizeBytes <= threshold
    }).catch((e: unknown) => e);
    expect(quickCheckErr).toBeInstanceOf(MigrationVerificationError);
    expect((quickCheckErr as MigrationVerificationError).message).toContain("quick_check");

    // (d) Streaming-copy restores ALWAYS run full PRAGMA quick_check even above sqliteFullQuickCheckThresholdBytes!
    const streamingQuickCheckErr = await restoreMigrationSnapshot({
      dataDir: paths.data,
      snapshotDir: snap.snapshotDir,
      forceStreamingFallback: true,
      sqliteFullQuickCheckThresholdBytes: loweredThreshold,
    }).catch((e: unknown) => e);
    expect(streamingQuickCheckErr).toBeInstanceOf(MigrationVerificationError);
    expect((streamingQuickCheckErr as MigrationVerificationError).message).toContain("quick_check");

    // (a) CoW database > sqliteFullQuickCheckThresholdBytes with verified sqliteMeta uses fast schema check without scanning every page!
    const cowProbe = await probeCowReflink(migrationBackupsDir(paths.data));
    const cowFsOps: Partial<MigrationFsOps> | undefined = cowProbe.supported
      ? undefined
      : { copyFileFicloneForce: (src, dst) => fs.copyFile(src, dst) };
    const fastStart = performance.now();
    const fastRestored = await restoreMigrationSnapshot({
      dataDir: paths.data,
      snapshotDir: snap.snapshotDir,
      sqliteFullQuickCheckThresholdBytes: loweredThreshold, // sizeBytes > threshold on CoW
      fsOps: cowFsOps,
    });
    const fastMs = performance.now() - fastStart;
    expect(fastRestored.mode).toBe("cow-reflink");
    expect(fastRestored.restoredFiles).toEqual(["catalog.sqlite"]);
    expect(fastMs).toBeLessThan(250);

    // Custom caller verifySqliteDatabase hook still overrides default verification even above threshold.
    let customVerifyCalls = 0;
    await restoreMigrationSnapshot({
      dataDir: paths.data,
      snapshotDir: snap.snapshotDir,
      sqliteFullQuickCheckThresholdBytes: loweredThreshold,
      fsOps: cowFsOps,
      verifySqliteDatabase: async () => {
        customVerifyCalls += 1;
      },
    });
    expect(customVerifyCalls).toBe(1);

    // (c) Even above sqliteFullQuickCheckThresholdBytes on CoW, omitting sqliteMeta falls back to full PRAGMA quick_check!
    const entryWithoutMeta = { ...updatedEntry };
    delete entryWithoutMeta.sqliteMeta;
    await writeSnapshotManifest(snapshotManifestPath(snap.snapshotDir), {
      ...snap.manifest,
      files: [entryWithoutMeta],
    });

    const noMetaErr = await restoreMigrationSnapshot({
      dataDir: paths.data,
      snapshotDir: snap.snapshotDir,
      sqliteFullQuickCheckThresholdBytes: loweredThreshold,
      fsOps: cowFsOps,
    }).catch((e: unknown) => e);
    expect(noMetaErr).toBeInstanceOf(MigrationVerificationError);
    expect((noMetaErr as MigrationVerificationError).message).toContain("quick_check");
  });

  async function snapshotTreeInventory(baseDir: string): Promise<{ dirs: string[]; files: Record<string, string> }> {
    const dirs: string[] = [];
    const files: Record<string, string> = {};
    async function walk(absDir: string, relPrefix: string): Promise<void> {
      const entries = await fs.readdir(absDir, { withFileTypes: true });
      entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const entry of entries) {
        const rel = relPrefix.length === 0 ? entry.name : `${relPrefix}/${entry.name}`;
        if (rel === ".backups" || rel.startsWith(".backups/")) continue;
        const abs = path.join(absDir, entry.name);
        if (entry.isDirectory()) {
          dirs.push(rel);
          await walk(abs, rel);
        } else if (entry.isFile()) {
          files[rel] = await computeFileSha256(abs);
        }
      }
    }
    await walk(baseDir, "");
    dirs.sort();
    return { dirs, files };
  }

  it("Section 5 regression: preserves user .restoring/.tmp/.partial files, deletes newly created/renamed migration files, and converges after second crash mid-restore", async () => {
    const paths = makePaths("section5-whole-state");
    const dbPath = path.join(paths.data, "study.sqlite");
    createSampleWalDb(dbPath, 1, [
      [1, "Original note"],
      [2, "Important record"],
    ]);
    await fs.mkdir(path.join(paths.data, "library"), { recursive: true });
    const restoringUserFile = path.join(paths.data, "library", "personal.restoring");
    const tmpUserFile = path.join(paths.data, "library", "draft.tmp");
    const partialUserFile = path.join(paths.data, "library", "archive.partial");
    const noteFile = path.join(paths.data, "library", "chapter-1.md");
    await fs.writeFile(restoringUserFile, "untouched user file ending in .restoring\n");
    await fs.writeFile(tmpUserFile, "untouched user file ending in .tmp\n");
    await fs.writeFile(partialUserFile, "untouched user file ending in .partial\n");
    await fs.writeFile(noteFile, "# Chapter 1 v1\n");

    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 2,
      sqliteDatabases: [{ path: "study.sqlite", userVersion: 2 }],
      noteFormatVersion: 2,
      backupGlobs: ["study.sqlite", "library/**"],
      excludeGlobs: [".backups/**"],
    };

    // Fold WAL cleanly so pre-migration inventory digest is deterministic.
    await checkpointSqliteDatabase(dbPath);
    const preInventory = await snapshotTreeInventory(paths.data);
    expect(Object.keys(preInventory.files)).toContain("library/personal.restoring");
    expect(Object.keys(preInventory.files)).toContain("library/draft.tmp");
    expect(Object.keys(preInventory.files)).toContain("library/archive.partial");

    // (a) & (b): Failed migration creates new index files, a new nested dir, and renames an existing file.
    const res = await runGuardedMigration({
      app: "study",
      paths,
      contract,
      fromVersion: "0.9.1",
      toVersion: "0.9.2",
      forceStreamingFallback: true,
      migrate: async ({ dataDir }) => {
        const db = new DatabaseSync(path.join(dataDir, "study.sqlite"));
        try {
          db.exec("ALTER TABLE notes ADD COLUMN v2 INTEGER DEFAULT 1; PRAGMA user_version = 2;");
        } finally {
          db.close();
        }
        await fs.mkdir(path.join(dataDir, "library", "search-index", "shards"), { recursive: true });
        await fs.writeFile(path.join(dataDir, "library", "search-index", "manifest.idx"), "new-v2-index");
        await fs.writeFile(path.join(dataDir, "library", "search-index", "shards", "s0.bin"), "shard-0");
        await fs.rename(path.join(dataDir, "library", "chapter-1.md"), path.join(dataDir, "library", "chapter-1-v2.md"));
        await fs.writeFile(path.join(dataDir, "library", "chapter-1-v2.md"), "# Chapter 1 v2\n");
        throw new Error("Simulated failure after creating index and renaming chapter-1.md");
      },
    });

    expect(res.outcome).toBe("rolled_back");
    expect(res.manifest.contract).toEqual(contract);
    expect(await fs.readFile(restoringUserFile, "utf8")).toBe("untouched user file ending in .restoring\n");
    expect(await fs.readFile(tmpUserFile, "utf8")).toBe("untouched user file ending in .tmp\n");
    expect(await fs.readFile(partialUserFile, "utf8")).toBe("untouched user file ending in .partial\n");
    expect(fsSync.existsSync(path.join(paths.data, "library", "search-index"))).toBe(false);
    expect(fsSync.existsSync(path.join(paths.data, "library", "chapter-1-v2.md"))).toBe(false);
    expect(fsSync.existsSync(path.join(migrationBackupsDir(paths.data), ".tx-restore"))).toBe(false);
    const postInventory = await snapshotTreeInventory(paths.data);
    expect(postInventory).toEqual(preInventory);

    // (c) Second crash mid-restore (at FP_DURING_ROLLBACK_COPY) converges cleanly on next boot!
    await acknowledgeRolledBackMigration(paths.state);
    const secondCrashPaths = makePaths("section5-double-crash");
    const db2 = path.join(secondCrashPaths.data, "study.sqlite");
    createSampleWalDb(db2, 1, [[1, "Before double crash"]]);
    await fs.mkdir(path.join(secondCrashPaths.data, "library"), { recursive: true });
    await fs.writeFile(path.join(secondCrashPaths.data, "library", "personal.restoring"), "keep-me-through-double-crash\n");
    await fs.writeFile(path.join(secondCrashPaths.data, "library", "note.md"), "v1-note\n");
    await checkpointSqliteDatabase(db2);
    const pre2 = await snapshotTreeInventory(secondCrashPaths.data);

    const fpErr = await runGuardedMigration({
      app: "study",
      paths: secondCrashPaths,
      contract,
      fromVersion: "0.9.1",
      toVersion: "0.9.2",
      forceStreamingFallback: true,
      onFailpoint: (fp, ctx) => {
        if (fp === "FP_DURING_ROLLBACK_COPY" && ctx?.fileIndex === 1) {
          throw new MigrationFailpointError(fp);
        }
      },
      migrate: async ({ dataDir }) => {
        await fs.mkdir(path.join(dataDir, "library", "new-dir"), { recursive: true });
        await fs.writeFile(path.join(dataDir, "library", "new-dir", "extra.idx"), "extra");
        await fs.rename(path.join(dataDir, "library", "note.md"), path.join(dataDir, "library", "note-renamed.md"));
        throw new Error("trigger rollback then crash mid-restore");
      },
    }).catch((e: unknown) => e);
    expect(fpErr).toBeInstanceOf(MigrationFailpointError);
    // Transaction temp directory existed during interrupted restore inside .backups/.tx-restore (never beside user files).
    expect(fsSync.existsSync(path.join(migrationBackupsDir(secondCrashPaths.data), ".tx-restore"))).toBe(true);

    // Boot recovery replays restore idempotently and cleans .backups/.tx-restore completely.
    const recovered = await recoverPendingMigrationOnBoot({
      app: "study",
      paths: secondCrashPaths,
      forceStreamingFallback: true,
    });
    expect(recovered.outcome).toBe("auto_fallback_prev");
    expect(fsSync.existsSync(path.join(migrationBackupsDir(secondCrashPaths.data), ".tx-restore"))).toBe(false);
    expect(await snapshotTreeInventory(secondCrashPaths.data)).toEqual(pre2);
  });

  it("Section 5 regression (preMigrationInventory): removes newly created files/dirs outside backupGlobs while preserving pre-existing empty dirs and unmanaged files", async () => {
    const paths = makePaths("section5-narrow-globs");
    const dbPath = path.join(paths.data, "study.sqlite");
    createSampleWalDb(dbPath, 1, [[1, "Original"]]);
    await fs.mkdir(path.join(paths.data, "library"), { recursive: true });
    await fs.mkdir(path.join(paths.data, "notes", "empty-notebook"), { recursive: true });
    await fs.mkdir(path.join(paths.data, "unmanaged"), { recursive: true });
    await fs.writeFile(path.join(paths.data, "library", "personal.restoring"), "personal-restoring-data\n");
    await fs.writeFile(path.join(paths.data, "notes", "note1.md"), "note1-v1\n");
    await fs.writeFile(path.join(paths.data, "notes", "old.md"), "old-v1\n");
    await fs.writeFile(path.join(paths.data, "unmanaged", "keep.txt"), "unmanaged-preexisting\n");
    await checkpointSqliteDatabase(dbPath);

    // Narrow backupGlobs matching real Study/Photos contracts (does NOT include indexes/** or unmanaged/**).
    const narrowContract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 2,
      sqliteDatabases: [{ path: "study.sqlite", userVersion: 2 }],
      noteFormatVersion: 2,
      backupGlobs: ["study.sqlite", "library/**", "notes/**"],
      excludeGlobs: [".backups/**"],
    };

    const preInventory = await snapshotTreeInventory(paths.data);
    expect(preInventory.dirs).toContain("notes/empty-notebook");
    expect(Object.keys(preInventory.files)).toContain("unmanaged/keep.txt");

    const res = await runGuardedMigration({
      app: "study",
      paths,
      contract: narrowContract,
      fromVersion: "0.9.1",
      toVersion: "0.9.2",
      forceStreamingFallback: true,
      migrate: async ({ dataDir }) => {
        await fs.writeFile(path.join(dataDir, "notes", "note1.md"), "note1-v2\n");
        await fs.rename(path.join(dataDir, "notes", "old.md"), path.join(dataDir, "notes", "renamed.md"));
        // Also rename a pre-existing empty directory during the failed migration!
        await fs.rename(path.join(dataDir, "notes", "empty-notebook"), path.join(dataDir, "notes", "moved-empty"));
        // Create a brand-new directory + file OUTSIDE backupGlobs!
        await fs.mkdir(path.join(dataDir, "indexes", "nested"), { recursive: true });
        await fs.writeFile(path.join(dataDir, "indexes", "new.idx"), "v2-index");
        await fs.writeFile(path.join(dataDir, "indexes", "nested", "shard.bin"), "shard");
        throw new Error("Simulated failure after creating indexes/new.idx outside backupGlobs");
      },
    });

    expect(res.outcome).toBe("rolled_back");
    expect(res.manifest.preMigrationInventory).toBeDefined();
    expect(fsSync.existsSync(path.join(paths.data, "indexes"))).toBe(false);
    expect(fsSync.existsSync(path.join(paths.data, "notes", "renamed.md"))).toBe(false);
    expect(fsSync.existsSync(path.join(paths.data, "notes", "empty-notebook"))).toBe(true);
    expect(await fs.readFile(path.join(paths.data, "unmanaged", "keep.txt"), "utf8")).toBe("unmanaged-preexisting\n");
    expect(await fs.readFile(path.join(paths.data, "library", "personal.restoring"), "utf8")).toBe("personal-restoring-data\n");
    expect(await snapshotTreeInventory(paths.data)).toEqual(preInventory);
  });

  it("Section 5 regression (stateDir == dataDir): never deletes migration-journal.json or migration.lock during rollback with backupGlobs ['**']", async () => {
    const sharedDir = path.join(root, "section5-shared-state-data");
    await fs.mkdir(sharedDir, { recursive: true });
    const sharedPaths = {
      data: sharedDir,
      state: sharedDir,
      logs: sharedDir,
    };
    const dbPath = path.join(sharedDir, "study.sqlite");
    createSampleWalDb(dbPath, 1, [[1, "Before"]]);
    await fs.writeFile(path.join(sharedDir, "note.md"), "clean-v1\n");
    await fs.writeFile(path.join(sharedDir, "migration.lock"), "active-lock\n");
    await checkpointSqliteDatabase(dbPath);

    const wildcardContract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 2,
      sqliteDatabases: [{ path: "study.sqlite", userVersion: 2 }],
      noteFormatVersion: 2,
      backupGlobs: ["**"],
      excludeGlobs: [".backups/**"],
    };

    // Crash mid-rollback-copy: journal & migration.lock MUST survive rollback cleanup!
    let journalExistedAtCrash = false;
    let lockExistedAtCrash = false;
    await expect(
      runGuardedMigration({
        app: "study",
        paths: sharedPaths,
        contract: wildcardContract,
        fromVersion: "0.9.7",
        toVersion: "0.9.8",
        forceStreamingFallback: true,
        migrate: async ({ dataDir }) => {
          await fs.writeFile(path.join(dataDir, "note.md"), "CORRUPTED-HALF-MIGRATED");
          await fs.writeFile(path.join(dataDir, "extra.bin"), "extraneous");
          throw new Error("Simulated migration failure");
        },
        onFailpoint: async (fp) => {
          if (fp === "FP_DURING_ROLLBACK_COPY") {
            journalExistedAtCrash = fsSync.existsSync(migrationJournalPath(sharedDir));
            lockExistedAtCrash = fsSync.existsSync(path.join(sharedDir, "migration.lock"));
            throw new MigrationFailpointError(fp, "Simulated crash during rollback copy");
          }
        },
      }),
    ).rejects.toThrow(MigrationFailpointError);

    expect(journalExistedAtCrash).toBe(true);
    expect(lockExistedAtCrash).toBe(true);
    expect(fsSync.existsSync(migrationJournalPath(sharedDir))).toBe(true);

    // Boot recovery sees the intact journal and converges cleanly!
    const recovered = await recoverPendingMigrationOnBoot({
      app: "study",
      paths: sharedPaths,
      contract: wildcardContract,
      forceStreamingFallback: true,
    });
    expect(recovered.outcome).toBe("auto_fallback_prev");
    expect(await fs.readFile(path.join(sharedDir, "note.md"), "utf8")).toBe("clean-v1\n");
    expect(fsSync.existsSync(path.join(sharedDir, "extra.bin"))).toBe(false);
    expect(fsSync.existsSync(path.join(sharedDir, "migration.lock"))).toBe(true);
    expect(fsSync.existsSync(migrationJournalPath(sharedDir))).toBe(true);

    // Live AppLock file MUST NOT have been snapshotted or left behind as a stale lock after release!
    const locksDir = path.join(sharedDir, "locks");
    const remainingLocks = fsSync.existsSync(locksDir) ? await fs.readdir(locksDir) : [];
    expect(remainingLocks).toEqual([]);

    // Also verify snapshot manifest excluded locks/<hash>.lock and migration-journal.json.
    const snapshotFolder = recovered.journal!.snapshotDir;
    const manifest = await readSnapshotManifest(snapshotManifestPath(path.join(sharedDir, ".backups", snapshotFolder)));
    expect(manifest.files.some((f) => f.relativePath.startsWith("locks/") || f.relativePath === "migration-journal.json")).toBe(
      false,
    );
  });

  it("Section 5 regression (nested stateDir/logsDir inside dataDir): never snapshots or corrupts nested state/migration-journal.json across 2 consecutive migrations", async () => {
    const dataDir = path.join(root, "section5-nested-state");
    const nestedPaths = {
      data: dataDir,
      state: path.join(dataDir, "state"),
      logs: path.join(dataDir, "logs"),
    };
    const dbPath = path.join(dataDir, "study.sqlite");
    createSampleWalDb(dbPath, 1, [[1, "V1"]]);
    await fs.writeFile(path.join(dataDir, "note.md"), "note-v1\n");
    await checkpointSqliteDatabase(dbPath);

    const wildcardContract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 2,
      sqliteDatabases: [{ path: "study.sqlite", userVersion: 2 }],
      noteFormatVersion: 2,
      backupGlobs: ["**"],
      excludeGlobs: [".backups/**"],
    };

    // Migration 1 commits cleanly, leaving dataDir/state/migration-journal.json on disk.
    const mig1 = await runGuardedMigration({
      app: "study",
      paths: nestedPaths,
      contract: wildcardContract,
      fromVersion: "0.9.6",
      toVersion: "0.9.7",
      forceStreamingFallback: true,
      migrate: async ({ dataDir: dir }) => {
        await fs.writeFile(path.join(dir, "note.md"), "note-v2\n");
      },
    });
    expect(mig1.outcome).toBe("committed");
    expect(fsSync.existsSync(migrationJournalPath(nestedPaths.state))).toBe(true);
    expect(
      mig1.manifest.files.some((f) => f.relativePath.startsWith("state/") || f.relativePath.startsWith("logs/")),
    ).toBe(false);

    // Migration 2 fails: rollback MUST NOT throw MigrationSnapshotCorruptError on state/migration-journal.json
    // and MUST restore note.md back to note-v2 while keeping state/migration-journal.json intact!
    const mig2 = await runGuardedMigration({
      app: "study",
      paths: nestedPaths,
      contract: wildcardContract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      forceStreamingFallback: true,
      migrate: async ({ dataDir: dir }) => {
        await fs.writeFile(path.join(dir, "note.md"), "note-v3-broken\n");
        await fs.writeFile(path.join(dir, "orphan.bin"), "orphan");
        throw new Error("Simulated migration 2 failure");
      },
    });
    expect(mig2.outcome).toBe("rolled_back");
    expect(mig2.journal.phase).toBe("rolled_back");
    expect(
      mig2.manifest.files.some((f) => f.relativePath.startsWith("state/") || f.relativePath.startsWith("logs/")),
    ).toBe(false);
    expect(await fs.readFile(path.join(dataDir, "note.md"), "utf8")).toBe("note-v2\n");
    expect(fsSync.existsSync(path.join(dataDir, "orphan.bin"))).toBe(false);
    expect(fsSync.existsSync(migrationJournalPath(nestedPaths.state))).toBe(true);
    expect(mig2.rollbackLogPath && fsSync.existsSync(mig2.rollbackLogPath)).toBe(true);
  });

  it("Section 5 regression (superseded rollback): allows newer toVersion 0.9.9 to migrate cleanly after failed 0.9.8 while preserving auto_fallback_prev for repeated 0.9.8", async () => {
    const paths = makePaths("section5-superseded-rollback");
    const dbPath = path.join(paths.data, "study.sqlite");
    createSampleWalDb(dbPath, 1, [[1, "Baseline"]]);
    await checkpointSqliteDatabase(dbPath);
    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "study",
      dataSchemaVersion: 2,
      sqliteDatabases: [{ path: "study.sqlite", userVersion: 2 }],
      noteFormatVersion: 2,
      backupGlobs: ["**"],
      excludeGlobs: [".backups/**"],
    };

    // 1. Failed 0.9.7 -> 0.9.8 leaves rolled_back journal (bootFailureCount: 1).
    const failed098 = await runGuardedMigration({
      app: "study",
      paths,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      forceStreamingFallback: true,
      migrate: async () => {
        throw new Error("0.9.8 migration bug");
      },
    });
    expect(failed098.outcome).toBe("rolled_back");
    expect(failed098.journal.toVersion).toBe("0.9.8");
    expect(failed098.journal.bootFailureCount).toBe(1);

    // 2. Retrying the SAME broken 0.9.8 without acknowledging still escalates to auto_fallback_prev!
    const retry098 = await runGuardedMigration({
      app: "study",
      paths,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      forceStreamingFallback: true,
      migrate: async () => {
        throw new Error("should not execute");
      },
    });
    expect(retry098.outcome).toBe("auto_fallback_prev");
    expect(retry098.journal.bootFailureCount).toBe(2);

    // 3. Upgrading to fixed 0.9.9 (even with unacknowledged 0.9.8 rolled_back journal on disk!)
    // clears the superseded 0.9.8 journal and executes a fresh guarded migration cleanly!
    const upgraded099 = await runGuardedMigration({
      app: "study",
      paths,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.9",
      forceStreamingFallback: true,
      migrate: async ({ dataDir }) => {
        await fs.writeFile(path.join(dataDir, "migrated-099.txt"), "ok\n");
      },
    });
    expect(upgraded099.outcome).toBe("committed");
    expect(upgraded099.journal.toVersion).toBe("0.9.9");
    expect(upgraded099.journal.bootFailureCount).toBe(0);
    expect(await fs.readFile(path.join(paths.data, "migrated-099.txt"), "utf8")).toBe("ok\n");

    // 4. Also verify recoverPendingMigrationOnBoot({ currentAppVersion: "0.9.7" }) clears superseded rolled_back journal.
    const paths2 = makePaths("section5-superseded-boot");
    createSampleWalDb(path.join(paths2.data, "study.sqlite"), 1, [[1, "Baseline2"]]);
    await checkpointSqliteDatabase(path.join(paths2.data, "study.sqlite"));
    const failed2 = await runGuardedMigration({
      app: "study",
      paths: paths2,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      forceStreamingFallback: true,
      migrate: async () => {
        throw new Error("0.9.8 failure");
      },
    });
    expect(failed2.outcome).toBe("rolled_back");
    const boot097 = await recoverPendingMigrationOnBoot({
      app: "study",
      paths: paths2,
      contract,
      currentAppVersion: "0.9.7",
    });
    expect(boot097.outcome).toBe("none");
    expect(fsSync.existsSync(migrationJournalPath(paths2.state))).toBe(false);
  });

  it("Section 5 regression: budgets streaming-copy preflight for 2x+headroom and completes bounded-peak 2x restore on tight-quota volumes", async () => {
    // (1) Preflight math check: 100 GiB DB requires 100 GiB + 100 GiB + 20 GiB = 220 GiB; 120 GiB + 100 MiB MUST fail!
    const paths100 = makePaths("section5-preflight-100g");
    const db100 = path.join(paths100.data, "photos.sqlite");
    createSampleWalDb(db100, 1, [[1, "x"]]);
    await checkpointSqliteDatabase(db100);
    const actualDbSize = (await fs.stat(db100)).size;
    const contract: StorageContract = {
      format: STORAGE_CONTRACT_FORMAT,
      app: "photos",
      dataSchemaVersion: 2,
      sqliteDatabases: [{ path: "photos.sqlite", userVersion: 2 }],
      noteFormatVersion: 0,
      backupGlobs: ["photos.sqlite"],
      excludeGlobs: [".backups/**"],
    };

    // Scale floor down to prove total + maxSingle + max(0.2*total, floor) formula strictly rejects 1.2x + floor!
    const smallFloor = 4096;
    const insufficientForRestore = Math.ceil(actualDbSize * 1.2) + smallFloor;
    const requiredByNewBudget = actualDbSize + actualDbSize + Math.max(Math.ceil(actualDbSize * 0.2), smallFloor);
    expect(insufficientForRestore).toBeLessThan(requiredByNewBudget);

    const preErr = await createMigrationSnapshot({
      app: "photos",
      dataDir: paths100.data,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      forceStreamingFallback: true,
      diskSpaceSafetyFloorBytes: smallFloor,
      fsOps: {
        statfsSync: () => ({ bavail: insufficientForRestore, bsize: 1 }),
      },
    }).catch((e: unknown) => e);
    expect(preErr).toBeInstanceOf(MigrationInsufficientDiskSpaceError);
    expect((preErr as MigrationInsufficientDiskSpaceError).requiredBytes).toBe(requiredByNewBudget);

    // (2) Bounded-peak 2x streaming restore on tight-quota volume:
    //     Volume has a 2 MiB DB. After snapshot takes 2 MiB, ONLY 512 KiB remains free (< 2 MiB DB size!).
    //     Without unlinking live dstPath first, streaming into .tx-restore would hit ENOSPC!
    const tightPaths = makePaths("section5-tight-2x");
    const tightDb = path.join(tightPaths.data, "photos.sqlite");
    await fs.mkdir(tightPaths.data, { recursive: true });
    {
      const db = new DatabaseSync(tightDb);
      try {
        db.exec("PRAGMA journal_mode = WAL; PRAGMA user_version = 1;");
        db.exec("CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB);");
        const chunk = Buffer.alloc(64 * 1024, 0x42);
        const ins = db.prepare("INSERT INTO blobs (id, data) VALUES (?, ?)");
        for (let i = 1; i <= 32; i++) ins.run(i, chunk);
      } finally {
        db.close();
      }
    }
    await checkpointSqliteDatabase(tightDb);
    const dbBytes = (await fs.stat(tightDb)).size;
    expect(dbBytes).toBeGreaterThan(1_500_000);
    const preSha = await computeFileSha256(tightDb);

    const snap = await createMigrationSnapshot({
      app: "photos",
      dataDir: tightPaths.data,
      contract,
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      forceStreamingFallback: true,
      diskSpaceSafetyMultiplier: 0,
      diskSpaceSafetyFloorBytes: 0,
    });

    // Mutate live DB to simulate failed migration.
    {
      const db = new DatabaseSync(tightDb);
      try {
        db.exec("DELETE FROM blobs WHERE id <= 10; PRAGMA user_version = 2;");
      } finally {
        db.close();
      }
    }

    // Simulate tight volume quota: 512 KiB free while live tightDb exists; freeing tightDb releases dbBytes!
    const initialFreeBytes = 512 * 1024;
    let liveUnlinkedBeforeCopy = false;
    let freeBytes = initialFreeBytes;
    const tightFsOps: Partial<MigrationFsOps> = {
      statfsSync: () => ({ bavail: freeBytes, bsize: 1 }),
      rm: async (target, opts) => {
        const wasTarget = path.resolve(String(target)) === path.resolve(tightDb);
        let sz = 0;
        if (wasTarget) {
          try {
            sz = (await fs.stat(tightDb)).size;
          } catch {
            sz = 0;
          }
        }
        await fs.rm(target, opts);
        if (wasTarget && sz > 0) {
          freeBytes += sz;
          liveUnlinkedBeforeCopy = true;
        }
      },
      open: async (filePath, flags, mode) => {
        const handle = await fs.open(filePath, flags, mode);
        if (String(filePath).includes(".tx-restore") && flags === "w") {
          return new Proxy(handle, {
            get(target, prop, receiver) {
              if (prop === "write") {
                return async (...args: unknown[]) => {
                  const len = Number(args[2] ?? 0);
                  if (len > freeBytes) {
                    throw Object.assign(new Error("ENOSPC: simulated tight quota exceeded"), { code: "ENOSPC" });
                  }
                  freeBytes -= len;
                  return (target.write as (...a: unknown[]) => unknown)(...args);
                };
              }
              const val = Reflect.get(target, prop, receiver);
              return typeof val === "function" ? val.bind(target) : val;
            },
          });
        }
        return handle;
      },
    };

    const restored = await restoreMigrationSnapshot({
      dataDir: tightPaths.data,
      snapshotDir: snap.snapshotDir,
      forceStreamingFallback: true,
      fsOps: tightFsOps,
    });
    expect(liveUnlinkedBeforeCopy).toBe(true);
    expect(restored.restoredFiles).toEqual(["photos.sqlite"]);
    expect(await computeFileSha256(tightDb)).toBe(preSha);
    {
      const verifyDb = new DatabaseSync(tightDb, { readOnly: true });
      try {
        expect(Number((verifyDb.prepare("PRAGMA user_version").get() as { user_version: number }).user_version)).toBe(1);
        expect(String(Object.values(verifyDb.prepare("PRAGMA integrity_check").get() as Record<string, unknown>)[0])).toBe("ok");
        expect(Number((verifyDb.prepare("SELECT COUNT(*) AS c FROM blobs").get() as { c: number }).c)).toBe(32);
      } finally {
        verifyDb.close();
      }
    }

    // (3) Safety proof: on tight volume, if snapshot source is tampered, live dstPath MUST NOT be unlinked!
    const snapDb = path.join(snap.snapshotDir, "photos.sqlite");
    flipByteAt(snapDb, dbBytes - 1);
    let unlinkedOnTamper = false;
    await expect(
      restoreMigrationSnapshot({
        dataDir: tightPaths.data,
        snapshotDir: snap.snapshotDir,
        forceStreamingFallback: true,
        fsOps: {
          statfsSync: () => ({ bavail: 512 * 1024, bsize: 1 }),
          rm: async (target, opts) => {
            if (path.resolve(String(target)) === path.resolve(tightDb)) unlinkedOnTamper = true;
            await fs.rm(target, opts);
          },
        },
      }),
    ).rejects.toBeInstanceOf(MigrationSnapshotCorruptError);
    expect(unlinkedOnTamper).toBe(false);
    expect(fsSync.existsSync(tightDb)).toBe(true);
  });
});
