export {
  APP_FOLDERS,
  APP_IDS,
  MinnexPathsError,
  SYNC_CHECKED_KEYS,
  appHomeVariable,
  dataSource,
  isAppId,
  locationsFilePath,
  minnexPaths,
  minnexRoot,
  packsSource,
  syncClientFor,
  syncWarnings,
} from "./paths.js";
export type {
  AppId,
  AppLocations,
  DataSource,
  Env,
  LocationsFile,
  MinnexPaths,
  MinnexPathsErrorCode,
  MinnexPathsInput,
  PacksSource,
  SyncCheckedKey,
  SyncWarning,
} from "./paths.js";
export { currentDataSource, currentMinnexPaths, currentPacksSource } from "./current.js";
export { describeLocation } from "./location.js";
export type { DescribeLocationOptions, LocationDescription, LocationEvidence, LocationKind } from "./location.js";
export { DEFAULT_SIZE_LIMIT_BYTES, DEFAULT_SIZE_TIME_BUDGET_MS, describeSize, folderSize, formatBytes } from "./size.js";
export type { FolderSize, FolderSizeOptions } from "./size.js";
export { locationWarningText, locationWarnings } from "./warning.js";
export type { LocationWarning } from "./warning.js";
export {
  LOCATIONS_FORMAT,
  emptyLocations,
  parseLocations,
  readLocations,
  readLocationsSync,
  setAppLocations,
  writeLocations,
} from "./locations.js";
export { AppLockedError, acquireAppLock, appLockPath } from "./lock.js";
export type { AppLock, AppLockInfo, AppLockOptions } from "./lock.js";
export { CACHEDIR_SIGNATURE, CACHEDIR_TAG_TEXT, SPOTLIGHT_MARKER, markCacheFolder } from "./cache.js";
export { TIME_MACHINE_EXCLUDE_ATTR, TIME_MACHINE_EXCLUDE_VALUE_HEX, markPacksFolder } from "./packs.js";
export type { MarkPacksFolderOptions, MarkPacksFolderResult } from "./packs.js";
export { electronPaths } from "./electron.js";
export type { ElectronPaths } from "./electron.js";
export { MINNEX_README_TEXT, MINNEX_README_VERSION, writeMinnexReadme } from "./readme.js";
export { DataFolderError, openDataFolder } from "./data.js";
export type { DataFolderErrorCode, OpenDataFolderOptions } from "./data.js";
export { holderIsLive, holderStatus, isOwnProgram, ownProgramName, processCanHaveWritten, processCanHaveWrittenSync, readSystemProcess, readSystemProcessSync } from "./process-info.js";
export type { HolderStatus, ProcessInfo, ProcessReader } from "./process-info.js";
export { fsyncDirectory, writeFileDurable, writeFileWhole, writeJsonAtomic } from "./write.js";
export type { DurableFsOps } from "./write.js";
export {
  STORAGE_CONTRACT_FILENAME,
  STORAGE_CONTRACT_FORMAT,
  StorageContractError,
  assertSafeRelativePath,
  contractSchemaVersions,
  matchRelativeGlob,
  parseStorageContract,
  readStorageContract,
  readStorageContractSync,
  resolveBackupTargets,
  writeStorageContract,
} from "./storage-contract.js";
export type {
  ResolvedBackupTarget,
  StorageContract,
  StorageContractErrorCode,
  StorageContractSqliteDatabase,
} from "./storage-contract.js";
export {
  MIGRATION_BACKUPS_DIRNAME,
  MIGRATION_JOURNAL_FILENAME,
  MIGRATION_JOURNAL_FORMAT,
  MIGRATION_PHASES,
  MigrationSchemaError,
  SNAPSHOT_FILE_KINDS,
  SNAPSHOT_MANIFEST_FILENAME,
  SNAPSHOT_MANIFEST_FORMAT,
  SNAPSHOT_MODES,
  deleteMigrationJournal,
  migrationBackupsDir,
  migrationJournalPath,
  parseMigrationJournal,
  parseSnapshotManifest,
  readMigrationJournal,
  readMigrationJournalSync,
  readSnapshotManifest,
  readSnapshotManifestSync,
  snapshotManifestPath,
  writeMigrationJournal,
  writeSnapshotManifest,
} from "./migration-journal.js";
export type {
  MigrationJournal,
  MigrationPhase,
  MigrationSchemaErrorCode,
  SnapshotFileKind,
  SnapshotManifest,
  SnapshotManifestFile,
  SnapshotMode,
  SnapshotPreMigrationInventory,
  SnapshotSqliteMeta,
} from "./migration-journal.js";
export {
  DEFAULT_AUTO_FALLBACK_BOOT_FAILURES,
  DEFAULT_COW_FULL_HASH_THRESHOLD_BYTES,
  DEFAULT_DISK_SPACE_MULTIPLIER,
  DEFAULT_DISK_SPACE_SAFETY_FLOOR_BYTES,
  DEFAULT_LOCK_RETRY_DELAYS_MS,
  DEFAULT_MAX_COMMITTED_SNAPSHOT_AGE_DAYS,
  DEFAULT_MAX_RETAINED_COMMITTED_SNAPSHOTS,
  DEFAULT_PROGRESS_INTERVAL_MS,
  DEFAULT_RESTORE_HEADROOM_BYTES,
  DEFAULT_SQLITE_BUSY_TIMEOUT_MS,
  DEFAULT_SQLITE_FULL_QUICK_CHECK_THRESHOLD_BYTES,
  DEFAULT_STREAMING_CHUNK_BYTES,
  FAILPOINT_BARRIERS,
  MigrationCancelledError,
  MigrationFailpointError,
  MigrationInsufficientDiskSpaceError,
  MigrationLockBusyError,
  MigrationSnapshot,
  MigrationSnapshotCorruptError,
  MigrationVerificationError,
  acknowledgeRolledBackMigration,
  checkpointSqliteDatabase,
  computeFileSha256,
  createMigrationSnapshot,
  deleteCommittedMigrationBackups,
  listMigrationBackups,
  probeCowReflink,
  pruneCommittedMigrationBackups,
  readSqliteFileMeta,
  recoverPendingMigrationOnBoot,
  restoreMigrationSnapshot,
  runGuardedMigration,
} from "./migration-snapshot.js";
export type {
  CowProbeResult,
  CowReflinkStrategy,
  CreateMigrationSnapshotOptions,
  CreateMigrationSnapshotResult,
  DeleteCommittedBackupsOptions,
  DeleteCommittedBackupsResult,
  FailpointBarrier,
  FailpointContext,
  FailpointHook,
  GuardedMigrationOutcome,
  MigrationBackupInfo,
  MigrationFsOps,
  MigrationRecoveryOutcome,
  MigrationRunContext,
  MigrationSnapshotProgress,
  MigrationVerifyContext,
  PruneCommittedBackupsOptions,
  PruneCommittedBackupsResult,
  RecoverPendingMigrationOptions,
  RecoverPendingMigrationResult,
  RestoreMigrationSnapshotOptions,
  RestoreMigrationSnapshotResult,
  RunGuardedMigrationOptions,
  RunGuardedMigrationResult,
  SqliteCheckpointFn,
  SqliteCheckpointOptions,
  SqliteCheckpointResult,
  SqliteVerifyFn,
} from "./migration-snapshot.js";
