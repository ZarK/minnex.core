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
