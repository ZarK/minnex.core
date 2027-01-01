/** @tjalve/minnex-desktop/build: packing a Minnex app. No Electron import. */
export {
  BUILD_ARCHES,
  DESKTOP_TARGETS,
  LINUX_DEB_DEPENDS,
  LINUX_FORMATS,
  LINUX_PACMAN_DEPENDS,
  LINUX_RPM_DEPENDS,
  SERVICES_DMG_NOTE,
  SERVICES_NSIS_INCLUDE,
  WAYLAND_OZONE_FLAG,
  appFolderName,
  applyNsisFastExtractOptions,
  builderConfig,
  desktopAsset,
  executableName,
  installPaths,
  linuxAfterInstallScript,
  linuxAfterRemoveScript,
  linuxAppArmorProfile,
  linuxExecutable,
  macAppBundleName,
  macEntitlements,
  nsisInstallerScript,
  parseBuildArch,
  parseDesktopTarget,
  prepareNsisFastExtractOverride,
  resolveAppBuilderNsisDir,
  rewriteLinuxFpmOptions,
  rewriteNsisExtractAppPackage,
  zeroSpaceAppName,
} from "./builder.js";
export type { BuildArch, BuilderOptions, DesktopInstallPaths, DesktopTarget, LinuxDepends, LinuxFormat } from "./builder.js";
export { desktopUserDataPath } from "./home.js";
export type { DesktopUserDataPathOptions } from "./home.js";
export { buildWindowsCliLauncher, cliShimName, desktopProgram, findWindowsCsc, installedCliShim, unixCliShim, windowsCliLauncherSource, writeCliShim } from "./cli-shim.js";
export type { CliShimOptions } from "./cli-shim.js";
export { electronExecutablePath, electronPackageDir, fetchElectron } from "./fetch-electron.js";
export type { FetchElectronOptions, FetchElectronResult } from "./fetch-electron.js";
export { ICON_SIZES, ICO_SIZES, buildIcns, buildIco } from "./icons.js";
export {
  cleanupMacSigningKeychain,
  electronBuilderMacIdentity,
  findMachOFiles,
  isMachOFile,
  resolveMacNotaryConfig,
  resolveMacSignIdentity,
  setupMacSigningKeychain,
  signAndNotarizeMacDmg,
  signMachOInDirectory,
} from "./mac-signing.js";
export type { CommandRunner, MacNotaryConfig } from "./mac-signing.js";
export { loadPackConfig, pack, resolvePackTarget } from "./pack.js";
export type { DesktopPackConfig, PackOptions, PackResult, ServicesPackConfig } from "./pack.js";
export { runSmoke, smokeLaunchCommand } from "./smoke-run.js";
export type { SmokeRunOptions, SmokeRunResult } from "./smoke-run.js";
export { SMOKE_ENV, SMOKE_EXPECT_ENV, pageOutcome, smokeEventLine, smokeFolder } from "./smoke.js";
export type { SmokeOutcome, SmokeResult, SmokeSettings } from "./smoke.js";
export {
  FIRST_PARTY_MODULES,
  RUNNER_PROFILES,
  artifactPattern,
  assertPackedAppFiles,
  assertReleaseVersion,
  checkUpdateFiles,
  extractAsar,
  extractRelease,
  findAppAsarArchives,
  findPnpmLockfile,
  generatePkgbuild,
  hashFile,
  hashFileSync,
  inspectReleaseAsar,
  isReleaseCandidate,
  listAsarFiles,
  listShareArtifacts,
  mergeBuilderChecksums,
  mergeUpdateFiles,
  nonRegistryPackages,
  normalizeLinuxArtifactNames,
  packageOfPath,
  parseReleaseTag,
  parseUpdateFile,
  readPackageVersion,
  releaseTagFromEnv,
  resolveRunnerProfile,
  updateChannelOf,
  updateFileName,
  writeChecksums,
  writePkgbuild,
} from "./release.js";
export type {
  AsarRules,
  ExtractOptions,
  MatrixEntry,
  PkgbuildArtifact,
  PkgbuildInput,
  ReleaseVersionInput,
  ResolvedRunnerProfile,
  RunnerLabel,
  RunnerProfile,
  RunnerSlots,
  WritePkgbuildOptions,
} from "./release.js";
export {
  CLIENTS_FOLDER,
  SERVICES_ARG,
  SERVICES_BUNDLE_FORMAT,
  SERVICES_CLIENT_FORMAT,
  SERVICES_LOCK,
  SERVICES_PINS_FORMAT,
  checkedServicesFolder,
  defaultServicesStageMode,
  installServices,
  installedServices,
  installedVersions,
  pinServices,
  readClients,
  readServicesBundle,
  readServicesPins,
  repackStagedServices,
  serviceTarget,
  servicesAction,
  servicesStatus,
  stageServices,
  uninstallServices,
  withServicesLock,
} from "./services.js";
export type {
  InstallServicesOptions,
  InstallServicesResult,
  ServicesBundle,
  ServicesClient,
  ServicesPins,
  ServicesProgress,
  ServicesStageMode,
  StageServicesOptions,
  UninstallServicesOptions,
  UninstallServicesResult,
} from "./services.js";
