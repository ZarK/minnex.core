import { randomBytes } from "node:crypto";
import { chmodSync, constants as fsConstants, copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { PENDING_MIGRATION_UPDATE_FORMAT } from "./update-schemas.js";

/**
 * Retained `.prev` binary swap & `< 1 s` offline atomic restore across Category 4 (`migration`)
 * updates (Owner Decision A2):
 * - Windows: `%LOCALAPPDATA%\Minnex\Programs\<App>.prev`
 * - macOS: hidden dot-sibling `/Applications/.Minnex <App>.app.prev` (fallback `<state>/app-prev/<App>.app`)
 * - Linux AppImage: `<dir>/Minnex.<App>.AppImage.prev` (preserving 0755 executable bit)
 * - Linux OS packages (deb/rpm/pacman): OS-managed; returns exact copyable downgrade command
 * - Shared services: `<services>/<service>.prev`
 */

export type BinaryInstallKind =
  | "nsis"
  | "mac-zip"
  | "appimage"
  | "deb"
  | "rpm"
  | "pacman"
  | "standalone-tarball"
  | "service"
  | "dmg-readonly"
  | "unknown";

export interface PendingMigrationUpdate {
  format: typeof PENDING_MIGRATION_UPDATE_FORMAT;
  app: string;
  fromVersion: string;
  toVersion: string;
  activeBinaryPath: string;
  prevBinaryPath: string | null;
  installKind: BinaryInstallKind;
  createdAt: string;
}

/** Computes the canonical `.prev` retention path for an active binary or bundle path, or null for OS-managed packages. */
export function prevBinaryPath(input: {
  platform: NodeJS.Platform;
  activePath: string;
  installKind?: BinaryInstallKind;
}): string | null {
  const kind = input.installKind;
  if (kind === "deb" || kind === "rpm" || kind === "pacman" || kind === "dmg-readonly") {
    return null;
  }
  const cleanActive = input.activePath.replace(/[\\/]+$/, "");
  if (kind === "service") {
    return `${cleanActive}.prev`;
  }
  if (input.platform === "darwin") {
    const pathImpl = cleanActive.includes("\\") && !cleanActive.includes("/") ? path.win32 : path.posix;
    const dir = pathImpl.dirname(cleanActive);
    const base = pathImpl.basename(cleanActive);
    const dotBase = base.startsWith(".") ? base : `.${base}`;
    return pathImpl.join(dir, `${dotBase}.prev`);
  }
  if (input.platform === "win32") {
    return `${cleanActive}.prev`;
  }
  return `${cleanActive}.prev`;
}

/** Fallback macOS `.prev` path inside `<state>/app-prev/` when `/Applications` denies hidden dot-sibling creation. */
export function macPrevFallbackPath(stateDir: string, activeAppBundlePath: string): string {
  const base = path.basename(activeAppBundlePath.replace(/[\\/]+$/, ""));
  return path.join(stateDir, "app-prev", base);
}

/** Exact copyable OS package-manager upgrade command for Linux packages. */
export function packageManagerUpgradeCommand(installKind: BinaryInstallKind, packageName: string): string | null {
  if (!/^[a-z0-9][a-z0-9._+-]*$/.test(packageName)) {
    throw new Error(`Invalid package name "${packageName}".`);
  }
  if (installKind === "deb") {
    return `sudo apt update && sudo apt install --only-upgrade ${packageName}`;
  }
  if (installKind === "rpm") {
    return `sudo dnf upgrade ${packageName}`;
  }
  if (installKind === "pacman") {
    return `sudo pacman -Syu ${packageName}`;
  }
  return null;
}

/** Exact copyable OS package-manager downgrade command when a Category 4 migration rolls back on an OS package install. */
export function packageManagerDowngradeCommand(
  installKind: BinaryInstallKind,
  packageName: string,
  fromVersion: string,
): string | null {
  if (!/^[a-z0-9][a-z0-9._+-]*$/.test(packageName)) {
    throw new Error(`Invalid package name "${packageName}".`);
  }
  if (!/^[0-9A-Za-z._~+-]+$/.test(fromVersion)) {
    throw new Error(`Invalid version "${fromVersion}".`);
  }
  if (installKind === "deb") {
    return `sudo apt install ${packageName}=${fromVersion}`;
  }
  if (installKind === "rpm") {
    return `sudo dnf downgrade ${packageName}-${fromVersion}`;
  }
  if (installKind === "pacman") {
    return `sudo pacman -U /var/cache/pacman/pkg/${packageName}-${fromVersion}-*.pkg.tar.zst`;
  }
  return null;
}

/** Path to `<state>/pending-migration-update.json`. */
export function pendingMigrationUpdateFilePath(stateDir: string): string {
  return path.join(stateDir, "pending-migration-update.json");
}

export function writePendingMigrationUpdate(stateDir: string, record: Omit<PendingMigrationUpdate, "format">): PendingMigrationUpdate {
  const full: PendingMigrationUpdate = { format: PENDING_MIGRATION_UPDATE_FORMAT, ...record };
  const file = pendingMigrationUpdateFilePath(stateDir);
  mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}-${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(full, null, 2)}\n`, { mode: 0o600 });
  renameSync(tmp, file);
  return full;
}

export function readPendingMigrationUpdate(stateDir: string): PendingMigrationUpdate | null {
  const file = pendingMigrationUpdateFilePath(stateDir);
  if (!existsSync(file)) return null;
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as Partial<PendingMigrationUpdate>;
    if (parsed.format !== PENDING_MIGRATION_UPDATE_FORMAT) return null;
    if (typeof parsed.app !== "string" || typeof parsed.fromVersion !== "string" || typeof parsed.toVersion !== "string") {
      return null;
    }
    return parsed as PendingMigrationUpdate;
  } catch {
    return null;
  }
}

export function clearPendingMigrationUpdate(stateDir: string): void {
  rmSync(pendingMigrationUpdateFilePath(stateDir), { force: true });
}

function copyTreeWithCowFallback(src: string, dst: string): void {
  const stat = lstatSync(src);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to retain symbolic link in binary backup: ${src}`);
  }
  if (stat.isDirectory()) {
    mkdirSync(dst, { recursive: true });
    for (const entry of readdirSync(src)) {
      copyTreeWithCowFallback(path.join(src, entry), path.join(dst, entry));
    }
    return;
  }
  if (stat.isFile()) {
    mkdirSync(path.dirname(dst), { recursive: true });
    // COPYFILE_FICLONE uses APFS/Btrfs/XFS reflink when supported and falls back to standard copy automatically.
    copyFileSync(src, dst, fsConstants.COPYFILE_FICLONE);
    if (process.platform !== "win32") {
      chmodSync(dst, stat.mode & 0o777);
    }
    return;
  }
  throw new Error(`Unsupported file type at ${src}.`);
}

export interface RetainPrevBinaryOptions {
  platform?: NodeJS.Platform;
  activePath: string;
  stateDir?: string;
  installKind?: BinaryInstallKind;
  /** "rename" (default, instant zero-copy move) or "clone" (CoW clone keeping activePath in place). */
  strategy?: "rename" | "clone";
  /** Internal override for testing permission fallback on macOS. */
  renameFn?: (from: string, to: string) => void;
}

export interface RetainPrevBinaryResult {
  retained: boolean;
  prevPath: string | null;
  usedFallbackPath: boolean;
}

/**
 * Retains the active working binary/bundle/directory at its platform `.prev` location.
 * On macOS, falls back cleanly from hidden dot-sibling `/Applications/.Minnex <App>.app.prev`
 * to `<state>/app-prev/Minnex <App>.app` when `/Applications` denies write access.
 */
export function retainPrevBinary(options: RetainPrevBinaryOptions): RetainPrevBinaryResult {
  const platform = options.platform ?? process.platform;
  const strategy = options.strategy ?? "rename";
  const rename = options.renameFn ?? renameSync;
  const primaryPrev = prevBinaryPath({ platform, activePath: options.activePath, installKind: options.installKind });
  if (primaryPrev === null) {
    return { retained: false, prevPath: null, usedFallbackPath: false };
  }
  if (!existsSync(options.activePath)) {
    throw new Error(`Active binary path does not exist: ${options.activePath}`);
  }
  const activeStat = lstatSync(options.activePath);
  if (activeStat.isSymbolicLink()) {
    throw new Error(`Active binary path must not be a symbolic link: ${options.activePath}`);
  }

  const placeAt = (targetPrev: string) => {
    if (existsSync(targetPrev)) {
      rmSync(targetPrev, { recursive: true, force: true });
    }
    mkdirSync(path.dirname(targetPrev), { recursive: true });
    if (strategy === "rename") {
      rename(options.activePath, targetPrev);
    } else {
      copyTreeWithCowFallback(options.activePath, targetPrev);
    }
    if (platform === "linux" && options.installKind === "appimage" && lstatSync(targetPrev).isFile()) {
      chmodSync(targetPrev, 0o755);
    }
  };

  try {
    placeAt(primaryPrev);
    return { retained: true, prevPath: primaryPrev, usedFallbackPath: false };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (platform === "darwin" && options.stateDir && (code === "EACCES" || code === "EPERM" || code === "EROFS")) {
      const fallback = macPrevFallbackPath(options.stateDir, options.activePath);
      placeAt(fallback);
      return { retained: true, prevPath: fallback, usedFallbackPath: true };
    }
    throw error;
  }
}

export interface RestorePrevBinaryOptions {
  platform?: NodeJS.Platform;
  activePath: string;
  prevPath: string;
  installKind?: BinaryInstallKind;
  /** Internal override for testing crash-safe swap rollback when the second rename fails. */
  renameFn?: (from: string, to: string) => void;
}

export interface RestorePrevBinaryResult {
  restored: true;
  activePath: string;
  elapsedMs: number;
}

/**
 * Atomically restores a retained `.prev` binary/bundle/AppImage/service directory over `activePath`:
 * 1. Moves `activePath` -> `activePath.failed-<rand>` (if present).
 * 2. Moves `prevPath` -> `activePath` (preserving executable bit on Linux AppImage).
 * 3. Deletes `activePath.failed-<rand>`.
 * If step 2 fails, automatically moves `activePath.failed-<rand>` back to `activePath` so no half-swapped state exists.
 */
export function restorePrevBinary(options: RestorePrevBinaryOptions): RestorePrevBinaryResult {
  const started = Date.now();
  const platform = options.platform ?? process.platform;
  const rename = options.renameFn ?? renameSync;

  if (!existsSync(options.prevPath)) {
    throw new Error(`Retained previous binary not found: ${options.prevPath}`);
  }
  const prevStat = lstatSync(options.prevPath);
  if (prevStat.isSymbolicLink()) {
    throw new Error(`Refusing to restore symbolic link: ${options.prevPath}`);
  }

  const hadActive = existsSync(options.activePath);
  const failedAside = `${options.activePath}.failed-${randomBytes(4).toString("hex")}`;
  let movedActive = false;

  try {
    if (hadActive) {
      rename(options.activePath, failedAside);
      movedActive = true;
    }
    rename(options.prevPath, options.activePath);
  } catch (error) {
    if (movedActive && !existsSync(options.activePath) && existsSync(failedAside)) {
      try {
        renameSync(failedAside, options.activePath);
      } catch {
        // best-effort recovery
      }
    }
    throw error;
  }

  if (platform === "linux" && options.installKind === "appimage" && lstatSync(options.activePath).isFile()) {
    chmodSync(options.activePath, 0o755);
  }

  if (movedActive && existsSync(failedAside)) {
    try {
      rmSync(failedAside, { recursive: true, force: true });
    } catch {
      // leftover failed copy is harmless and can be cleaned up on next boot
    }
  }

  return {
    restored: true,
    activePath: options.activePath,
    elapsedMs: Date.now() - started,
  };
}

/** Deletes a retained `.prev` binary/bundle/directory cleanly once `migration-journal.json` hits `committed`. */
export function prunePrevBinary(prevPath: string | null | undefined): boolean {
  if (!prevPath || !existsSync(prevPath)) return false;
  rmSync(prevPath, { recursive: true, force: true });
  return true;
}
