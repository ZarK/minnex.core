import { spawn, spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { copyFileSync, createReadStream, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmdirSync, rmSync, writeFileSync } from "node:fs";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { gzipSync } from "node:zlib";
import { compareVersions, isVersion, probe, sendRequest, servicesFolder, SERVICE_MANIFEST_FORMAT, endpointOf } from "@tjalve/minnex-node-client";
import { minnexPaths, minnexRoot, processCanHaveWrittenSync } from "@tjalve/minnex-storage";
import type { DesktopTarget } from "./builder.js";
import { isInsideDirectory } from "./home.js";
import { verifyFeed } from "./update-crypto.js";
import type { ColdRootTrustAnchor } from "./update-keys.js";
import type { RolledBackVersionRecord, SecurityScope } from "./update-schemas.js";
import { resolveEffectiveUpdatePlan } from "./updates.js";

/**
 * The shared services inside every Minnex app installer: Minnex.Node and Minnex.User, and later the
 * headless tools. Each app pins the versions it carries in services.json, one archive with its SHA-256 for each target.
 * On macOS (`osx-*`), stageServices puts the unpacked copy in `<resources>/services/<service>/` so Mach-O binaries can
 * be code-signed before notarization; on Windows and Linux (`win-*`, `linux-*`), stageServices validates each archive
 * and stores the verified `.tar.gz` directly in `<resources>/services/<archive>` to keep installer file counts minimal.
 * Every start of the app (and `--minnex-services=install` CLI invocations) installs missing or newer services into the
 * stable service path `<services>/<service>/` of contracts/surfaces.md (Installed copies), with service.json recording
 * the installed semver version, so that the executable path never changes across upgrades. Under one lock: upgrades
 * stage into `<services>/<service>.staging`, drain any running copy via POST /v1/drain, and atomically swap into place
 * with rollback on failure. Never ~/Minnex or the pack store: the services folder must be outside both.
 */

export const SERVICES_PINS_FORMAT = "minnex.services/1";
export const SERVICES_BUNDLE_FORMAT = "minnex.services-bundle/1";
export const SERVICES_CLIENT_FORMAT = "minnex.services-client/1";
/** The folder of the app's resources with the unpacked copies and services.json (the bundle). */
export const SERVICES_RESOURCE = "services";
export const CLIENTS_FOLDER = "clients";
export const SERVICES_LOCK = "services.lock";
/**
 * The marker of a services folder: written when the folder is made, or when an empty folder is first used. Installers
 * and uninstallers act only in a folder that has it, so a folder that a person uses for other files is never changed.
 */
export const SERVICES_MARKER = "minnex-services.json";
export const SERVICES_FOLDER_FORMAT = "minnex.services-folder/1";
/** The command line argument of the installer hooks: --minnex-services=install or --minnex-services=uninstall. */
export const SERVICES_ARG = "--minnex-services";

const NAME = /^[a-z][a-z0-9]*$/;
const SHA256 = /^[0-9a-f]{64}$/;

/** One pinned archive of a service: the file name and its SHA-256. */
export interface ServiceArchivePin {
  archive: string;
  sha256: string;
}

/** services.json of an app: the version of each service it carries, and its archive for each target. */
export interface ServicesPins {
  format: typeof SERVICES_PINS_FORMAT;
  services: Record<string, { version: string; targets: Record<string, ServiceArchivePin> }>;
}

/** <resources>/services/services.json: what one build carries, for one target. */
export interface ServicesBundle {
  format: typeof SERVICES_BUNDLE_FORMAT;
  target: string;
  services: Record<string, { version: string } & ServiceArchivePin>;
}

/** <services>/clients/<app>.json: one app that carries the services. */
export interface ServicesClient {
  format: typeof SERVICES_CLIENT_FORMAT;
  app: string;
  productName: string;
  version: string;
  /** The app's program. When it is gone, the app was removed without its uninstaller (a dmg app moved to the Trash). */
  program: string;
  /** The versions the app carries. */
  services: Record<string, string>;
  updatedAt: string;
}

/** The target of this computer (or of a platform and CPU), in the names of the publish profiles: win-x64, osx-arm64, linux-x64. */
export function serviceTarget(platform: string = process.platform, arch: string = process.arch): string {
  const os = platform === "win32" ? "win" : platform === "darwin" ? "osx" : platform === "linux" ? "linux" : null;
  if (!os || !["x64", "arm64"].includes(arch)) throw new Error(`There are no service copies for ${platform}-${arch}.`);
  return `${os}-${arch}`;
}

// ---------- services.json (the pins) ----------

/** Reads and checks services.json. */
export function readServicesPins(file: string): ServicesPins {
  const pins = JSON.parse(readFileSync(file, "utf8")) as ServicesPins;
  assertPins(pins, file);
  return pins;
}

function assertPins(pins: ServicesPins, where: string): void {
  if (pins?.format !== SERVICES_PINS_FORMAT) throw new Error(`${where}: format must be ${SERVICES_PINS_FORMAT}.`);
  if (!pins.services || typeof pins.services !== "object") throw new Error(`${where}: services is missing.`);
  for (const [name, service] of Object.entries(pins.services)) {
    if (!NAME.test(name)) throw new Error(`${where}: ${name} is not a service name.`);
    if (!isVersion(service?.version ?? "")) throw new Error(`${where}: ${name} needs a semantic version.`);
    for (const [target, pin] of Object.entries(service.targets ?? {})) {
      if (!/^(win|osx|linux)-(x64|arm64)$/.test(target)) throw new Error(`${where}: ${name} has an unknown target ${target}.`);
      if (!pin || typeof pin.archive !== "string" || pin.archive !== path.basename(pin.archive) || !pin.archive.endsWith(".tar.gz")) {
        throw new Error(`${where}: ${name} ${target} needs archive, the file name of a .tar.gz.`);
      }
      if (!SHA256.test(pin.sha256)) throw new Error(`${where}: ${name} ${target} needs sha256, 64 lower-case hex digits.`);
    }
  }
}

/**
 * Pins the archives that the packaging scripts of minnex.node and minnex.user wrote (minnex-<service>-<version>-<target>.json
 * beside each .tar.gz) into services.json. Pins for other targets stay; a service of another version replaces its pins.
 */
export function pinServices(input: { from: string; file: string }): ServicesPins {
  const pins: ServicesPins = existsSync(input.file) ? readServicesPins(input.file) : { format: SERVICES_PINS_FORMAT, services: {} };
  const records = readdirSync(input.from).filter((f) => /^minnex-[a-z][a-z0-9]*-.+\.json$/.test(f));
  if (records.length === 0) throw new Error(`${input.from} has no minnex-<service>-<version>-<target>.json from a packaging script.`);
  for (const name of records) {
    const record = JSON.parse(readFileSync(path.join(input.from, name), "utf8")) as { app?: string; version?: string; target?: string; archive?: string; sha256?: string };
    const { app, version, target, archive, sha256 } = record;
    if (!app || !version || !target || !archive || !sha256) throw new Error(`${name} is not a packaging record (app, version, target, archive, sha256).`);
    const actual = sha256File(path.join(input.from, archive));
    if (actual !== sha256) throw new Error(`${archive} has the SHA-256 ${actual}, not the ${sha256} of ${name}.`);
    const service = pins.services[app];
    if (!service || service.version !== version) pins.services[app] = { version, targets: {} };
    pins.services[app]!.targets[target] = { archive, sha256 };
  }
  assertPins(pins, input.file);
  writeFileSync(input.file, `${JSON.stringify(pins, null, 2)}\n`);
  return pins;
}

export function sha256File(file: string): string {
  const hash = createHash("sha256");
  const fd = readFileSync(file);
  hash.update(fd);
  return hash.digest("hex");
}

async function sha256Stream(file: string): Promise<string> {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(file)) hash.update(chunk as Buffer);
  return hash.digest("hex");
}

// ---------- the pack: stage the copies for one target ----------

/** On Windows the tar of the system (bsdtar); another tar on PATH may not read drive letters. */
function tarProgram(): string {
  if (process.platform !== "win32") return "tar";
  const root = process.env.SystemRoot ?? process.env.windir;
  return root ? path.join(root, "System32", "tar.exe") : "tar.exe";
}

/** Every file and folder under a folder; a link stops it. */
function walkNoLinks(root: string, visit: (file: string, isDir: boolean) => void = () => {}): number {
  let files = 0;
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir)) {
      const full = path.join(dir, entry);
      const stat = lstatSync(full);
      if (stat.isSymbolicLink()) throw new Error(`${full} is a link. A service copy has no links.`);
      if (stat.isDirectory()) {
        visit(full, true);
        walk(full);
      } else if (stat.isFile()) {
        visit(full, false);
        files++;
      } else throw new Error(`${full} is not a file or a folder.`);
    }
  };
  walk(root);
  return files;
}

/** Reads service.json of an unpacked copy and checks it names the service, the version and a command inside the folder. */
export function readServiceManifest(folder: string, app: string, version: string): { command: string; args: string[] } {
  const manifest = JSON.parse(readFileSync(path.join(folder, "service.json"), "utf8")) as { format?: string; app?: string; version?: string; command?: string; args?: unknown };
  if (manifest.format !== SERVICE_MANIFEST_FORMAT) throw new Error(`${folder}: service.json is not ${SERVICE_MANIFEST_FORMAT}.`);
  if (manifest.app !== app || manifest.version !== version) throw new Error(`${folder}: service.json names ${manifest.app} ${manifest.version}, not ${app} ${version}.`);
  const command = manifest.command;
  if (typeof command !== "string" || path.isAbsolute(command) || path.relative(folder, path.resolve(folder, command)).startsWith("..")) {
    throw new Error(`${folder}: the command of service.json must be a path inside the folder.`);
  }
  const stat = lstatSync(path.join(folder, command));
  if (!stat.isFile()) throw new Error(`${folder}: the command ${command} is not a file.`);
  const args = Array.isArray(manifest.args) ? (manifest.args as string[]) : [];
  return { command, args };
}

/** How staged services are stored inside `<resources>/services/`: unpacked directories (macOS) or verified `.tar.gz` archives (Windows/Linux). */
export type ServicesStageMode = "unpacked" | "archive";

/** Default staging layout for a build target: unpacked on macOS (for Mach-O signing/notarization), packed `.tar.gz` archives on Windows and Linux. */
export function defaultServicesStageMode(target: string): ServicesStageMode {
  return target.startsWith("osx-") ? "unpacked" : "archive";
}

export interface StageServicesOptions {
  /** services.json of the app. */
  pins: string;
  /** The folder with the pinned archives. */
  from: string;
  /** The target of the build: win-x64, osx-arm64, linux-x64. */
  target: string;
  /** An empty folder (or one that does not exist): it becomes <resources>/services. */
  out: string;
  /** Override the staging layout ("unpacked" or "archive"). Defaults to unpacked on macOS and archive on Windows/Linux. */
  mode?: ServicesStageMode;
  log?: (line: string) => void;
}

/**
 * Checks each pinned archive of the target by SHA-256, unpacks it to validate its single root folder, service.json,
 * and absence of links, and stages either `<out>/<service>/` (macOS / unpacked mode) or the verified `.tar.gz`
 * `<out>/<archive>` (Windows & Linux / archive mode) alongside `<out>/services.json`. A missing pin or archive stops the pack.
 */
export function stageServices(options: StageServicesOptions): ServicesBundle {
  const log = options.log ?? (() => {});
  const mode = options.mode ?? defaultServicesStageMode(options.target);
  const pins = readServicesPins(options.pins);
  if (existsSync(options.out) && readdirSync(options.out).length > 0) throw new Error(`The folder is not empty: ${options.out}`);
  mkdirSync(options.out, { recursive: true });
  const bundle: ServicesBundle = { format: SERVICES_BUNDLE_FORMAT, target: options.target, services: {} };
  for (const [app, service] of Object.entries(pins.services)) {
    const pin = service.targets[options.target];
    if (!pin) throw new Error(`${options.pins} pins no ${options.target} archive for ${app} ${service.version}.`);
    const archive = path.join(options.from, pin.archive);
    if (!existsSync(archive)) throw new Error(`The archive ${pin.archive} of ${app} ${service.version} is not in ${options.from}.`);
    const actual = sha256File(archive);
    if (actual !== pin.sha256) throw new Error(`${pin.archive} has the SHA-256 ${actual}, not the pinned ${pin.sha256}. It is not used.`);
    const work = path.join(options.out, `.unpack-${app}`);
    mkdirSync(work);
    let files = 0;
    try {
      const result = spawnSync(tarProgram(), ["-xzf", archive, "-C", work], { stdio: ["ignore", "ignore", "pipe"], encoding: "utf8" });
      if (result.status !== 0) throw new Error(`${pin.archive} could not be unpacked: ${result.error?.message ?? result.stderr}`);
      const top = readdirSync(work);
      if (top.length !== 1) throw new Error(`${pin.archive} must hold one folder, not ${top.length} entries.`);
      const unpacked = path.join(work, top[0]!);
      const unpackedStat = lstatSync(unpacked);
      if (unpackedStat.isSymbolicLink() || !unpackedStat.isDirectory()) {
        throw new Error(`${pin.archive} must hold one folder, not a link or file.`);
      }
      files = walkNoLinks(unpacked);
      readServiceManifest(unpacked, app, service.version);
      if (mode === "unpacked") {
        const folder = path.join(options.out, app);
        renameSync(unpacked, folder);
      } else {
        copyFileSync(archive, path.join(options.out, pin.archive));
      }
    } finally {
      if (existsSync(work)) rmSync(work, { recursive: true, force: true });
    }
    bundle.services[app] = { version: service.version, archive: pin.archive, sha256: pin.sha256 };
    log(`Service ${app} ${service.version} for ${options.target} (${mode}): ${pin.archive}, SHA-256 ${actual} (pinned), ${files} files`);
  }
  writeFileSync(path.join(options.out, "services.json"), `${JSON.stringify(bundle, null, 2)}\n`);
  return bundle;
}

const DETERMINISTIC_MTIME_SEC = 1577836800; // 2020-01-01T00:00:00.000Z

function tarOctal(value: number, width: number): string {
  const oct = Math.floor(value).toString(8);
  if (oct.length >= width) {
    throw new Error(`Tar header numeric field overflow: ${value} does not fit in ${width - 1} octal digits.`);
  }
  return oct.padStart(width - 1, "0") + "\0";
}

function buildTarHeader(fields: {
  name: string;
  mode: number;
  size: number;
  mtime: number;
  typeflag: "0" | "5" | "x";
}): Buffer {
  const header = Buffer.alloc(512, 0);
  const nameBuf = Buffer.from(fields.name, "utf8");
  if (nameBuf.length > 100) {
    throw new Error(`USTAR header name exceeds 100 bytes: ${fields.name}`);
  }
  nameBuf.copy(header, 0);
  header.write(tarOctal(fields.mode, 8), 100, 8, "ascii");
  header.write(tarOctal(0, 8), 108, 8, "ascii"); // uid
  header.write(tarOctal(0, 8), 116, 8, "ascii"); // gid
  header.write(tarOctal(fields.size, 12), 124, 12, "ascii");
  header.write(tarOctal(fields.mtime, 12), 136, 12, "ascii");
  header.fill(0x20, 148, 156); // checksum placeholder spaces
  header.write(fields.typeflag, 156, 1, "ascii");
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  header.write(tarOctal(0, 8), 329, 8, "ascii"); // devmajor
  header.write(tarOctal(0, 8), 337, 8, "ascii"); // devminor

  let checksum = 0;
  for (let i = 0; i < 512; i++) checksum += header[i]!;
  header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

function buildPaxPathPayload(entryPath: string): Buffer {
  const suffix = ` path=${entryPath}\n`;
  const suffixBytes = Buffer.byteLength(suffix, "utf8");
  let total = suffixBytes + 1;
  while (true) {
    const next = Buffer.byteLength(String(total), "ascii") + suffixBytes;
    if (next === total) break;
    total = next;
  }
  return Buffer.from(`${total}${suffix}`, "utf8");
}

function padTarBlock(data: Buffer): Buffer {
  const rem = data.length % 512;
  return rem === 0 ? data : Buffer.concat([data, Buffer.alloc(512 - rem, 0)]);
}

function isPureAscii(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    if (value.charCodeAt(i) > 0x7f) return false;
  }
  return true;
}

function writeDeterministicTarGz(sourceFolder: string, topName: string, outArchive: string): void {
  const chunks: Buffer[] = [];
  const pushEntry = (archivePath: string, typeflag: "0" | "5", mode: number, content?: Buffer) => {
    const pathBytes = Buffer.byteLength(archivePath, "utf8");
    const needsPax = pathBytes > 100 || !isPureAscii(archivePath);
    let ustarName = archivePath;
    if (needsPax) {
      const paxPayload = buildPaxPathPayload(archivePath);
      const paxKey = createHash("sha256").update(archivePath, "utf8").digest("hex").slice(0, 24);
      chunks.push(
        buildTarHeader({
          name: `PaxHeaders/${paxKey}`,
          mode: 0o644,
          size: paxPayload.length,
          mtime: DETERMINISTIC_MTIME_SEC,
          typeflag: "x",
        }),
      );
      chunks.push(padTarBlock(paxPayload));
      const suffix = typeflag === "5" ? "/" : "";
      const safeFallback = archivePath.replace(/[^\x20-\x7e]/g, "_").replace(/\/+$/, "");
      const maxPrefix = 100 - 1 - paxKey.length - suffix.length;
      ustarName =
        safeFallback.length + suffix.length <= 100
          ? `${safeFallback}${suffix}`
          : `${safeFallback.slice(0, maxPrefix)}_${paxKey}${suffix}`;
    }
    const size = content?.length ?? 0;
    chunks.push(buildTarHeader({ name: ustarName, mode, size, mtime: DETERMINISTIC_MTIME_SEC, typeflag }));
    if (content && content.length > 0) {
      chunks.push(padTarBlock(content));
    }
  };

  pushEntry(`${topName}/`, "5", 0o755);
  const walk = (dir: string, relPrefix: string) => {
    const entries = readdirSync(dir).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const entry of entries) {
      const full = path.join(dir, entry);
      const stat = lstatSync(full);
      if (stat.isSymbolicLink()) throw new Error(`${full} is a link. A service copy has no links.`);
      const rel = `${relPrefix}/${entry}`;
      if (stat.isDirectory()) {
        pushEntry(`${rel}/`, "5", 0o755);
        walk(full, rel);
      } else if (stat.isFile()) {
        const mode = process.platform !== "win32" && (stat.mode & 0o111) !== 0 ? 0o755 : 0o644;
        pushEntry(rel, "0", mode, readFileSync(full));
      } else {
        throw new Error(`${full} is not a file or a folder.`);
      }
    }
  };
  walk(sourceFolder, topName);
  chunks.push(Buffer.alloc(1024, 0));

  const gz = gzipSync(Buffer.concat(chunks));
  // Normalize RFC 1952 gzip header MTIME (bytes 4..7 = 0) and OS byte (byte 9 = 3, Unix)
  // so identical inputs produce byte-for-byte identical archives across Windows, macOS, and Linux.
  if (gz.length >= 10 && gz[0] === 0x1f && gz[1] === 0x8b) {
    gz.writeUInt32LE(0, 4);
    gz[9] = 3;
  }
  writeFileSync(outArchive, gz);
}

/**
 * Deterministically repacks unpacked (for example freshly signed) service folders into archive-mode
 * `<out>/<archive>` `.tar.gz` files and writes `<out>/services.json` with updated SHA-256 digests.
 */
export function repackStagedServices(options: {
  unpackedDir: string;
  out: string;
  bundle: ServicesBundle;
  log?: (line: string) => void;
}): ServicesBundle {
  const log = options.log ?? (() => {});
  if (existsSync(options.out) && readdirSync(options.out).length > 0) throw new Error(`The folder is not empty: ${options.out}`);
  mkdirSync(options.out, { recursive: true });
  const nextBundle: ServicesBundle = { format: SERVICES_BUNDLE_FORMAT, target: options.bundle.target, services: {} };
  for (const [app, service] of Object.entries(options.bundle.services)) {
    if (typeof service.archive !== "string" || service.archive !== path.basename(service.archive) || !service.archive.endsWith(".tar.gz")) {
      throw new Error(`${app} ${service.version}: invalid archive name "${String(service.archive)}".`);
    }
    const sourceFolder = path.join(options.unpackedDir, app);
    const files = walkNoLinks(sourceFolder);
    readServiceManifest(sourceFolder, app, service.version);
    const topName = service.archive.slice(0, -".tar.gz".length);
    const outArchive = path.join(options.out, service.archive);
    writeDeterministicTarGz(sourceFolder, topName, outArchive);
    const sha256 = sha256File(outArchive);
    nextBundle.services[app] = { version: service.version, archive: service.archive, sha256 };
    log(`Repacked signed service ${app} ${service.version} for ${options.bundle.target}: ${service.archive}, SHA-256 ${sha256}, ${files} files`);
  }
  writeFileSync(path.join(options.out, "services.json"), `${JSON.stringify(nextBundle, null, 2)}\n`);
  return nextBundle;
}

/** Reads <resources>/services/services.json, or null when the build carries no services. */
export function readServicesBundle(resources: string): ServicesBundle | null {
  const file = path.join(resources, SERVICES_RESOURCE, "services.json");
  if (!existsSync(file)) return null;
  const bundle = JSON.parse(readFileSync(file, "utf8")) as ServicesBundle;
  if (bundle?.format !== SERVICES_BUNDLE_FORMAT || !bundle.services) throw new Error(`${file} is not ${SERVICES_BUNDLE_FORMAT}.`);
  for (const [app, service] of Object.entries(bundle.services)) {
    if (!NAME.test(app) || !isVersion(service.version)) throw new Error(`${file}: ${app} ${service.version} is not a service and a version.`);
    if (service.archive !== undefined && (typeof service.archive !== "string" || service.archive !== path.basename(service.archive) || !service.archive.endsWith(".tar.gz"))) {
      throw new Error(`${file}: ${app} ${service.version} has an invalid archive name.`);
    }
    if (service.sha256 !== undefined && !SHA256.test(service.sha256)) {
      throw new Error(`${file}: ${app} ${service.version} has an invalid sha256.`);
    }
  }
  return bundle;
}

// ---------- the services folder ----------

export interface ServicesFolderOptions {
  /** The services folder. Default: servicesFolder() of @tjalve/minnex-node-client (MINNEX_SERVICES_DIR overrides it). */
  services?: string;
  /** The environment for the folders. Default process.env. */
  env?: NodeJS.ProcessEnv;
  /** How long to wait for the lock that another installer holds. Default 2 minutes. */
  lockTimeoutMs?: number;
  log?: (line: string) => void;
}

/** The services folder, after the check that it is outside ~/Minnex (MINNEX_HOME) and the pack store. */
export function checkedServicesFolder(options: Pick<ServicesFolderOptions, "services" | "env"> = {}): string {
  const env = options.env ?? process.env;
  const folder = path.resolve(options.services ?? servicesFolder({ env }));
  const home = os.homedir();
  const root = minnexRoot({ platform: process.platform, env, home });
  const packs = minnexPaths({ app: "node", platform: process.platform, env, home }).packs;
  for (const [name, other] of [["the Minnex folder", root], ["the pack store", packs]] as const) {
    if (isInsideDirectory(folder, other) || isInsideDirectory(other, folder) || path.resolve(other) === folder) {
      throw new Error(`The services folder ${folder} must be outside ${name} (${other}).`);
    }
  }
  return folder;
}

function notALink(folder: string): void {
  try {
    if (lstatSync(folder).isSymbolicLink()) throw new Error(`${folder} is a link. The services folder and its folders must not be links.`);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}

/** True when the folder has the marker of a services folder (SERVICES_MARKER). */
export function isServicesFolder(services: string): boolean {
  try {
    const marker = path.join(services, SERVICES_MARKER);
    if (!lstatSync(marker).isFile()) return false;
    return (JSON.parse(readFileSync(marker, "utf8")) as { format?: string })?.format === SERVICES_FOLDER_FORMAT;
  } catch {
    return false;
  }
}

/**
 * Makes the folder a services folder, or checks that it is one: a missing or empty folder gets the marker; a folder
 * that holds anything else and has no marker is refused, because it is not ours.
 */
function claimServicesFolder(services: string): void {
  notALink(services);
  mkdirSync(services, { recursive: true });
  if (isServicesFolder(services)) return;
  const others = readdirSync(services).filter((name) => name !== SERVICES_MARKER && !name.startsWith(`${SERVICES_MARKER}.tmp-`));
  if (others.length > 0) {
    throw new Error(`${services} is not a Minnex services folder (it has no ${SERVICES_MARKER}) and holds other files, such as ${others.slice(0, 3).join(", ")}. Name an empty or a new folder.`);
  }
  const temporary = path.join(services, `${SERVICES_MARKER}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`);
  writeFileSync(temporary, `${JSON.stringify({ format: SERVICES_FOLDER_FORMAT })}\n`);
  renameSync(temporary, path.join(services, SERVICES_MARKER));
}

/** Reads the semantic version from <services>/<app>/service.json when the stable layout is installed, or null. */
function installedStableVersion(services: string, app: string): string | null {
  const root = path.join(services, app);
  try {
    if (!lstatSync(root).isDirectory()) return null;
    const manifestPath = path.join(root, "service.json");
    if (!lstatSync(manifestPath).isFile()) return null;
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { format?: string; app?: string; version?: string; command?: unknown };
    if (manifest.format !== SERVICE_MANIFEST_FORMAT || manifest.app !== app || !isVersion(manifest.version ?? "")) return null;
    if (typeof manifest.command !== "string" || path.isAbsolute(manifest.command) || path.relative(root, path.resolve(root, manifest.command)).startsWith("..")) {
      return null;
    }
    return manifest.version!;
  } catch {
    return null;
  }
}

/** True when <services>/<app> holds a Minnex service (a valid service.json at the root). */
function isServiceFolder(services: string, app: string): boolean {
  return installedStableVersion(services, app) !== null;
}

interface LockInfo {
  pid: number;
  hostname: string;
  startedAt: string;
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

/**
 * Runs fn while this process holds <services>/services.lock: created exclusively with { pid, hostname, startedAt }. A
 * lock whose process is gone on this computer, or that is older than 10 minutes, is taken over.
 */
export async function withServicesLock<T>(services: string, timeoutMs: number, fn: () => Promise<T>, log: (line: string) => void = () => {}): Promise<T> {
  mkdirSync(services, { recursive: true });
  let waiting = false;
  const file = path.join(services, SERVICES_LOCK);
  const info: LockInfo = { pid: process.pid, hostname: os.hostname(), startedAt: new Date().toISOString() };
  const until = Date.now() + timeoutMs;
  for (;;) {
    try {
      writeFileSync(file, `${JSON.stringify(info)}\n`, { flag: "wx", mode: 0o600 });
      break;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
    let stale = false;
    try {
      const stat = lstatSync(file);
      const holder = JSON.parse(readFileSync(file, "utf8")) as LockInfo;
      stale = Date.now() - stat.mtimeMs > 10 * 60_000 || (holder.hostname === os.hostname() && typeof holder.pid === "number" && !processCanHaveWrittenSync(holder.pid, holder.startedAt));
    } catch {
      stale = false;
    }
    if (stale) {
      const aside = `${file}.stale-${process.pid}-${randomBytes(4).toString("hex")}`;
      try {
        renameSync(file, aside);
        rmSync(aside, { force: true });
      } catch {
        // another installer moved it first
      }
      continue;
    }
    if (Date.now() >= until) throw new Error(`Another Minnex installer holds ${file}. Try again in a moment.`);
    if (!waiting) {
      waiting = true;
      let holder = "another installer";
      try {
        holder = `process ${(JSON.parse(readFileSync(file, "utf8")) as LockInfo).pid}`;
      } catch {
        // released or being written
      }
      log(`Waiting for ${SERVICES_LOCK}, which ${holder} holds.`);
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  try {
    return await fn();
  } finally {
    try {
      const current = JSON.parse(readFileSync(file, "utf8")) as LockInfo;
      if (current.pid === info.pid && current.startedAt === info.startedAt) rmSync(file, { force: true });
    } catch {
      // gone already
    }
  }
}

/** The installed version of one service, as a single-element list when installed at the stable path or empty otherwise. */
export function installedVersions(services: string, app: string): string[] {
  const stable = installedStableVersion(services, app);
  return stable ? [stable] : [];
}

const REMOVING_SERVICE = /^\.removing-[a-z][a-z0-9]*-[0-9a-f]{8}$/;
const STAGING_SERVICE = /^[a-z][a-z0-9]*\.staging(?:-extract)?$/;
const BACKUP_SERVICE = /^[a-z][a-z0-9]*\.backup-[0-9a-f]{8}$/;
const PREV_SERVICE = /^[a-z][a-z0-9]*\.prev$/;

function isServiceLeftover(name: string): boolean {
  return REMOVING_SERVICE.test(name) || STAGING_SERVICE.test(name) || BACKUP_SERVICE.test(name);
}

/**
 * The services in the services folder: the folders that hold a Minnex service (a valid root service.json).
 * Staging/backup/removing leftovers are ignored. Anything else is not a service: it is logged and never
 * changed or removed.
 */
export function installedServices(services: string, log: (line: string) => void = () => {}): string[] {
  if (!existsSync(services)) return [];
  const found: string[] = [];
  for (const entry of readdirSync(services, { withFileTypes: true })) {
    if (entry.name === CLIENTS_FOLDER || entry.name === SERVICES_MARKER || entry.name === SERVICES_LOCK) continue;
    if (entry.isDirectory() && NAME.test(entry.name) && isServiceFolder(services, entry.name)) found.push(entry.name);
    else if (!(entry.isDirectory() && (isServiceLeftover(entry.name) || PREV_SERVICE.test(entry.name)))) log(`${path.join(services, entry.name)} is not a Minnex service; it stays as it is.`);
  }
  return found.sort();
}

export function readClients(services: string): ServicesClient[] {
  const folder = path.join(services, CLIENTS_FOLDER);
  notALink(folder);
  if (!existsSync(folder)) return [];
  const clients: ServicesClient[] = [];
  for (const name of readdirSync(folder).sort()) {
    if (!name.endsWith(".json")) continue;
    try {
      const client = JSON.parse(readFileSync(path.join(folder, name), "utf8")) as ServicesClient;
      if (client.format === SERVICES_CLIENT_FORMAT && `${client.app}.json` === name) clients.push(client);
    } catch {
      // a broken entry counts as no client
    }
  }
  return clients;
}

function programExists(program: string): boolean {
  try {
    return lstatSync(program).isFile();
  } catch {
    return false;
  }
}

/** The running copy of a service, when its app record names a live process whose program is inside that folder. */
async function runningCopy(app: string, env: NodeJS.ProcessEnv): Promise<{ pid: number; executable: string; version: string } | null> {
  let apps: string;
  try {
    apps = minnexPaths({ app: app as "node", platform: process.platform, env, home: os.homedir() }).apps;
  } catch {
    return null;
  }
  const found = await probe(app, { apps, timeoutMs: 2000 });
  if (!found.record?.running) return null;
  if (found.state === "stopped") return null;
  return { pid: found.record.running.pid, executable: found.record.executable, version: found.record.version };
}

/** Removes a folder inside the services folder: first renamed aside, so that no launcher sees half of it. */
function removeFolder(folder: string, services: string, log: (line: string) => void): boolean {
  if (!isInsideDirectory(folder, services) || path.resolve(folder) === path.resolve(services)) throw new Error(`${folder} is not inside ${services}.`);
  notALink(folder);
  const aside = path.join(path.dirname(folder), `.removing-${path.basename(folder)}-${randomBytes(4).toString("hex")}`);
  try {
    renameSync(folder, aside);
  } catch (error) {
    log(`${folder} stays: it cannot be moved (${(error as Error).message}); a program in it may run.`);
    return false;
  }
  try {
    rmSync(aside, { recursive: true, force: true });
  } catch (error) {
    log(`${aside} is left over: ${(error as Error).message}. The next install removes it.`);
  }
  return true;
}

/** Leftovers of an install or a removal that stopped: <app>.staging, <app>.backup-*, and .removing-* folders. Only under the lock. */
function removeLeftovers(services: string, log: (line: string) => void): void {
  for (const name of readdirSync(services)) {
    if (!isServiceLeftover(name)) continue;
    try {
      rmSync(path.join(services, name), { recursive: true, force: true });
      log(`Removed the leftover ${path.join(services, name)}.`);
    } catch (error) {
      log(`The leftover ${path.join(services, name)} stays: ${(error as Error).message}`);
    }
  }
}

/** Copies a folder of real files and folders (no links), 16 files at a time, and checks each copy against its source by SHA-256. */
async function copyVerified(from: string, to: string): Promise<number> {
  const jobs: Array<{ s: string; d: string; mode: number }> = [];
  const walk = async (src: string, dst: string) => {
    await fs.mkdir(dst);
    for (const entry of await fs.readdir(src)) {
      const s = path.join(src, entry);
      const d = path.join(dst, entry);
      const stat = await fs.lstat(s);
      if (stat.isSymbolicLink()) throw new Error(`${s} is a link. A service copy has no links.`);
      if (stat.isDirectory()) await walk(s, d);
      else if (stat.isFile()) jobs.push({ s, d, mode: stat.mode & 0o777 });
      else throw new Error(`${s} is not a file or a folder.`);
    }
  };
  await walk(from, to);
  let next = 0;
  const worker = async () => {
    while (next < jobs.length) {
      const { s, d, mode } = jobs[next++]!;
      await fs.copyFile(s, d);
      if (process.platform !== "win32") await fs.chmod(d, mode);
      const [a, b] = await Promise.all([sha256Stream(s), sha256Stream(d)]);
      if (a !== b) throw new Error(`The copy of ${s} differs from the file.`);
    }
  };
  await Promise.all(Array.from({ length: Math.min(16, jobs.length) }, worker));
  return jobs.length;
}

function extractTarGzAsync(archivePath: string, destDir: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(tarProgram(), ["-xzf", archivePath, "-C", destDir], { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.once("error", (error) => reject(new Error(`${path.basename(archivePath)} could not be unpacked: ${error.message}`)));
    child.once("close", (code, signal) => {
      if (code === 0) resolve();
      else reject(new Error(`${path.basename(archivePath)} could not be unpacked (exit ${code ?? signal ?? "unknown"}): ${stderr.trim()}`));
    });
  });
}

export interface ServicesProgress {
  step: string;
  index: number;
  total: number;
  app: string;
}

export interface InstallServicesOptions extends ServicesFolderOptions {
  /** The app's resources folder (process.resourcesPath), with services/services.json and either unpacked copies or verified .tar.gz archives. */
  resources: string;
  /** The app that carries the services; it is listed in <services>/clients/<app>.json. */
  client: { app: string; productName: string; version: string; program: string };
  /** How long to wait for a running service to stop after POST /v1/drain during an upgrade swap. Default 70 s. */
  stopTimeoutMs?: number;
  /** Optional progress callback invoked only when a service is actually being installed or upgraded. */
  onProgress?: (status: ServicesProgress) => void;
  /** Retain `<services>/<service>.prev` across migrating service updates until committed (Owner Decision A2). */
  retainPrev?: boolean;
  /** Internal override for testing rollback on rename failure. */
  swapRename?: (from: string, to: string) => Promise<void>;
}

export interface InstallServicesResult {
  services: string;
  /**
   * Per service: installed (copied or swapped into stable path), present (that version is installed at the stable path),
   * skipped (a newer version is already installed), or refused (the service's folder holds something that is not a Minnex service).
   */
  copies: Array<{ app: string; version: string; action: "installed" | "present" | "skipped" | "refused"; files?: number }>;
  removed: Array<{ app: string; version: string }>;
  clients: string[];
}

/**
 * Installs the services that the app carries into the stable path <services>/<app>/, under the lock:
 * - If a newer version is already installed, it is a no-op (monotonic version safety).
 * - If the same version is already installed at the stable path, it is a no-op.
 * - Otherwise (fresh install or upgrade), the incoming copy is staged into <services>/<app>.staging (either by
 *   verified file-by-file copy for unpacked macOS bundles, or by streaming SHA-256 verification and tar extraction for
 *   Windows/Linux archive bundles). Any running copy inside <services>/<app> is drained via POST /v1/drain and waited
 *   for, then <services>/<app> is atomically swapped via a backup directory with automatic rollback if the swap fails.
 * Then the app is listed as a client.
 */
export async function installServices(options: InstallServicesOptions): Promise<InstallServicesResult | null> {
  const log = options.log ?? (() => {});
  const bundle = readServicesBundle(options.resources);
  if (!bundle) return null;
  if (!NAME.test(options.client.app)) throw new Error(`${options.client.app} is not an app name.`);
  const env = options.env ?? process.env;
  const services = checkedServicesFolder(options);
  const renameFn = options.swapRename ?? ((from: string, to: string) => fs.rename(from, to));
  claimServicesFolder(services);
  return withServicesLock(services, options.lockTimeoutMs ?? 120_000, async () => {
    removeLeftovers(services, log);
    const result: InstallServicesResult = { services, copies: [], removed: [], clients: [] };
    const entries = Object.entries(bundle.services);
    const pendingTotal = entries.filter(([app, service]) => {
      const target = path.join(services, app);
      if (existsSync(target) && !isServiceFolder(services, app)) return false;
      const stableVersion = installedStableVersion(services, app);
      return stableVersion === null || compareVersions(service.version, stableVersion) > 0;
    }).length;
    let pendingIndex = 0;

    const resourcesServices = path.join(options.resources, SERVICES_RESOURCE);
    for (const [app, service] of entries) {
      const target = path.join(services, app);
      if (existsSync(target) && !isServiceFolder(services, app)) {
        result.copies.push({ app, version: service.version, action: "refused" });
        log(`${app} ${service.version} is not installed: ${target} holds something that is not a Minnex service.`);
        continue;
      }
      const stableVersion = installedStableVersion(services, app);

      if (stableVersion !== null && compareVersions(service.version, stableVersion) < 0) {
        result.copies.push({ app, version: service.version, action: "skipped" });
        log(`${app} ${service.version} is not installed: ${stableVersion} is newer.`);
        continue;
      }
      if (stableVersion !== null && compareVersions(service.version, stableVersion) === 0) {
        result.copies.push({ app, version: service.version, action: "present" });
        log(`${app} ${service.version} is installed already in ${target}.`);
        continue;
      }

      pendingIndex++;
      const total = Math.max(pendingTotal, pendingIndex);
      const unpackedSource = path.join(resourcesServices, app);
      notALink(unpackedSource);
      const hasUnpacked = existsSync(path.join(unpackedSource, "service.json"));
      const staging = path.join(services, `${app}.staging`);
      const extractWork = path.join(services, `${app}.staging-extract`);
      rmSync(staging, { recursive: true, force: true });
      rmSync(extractWork, { recursive: true, force: true });
      let files: number;
      let layout: ServicesStageMode;
      try {
        if (hasUnpacked) {
          layout = "unpacked";
          readServiceManifest(unpackedSource, app, service.version);
          options.onProgress?.({ step: "copying", index: pendingIndex, total, app });
          files = await copyVerified(unpackedSource, staging);
          readServiceManifest(staging, app, service.version);
        } else {
          layout = "archive";
          if (typeof service.archive !== "string" || service.archive !== path.basename(service.archive) || !service.archive.endsWith(".tar.gz")) {
            throw new Error(`${app} ${service.version}: invalid archive name in services.json.`);
          }
          if (!SHA256.test(service.sha256 ?? "")) {
            throw new Error(`${app} ${service.version}: invalid sha256 in services.json.`);
          }
          const archivePath = path.join(resourcesServices, service.archive);
          let archiveStat;
          try {
            archiveStat = lstatSync(archivePath);
          } catch {
            throw new Error(`The service archive ${service.archive} of ${app} ${service.version} is missing from ${resourcesServices}.`);
          }
          if (archiveStat.isSymbolicLink() || !archiveStat.isFile()) {
            throw new Error(`The service archive ${archivePath} must be a regular file, not a link.`);
          }
          options.onProgress?.({ step: "verifying", index: pendingIndex, total, app });
          const actual = await sha256Stream(archivePath);
          if (actual !== service.sha256) {
            throw new Error(`${service.archive} has the SHA-256 ${actual}, not the pinned ${service.sha256}. It is not used.`);
          }
          options.onProgress?.({ step: "extracting", index: pendingIndex, total, app });
          mkdirSync(extractWork, { recursive: true });
          await extractTarGzAsync(archivePath, extractWork);
          const top = readdirSync(extractWork);
          if (top.length !== 1) {
            throw new Error(`${service.archive} must hold one folder, not ${top.length} entries.`);
          }
          const extractedRoot = path.join(extractWork, top[0]!);
          const rootStat = lstatSync(extractedRoot);
          if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
            throw new Error(`${service.archive} must hold one folder, not a link or file.`);
          }
          files = walkNoLinks(extractedRoot);
          readServiceManifest(extractedRoot, app, service.version);
          renameSync(extractedRoot, staging);
          rmSync(extractWork, { recursive: true, force: true });
        }
      } catch (error) {
        rmSync(extractWork, { recursive: true, force: true });
        rmSync(staging, { recursive: true, force: true });
        throw error;
      }

      const hadTarget = existsSync(target);
      if (hadTarget) {
        const running = await runningCopy(app, env);
        if (running && isInsideDirectory(running.executable, target)) {
          log(`${app} ${running.version} runs (process ${running.pid}); draining before swapping in ${service.version}.`);
          options.onProgress?.({ step: "draining", index: pendingIndex, total, app });
          await stopService(app, env, running.pid, options.stopTimeoutMs ?? 70_000, log);
        }
      }

      options.onProgress?.({ step: "installing", index: pendingIndex, total, app });
      const backup = path.join(services, `${app}.backup-${randomBytes(4).toString("hex")}`);
      let backedUp = false;
      try {
        if (hadTarget) {
          await renameFn(target, backup);
          backedUp = true;
        }
        await renameFn(staging, target);
      } catch (error) {
        if (backedUp && !existsSync(target) && existsSync(backup)) {
          try {
            renameSync(backup, target);
            log(`Rolled back ${app} to previous copy after swap failure.`);
          } catch (rollbackError) {
            log(`CRITICAL: failed to roll back ${backup} to ${target}: ${(rollbackError as Error).message}`);
          }
        }
        rmSync(staging, { recursive: true, force: true });
        throw error;
      }

      if (backedUp) {
        if (options.retainPrev) {
          const prevTarget = path.join(services, `${app}.prev`);
          try {
            if (existsSync(prevTarget)) rmSync(prevTarget, { recursive: true, force: true });
            renameSync(backup, prevTarget);
            log(`Retained previous ${app} copy at ${prevTarget}.`);
          } catch (error) {
            log(`Could not retain ${prevTarget}: ${(error as Error).message}.`);
          }
        } else {
          try {
            rmSync(backup, { recursive: true, force: true });
          } catch (error) {
            log(`${backup} is left over: ${(error as Error).message}. The next install removes it.`);
          }
        }
      }

      result.copies.push({ app, version: service.version, action: "installed", files });
      log(`Installed ${app} ${service.version} into ${target} (${files} files, ${layout === "archive" ? "archive verified" : "each checked"}).`);
    }
    const client: ServicesClient = {
      format: SERVICES_CLIENT_FORMAT,
      ...options.client,
      services: Object.fromEntries(Object.entries(bundle.services).map(([app, s]) => [app, s.version])),
      updatedAt: new Date().toISOString(),
    };
    mkdirSync(path.join(services, CLIENTS_FOLDER), { recursive: true });
    const entry = path.join(services, CLIENTS_FOLDER, `${client.app}.json`);
    writeFileSync(`${entry}.tmp`, `${JSON.stringify(client, null, 2)}\n`);
    renameSync(`${entry}.tmp`, entry);
    result.clients = pruneClients(services, log).map((c) => c.app);
    return result;
  }, log);
}

/** Removes the clients whose program is gone (an app removed without its uninstaller) and returns the others. */
function pruneClients(services: string, log: (line: string) => void): ServicesClient[] {
  const kept: ServicesClient[] = [];
  for (const client of readClients(services)) {
    if (programExists(client.program)) kept.push(client);
    else {
      rmSync(path.join(services, CLIENTS_FOLDER, `${client.app}.json`), { force: true });
      log(`${client.productName} is no longer installed (${client.program} is gone); it is no longer a client.`);
    }
  }
  return kept;
}

export interface UninstallServicesOptions extends ServicesFolderOptions {
  /** The app whose uninstaller runs. */
  app: string;
  /** How long to wait for a running service to stop after POST /v1/drain. Default 70 s (Node drains for at most 60 s). */
  stopTimeoutMs?: number;
}

export interface UninstallServicesResult {
  services: string;
  /** The apps that still carry the services. When there are none, the services were removed. */
  clients: string[];
  removed: string[];
  /** Services that stay because their program still runs. */
  kept: string[];
}

/**
 * The uninstaller's part: the app is no longer a client. When no other app is a client, every service in the services
 * folder is asked to drain and stop, and its folder, the clients folder and the services folder are removed. Nothing
 * outside the services folder is touched: never ~/Minnex, the pack store or the app records.
 */
export async function uninstallServices(options: UninstallServicesOptions): Promise<UninstallServicesResult> {
  const log = options.log ?? (() => {});
  const env = options.env ?? process.env;
  const services = checkedServicesFolder(options);
  notALink(services);
  const result: UninstallServicesResult = { services, clients: [], removed: [], kept: [] };
  if (!existsSync(services)) return result;
  if (!isServicesFolder(services)) {
    log(`${services} is not a Minnex services folder (it has no ${SERVICES_MARKER}); nothing in it is changed.`);
    return result;
  }
  await withServicesLock(services, options.lockTimeoutMs ?? 120_000, async () => {
    rmSync(path.join(services, CLIENTS_FOLDER, `${options.app}.json`), { force: true });
    result.clients = pruneClients(services, log).map((c) => c.app);
    if (result.clients.length > 0) {
      log(`The services stay: ${result.clients.join(", ")} still ${result.clients.length === 1 ? "carries" : "carry"} them.`);
      return;
    }
    for (const app of installedServices(services, log)) {
      const running = await runningCopy(app, env);
      if (running && isInsideDirectory(running.executable, path.join(services, app))) {
        log(`${app} ${running.version} runs (process ${running.pid}); it is asked to drain and stop.`);
        await stopService(app, env, running.pid, options.stopTimeoutMs ?? 70_000, log);
      }
      if (removeFolder(path.join(services, app), services, log)) {
        result.removed.push(app);
        log(`Removed ${app}: no installed app carries it any more.`);
      } else result.kept.push(app);
    }
    const clients = path.join(services, CLIENTS_FOLDER);
    if (existsSync(clients)) {
      notALink(clients);
      for (const name of readdirSync(clients)) if (name.endsWith(".json") || name.endsWith(".json.tmp")) rmSync(path.join(clients, name), { force: true });
      try {
        rmdirSync(clients);
      } catch {
        log(`${clients} stays: it holds other files.`);
      }
    }
  }, log);
  if (result.clients.length > 0) return result;
  // The lock file is gone now. The folder goes when it holds nothing but its marker; anything else in it stays.
  try {
    const others = readdirSync(services).filter((name) => name !== SERVICES_MARKER);
    if (others.length === 0) {
      rmSync(path.join(services, SERVICES_MARKER), { force: true });
      rmdirSync(services);
      log(`Removed the empty services folder ${services}.`);
    } else log(`The services folder ${services} stays: it also holds ${others.join(", ")}.`);
  } catch {
    // another installer added to it
  }
  return result;
}

async function stopService(app: string, env: NodeJS.ProcessEnv, pid: number, timeoutMs: number, log: (line: string) => void): Promise<void> {
  try {
    const apps = minnexPaths({ app: app as "node", platform: process.platform, env, home: os.homedir() }).apps;
    const found = await probe(app, { apps, timeoutMs: 2000 });
    if (found.state === "running") {
      const answer = await sendRequest(await endpointOf(found.record.running!), { method: "POST", path: "/v1/drain", headers: { accept: "application/json" }, timeoutMs: 5000 });
      log(`POST /v1/drain to ${app} answered ${answer.status}.`);
    }
  } catch (error) {
    log(`${app} did not take the drain: ${(error as Error).message}`);
  }
  const until = Date.now() + timeoutMs;
  while (alive(pid) && Date.now() < until) await new Promise((resolve) => setTimeout(resolve, 200));
  log(alive(pid) ? `${app} (process ${pid}) still runs after ${timeoutMs} ms.` : `${app} (process ${pid}) stopped.`);
}

/** What the services folder holds: each service with its versions, and the clients. */
export function servicesStatus(options: Pick<ServicesFolderOptions, "services" | "env"> = {}): { services: string; installed: Record<string, string[]>; clients: ServicesClient[] } {
  const services = checkedServicesFolder(options);
  const installed: Record<string, string[]> = {};
  for (const app of installedServices(services)) installed[app] = installedVersions(services, app);
  return { services, installed, clients: readClients(services) };
}

/** The action of --minnex-services=<action> in a command line, or null. */
export function servicesAction(argv: readonly string[]): "install" | "uninstall" | null {
  for (const arg of argv) {
    if (arg === `${SERVICES_ARG}=install`) return "install";
    if (arg === `${SERVICES_ARG}=uninstall`) return "uninstall";
  }
  return null;
}

// ---------- out-of-band signed Minnex.Node security hot-swap (Spec §4.1) ----------

export interface OutOfBandNodeUpdateOptions extends ServicesFolderOptions {
  /** Signed `minnex.update-feed/1` document for `app: "node"`. */
  signedFeed: unknown;
  /** REQUIRED signed `minnex.key-revocation/1` ledger verified against Cold Root trust anchors. */
  revocations: unknown;
  /** Additional cached revoked key IDs from prior verified checks. */
  cachedRevokedKeyIds?: ReadonlySet<string>;
  /** Cold Root trust anchors used for mandatory dual Ed25519 + ML-DSA-65 verification. */
  trustAnchors?: readonly ColdRootTrustAnchor[];
  /** Trusted wall-clock current time for cert/feed/revocation validity checks (defaults to new Date()). */
  now?: Date | string;
  /** Anti-rollback floor for feedSequence. */
  minFeedSequence?: number;
  /** Anti-rollback floor for revocations.sequence. */
  minRevocationSequence?: number;
  /** Previously rolled-back versions to suppress re-application while preserving security pauses. */
  rolledBackVersions?: Readonly<Record<string, RolledBackVersionRecord>>;
  /** Target platform RID (e.g. "osx-arm64", "win-x64", "linux-x64"). Defaults to serviceTarget(). */
  target?: DesktopTarget;
  /** Whether Node network/paired surface is active (defaults to true for installed Node). */
  nodePairedOrListening?: boolean;
  /** Downloads the verified artifact URL and returns raw `.tar.gz` bytes. */
  downloadArtifact: (url: string) => Promise<Buffer>;
  /** How long to wait for a running Node service to stop after POST /v1/drain. Default 70 s. */
  stopTimeoutMs?: number;
  /** Retain `<services>/node.prev` after swap (defaults to true for hot-swap safety). */
  retainPrev?: boolean;
  /** Internal override for testing rollback on rename failure. */
  swapRename?: (from: string, to: string) => Promise<void>;
}

export type OutOfBandNodeUpdateResult =
  | {
      status: "skipped";
      reason: string;
      installedVersion: string | null;
      pauseSurfaces?: SecurityScope[];
      advisoryId?: string | null;
      securityRequiredVersion?: string | null;
    }
  | {
      status: "rejected";
      code: string;
      reason: string;
      pauseSurfaces?: SecurityScope[];
      advisoryId?: string | null;
      securityRequiredVersion?: string | null;
    }
  | { status: "updated"; fromVersion: string; toVersion: string; prevPath: string | null; files: number };

/**
 * Out-of-band verified `Minnex.Node` security hot-swap (Spec §4.1):
 * 1. Requires a verified `revocations.json` ledger and wall-clock `now`, then verifies BOTH Ed25519 AND ML-DSA-65
 *    signatures on `minnex-update.json` and `revocations.json` against Cold Root trust anchors.
 * 2. Resolves effective urgency for the installed Node version (respecting `rolledBackVersions`) and proceeds ONLY
 *    when a newer `security` release applies; always returns `pauseSurfaces` on skipped/manual/rejected outcomes.
 * 3. Downloads the `.tar.gz` archive, verifies exact SHA-256 against the signed feed artifact entry,
 *    unpacks symlink-free into `<services>/node.staging`, drains any running copy via `POST /v1/drain`,
 *    atomically swaps into `<services>/node` while retaining `<services>/node.prev`, and rolls back on failure.
 */
export async function applyOutOfBandNodeSecurityUpdate(
  options: OutOfBandNodeUpdateOptions,
): Promise<OutOfBandNodeUpdateResult> {
  const log = options.log ?? (() => {});
  const env = options.env ?? process.env;
  const services = checkedServicesFolder(options);
  if (!existsSync(services) || !isServicesFolder(services)) {
    return { status: "skipped", reason: "No Minnex services folder is installed.", installedVersion: null };
  }
  const installedVersion = installedStableVersion(services, "node");
  if (!installedVersion) {
    return { status: "skipped", reason: "Minnex.Node is not installed in the services folder.", installedVersion: null };
  }
  if (options.revocations === undefined || options.revocations === null) {
    return {
      status: "rejected",
      code: "missing_revocations",
      reason: "A verified key revocation ledger is required before authorizing out-of-band Node updates.",
    };
  }

  const verified = verifyFeed(options.signedFeed, {
    expectedApp: "node",
    trustAnchors: options.trustAnchors,
    revocations: options.revocations,
    cachedRevokedKeyIds: options.cachedRevokedKeyIds,
    minFeedSequence: options.minFeedSequence,
    minRevocationSequence: options.minRevocationSequence,
    now: options.now ?? new Date(),
  });
  if (!verified.ok) {
    return { status: "rejected", code: verified.code, reason: verified.reason };
  }

  const target = (options.target ?? serviceTarget()) as DesktopTarget;
  const plan = resolveEffectiveUpdatePlan(verified.value.feed, {
    installedVersion,
    channel: "latest",
    target,
    installKind: "standalone-tarball",
    capabilities: { nodePairedOrListening: options.nodePairedOrListening ?? true },
    rolledBackVersions: options.rolledBackVersions,
  });

  const pauseMeta =
    plan.action === "update_available" ||
    plan.action === "suppressed_rolled_back" ||
    plan.action === "deferred_for_host"
      ? {
          pauseSurfaces: plan.pauseSurfaces,
          advisoryId: plan.advisoryId,
          securityRequiredVersion: plan.securityRequiredVersion,
        }
      : { pauseSurfaces: [] as SecurityScope[], advisoryId: null, securityRequiredVersion: null };

  if (plan.action !== "update_available") {
    return {
      status: "skipped",
      reason: `No update required (${plan.action}).`,
      installedVersion,
      ...pauseMeta,
    };
  }
  if (plan.effectiveCategory !== "security") {
    return {
      status: "skipped",
      reason: `Node update ${plan.targetVersion} is category "${plan.effectiveCategory}", not an active security update.`,
      installedVersion,
      ...pauseMeta,
    };
  }
  if (plan.requiresMigrationSnapshot || plan.requireUserConfirmBeforeInstall) {
    return {
      status: "skipped",
      reason: `Node security update ${plan.targetVersion} requires a migration snapshot or explicit user confirmation; skipping automatic hot-swap.`,
      installedVersion,
      ...pauseMeta,
    };
  }
  if (!plan.artifact) {
    return {
      status: "rejected",
      code: "missing_artifact",
      reason: `Signed Node feed has no artifact for ${target}:standalone-tarball.`,
      ...pauseMeta,
    };
  }

  const archiveBytes = await options.downloadArtifact(plan.artifact.url);
  if (archiveBytes.length !== plan.artifact.sizeBytes) {
    return {
      status: "rejected",
      code: "artifact_size_mismatch",
      reason: `Downloaded Node archive size (${archiveBytes.length}) does not match signed feed (${plan.artifact.sizeBytes}).`,
      ...pauseMeta,
    };
  }
  const actualSha = createHash("sha256").update(archiveBytes).digest("hex");
  if (actualSha !== plan.artifact.sha256) {
    return {
      status: "rejected",
      code: "artifact_sha256_mismatch",
      reason: `Downloaded Node archive SHA-256 (${actualSha}) does not match signed feed (${plan.artifact.sha256}).`,
      ...pauseMeta,
    };
  }

  const renameFn = options.swapRename ?? ((from: string, to: string) => fs.rename(from, to));
  const retainPrev = options.retainPrev ?? true;

  return withServicesLock(services, options.lockTimeoutMs ?? 120_000, async () => {
    const current = installedStableVersion(services, "node");
    if (!current) {
      return { status: "skipped", reason: "Minnex.Node was removed before swap.", installedVersion: null };
    }
    if (compareVersions(plan.targetVersion, current) <= 0) {
      return { status: "skipped", reason: `Minnex.Node ${current} is already up to date.`, installedVersion: current };
    }

    const staging = path.join(services, "node.staging");
    const extractWork = path.join(services, "node.staging-extract");
    const tempArchive = path.join(services, `.hotfix-node-${randomBytes(4).toString("hex")}.tar.gz`);
    rmSync(staging, { recursive: true, force: true });
    rmSync(extractWork, { recursive: true, force: true });
    let files = 0;
    try {
      writeFileSync(tempArchive, archiveBytes, { mode: 0o600 });
      mkdirSync(extractWork, { recursive: true });
      await extractTarGzAsync(tempArchive, extractWork);
      const top = readdirSync(extractWork);
      if (top.length !== 1) {
        throw new Error(`${plan.artifact!.filename} must hold one folder, not ${top.length} entries.`);
      }
      const extractedRoot = path.join(extractWork, top[0]!);
      const rootStat = lstatSync(extractedRoot);
      if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
        throw new Error(`${plan.artifact!.filename} must hold one folder, not a link or file.`);
      }
      files = walkNoLinks(extractedRoot);
      readServiceManifest(extractedRoot, "node", plan.targetVersion);
      renameSync(extractedRoot, staging);
    } catch (error) {
      rmSync(staging, { recursive: true, force: true });
      throw error;
    } finally {
      rmSync(extractWork, { recursive: true, force: true });
      rmSync(tempArchive, { force: true });
    }

    const targetDir = path.join(services, "node");
    const running = await runningCopy("node", env);
    if (running && isInsideDirectory(running.executable, targetDir)) {
      log(`node ${running.version} runs (process ${running.pid}); draining before security hot-swap to ${plan.targetVersion}.`);
      await stopService("node", env, running.pid, options.stopTimeoutMs ?? 70_000, log);
    }

    const backup = path.join(services, `node.backup-${randomBytes(4).toString("hex")}`);
    let backedUp = false;
    try {
      await renameFn(targetDir, backup);
      backedUp = true;
      await renameFn(staging, targetDir);
    } catch (error) {
      if (backedUp && !existsSync(targetDir) && existsSync(backup)) {
        try {
          renameSync(backup, targetDir);
          log("Rolled back node to previous copy after hot-swap failure.");
        } catch (rollbackError) {
          log(`CRITICAL: failed to roll back ${backup} to ${targetDir}: ${(rollbackError as Error).message}`);
        }
      }
      rmSync(staging, { recursive: true, force: true });
      throw error;
    }

    let prevPath: string | null = null;
    if (backedUp) {
      if (retainPrev) {
        prevPath = path.join(services, "node.prev");
        if (existsSync(prevPath)) rmSync(prevPath, { recursive: true, force: true });
        renameSync(backup, prevPath);
      } else {
        rmSync(backup, { recursive: true, force: true });
      }
    }

    log(`Hot-swapped Minnex.Node from ${current} to ${plan.targetVersion} (${files} files, dual PQC verified).`);
    return { status: "updated", fromVersion: current, toVersion: plan.targetVersion, prevPath, files };
  }, log);
}
