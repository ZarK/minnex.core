import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import {
  appendFileSync,
  closeSync,
  existsSync,
  lstatSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";

/** Mach-O 32-bit, 64-bit, and fat/universal binary magic numbers (big & little endian). */
const MACHO_MAGICS = new Set<number>([
  0xfeedface,
  0xcefaedfe,
  0xfeedfacf,
  0xcffaedfe,
  0xcafebabe,
  0xbebafeca,
  0xcafebabf,
  0xbfbafeca,
]);

const LIBRARY_EXTENSIONS = new Set([".dylib", ".so", ".node"]);

export type MacNotaryConfig =
  | { mode: "keychain-profile"; profile: string }
  | { mode: "api-key"; keyId: string; issuerId: string; keyPath?: string; keyB64?: string };

export interface CommandRunner {
  (command: string, args: readonly string[]): { status: number | null; stdout: string; stderr: string; error?: Error };
}

const defaultRun: CommandRunner = (command, args) => {
  const res = spawnSync(command, [...args], { encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  return {
    status: res.status,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
    error: res.error,
  };
};

function runChecked(run: CommandRunner, command: string, args: readonly string[], label: string): string {
  const res = run(command, args);
  if (res.error) {
    throw new Error(`${label} failed to launch ${command}: ${res.error.message}`);
  }
  if (res.status !== 0) {
    const details = [res.stderr.trim(), res.stdout.trim()].filter(Boolean).join("\n");
    throw new Error(`${label} failed (exit ${res.status}): ${details}`);
  }
  return res.stdout;
}

/** Resolves the macOS signing identity from config or MINNEX_MAC_SIGN_IDENTITY. Returns undefined for ad-hoc builds. */
export function resolveMacSignIdentity(
  configuredIdentity: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
): string | undefined {
  const fromConfig = configuredIdentity?.trim();
  if (fromConfig && fromConfig !== "-") return fromConfig;
  const fromEnv = env.MINNEX_MAC_SIGN_IDENTITY?.trim();
  if (fromEnv && fromEnv !== "-") return fromEnv;
  return undefined;
}

/** Strips a leading "Developer ID Application:" prefix because electron-builder rejects that prefix in mac.identity / CSC_NAME. */
export function electronBuilderMacIdentity(identity: string): string {
  return identity.replace(/^Developer ID Application:\s*/i, "").trim();
}

/** Resolves macOS notarization credentials from Keychain profile or App Store Connect API key env vars. */
export function resolveMacNotaryConfig(env: NodeJS.ProcessEnv = process.env): MacNotaryConfig | null {
  const profile = env.MINNEX_MAC_NOTARY_PROFILE?.trim();
  if (profile) {
    return { mode: "keychain-profile", profile };
  }
  const keyId = env.APPLE_API_KEY_ID?.trim();
  const issuerId = env.APPLE_API_ISSUER_ID?.trim();
  const keyPath = env.APPLE_API_KEY_PATH?.trim();
  const keyB64 = env.APPLE_API_KEY_B64?.trim();
  if (keyId && issuerId && (keyPath || keyB64)) {
    return { mode: "api-key", keyId, issuerId, ...(keyPath ? { keyPath } : {}), ...(keyB64 ? { keyB64 } : {}) };
  }
  return null;
}

/** Returns true when filePath is a regular file starting with a Mach-O or universal binary magic header. */
export function isMachOFile(filePath: string): boolean {
  let stat;
  try {
    stat = lstatSync(filePath);
  } catch {
    return false;
  }
  if (!stat.isFile() || stat.size < 4) return false;
  const fd = openSync(filePath, "r");
  try {
    const buf = Buffer.alloc(4);
    const bytesRead = readSync(fd, buf, 0, 4, 0);
    if (bytesRead < 4) return false;
    return MACHO_MAGICS.has(buf.readUInt32BE(0));
  } finally {
    closeSync(fd);
  }
}

/** Finds all Mach-O binaries under rootDir (without following symlinks), split into libraries (sign first) and executables. */
export function findMachOFiles(rootDir: string): { libraries: string[]; executables: string[] } {
  const libraries: string[] = [];
  const executables: string[] = [];
  if (!existsSync(rootDir)) return { libraries, executables };

  const walk = (dir: string) => {
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && isMachOFile(full)) {
        const ext = path.extname(entry.name).toLowerCase();
        if (LIBRARY_EXTENSIONS.has(ext) || entry.name.includes(".dylib.")) {
          libraries.push(full);
        } else {
          executables.push(full);
        }
      }
    }
  };

  walk(rootDir);
  return { libraries, executables };
}

/** Signs every Mach-O library and executable inside rootDir with hardened runtime and secure timestamp. */
export function signMachOInDirectory(
  rootDir: string,
  identity: string,
  entitlementsPath: string,
  options: { keychainPath?: string; run?: CommandRunner; log?: (line: string) => void } = {},
): { libraries: number; executables: number } {
  const run = options.run ?? defaultRun;
  const log = options.log ?? (() => {});
  const keychainArgs = options.keychainPath ? ["--keychain", options.keychainPath] : [];
  const { libraries, executables } = findMachOFiles(rootDir);
  for (const file of libraries) {
    runChecked(
      run,
      "codesign",
      ["--force", "--timestamp", "--sign", identity, ...keychainArgs, file],
      `codesign ${path.basename(file)}`,
    );
  }
  for (const file of executables) {
    runChecked(
      run,
      "codesign",
      ["--force", "--options", "runtime", "--timestamp", "--entitlements", entitlementsPath, "--sign", identity, ...keychainArgs, file],
      `codesign ${path.basename(file)}`,
    );
  }
  const total = libraries.length + executables.length;
  if (total > 0) {
    log(`Signed ${libraries.length} libraries and ${executables.length} executables in ${rootDir}.`);
  }
  return { libraries: libraries.length, executables: executables.length };
}

/** Signs a macOS .dmg with Developer ID, and when notary credentials are configured submits, staples, and validates it. */
export function signAndNotarizeMacDmg(
  dmgPath: string,
  identity: string,
  notary: MacNotaryConfig | null,
  options: { keychainPath?: string; run?: CommandRunner; log?: (line: string) => void } = {},
): { signed: boolean; notarized: boolean; submissionId?: string } {
  const run = options.run ?? defaultRun;
  const log = options.log ?? (() => {});
  const keychainArgs = options.keychainPath ? ["--keychain", options.keychainPath] : [];

  runChecked(run, "codesign", ["--force", "--timestamp", "--sign", identity, ...keychainArgs, dmgPath], `codesign ${path.basename(dmgPath)}`);
  log(`Signed macOS installer ${path.basename(dmgPath)}.`);

  if (!notary) {
    return { signed: true, notarized: false };
  }

  let tempKeyDir: string | undefined;
  let authArgs: string[];
  try {
    if (notary.mode === "keychain-profile") {
      authArgs = ["--keychain-profile", notary.profile];
    } else {
      let keyPath = notary.keyPath;
      if (!keyPath && notary.keyB64) {
        tempKeyDir = mkdtempSync(path.join(os.tmpdir(), "minnex-notary-key-"));
        keyPath = path.join(tempKeyDir, `AuthKey_${notary.keyId}.p8`);
        writeFileSync(keyPath, Buffer.from(notary.keyB64, "base64"), { mode: 0o600 });
      }
      if (!keyPath) {
        throw new Error("App Store Connect notarization requires APPLE_API_KEY_PATH or APPLE_API_KEY_B64.");
      }
      authArgs = ["--key", keyPath, "--key-id", notary.keyId, "--issuer", notary.issuerId];
    }

    log(`Submitting ${path.basename(dmgPath)} to Apple notarization service...`);
    const submitOut = runChecked(
      run,
      "xcrun",
      ["notarytool", "submit", dmgPath, "--wait", "--output-format", "json", ...authArgs],
      "notarytool submit",
    );
    const parsed = JSON.parse(submitOut) as { id?: string; status?: string; message?: string };
    if (parsed.status !== "Accepted") {
      let detail = parsed.message ?? parsed.status ?? "unknown status";
      if (parsed.id) {
        const logRes = run("xcrun", ["notarytool", "log", parsed.id, ...authArgs]);
        if (logRes.status === 0 && logRes.stdout.trim()) {
          detail = `${detail}\n${logRes.stdout.trim()}`;
        }
      }
      throw new Error(`Apple notarization rejected ${path.basename(dmgPath)}: ${detail}`);
    }
    log(`Notarization accepted (${parsed.id ?? "ok"}). Stapling ticket...`);
    runChecked(run, "xcrun", ["stapler", "staple", dmgPath], "stapler staple");
    runChecked(run, "xcrun", ["stapler", "validate", dmgPath], "stapler validate");
    log(`Stapled and validated notarization ticket on ${path.basename(dmgPath)}.`);
    return { signed: true, notarized: true, ...(parsed.id ? { submissionId: parsed.id } : {}) };
  } finally {
    if (tempKeyDir) {
      rmSync(tempKeyDir, { recursive: true, force: true });
    }
  }
}

/**
 * Sets up an ephemeral macOS Keychain from APPLE_CERT_P12_B64 + APPLE_CERT_PASSWORD for CI signing,
 * returning the discovered Developer ID Application identity and temp keychain path.
 */
export function setupMacSigningKeychain(
  env: NodeJS.ProcessEnv = process.env,
  options: { run?: CommandRunner; githubEnvPath?: string; log?: (line: string) => void } = {},
): { keychainPath: string; identity: string } {
  const run = options.run ?? defaultRun;
  const log = options.log ?? (() => {});
  const certB64 = env.APPLE_CERT_P12_B64?.trim();
  const certPassword = env.APPLE_CERT_PASSWORD;
  const teamId = env.APPLE_TEAM_ID?.trim();
  if (!certB64 || !certPassword) {
    throw new Error("APPLE_CERT_P12_B64 and APPLE_CERT_PASSWORD are required to set up the macOS signing keychain.");
  }

  const workDir = mkdtempSync(path.join(os.tmpdir(), "minnex-mac-sign-"));
  const keychainPath = path.join(workDir, "signing.keychain-db");
  const p12Path = path.join(workDir, "developer-id.p12");
  const keychainPass = crypto.randomBytes(24).toString("hex");

  try {
    writeFileSync(p12Path, Buffer.from(certB64, "base64"), { mode: 0o600 });
    runChecked(run, "security", ["create-keychain", "-p", keychainPass, keychainPath], "security create-keychain");
    runChecked(run, "security", ["set-keychain-settings", "-lut", "21600", keychainPath], "security set-keychain-settings");
    runChecked(run, "security", ["unlock-keychain", "-p", keychainPass, keychainPath], "security unlock-keychain");
    runChecked(
      run,
      "security",
      ["import", p12Path, "-P", certPassword, "-A", "-t", "cert", "-f", "pkcs12", "-k", keychainPath],
      "security import",
    );
    runChecked(
      run,
      "security",
      ["set-key-partition-list", "-S", "apple-tool:,apple:,codesign:", "-s", "-k", keychainPass, keychainPath],
      "security set-key-partition-list",
    );

    const existingList = runChecked(run, "security", ["list-keychains", "-d", "user"], "security list-keychains")
      .split(/\r?\n/)
      .map((line) => line.trim().replace(/^"|"$/g, ""))
      .filter(Boolean);
    runChecked(
      run,
      "security",
      ["list-keychains", "-d", "user", "-s", keychainPath, ...existingList.filter((entry) => entry !== keychainPath)],
      "security list-keychains -s",
    );

    const identityOut = runChecked(
      run,
      "security",
      ["find-identity", "-v", "-p", "codesigning", keychainPath],
      "security find-identity",
    );
    const identities = [...identityOut.matchAll(/"(Developer ID Application:[^"]+)"/g)].map((m) => m[1]!);
    const matched = teamId ? identities.find((name) => name.includes(`(${teamId})`)) : identities[0];
    if (!matched) {
      throw new Error(`No valid Developer ID Application signing identity found in imported keychain${teamId ? ` for team ${teamId}` : ""}.`);
    }

    const envFile = options.githubEnvPath ?? env.GITHUB_ENV;
    if (envFile) {
      appendFileSync(envFile, `MINNEX_MAC_SIGN_IDENTITY=${matched}\nMINNEX_MAC_TEMP_KEYCHAIN=${keychainPath}\n`);
    }
    log(`Configured temporary macOS signing keychain for ${matched}.`);
    return { keychainPath, identity: matched };
  } catch (error) {
    run("security", ["delete-keychain", keychainPath]);
    rmSync(workDir, { recursive: true, force: true });
    throw error;
  } finally {
    rmSync(p12Path, { force: true });
  }
}

/** Deletes the ephemeral macOS Keychain created by setupMacSigningKeychain. */
export function cleanupMacSigningKeychain(
  keychainPath: string | undefined = process.env.MINNEX_MAC_TEMP_KEYCHAIN,
  options: { run?: CommandRunner; log?: (line: string) => void } = {},
): void {
  if (!keychainPath?.trim()) return;
  const run = options.run ?? defaultRun;
  const log = options.log ?? (() => {});
  run("security", ["delete-keychain", keychainPath]);
  const dir = path.dirname(keychainPath);
  if (path.basename(dir).startsWith("minnex-mac-sign-")) {
    rmSync(dir, { recursive: true, force: true });
  }
  log("Cleaned up temporary macOS signing keychain.");
}
