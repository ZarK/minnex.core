import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { type LinuxFormat } from "./builder.js";
import { electronPackageDir, fetchElectron } from "./fetch-electron.js";
import { runDepCheck, runReleaseCheck, runRepoAudit } from "./governance.js";
import { cleanupMacSigningKeychain, setupMacSigningKeychain } from "./mac-signing.js";
import { pack } from "./pack.js";
import { pinServices, serviceTarget, servicesStatus, stageServices } from "./services.js";
import { runSmoke } from "./smoke-run.js";
import {
  clearOpServiceAccountToken,
  mintTimestampCertificate,
  provisionUpdateKeys,
  revokeSigningKey,
  signReleaseFeed,
  storeOpServiceAccountToken,
  type ReleaseProvenanceVerifier,
} from "./update-signing-custody.js";
import type { ColdRootTrustAnchor } from "./update-keys.js";
import type {
  KeyRevocationList,
  ReleaseSigningCert,
  RevocationReason,
  UpdateFeedDocument,
  UpdateFeedDocumentUnsigned,
  UpdateTimestampDocument,
} from "./update-schemas.js";
import {
  assertReleaseVersion,
  extractRelease,
  findPnpmLockfile,
  inspectReleaseAsar,
  mergeBuilderChecksums,
  mergeUpdateFiles,
  nonRegistryPackages,
  readPackageVersion,
  releaseTagFromEnv,
  resolveRunnerProfile,
  writeChecksums,
  writePkgbuild,
} from "./release.js";

const USAGE = `Usage: minnex-desktop <command>

  pack [--config minnex-desktop.config.mjs] [--arch <x64|arm64>] [--target <target>] [--formats AppImage,deb,rpm,pacman] [--dir] [--require-tag]
      Packs the app: CLI shims, electron-builder with the Minnex base config, the app.asar check, PKGBUILD (Linux), SHA256SUMS.txt.
  fetch-electron [--platform <os>] [--arch <x64|arm64>] [--cache <dir>] [--dist <dir>]
      Downloads the Electron program of the installed electron package, checks it against its checksums.json,
      and unpacks it into node_modules/electron/dist.
  icons <icon.svg> <out-dir>
      Renders <size>x<size>.png, icon.png, icon.ico and icon.icns with Electron.
  checksums <release-dir> --base <name> [--merge]
      Writes SHA256SUMS.txt for <name>-<version>-<os>-<arch> installers (--merge: from SHA256SUMS-<os>[-<arch>].txt files).
  pkgbuild <release-dir> --app <id> --product <name> --version <ver> --base <name> --homepage <url> --release-url <url> [--description <text>] [--license <spdx>] [--out <file>]
      Writes a deterministic Arch Linux PKGBUILD (minnex-<app>-bin) matching the .pkg.tar.zst SHA-256 digests in <release-dir>.
  runner-matrix [--profile <github|avrea|blacksmith>] [--macos-runner <github|self-hosted>] [--release]
      Prints the JSON runner slot, build matrix, and smoke matrix for RUNNER_PROFILE.
  merge-update-files --out <file> [--version <ver>] <file1.yml> [file2.yml ...]
      Merges per-architecture Windows or macOS update YAML files into one combined update manifest (alias: merge-updates).
  inspect-asar <release-dir> [--require <path>]... [--forbid <prefix>]...
      Checks every app.asar: no source maps, required files present, nothing under a forbidden prefix.
  extract <release-dir> --out <dir> [--lockfile <pnpm-lock.yaml>]
      Writes the files of every app.asar and the rest of its resources folder (CLI shims, notices) into <dir>,
      so that other tools can read what the build ships. Packages that are not from the registry (workspace, file,
      git; read from the nearest pnpm-lock.yaml) and @tjalve/* packages go under node_modules.first-party.
  smoke --program <path> --out <dir> [--arch <x64|arm64>] [--timeout <seconds>] [--expect <text>] [-- <program arguments>]
      Starts an installed app with MINNEX_DESKTOP_SMOKE=<dir>: it must start its server, show its first page (HTTP 2xx,
      with text, and with <text> when --expect is given) and quit.
  version [--files package.json,...] [--require-tag]
      Checks that the package versions agree with each other and with the v<version> tag.
  services pin --from <dir> [--pins services.json]
      Pins the service archives in <dir> (minnex-<service>-<version>-<target>.tar.gz with the .json record that the
      packaging scripts of minnex.node and minnex.user write) into services.json, after checking each SHA-256.
  services stage --from <dir> --out <empty dir> [--pins services.json] [--target <target>]
      Checks the pinned archives of a target and unpacks them as pack does (<resources>/services).
  services status [--services <dir>]
      The installed versions of each shared service and the apps that carry them (MINNEX_SERVICES_DIR is honoured).
  mac-keychain <setup|cleanup>
      Imports APPLE_CERT_P12_B64 into an ephemeral macOS Keychain for CI signing (setup) and deletes it afterwards (cleanup).
  provision-update-keys --out <dir> [--root-key-id <id>] [--release-key-id <id>]
      [--cold-passphrase-stdin] [--release-passphrase-stdin]
      Generates Tier 1 Cold Root and Tier 2 Release hybrid Ed25519 + ML-DSA-65 keypairs, encrypted Tier C offline
      vaults with DISTINCT recovery passphrases (via stdin, env MINNEX_COLD_VAULT_PASSPHRASE /
      MINNEX_RELEASE_VAULT_PASSPHRASE, or hidden TTY prompt), release-cert.json, revocations.json, and root anchor.
  mint-timestamp-cert --issuer <root-key-id> [--timestamp-key-id <id>] [--out <dir>]
      [--trust-anchor <root-anchor.public.json>] [--offline-vault <path>] [--passphrase-stdin]
      [--timestamp-passphrase-stdin] [--vault <name>] [--item <name>] [--interactive]
      Mints a delegated update-timestamp-signing certificate certified by Cold Root.
  store-op-token [--token-stdin] [--allow-plaintext-file-fallback] [--clear]
      Stores (or clears) OP_SERVICE_ACCOUNT_TOKEN in the OS-native credential store (macOS Keychain via stdin,
      Windows DPAPI, or Linux libsecret via secret-tool) without ever passing secrets in argv.
  sign-release --unsigned <file> --out <file> --manifest <releases/vX.Y.Z.json> --checksums <SHA256SUMS.txt>
      --artifacts-dir <dir> --revocations <revocations.json> (--previous-feed <minnex-update.json> | --min-seq 1)
      --repo <owner/repo> --commit <40-hex-sha> --tag <vX.Y.Z> --workflow <signer-workflow>
      [--repo-dir <dir>] [--expected-tag-signer <identity>]
      [--include-sibling-artifacts --download-base-url <url>]
      [--timestamp-out <timestamp.json>] [--previous-timestamp <timestamp.json>]
      [--cert <release-cert.json>] [--timestamp-cert <timestamp-cert.json>] [--trust-anchor <root-anchor.public.json>]
      [--vault <name>] [--item <name>] [--interactive] [--offline-vault <path>] [--timestamp-offline-vault <path>]
      [--passphrase-stdin]
      Verifies provenance, recomputes artifact digests with 100% SHA256SUMS coverage, checks history continuity,
      dual-signs minnex-update.json, and dual-signs sibling timestamp.json.
  revoke-signing-key --issuer <root-key-id> --revoke <key-id> --reason <scheduled_rotation|key_compromise|superseded>
      --out <file> [--previous <revocations.json>] [--trust-anchor <root-anchor.public.json>]
      [--vault <name>] [--item <name>] [--interactive] [--offline-vault <path>] [--passphrase-stdin]
      Increments monotonic revocations.json sequence and dual-signs it with Cold Root keys.
  release-check --tag <vX.Y.Z> [--repo <dir>] [--base-ref <ref>] [--app-dir <dir>]
      Enforces release manifest schema, $asd-ste100 calm tone, storage-contract.json migration diff, and ABI diff.
  dep-check [--repo <dir>] [--base-ref <ref>]
      Enforces supply-chain-guard v2.0.1 (7d/14d age, survived bake window, OSV, trustPolicy, Actions SHA, # expires:).
  repo-audit --repo <owner/repo> [--local-dir <dir>]
      Audits GitHub branch/tag rulesets, Actions hardening, security features, Dependabot cooldowns, and zero CI signing keys.
`;

function flag(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  if (i === -1) return undefined;
  const value = args[i + 1];
  if (value === undefined || value.startsWith("--")) throw new UsageError(`${name} needs a value.`);
  return value;
}

function flags(args: string[], name: string): string[] {
  const out: string[] = [];
  args.forEach((arg, i) => {
    if (arg === name && args[i + 1] !== undefined) out.push(args[i + 1]!);
  });
  return out;
}

function positionals(args: string[], valued: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (valued.includes(arg)) i++;
    else if (!arg.startsWith("--")) out.push(arg);
  }
  return out;
}

class UsageError extends Error {}

const FORBIDDEN_SECRET_FLAGS = ["--token", "--passphrase", "--cold-passphrase", "--release-passphrase", "--timestamp-passphrase"];

function assertNoForbiddenSecretFlags(args: readonly string[]): void {
  for (const arg of args) {
    const flagName = arg.includes("=") ? arg.slice(0, arg.indexOf("=")) : arg;
    if (FORBIDDEN_SECRET_FLAGS.includes(flagName)) {
      throw new UsageError(
        `Passing secrets via CLI argument "${flagName}" is forbidden (arguments leak via ps/shell history). Use --token-stdin / --passphrase-stdin / --cold-passphrase-stdin / --release-passphrase-stdin, environment variables, or an interactive TTY hidden prompt.`,
      );
    }
  }
}

export interface CliIoOptions {
  stdinText?: string;
  env?: NodeJS.ProcessEnv;
  promptHidden?: (prompt: string) => Promise<string>;
  provenanceVerifier?: ReleaseProvenanceVerifier;
}

async function readStdinAll(io?: CliIoOptions): Promise<string> {
  if (io?.stdinText !== undefined) return io.stdinText;
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : (chunk as Buffer));
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function promptHiddenFromTty(prompt: string, io?: CliIoOptions): Promise<string> {
  if (io?.promptHidden) return io.promptHidden(prompt);
  if (!process.stdin.isTTY) {
    throw new UsageError(`Cannot prompt interactively for "${prompt}" without a TTY; use --*-stdin or environment variable.`);
  }
  return new Promise<string>((resolve, reject) => {
    const stdin = process.stdin;
    process.stderr.write(prompt);
    const prevRaw = stdin.isRaw;
    stdin.setRawMode?.(true);
    stdin.resume();
    let collected = "";
    const cleanup = () => {
      stdin.off("data", onData);
      stdin.setRawMode?.(Boolean(prevRaw));
      stdin.pause();
    };
    const onData = (buf: Buffer) => {
      const text = buf.toString("utf8");
      for (const ch of text) {
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stderr.write("\n");
          resolve(collected);
          return;
        }
        if (ch === "\u0003") {
          cleanup();
          process.stderr.write("\n");
          reject(new Error("Cancelled."));
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          collected = collected.slice(0, -1);
        } else {
          collected += ch;
        }
      }
    };
    stdin.on("data", onData);
  });
}

function splitStdinLines(text: string): string[] {
  return text.replace(/\r\n/g, "\n").split("\n").map((line) => line.replace(/\r$/, ""));
}

/** The Electron program of the installed electron package, without starting its download. */
export function electronBinary(from: string): string {
  const dir = electronPackageDir(from);
  const pathFile = path.join(dir, "path.txt");
  const executable = existsSync(pathFile) ? readFileSync(pathFile, "utf8").trim() : "";
  const full = path.join(dir, "dist", executable);
  if (!executable || !existsSync(full)) throw new Error("Electron is not unpacked. Run minnex-desktop fetch-electron first.");
  return full;
}

export async function main(argv: string[], io?: CliIoOptions): Promise<number> {
  const [command, ...rest] = argv;
  let args = rest;
  const env = io?.env ?? process.env;
  const out = (line: string) => process.stdout.write(`${line}\n`);
  try {
    assertNoForbiddenSecretFlags(args);
    switch (command) {
      case "pack": {
        const rawFormats = flag(args, "--formats");
        const formats = rawFormats ? (rawFormats.split(",").filter(Boolean) as LinuxFormat[]) : undefined;
        await pack({
          config: flag(args, "--config") ?? "minnex-desktop.config.mjs",
          arch: flag(args, "--arch"),
          target: flag(args, "--target"),
          formats,
          dir: args.includes("--dir"),
          requireTag: args.includes("--require-tag"),
          log: out,
        });
        return 0;
      }
      case "fetch-electron": {
        const result = await fetchElectron({
          platform: flag(args, "--platform"),
          arch: flag(args, "--arch"),
          cache: flag(args, "--cache"),
          dist: flag(args, "--dist"),
          log: out,
        });
        out(`Electron ${result.version} (${result.platform}-${result.arch}): ${path.join(result.dist, result.executable)}${result.extracted ? "" : " (already unpacked)"}`);
        return 0;
      }
      case "icons": {
        const [svg, outDir] = positionals(args, []);
        if (!svg || !outDir) throw new UsageError("icons needs <icon.svg> <out-dir>.");
        const script = fileURLToPath(new URL("./render-icons.js", import.meta.url));
        const result = spawnSync(electronBinary(process.cwd()), [script, path.resolve(svg), path.resolve(outDir)], {
          stdio: "inherit",
          env: { ...process.env, ELECTRON_RUN_AS_NODE: undefined },
        });
        return result.status ?? 1;
      }
      case "checksums": {
        const [dir] = positionals(args, ["--base"]);
        const base = flag(args, "--base");
        if (!dir || !base) throw new UsageError("checksums needs <release-dir> --base <name>.");
        const result = args.includes("--merge") ? await mergeBuilderChecksums(dir, base) : writeChecksums(dir, base);
        out(`Wrote ${result.names.length} checksums to ${result.outputPath}`);
        return 0;
      }
      case "pkgbuild": {
        const [dir] = positionals(args, ["--app", "--product", "--version", "--base", "--homepage", "--release-url", "--description", "--license", "--out"]);
        const app = flag(args, "--app");
        const productName = flag(args, "--product");
        const version = flag(args, "--version");
        const artifactBase = flag(args, "--base");
        const homepage = flag(args, "--homepage");
        const releaseUrlBase = flag(args, "--release-url");
        if (!dir || !app || !productName || !version || !artifactBase || !homepage || !releaseUrlBase) {
          throw new UsageError("pkgbuild needs <release-dir> --app <id> --product <name> --version <ver> --base <name> --homepage <url> --release-url <url>.");
        }
        const written = writePkgbuild(path.resolve(dir), {
          app,
          productName,
          version,
          description: flag(args, "--description") ?? productName,
          homepage,
          license: flag(args, "--license"),
          artifactBase,
          releaseUrlBase,
          outputPath: flag(args, "--out") ? path.resolve(flag(args, "--out")!) : undefined,
        });
        out(`Wrote PKGBUILD (${written.arches.join(", ")}) to ${written.outputPath}`);
        return 0;
      }
      case "runner-matrix": {
        const resolved = resolveRunnerProfile(flag(args, "--profile") ?? process.env.RUNNER_PROFILE ?? "github", {
          macosRunner: flag(args, "--macos-runner") ?? "github",
          isReleaseTag: args.includes("--release"),
        });
        out(JSON.stringify(resolved, null, 2));
        return 0;
      }
      case "merge-updates":
      case "merge-update-files": {
        const targetOut = flag(args, "--out");
        const version = flag(args, "--version");
        const inputs = positionals(args, ["--out", "--version"]);
        if (!targetOut || inputs.length === 0) {
          throw new UsageError(`${command} needs --out <file> <file1.yml> [file2.yml ...].`);
        }
        const merged = mergeUpdateFiles(
          inputs.map((file) => readFileSync(path.resolve(file), "utf8")),
          version,
        );
        const resolvedOut = path.resolve(targetOut);
        mkdirSync(path.dirname(resolvedOut), { recursive: true });
        const tempOut = `${resolvedOut}.${process.pid}-${randomBytes(4).toString("hex")}.tmp`;
        try {
          writeFileSync(tempOut, merged, "utf8");
          renameSync(tempOut, resolvedOut);
        } catch (err) {
          rmSync(tempOut, { force: true });
          throw err;
        }
        out(`Merged ${inputs.length} update files into ${targetOut}`);
        return 0;
      }
      case "inspect-asar": {
        const [dir] = positionals(args, ["--require", "--forbid"]);
        if (!dir) throw new UsageError("inspect-asar needs <release-dir>.");
        const result = inspectReleaseAsar(dir, { required: flags(args, "--require"), forbiddenPrefixes: flags(args, "--forbid") });
        out(`Checked ${result.archives.length} app.asar (${result.files} files).`);
        return 0;
      }
      case "extract": {
        const [dir] = positionals(args, ["--out", "--lockfile"]);
        const to = flag(args, "--out");
        if (!dir || !to) throw new UsageError("extract needs <release-dir> --out <dir>.");
        const given = flag(args, "--lockfile");
        const lockfile = given ? path.resolve(given) : findPnpmLockfile(process.cwd());
        if (!lockfile || !existsSync(lockfile)) throw new Error("extract needs the app's pnpm-lock.yaml (--lockfile <path>): it tells which packages are not from the registry.");
        const local = nonRegistryPackages(readFileSync(lockfile, "utf8"));
        out(`Packages not from the registry in ${path.relative(process.cwd(), lockfile) || lockfile}: ${[...local].sort().join(", ") || "none"}`);
        const firstParty = (name: string) => name.startsWith("@tjalve/") || local.has(name);
        for (const entry of extractRelease(path.resolve(dir), path.resolve(to), { firstParty })) {
          out(`Extracted ${entry.files} files from ${path.relative(process.cwd(), entry.archive)} into ${path.relative(process.cwd(), entry.out)}; first-party packages: ${entry.firstParty.join(", ") || "(none)"}`);
        }
        return 0;
      }
      case "smoke": {
        const split = args.indexOf("--");
        const programArgs = split === -1 ? [] : args.slice(split + 1);
        if (split !== -1) args = args.slice(0, split);
        const program = flag(args, "--program");
        const to = flag(args, "--out");
        if (!program || !to) throw new UsageError("smoke needs --program <path> --out <dir>.");
        const seconds = Number(flag(args, "--timeout") ?? "180");
        if (!Number.isFinite(seconds) || seconds <= 0) throw new UsageError("--timeout needs a number of seconds.");
        const expect = flag(args, "--expect");
        const arch = flag(args, "--arch");
        const { result } = await runSmoke({ program: path.resolve(program), out: path.resolve(to), args: programArgs, arch, timeoutMs: seconds * 1000, expect, log: out });
        out(`Smoke test passed: ${result.productName} ${result.version} on ${result.platform}-${result.arch} showed "${result.title ?? ""}" (HTTP ${result.status ?? "?"}, ${result.textLength ?? 0} characters${expect ? `, with "${expect}"` : ""}) after ${result.elapsedMs} ms and quit.`);
        return 0;
      }
      case "services": {
        const [sub] = positionals(args, ["--from", "--pins", "--out", "--target", "--services"]);
        const pins = path.resolve(flag(args, "--pins") ?? "services.json");
        if (sub === "pin") {
          const from = flag(args, "--from");
          if (!from) throw new UsageError("services pin needs --from <dir>.");
          const result = pinServices({ from: path.resolve(from), file: pins });
          for (const [app, service] of Object.entries(result.services)) out(`${app} ${service.version}: ${Object.keys(service.targets).sort().join(", ")}`);
          out(`Wrote ${pins}`);
          return 0;
        }
        if (sub === "stage") {
          const from = flag(args, "--from");
          const to = flag(args, "--out");
          if (!from || !to) throw new UsageError("services stage needs --from <dir> --out <dir>.");
          stageServices({ pins, from: path.resolve(from), out: path.resolve(to), target: flag(args, "--target") ?? serviceTarget(), log: out });
          return 0;
        }
        if (sub === "status") {
          const dir = flag(args, "--services");
          out(JSON.stringify(servicesStatus({ services: dir ? path.resolve(dir) : undefined }), null, 2));
          return 0;
        }
        throw new UsageError("services needs pin, stage or status.");
      }
      case "version": {
        const files = (flag(args, "--files") ?? "package.json").split(",").filter(Boolean);
        const result = assertReleaseVersion({ versions: files.map(readPackageVersion), releaseTag: releaseTagFromEnv(), requireTag: args.includes("--require-tag") });
        out(`Release version ${result.version}${result.tag ? ` (${result.tag})` : ""} OK`);
        return 0;
      }
      case "mac-keychain": {
        const [sub] = positionals(args, []);
        if (sub === "setup") {
          setupMacSigningKeychain(process.env, { log: out });
          return 0;
        }
        if (sub === "cleanup") {
          cleanupMacSigningKeychain(process.env.MINNEX_MAC_TEMP_KEYCHAIN, { log: out });
          return 0;
        }
        throw new UsageError("mac-keychain needs setup or cleanup.");
      }
      case "provision-update-keys": {
        const outDir = flag(args, "--out");
        if (!outDir) throw new UsageError("provision-update-keys needs --out <dir>.");
        const coldFromStdin = args.includes("--cold-passphrase-stdin");
        const releaseFromStdin = args.includes("--release-passphrase-stdin");
        let coldPass = env.MINNEX_COLD_VAULT_PASSPHRASE;
        let releasePass = env.MINNEX_RELEASE_VAULT_PASSPHRASE;
        if (coldFromStdin || releaseFromStdin) {
          const lines = splitStdinLines(await readStdinAll(io));
          let idx = 0;
          if (coldFromStdin) coldPass = lines[idx++];
          if (releaseFromStdin) releasePass = lines[idx++];
        }
        if (!coldPass && (process.stdin.isTTY || io?.promptHidden)) {
          coldPass = await promptHiddenFromTty("Cold Root vault recovery passphrase: ", io);
        }
        if (!releasePass && (process.stdin.isTTY || io?.promptHidden)) {
          releasePass = await promptHiddenFromTty("Release Signing vault recovery passphrase (must differ): ", io);
        }
        if (!coldPass || !releasePass) {
          throw new UsageError(
            "provision-update-keys requires distinct Cold Root and Release Signing recovery passphrases via --cold-passphrase-stdin / --release-passphrase-stdin, MINNEX_COLD_VAULT_PASSPHRASE & MINNEX_RELEASE_VAULT_PASSPHRASE, or interactive TTY prompt.",
          );
        }
        const provisioned = provisionUpdateKeys({
          outDir: path.resolve(outDir),
          rootKeyId: flag(args, "--root-key-id"),
          releaseKeyId: flag(args, "--release-key-id"),
          coldRootVaultPassphrase: coldPass,
          releaseVaultPassphrase: releasePass,
          log: out,
        });
        out(`Public Cold Root anchor written to ${provisioned.files.publicAnchor}`);
        out(`Release certificate written to ${provisioned.files.releaseCert}`);
        out(`Initial revocations ledger written to ${provisioned.files.revocations}`);
        return 0;
      }
      case "mint-timestamp-cert": {
        const issuerRootKeyId = flag(args, "--issuer");
        if (!issuerRootKeyId) throw new UsageError("mint-timestamp-cert needs --issuer <root-key-id>.");
        const outDir = flag(args, "--out");
        const anchorFile = flag(args, "--trust-anchor");
        let rootPass = env.MINNEX_COLD_VAULT_PASSPHRASE ?? env.MINNEX_OFFLINE_VAULT_PASSPHRASE;
        let tsPass = env.MINNEX_TIMESTAMP_VAULT_PASSPHRASE;
        const passFromStdin = args.includes("--passphrase-stdin");
        const tsPassFromStdin = args.includes("--timestamp-passphrase-stdin");
        if (passFromStdin || tsPassFromStdin) {
          const lines = splitStdinLines(await readStdinAll(io));
          let idx = 0;
          if (passFromStdin) rootPass = lines[idx++];
          if (tsPassFromStdin) tsPass = lines[idx++];
        }
        if (outDir && !tsPass && (process.stdin.isTTY || io?.promptHidden)) {
          tsPass = await promptHiddenFromTty("Timestamp vault recovery passphrase: ", io);
        }
        const minted = await mintTimestampCertificate({
          issuerRootKeyId,
          timestampKeyId: flag(args, "--timestamp-key-id"),
          outDir: outDir ? path.resolve(outDir) : undefined,
          timestampVaultPassphrase: tsPass,
          trustAnchors: anchorFile
            ? ([JSON.parse(readFileSync(path.resolve(anchorFile), "utf8"))] as ColdRootTrustAnchor[])
            : undefined,
          custody: {
            env,
            vault: flag(args, "--vault"),
            item: flag(args, "--item"),
            interactive: args.includes("--interactive") ? true : undefined,
            offlineVaultPath: flag(args, "--offline-vault"),
            passphrase: rootPass,
            log: out,
          },
          log: out,
        });
        out(`Minted timestamp cert ${minted.signingCert.keyId}${minted.files ? ` -> ${minted.files.timestampCert}` : ""}`);
        return 0;
      }
      case "store-op-token": {
        if (args.includes("--clear")) {
          const removed = await clearOpServiceAccountToken({ env });
          out(removed ? "Cleared OP_SERVICE_ACCOUNT_TOKEN from OS credential store." : "No stored OP_SERVICE_ACCOUNT_TOKEN found.");
          return 0;
        }
        let token = env.OP_SERVICE_ACCOUNT_TOKEN;
        if (args.includes("--token-stdin")) {
          token = splitStdinLines(await readStdinAll(io))[0]?.trim();
        } else if (!token && (process.stdin.isTTY || io?.promptHidden)) {
          token = (await promptHiddenFromTty("OP_SERVICE_ACCOUNT_TOKEN: ", io)).trim();
        }
        if (!token) {
          throw new UsageError(
            "store-op-token needs --token-stdin, OP_SERVICE_ACCOUNT_TOKEN, interactive TTY prompt, or --clear.",
          );
        }
        const stored = await storeOpServiceAccountToken(token, {
          env,
          allowPlaintextFileFallback: args.includes("--allow-plaintext-file-fallback"),
        });
        out(`Stored OP_SERVICE_ACCOUNT_TOKEN at ${stored.location}`);
        return 0;
      }
      case "sign-release": {
        if (args.includes("--store-op-token")) {
          let token = env.OP_SERVICE_ACCOUNT_TOKEN;
          if (args.includes("--token-stdin")) {
            token = splitStdinLines(await readStdinAll(io))[0]?.trim();
          } else if (!token && (process.stdin.isTTY || io?.promptHidden)) {
            token = (await promptHiddenFromTty("OP_SERVICE_ACCOUNT_TOKEN: ", io)).trim();
          }
          if (!token) {
            throw new UsageError("sign-release --store-op-token needs --token-stdin or OP_SERVICE_ACCOUNT_TOKEN.");
          }
          const stored = await storeOpServiceAccountToken(token, {
            env,
            allowPlaintextFileFallback: args.includes("--allow-plaintext-file-fallback"),
          });
          out(`Stored OP_SERVICE_ACCOUNT_TOKEN at ${stored.location}`);
          return 0;
        }
        const unsignedFile = flag(args, "--unsigned");
        const outFile = flag(args, "--out");
        const manifestFile = flag(args, "--manifest");
        const checksumsFile = flag(args, "--checksums");
        const artifactsDir = flag(args, "--artifacts-dir");
        const revocationsFile = flag(args, "--revocations");
        const previousFeedFile = flag(args, "--previous-feed");
        const minSeqRaw = flag(args, "--min-seq");
        const repo = flag(args, "--repo");
        const commit = flag(args, "--commit");
        const tag = flag(args, "--tag");
        const workflow = flag(args, "--workflow");

        if (!unsignedFile || !outFile) {
          throw new UsageError("sign-release needs --unsigned <file> --out <file>.");
        }
        if (!manifestFile || !checksumsFile || !artifactsDir || !revocationsFile) {
          throw new UsageError(
            "sign-release requires --manifest <file>, --checksums <SHA256SUMS.txt>, --artifacts-dir <dir>, and --revocations <revocations.json>.",
          );
        }
        if (!previousFeedFile && minSeqRaw === undefined) {
          throw new UsageError("sign-release requires --previous-feed <minnex-update.json> (or --min-seq 1 for initial sequence 1).");
        }
        if (!repo || !commit || !tag || !workflow) {
          throw new UsageError("sign-release requires provenance flags: --repo <owner/repo> --commit <sha> --tag <vX.Y.Z> --workflow <workflow>.");
        }

        const minFeedSequence = minSeqRaw !== undefined ? Number(minSeqRaw) : undefined;
        if (minFeedSequence !== undefined && (!Number.isInteger(minFeedSequence) || minFeedSequence < 1)) {
          throw new UsageError("--min-seq must be a positive integer.");
        }
        const includeSiblingArtifacts = args.includes("--include-sibling-artifacts");
        const downloadBaseUrl = flag(args, "--download-base-url");
        if (includeSiblingArtifacts && !downloadBaseUrl) {
          throw new UsageError("sign-release --include-sibling-artifacts requires --download-base-url <url>.");
        }

        let passphrase = env.MINNEX_RELEASE_VAULT_PASSPHRASE ?? env.MINNEX_OFFLINE_VAULT_PASSPHRASE;
        if (args.includes("--passphrase-stdin")) {
          passphrase = splitStdinLines(await readStdinAll(io))[0];
        } else if (flag(args, "--offline-vault") && !passphrase && (process.stdin.isTTY || io?.promptHidden)) {
          passphrase = await promptHiddenFromTty("Release offline vault passphrase: ", io);
        }

        const unsignedFeed = JSON.parse(readFileSync(path.resolve(unsignedFile), "utf8")) as Omit<
          UpdateFeedDocumentUnsigned,
          "signingCert" | "feedSequence" | "expiresAt"
        > & { feedSequence?: number; expiresAt?: string; signingCert?: ReleaseSigningCert };
        const certFile = flag(args, "--cert");
        const tsCertFile = flag(args, "--timestamp-cert");
        const tsOfflineVault = flag(args, "--timestamp-offline-vault");
        const prevTsFile = flag(args, "--previous-timestamp");
        const prevTsDoc = prevTsFile
          ? (JSON.parse(readFileSync(path.resolve(prevTsFile), "utf8")) as UpdateTimestampDocument)
          : undefined;
        const anchorFile = flag(args, "--trust-anchor");
        const trustAnchors = anchorFile
          ? ([JSON.parse(readFileSync(path.resolve(anchorFile), "utf8"))] as ColdRootTrustAnchor[])
          : undefined;
        const result = await signReleaseFeed({
          unsignedFeed,
          expectedReleaseManifest: JSON.parse(readFileSync(path.resolve(manifestFile), "utf8")),
          sha256SumsText: readFileSync(path.resolve(checksumsFile), "utf8"),
          artifactsDir: path.resolve(artifactsDir),
          revocations: readFileSync(path.resolve(revocationsFile)),
          previousFeed: previousFeedFile
            ? (JSON.parse(readFileSync(path.resolve(previousFeedFile), "utf8")) as UpdateFeedDocument)
            : null,
          minFeedSequence,
          previousTimestampSequence: prevTsDoc?.timestampSequence,
          provenance: {
            repo,
            commit,
            tag,
            workflow,
            repoDir: flag(args, "--repo-dir"),
            expectedTagSigner: flag(args, "--expected-tag-signer"),
          },
          provenanceVerifier: io?.provenanceVerifier,
          signingCert: certFile ? (JSON.parse(readFileSync(path.resolve(certFile), "utf8")) as ReleaseSigningCert) : undefined,
          timestampSigningCert: tsCertFile
            ? (JSON.parse(readFileSync(path.resolve(tsCertFile), "utf8")) as ReleaseSigningCert)
            : undefined,
          trustAnchors,
          outFile: path.resolve(outFile),
          timestampOutFile: flag(args, "--timestamp-out") ? path.resolve(flag(args, "--timestamp-out")!) : undefined,
          ...(includeSiblingArtifacts ? { includeSiblingArtifacts: true, downloadBaseUrl } : {}),
          custody: {
            env,
            vault: flag(args, "--vault"),
            item: flag(args, "--item"),
            interactive: args.includes("--interactive") ? true : undefined,
            offlineVaultPath: flag(args, "--offline-vault"),
            passphrase,
            log: out,
          },
          ...(tsOfflineVault
            ? {
                timestampCustody: {
                  env,
                  offlineVaultPath: tsOfflineVault,
                  passphrase: env.MINNEX_TIMESTAMP_VAULT_PASSPHRASE ?? passphrase,
                  log: out,
                },
              }
            : {}),
        });
        out(
          `Signed ${result.feed.app} feed sequence ${result.feed.feedSequence} via Tier ${result.tier} -> ${result.outFile} (timestamp -> ${result.timestampOutFile})`,
        );
        return 0;
      }
      case "revoke-signing-key": {
        const issuerRootKeyId = flag(args, "--issuer");
        const keyIdToRevoke = flag(args, "--revoke");
        const reason = flag(args, "--reason") as RevocationReason | undefined;
        const outFile = flag(args, "--out");
        if (!issuerRootKeyId || !keyIdToRevoke || !reason || !outFile) {
          throw new UsageError("revoke-signing-key needs --issuer <root-key-id> --revoke <key-id> --reason <reason> --out <file>.");
        }
        let passphrase = env.MINNEX_COLD_VAULT_PASSPHRASE ?? env.MINNEX_OFFLINE_VAULT_PASSPHRASE;
        if (args.includes("--passphrase-stdin")) {
          passphrase = splitStdinLines(await readStdinAll(io))[0];
        } else if (flag(args, "--offline-vault") && !passphrase && (process.stdin.isTTY || io?.promptHidden)) {
          passphrase = await promptHiddenFromTty("Cold Root offline vault passphrase: ", io);
        }
        const prevFile = flag(args, "--previous");
        const anchorFile = flag(args, "--trust-anchor");
        const result = await revokeSigningKey({
          issuerRootKeyId,
          keyIdToRevoke,
          reason,
          previousRevocations: prevFile
            ? (JSON.parse(readFileSync(path.resolve(prevFile), "utf8")) as KeyRevocationList)
            : null,
          trustAnchors: anchorFile
            ? ([JSON.parse(readFileSync(path.resolve(anchorFile), "utf8"))] as ColdRootTrustAnchor[])
            : undefined,
          outFile: path.resolve(outFile),
          custody: {
            env,
            vault: flag(args, "--vault"),
            item: flag(args, "--item"),
            interactive: args.includes("--interactive") ? true : undefined,
            offlineVaultPath: flag(args, "--offline-vault"),
            passphrase,
            log: out,
          },
        });
        out(`Signed revocations sequence ${result.revocations.sequence} via Tier ${result.tier} -> ${result.outFile}`);
        return 0;
      }
      case "release-check": {
        const tag = flag(args, "--tag") ?? releaseTagFromEnv() ?? undefined;
        if (!tag) throw new UsageError("release-check needs --tag <vX.Y.Z> (or MINNEX_RELEASE_TAG).");
        const result = await runReleaseCheck({
          repoDir: flag(args, "--repo") ?? process.cwd(),
          tag,
          baseRef: flag(args, "--base-ref"),
          appDir: flag(args, "--app-dir"),
        });
        for (const w of result.warnings) out(`WARN: ${w}`);
        if (!result.ok) {
          for (const e of result.errors) process.stderr.write(`ERROR: ${e}\n`);
          return 1;
        }
        out(`release-check ${result.tag} OK${result.baseRef ? ` (diffed against ${result.baseRef})` : ""}`);
        return 0;
      }
      case "dep-check": {
        const result = await runDepCheck({
          repoDir: flag(args, "--repo") ?? process.cwd(),
          baseRef: flag(args, "--base-ref"),
        });
        for (const w of result.warnings) out(`WARN: ${w}`);
        if (!result.ok) {
          for (const e of result.errors) process.stderr.write(`ERROR: ${e}\n`);
          return 1;
        }
        out(`dep-check OK (${result.evaluatedPackages.length} changed package(s) evaluated).`);
        return 0;
      }
      case "repo-audit": {
        const repo = flag(args, "--repo");
        if (!repo) throw new UsageError("repo-audit needs --repo <owner/repo>.");
        const result = await runRepoAudit({
          repo,
          localDir: flag(args, "--local-dir"),
        });
        for (const w of result.warnings) out(`WARN: ${w}`);
        if (!result.ok) {
          for (const e of result.errors) process.stderr.write(`ERROR: ${e}\n`);
          return 1;
        }
        out(`repo-audit ${result.repo} OK (${Object.keys(result.checks).length} controls verified).`);
        return 0;
      }
      case undefined:
      case "help":
      case "--help":
        out(USAGE);
        return command === undefined ? 2 : 0;
      default:
        throw new UsageError(`Unknown command: ${command}`);
    }
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    if (error instanceof UsageError) {
      process.stderr.write(USAGE);
      return 2;
    }
    return 1;
  }
}
