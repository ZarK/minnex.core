import { execFile } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import {
  compareSemver,
  isValidSemver,
  parseReleaseManifest,
  parseSemver,
  parseStorageContract,
  type ReleaseManifest,
  type StorageContract,
} from "./update-schemas.js";

/**
 * Mechanically enforced CI release, dependency, and repository governance gates (Spec Part 6):
 * - Gate 1 (`runReleaseCheck`): manifest schema, tag/package parity, `$asd-ste100` calm-tone guard,
 *   `storage-contract.json` git-ref migration diff, ABI/Electron/install-root manual boundary diff.
 * - Gate 2 (`runDepCheck`): `supply-chain-guard` v2.0.1 risk-tiered `7d`/`14d` exact artifact age,
 *   survived bake window (`>= 5d` / `>= 7d` `lifespan_as_tip`) & track stability preventing weekly
 *   livelock while rejecting rapid-hotfixed DOA releases, OSV batch advisory check, `trustPolicy: no-downgrade`
 *   / `blockExoticSubdeps: true`, 40-char GitHub Actions SHA pinning, and `# expires: YYYY-MM-DD (<advisory-id>)`
 *   cooldown-exception hygiene.
 * - Gate 3 (`runRepoAudit`): GitHub repository rulesets (`main`, `release-tags`), Actions hardening,
 *   security features, risk-tiered `pnpm-workspace.yaml` / `.npmrc` & `.github/dependabot.yml` cooldowns,
 *   and zero `MINNEX_UPDATE_SIGNING_KEY*` CI secrets (Decision A1).
 */

export interface GovernanceExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
}

export type GovernanceExecRunner = (
  command: string,
  args: readonly string[],
  options?: { cwd?: string; env?: NodeJS.ProcessEnv },
) => Promise<GovernanceExecResult>;

export function defaultGovernanceExec(
  command: string,
  args: readonly string[],
  options: { cwd?: string; env?: NodeJS.ProcessEnv } = {},
): Promise<GovernanceExecResult> {
  return new Promise((resolve) => {
    execFile(
      command,
      [...args],
      { cwd: options.cwd, env: options.env ?? process.env, encoding: "utf8", maxBuffer: 10 * 1024 * 1024 },
      (error, stdout, stderr) => {
        if (!error) {
          resolve({ stdout: stdout ?? "", stderr: stderr ?? "", exitCode: 0 });
          return;
        }
        const code = typeof (error as { code?: unknown }).code === "number" ? (error as { code: number }).code : 1;
        resolve({ stdout: stdout ?? "", stderr: stderr || error.message, exitCode: code });
      },
    );
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Gate 1: `release-check`

export const BANNED_HYPE_PHRASES = [
  "effortless",
  "seamless",
  "one-click",
  "first-class",
  "at a glance",
  "100% offline",
  "no internet required",
  "quietly in the background",
  "hobby project",
  "friends and family",
] as const;

export interface CalmToneViolation {
  field: string;
  reason: string;
}

/**
 * Enforces `$asd-ste100` calm UX wording mechanically:
 * - Zero em-dashes (`—`)
 * - Zero decorative ` · ` middot chains in prose
 * - Zero banned hype phrases
 * - Maximum length check
 */
export function checkCalmTone(text: string, field: string, maxLength = 200): CalmToneViolation[] {
  const violations: CalmToneViolation[] = [];
  if (text.length > maxLength) {
    violations.push({ field, reason: `${field} exceeds ${maxLength} characters (got ${text.length}).` });
  }
  if (text.includes("\u2014")) {
    violations.push({ field, reason: `${field} contains an em-dash ("—"), which violates calm-tone rules.` });
  }
  if (text.includes(" \u00b7 ")) {
    violations.push({ field, reason: `${field} contains a prose middot separator (" · "), which violates calm-tone rules.` });
  }
  const lower = text.toLowerCase();
  for (const phrase of BANNED_HYPE_PHRASES) {
    const escaped = phrase.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp(`(?:^|[^a-z0-9])${escaped}(?:$|[^a-z0-9])`, "i");
    if (re.test(lower)) {
      violations.push({ field, reason: `${field} contains banned hype phrase "${phrase}".` });
    }
  }
  return violations;
}

export interface UpdaterAbiSnapshot {
  electronMajor: number | null;
  appId: string | null;
  installFolder: string | null;
  updaterAbiVersion: number | null;
  macTeamId: string | null;
}

function parseElectronMajor(pkgJsonText: string | null): number | null {
  if (!pkgJsonText) return null;
  try {
    const pkg = JSON.parse(pkgJsonText) as Record<string, Record<string, string> | undefined>;
    const raw =
      pkg.dependencies?.electron ??
      pkg.devDependencies?.electron ??
      pkg.peerDependencies?.electron;
    if (typeof raw !== "string") return null;
    const match = /(\d+)\.\d+\.\d+/.exec(raw);
    return match ? Number(match[1]) : null;
  } catch {
    return null;
  }
}

function extractAbiFromConfig(configText: string | null, pkgJsonText: string | null): UpdaterAbiSnapshot {
  const electronMajor = parseElectronMajor(pkgJsonText);
  let appId: string | null = null;
  let installFolder: string | null = null;
  let updaterAbiVersion: number | null = null;
  let macTeamId: string | null = null;

  if (configText) {
    const appMatch = /\bapp\s*:\s*["']([a-z][a-z0-9]*)["']/.exec(configText);
    if (appMatch) appId = `app.minnex.${appMatch[1]}`;
    const explicitAppId = /\bappId\s*:\s*["']([^"']+)["']/.exec(configText);
    if (explicitAppId) appId = explicitAppId[1]!;
    const folderMatch = /\binstallFolder\s*:\s*["']([^"']+)["']/.exec(configText);
    if (folderMatch) installFolder = folderMatch[1]!;
    const abiMatch = /\b(?:UPDATER_ABI_VERSION|updaterAbiVersion)\s*[:=]\s*(\d+)/.exec(configText);
    if (abiMatch) updaterAbiVersion = Number(abiMatch[1]);
    const teamMatch = /\b(?:macTeamId|MINNEX_APPLE_TEAM_ID)\s*[:=]\s*["']([^"']+)["']/.exec(configText);
    if (teamMatch) macTeamId = teamMatch[1]!;
  }
  if (pkgJsonText) {
    try {
      const pkg = JSON.parse(pkgJsonText) as Record<string, unknown>;
      if (typeof pkg.minnexUpdaterAbi === "number") updaterAbiVersion = pkg.minnexUpdaterAbi;
    } catch {
      // ignore
    }
  }
  return { electronMajor, appId, installFolder, updaterAbiVersion, macTeamId };
}

export interface StorageContractDiff {
  migrationRequired: boolean;
  changedSchemas: Array<{ name: string; from: number; to: number }>;
}

/** Compares previous and current `storage-contract.json` to detect schema version increments. */
export function diffStorageContracts(prev: StorageContract | null, curr: StorageContract | null): StorageContractDiff {
  if (!prev || !curr) return { migrationRequired: false, changedSchemas: [] };
  const changedSchemas: Array<{ name: string; from: number; to: number }> = [];
  if (curr.dataSchemaVersion > prev.dataSchemaVersion) {
    changedSchemas.push({ name: "dataSchemaVersion", from: prev.dataSchemaVersion, to: curr.dataSchemaVersion });
  }
  if (curr.noteFormatVersion > prev.noteFormatVersion) {
    changedSchemas.push({ name: "noteFormatVersion", from: prev.noteFormatVersion, to: curr.noteFormatVersion });
  }
  const prevDbs = new Map(prev.sqliteDatabases.map((db) => [db.path, db.userVersion]));
  for (const db of curr.sqliteDatabases) {
    const oldVer = prevDbs.get(db.path);
    if (oldVer !== undefined && db.userVersion > oldVer) {
      changedSchemas.push({ name: db.path, from: oldVer, to: db.userVersion });
    }
  }
  return {
    migrationRequired: changedSchemas.length > 0,
    changedSchemas,
  };
}

export interface ReleaseCheckOptions {
  repoDir: string;
  tag: string;
  /** Optional explicit base git ref (e.g. "v0.9.7"). When omitted, resolves highest prior reachable v* tag. */
  baseRef?: string;
  /** Optional subdirectory containing minnex-desktop.config.mjs (e.g. "desktop"). */
  appDir?: string;
  exec?: GovernanceExecRunner;
}

export interface ReleaseCheckResult {
  ok: boolean;
  tag: string;
  baseRef: string | null;
  manifest: ReleaseManifest | null;
  errors: string[];
  warnings: string[];
}

async function gitShowFile(exec: GovernanceExecRunner, repoDir: string, ref: string, relPath: string): Promise<string | null> {
  const res = await exec("git", ["show", `${ref}:${relPath}`], { cwd: repoDir });
  return res.exitCode === 0 ? res.stdout : null;
}

async function resolvePreviousReleaseTag(exec: GovernanceExecRunner, repoDir: string, currentTag: string): Promise<string | null> {
  const res = await exec("git", ["tag", "--merged", "HEAD", "--list", "v*"], { cwd: repoDir });
  if (res.exitCode !== 0) return null;
  const currentVer = currentTag.replace(/^v/, "");
  const candidates: Array<{ tag: string; ver: string }> = [];
  for (const line of res.stdout.split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t === currentTag) continue;
    const v = t.replace(/^v/, "");
    if (!isValidSemver(v)) continue;
    if (compareSemver(v, currentVer) < 0) {
      candidates.push({ tag: t, ver: v });
    }
  }
  if (candidates.length === 0) return null;
  candidates.sort((a, b) => compareSemver(b.ver, a.ver));
  return candidates[0]!.tag;
}

function readLocalIfExists(filePath: string): string | null {
  return existsSync(filePath) ? readFileSync(filePath, "utf8") : null;
}

function readDirectoryBuildPropsVersion(text: string): string | null {
  const match = /<Version>\s*([^<\s]+)\s*<\/Version>/i.exec(text);
  return match ? match[1]! : null;
}

/**
 * Executes Gate 1 (`minnex-desktop release-check --tag vX.Y.Z`).
 */
export async function runReleaseCheck(options: ReleaseCheckOptions): Promise<ReleaseCheckResult> {
  const repoDir = path.resolve(options.repoDir);
  const exec = options.exec ?? defaultGovernanceExec;
  const errors: string[] = [];
  const warnings: string[] = [];

  const tag = options.tag.trim();
  const tagMatch = /^v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/.exec(tag);
  if (!tagMatch) {
    return {
      ok: false,
      tag,
      baseRef: null,
      manifest: null,
      errors: [`Invalid release tag "${tag}": expected vX.Y.Z or vX.Y.Z-rc.N.`],
      warnings,
    };
  }
  const tagVersion = tagMatch[1]!;

  // 1. Validate releases/vX.Y.Z.json schema & tag parity.
  const manifestRel = `releases/${tag}.json`;
  const manifestPath = path.join(repoDir, manifestRel);
  if (!existsSync(manifestPath)) {
    return {
      ok: false,
      tag,
      baseRef: null,
      manifest: null,
      errors: [`Missing committed release manifest: ${manifestRel}`],
      warnings,
    };
  }

  let manifest: ReleaseManifest;
  try {
    manifest = parseReleaseManifest(JSON.parse(readFileSync(manifestPath, "utf8")), manifestRel);
  } catch (error) {
    return {
      ok: false,
      tag,
      baseRef: null,
      manifest: null,
      errors: [error instanceof Error ? error.message : String(error)],
      warnings,
    };
  }

  if (manifest.version !== tagVersion) {
    errors.push(`${manifestRel} declares version "${manifest.version}", expected "${tagVersion}" matching tag ${tag}.`);
  }

  // Check version parity across package.json, desktop/package.json, Directory.Build.props.
  const versionCandidates: Array<{ rel: string; version: string | null }> = [];
  for (const rel of ["package.json", ...(options.appDir ? [`${options.appDir}/package.json`] : ["desktop/package.json"])]) {
    const text = readLocalIfExists(path.join(repoDir, rel));
    if (!text) continue;
    try {
      const parsed = JSON.parse(text) as { version?: unknown };
      if (typeof parsed.version === "string") versionCandidates.push({ rel, version: parsed.version });
    } catch {
      errors.push(`${rel} is not valid JSON.`);
    }
  }
  const propsText = readLocalIfExists(path.join(repoDir, "Directory.Build.props"));
  if (propsText) {
    const propsVer = readDirectoryBuildPropsVersion(propsText);
    if (propsVer) versionCandidates.push({ rel: "Directory.Build.props", version: propsVer });
  }
  for (const item of versionCandidates) {
    if (item.version !== tagVersion) {
      errors.push(`${item.rel} version "${item.version}" disagrees with release tag ${tag} (${tagVersion}).`);
    }
  }

  // 2. Calm-tone ($asd-ste100) guard.
  for (const v of checkCalmTone(manifest.summary, "summary", 200)) errors.push(v.reason);
  if (manifest.migration?.description) {
    for (const v of checkCalmTone(manifest.migration.description, "migration.description", 240)) errors.push(v.reason);
  }
  if (manifest.manualReason) {
    for (const v of checkCalmTone(manifest.manualReason, "manualReason", 200)) errors.push(v.reason);
  }

  // 3. Resolve prior release tag for storage-contract & ABI diffing.
  const baseRef = options.baseRef ?? (await resolvePreviousReleaseTag(exec, repoDir, tag));
  if (baseRef) {
    // 3a. storage-contract.json diff (catches undeclared migrations).
    const currContractRaw = readLocalIfExists(path.join(repoDir, "storage-contract.json"));
    const prevContractRaw = await gitShowFile(exec, repoDir, baseRef, "storage-contract.json");
    if (currContractRaw && prevContractRaw) {
      try {
        const currContract = parseStorageContract(JSON.parse(currContractRaw), "storage-contract.json");
        const prevContract = parseStorageContract(JSON.parse(prevContractRaw), `${baseRef}:storage-contract.json`);
        const diff = diffStorageContracts(prevContract, currContract);
        if (diff.migrationRequired) {
          if (manifest.category !== "migration" && manifest.category !== "manual") {
            errors.push(
              `Undeclared schema migration detected against ${baseRef} (${diff.changedSchemas.map((c) => `${c.name}: ${c.from}->${c.to}`).join(", ")}), but ${manifestRel} declares category "${manifest.category}" instead of "migration" or "manual".`,
            );
          } else if (manifest.category === "migration" && manifest.migration) {
            for (const change of diff.changedSchemas) {
              if (change.name === "dataSchemaVersion" || change.name === "noteFormatVersion") continue;
              const fromDeclared = manifest.migration.fromSchemaVersions[change.name];
              const toDeclared = manifest.migration.toSchemaVersions[change.name];
              if (fromDeclared !== change.from || toDeclared !== change.to) {
                errors.push(
                  `${manifestRel} migration schema versions for "${change.name}" (${String(fromDeclared)}->${String(toDeclared)}) do not match storage-contract.json diff (${change.from}->${change.to}).`,
                );
              }
            }
          }
        }
      } catch (error) {
        errors.push(`storage-contract.json validation failed: ${error instanceof Error ? error.message : String(error)}`);
      }
    }

    // 3b. ABI / Electron / install-root diff (catches undeclared manual installs).
    const configRel = options.appDir ? `${options.appDir}/minnex-desktop.config.mjs` : existsSync(path.join(repoDir, "desktop/minnex-desktop.config.mjs")) ? "desktop/minnex-desktop.config.mjs" : "minnex-desktop.config.mjs";
    const pkgRel = options.appDir ? `${options.appDir}/package.json` : existsSync(path.join(repoDir, "desktop/package.json")) ? "desktop/package.json" : "package.json";
    const currAbi = extractAbiFromConfig(
      readLocalIfExists(path.join(repoDir, configRel)),
      readLocalIfExists(path.join(repoDir, pkgRel)),
    );
    const prevAbi = extractAbiFromConfig(
      await gitShowFile(exec, repoDir, baseRef, configRel),
      await gitShowFile(exec, repoDir, baseRef, pkgRel),
    );
    const abiBreaks: string[] = [];
    if (prevAbi.electronMajor !== null && currAbi.electronMajor !== null && currAbi.electronMajor !== prevAbi.electronMajor) {
      abiBreaks.push(`Electron major changed (${prevAbi.electronMajor} -> ${currAbi.electronMajor})`);
    }
    if (prevAbi.appId !== null && currAbi.appId !== null && currAbi.appId !== prevAbi.appId) {
      abiBreaks.push(`appId changed (${prevAbi.appId} -> ${currAbi.appId})`);
    }
    if (prevAbi.installFolder !== null && currAbi.installFolder !== null && currAbi.installFolder !== prevAbi.installFolder) {
      abiBreaks.push(`installFolder changed (${prevAbi.installFolder} -> ${currAbi.installFolder})`);
    }
    if (prevAbi.updaterAbiVersion !== null && currAbi.updaterAbiVersion !== null && currAbi.updaterAbiVersion !== prevAbi.updaterAbiVersion) {
      abiBreaks.push(`UPDATER_ABI_VERSION changed (${prevAbi.updaterAbiVersion} -> ${currAbi.updaterAbiVersion})`);
    }
    if (prevAbi.macTeamId !== null && currAbi.macTeamId !== null && currAbi.macTeamId !== prevAbi.macTeamId) {
      abiBreaks.push(`macOS signing team ID changed (${prevAbi.macTeamId} -> ${currAbi.macTeamId})`);
    }
    if (abiBreaks.length > 0) {
      const hasManualBoundary =
        manifest.category === "manual" &&
        manifest.manualInstallBelowVersion != null &&
        compareSemver(manifest.manualInstallBelowVersion, manifest.version) >= 0;
      if (!hasManualBoundary) {
        errors.push(
          `Self-update-incompatible boundary changed since ${baseRef} (${abiBreaks.join("; ")}), requiring category "manual" with manualInstallBelowVersion >= ${manifest.version}.`,
        );
      }
    }
  } else {
    warnings.push("No prior reachable release tag found; skipped storage-contract and ABI git diffs.");
  }

  return {
    ok: errors.length === 0,
    tag,
    baseRef,
    manifest,
    errors,
    warnings,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Gate 2: `dep-check` (`supply-chain-guard` v2.0.1)

const MS_PER_DAY = 24 * 60 * 60 * 1000;
const EXPIRES_COMMENT_RE = /#\s*expires:\s*(\d{4}-\d{2}-\d{2})\s*\(((?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-\d{4}-\d{4,}|MINNEX-SA-\d{4}-\d{3}))\)/i;
const ACTIONS_SHA_RE = /^[^@\s]+@[0-9a-f]{40}$/;

const HIGH_RISK_PACKAGE_EXACT = new Set([
  "electron",
  "electron-builder",
  "electron-updater",
  "app-builder-lib",
  "typescript",
  "vite",
  "vitest",
  "esbuild",
  "rollup",
  "webpack",
  "turbo",
  "node-gyp",
  "better-sqlite3",
  "sharp",
  "keytar",
  "jose",
  "jsonwebtoken",
  "bcryptjs",
  "argon2",
  "undici",
  "axios",
  "ws",
  "got",
  "node-fetch",
  "tar",
  "semver",
  "minimatch",
]);

const HIGH_RISK_PREFIXES = [
  "@electron/",
  "@swc/",
  "@esbuild/",
  "@rollup/",
  "@modelcontextprotocol/",
  "@vitejs/",
  "@vitest/",
];

/**
 * Classifies whether a package belongs to a high-risk supply-chain surface requiring a 14-day exact
 * artifact age and 7-day survived bake window (supply-chain-guard v2.0.1).
 */
export function isHighRiskDependency(
  packageName: string,
  context: { allowBuilds?: ReadonlySet<string>; hasLifecycleScripts?: boolean; extraHighRisk?: ReadonlySet<string> } = {},
): boolean {
  if (context.hasLifecycleScripts) return true;
  if (context.allowBuilds?.has(packageName)) return true;
  if (context.extraHighRisk?.has(packageName)) return true;
  if (HIGH_RISK_PACKAGE_EXACT.has(packageName)) return true;
  return HIGH_RISK_PREFIXES.some((prefix) => packageName.startsWith(prefix));
}

export interface TrackReleaseEntry {
  version: string;
  publishedAt: string;
  deprecated?: boolean;
  yanked?: boolean;
  /** Set true when a newer patch fixes a security issue or regression affecting consumers of earlier patches. */
  fixesSecurityOrRegression?: boolean;
  hasProvenance?: boolean;
}

export interface PostBakeEvalInput {
  packageName: string;
  candidateVersion: string;
  previousVersion?: string | null;
  previousHadProvenance?: boolean;
  /** All known releases on the registry (at least the target major.minor track). */
  releases: readonly TrackReleaseEntry[];
  /** Open OSV/GHSA/NVD advisory IDs affecting the candidate version itself. */
  openAdvisories?: readonly string[];
  /** Whether the repo enforces BOTH ignore-scripts=true AND strictDepBuilds=true. */
  strictScriptControls: boolean;
  highRisk: boolean;
  /** Optional unexpired cooldown exception advisory ID waiving Check #1 (exact age). */
  waivedByAdvisoryId?: string | null;
  now?: Date;
}

export interface PostBakeEvalResult {
  ok: boolean;
  packageName: string;
  version: string;
  requiredAgeDays: number;
  minSurvivedTipDays: number;
  artifactAgeDays: number | null;
  lifespanAsTipDays: number | null;
  trackStatus: "settled_tip" | "survived_bake_window" | "rejected";
  reasons: string[];
}

/**
 * Evaluates a candidate package version against `supply-chain-guard` v2.0.1 Post-Bake Health:
 * - Check #1: Exact artifact age (`7d` standard under strict script controls, `14d` high-risk or without strict controls).
 * - Check #2: Survived bake window & track stability (`settled_tip` without 5d multi-patch churn, OR stood un-patched as tip
 *   for `lifespan_as_tip >= 5d` standard / `>= 7d` high-risk before routine cadence moved on, rejecting rapid-hotfixed DOA
 *   releases, regression/security-superseded releases, and stale intermediate versions when a newer patch already cleared bake).
 * - Check #3: Zero open advisories, not deprecated/yanked.
 * - Check #4: Provenance continuity (zero provenance downgrade).
 */
export function evaluatePostBakeHealth(input: PostBakeEvalInput): PostBakeEvalResult {
  const nowMs = (input.now ?? new Date()).getTime();
  const requiredAgeDays = !input.strictScriptControls || input.highRisk ? 14 : 7;
  const minSurvivedTipDays = !input.strictScriptControls || input.highRisk ? 7 : 5;
  const reasons: string[] = [];

  const candidate = input.releases.find((r) => r.version === input.candidateVersion);
  if (!candidate) {
    return {
      ok: false,
      packageName: input.packageName,
      version: input.candidateVersion,
      requiredAgeDays,
      minSurvivedTipDays,
      artifactAgeDays: null,
      lifespanAsTipDays: null,
      trackStatus: "rejected",
      reasons: [`Could not verify exact artifact publish timestamp for ${input.packageName}@${input.candidateVersion}.`],
    };
  }

  const candMs = Date.parse(candidate.publishedAt);
  if (!Number.isFinite(candMs)) {
    return {
      ok: false,
      packageName: input.packageName,
      version: input.candidateVersion,
      requiredAgeDays,
      minSurvivedTipDays,
      artifactAgeDays: null,
      lifespanAsTipDays: null,
      trackStatus: "rejected",
      reasons: [`Invalid publish timestamp "${candidate.publishedAt}" for ${input.packageName}@${input.candidateVersion}.`],
    };
  }

  const artifactAgeDays = (nowMs - candMs) / MS_PER_DAY;

  // Check #3: Advisory & deprecation/yank cleanliness.
  if (candidate.deprecated) {
    reasons.push(`${input.packageName}@${input.candidateVersion} is marked deprecated.`);
  }
  if (candidate.yanked) {
    reasons.push(`${input.packageName}@${input.candidateVersion} is yanked or unlisted.`);
  }
  if ((input.openAdvisories?.length ?? 0) > 0) {
    reasons.push(
      `${input.packageName}@${input.candidateVersion} has open advisories: ${input.openAdvisories!.join(", ")}.`,
    );
  }

  // Check #4: Provenance continuity (no downgrade).
  if (input.previousHadProvenance === true && candidate.hasProvenance === false) {
    reasons.push(
      `Provenance downgrade detected for ${input.packageName}@${input.candidateVersion} (previously locked version had provenance).`,
    );
  }

  // Check #1: Exact artifact age (unless waived by a valid dated security cooldown exception).
  if (!input.waivedByAdvisoryId && artifactAgeDays < requiredAgeDays) {
    reasons.push(
      `${input.packageName}@${input.candidateVersion} is ${artifactAgeDays.toFixed(1)}d old; requires >= ${requiredAgeDays}d (${input.highRisk ? "high-risk" : "standard"} surface).`,
    );
  }

  // Check #2: Survived bake window & track stability on target major.minor track.
  let trackStatus: PostBakeEvalResult["trackStatus"] = "rejected";
  let lifespanAsTipDays: number | null = null;
  let parsedCand;
  try {
    parsedCand = parseSemver(input.candidateVersion);
  } catch {
    parsedCand = null;
  }

  if (parsedCand && parsedCand.prerelease.length === 0) {
    const sameTrackStable = input.releases
      .filter((r) => {
        if (!isValidSemver(r.version)) return false;
        const p = parseSemver(r.version);
        return p.prerelease.length === 0 && p.major === parsedCand.major && p.minor === parsedCand.minor;
      })
      .sort((a, b) => compareSemver(a.version, b.version));

    const idx = sameTrackStable.findIndex((r) => r.version === input.candidateVersion);
    const newerPatches = idx >= 0 ? sameTrackStable.slice(idx + 1) : [];

    if (newerPatches.length === 0) {
      // (a) Current tip: reject active multi-patch hotfix churn (>= 3 patches in past 5 days).
      const fiveDaysAgo = nowMs - 5 * MS_PER_DAY;
      const recentPatches = sameTrackStable.filter((r) => Date.parse(r.publishedAt) >= fiveDaysAgo);
      if (recentPatches.length >= 3) {
        reasons.push(
          `${input.packageName}@${input.candidateVersion} track ${parsedCand.major}.${parsedCand.minor}.x is in active multi-patch hotfix churn (${recentPatches.length} patches in 5 days).`,
        );
      } else {
        trackStatus = "settled_tip";
      }
    } else {
      // (b) Newer patches exist on this major.minor track.
      const nextPatch = newerPatches[0]!;
      const nextMs = Date.parse(nextPatch.publishedAt);
      lifespanAsTipDays = (nextMs - candMs) / MS_PER_DAY;

      // Reject rapid-hotfixed / DOA releases.
      if (lifespanAsTipDays < minSurvivedTipDays) {
        reasons.push(
          `${input.packageName}@${input.candidateVersion} was rapid-hotfixed by ${nextPatch.version} after only ${lifespanAsTipDays.toFixed(1)}d (requires survived bake window lifespan_as_tip >= ${minSurvivedTipDays}d).`,
        );
      }

      // Reject if any newer patch fixes a security vulnerability or consumer-affecting regression.
      const securityOrRegressionFix = newerPatches.find((r) => r.fixesSecurityOrRegression === true);
      if (securityOrRegressionFix) {
        reasons.push(
          `${input.packageName}@${input.candidateVersion} is superseded by security/regression fix ${securityOrRegressionFix.version}.`,
        );
      }

      // Reject stale intermediate pick if a newer clean patch already cleared its age gate & health.
      const newerQualifying = newerPatches.find((r, nIdx) => {
        if (r.deprecated || r.yanked) return false;
        const rMs = Date.parse(r.publishedAt);
        const rAge = (nowMs - rMs) / MS_PER_DAY;
        if (rAge < requiredAgeDays) return false;
        const afterR = newerPatches[nIdx + 1];
        if (!afterR) return true;
        const afterRLifespan = (Date.parse(afterR.publishedAt) - rMs) / MS_PER_DAY;
        return afterRLifespan >= minSurvivedTipDays && !newerPatches.slice(nIdx + 1).some((x) => x.fixesSecurityOrRegression);
      });
      if (newerQualifying) {
        reasons.push(
          `${input.packageName}@${input.candidateVersion} is a stale intermediate patch; newer release ${newerQualifying.version} already cleared its ${requiredAgeDays}d bake window.`,
        );
      }

      if (lifespanAsTipDays >= minSurvivedTipDays && !securityOrRegressionFix && !newerQualifying) {
        trackStatus = "survived_bake_window";
      }
    }
  } else {
    trackStatus = "settled_tip";
  }

  return {
    ok: reasons.length === 0,
    packageName: input.packageName,
    version: input.candidateVersion,
    requiredAgeDays,
    minSurvivedTipDays,
    artifactAgeDays,
    lifespanAsTipDays,
    trackStatus: reasons.length === 0 ? trackStatus : "rejected",
    reasons,
  };
}

export interface CooldownExceptionEntry {
  entry: string;
  expiresDate: string | null;
  advisoryId: string | null;
  line: number;
}

export interface WorkspacePolicySnapshot {
  ignoreScripts: boolean;
  strictDepBuilds: boolean;
  minimumReleaseAge: number | null;
  minimumReleaseAgeStrict: boolean;
  trustPolicy: string | null;
  blockExoticSubdeps: boolean;
  verifyDepsBeforeRun: string | null;
  allowBuilds: Set<string>;
  cooldownExceptions: CooldownExceptionEntry[];
}

/** Parses supply-chain policy fields from `pnpm-workspace.yaml` and `.npmrc`. */
export function parseWorkspaceSupplyChainPolicy(
  workspaceYamlText: string | null,
  npmrcText: string | null,
): WorkspacePolicySnapshot {
  let ignoreScripts = false;
  let strictDepBuilds = false;
  let minimumReleaseAge: number | null = null;
  let minimumReleaseAgeStrict = false;
  let trustPolicy: string | null = null;
  let blockExoticSubdeps = false;
  let verifyDepsBeforeRun: string | null = null;
  const allowBuilds = new Set<string>();
  const cooldownExceptions: CooldownExceptionEntry[] = [];

  if (npmrcText) {
    for (const raw of npmrcText.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      if (/^ignore-scripts\s*=\s*true$/i.test(line)) ignoreScripts = true;
    }
  }

  if (workspaceYamlText) {
    const lines = workspaceYamlText.split(/\r?\n/);
    let section: "none" | "exclude" | "allowBuilds" = "none";
    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i]!;
      const trimmed = raw.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;

      if (!/^\s/.test(raw)) {
        section = "none";
        const top = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(trimmed);
        if (!top) continue;
        const key = top[1]!;
        const val = top[2]!.replace(/\s+#.*$/, "").trim().replace(/^['"]|['"]$/g, "");
        if (key === "ignoreScripts" && val === "true") ignoreScripts = true;
        else if (key === "strictDepBuilds" && val === "true") strictDepBuilds = true;
        else if (key === "minimumReleaseAge" && /^\d+$/.test(val)) minimumReleaseAge = Number(val);
        else if (key === "minimumReleaseAgeStrict" && val === "true") minimumReleaseAgeStrict = true;
        else if (key === "trustPolicy") trustPolicy = val;
        else if (key === "blockExoticSubdeps" && val === "true") blockExoticSubdeps = true;
        else if (key === "verifyDepsBeforeRun") verifyDepsBeforeRun = val;
        else if (key === "minimumReleaseAgeExclude") section = "exclude";
        else if (key === "allowBuilds") section = "allowBuilds";
        continue;
      }

      if (section === "exclude") {
        const item = /^-\s+('[^']+'|"[^"]+"|[^\s#]+)(.*)$/.exec(trimmed);
        if (!item) continue;
        const entry = item[1]!.replace(/^['"]|['"]$/g, "");
        const rest = item[2] ?? "";
        const expMatch = EXPIRES_COMMENT_RE.exec(rest);
        cooldownExceptions.push({
          entry,
          expiresDate: expMatch ? expMatch[1]! : null,
          advisoryId: expMatch ? expMatch[2]! : null,
          line: i + 1,
        });
      } else if (section === "allowBuilds") {
        const kv = /^('[^']+'|"[^"]+"|[^:\s]+)\s*:\s*(true|false)/.exec(trimmed);
        if (kv && kv[2] === "true") {
          allowBuilds.add(kv[1]!.replace(/^['"]|['"]$/g, ""));
        }
      }
    }
  }

  return {
    ignoreScripts,
    strictDepBuilds,
    minimumReleaseAge,
    minimumReleaseAgeStrict,
    trustPolicy,
    blockExoticSubdeps,
    verifyDepsBeforeRun,
    allowBuilds,
    cooldownExceptions,
  };
}

/** Validates every cooldown exception entry carries `# expires: YYYY-MM-DD (<advisory-id>)` within [today, today + 30d]. */
export function validateCooldownExceptions(
  entries: readonly CooldownExceptionEntry[],
  now: Date = new Date(),
): string[] {
  const errors: string[] = [];
  const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const maxUtc = todayUtc + 30 * MS_PER_DAY;

  for (const item of entries) {
    // First-party @tjalve/* packages are permanently exempt.
    if (item.entry === "@tjalve/*" || item.entry.startsWith("@tjalve/")) continue;
    if (!item.expiresDate || !item.advisoryId) {
      errors.push(
        `pnpm-workspace.yaml line ${item.line}: cooldown exception "${item.entry}" must include "# expires: YYYY-MM-DD (<advisory-id>)".`,
      );
      continue;
    }
    const parsed = Date.parse(`${item.expiresDate}T00:00:00Z`);
    if (!Number.isFinite(parsed)) {
      errors.push(`pnpm-workspace.yaml line ${item.line}: invalid expiry date "${item.expiresDate}" on "${item.entry}".`);
      continue;
    }
    if (parsed < todayUtc) {
      errors.push(
        `pnpm-workspace.yaml line ${item.line}: cooldown exception "${item.entry}" expired on ${item.expiresDate} (${item.advisoryId}) and must be pruned.`,
      );
    } else if (parsed > maxUtc) {
      errors.push(
        `pnpm-workspace.yaml line ${item.line}: cooldown exception "${item.entry}" expires on ${item.expiresDate}, exceeding the 30-day maximum window.`,
      );
    }
  }
  return errors;
}

/** Scans `.github/workflows/*.yml` and verifies every remote `uses:` pins an immutable 40-char lowercase hex commit SHA. */
export function checkWorkflowActionsPinning(repoDir: string): string[] {
  const wfDir = path.join(repoDir, ".github", "workflows");
  if (!existsSync(wfDir)) return [];
  const errors: string[] = [];
  for (const file of readdirSync(wfDir).sort()) {
    if (!file.endsWith(".yml") && !file.endsWith(".yaml")) continue;
    const text = readFileSync(path.join(wfDir, file), "utf8");
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const match = /^\s*(?:-\s+)?uses:\s*(['"]?)([^'"#\s]+)\1/.exec(lines[i]!);
      if (!match) continue;
      const ref = match[2]!;
      if (ref.startsWith("./") || ref.startsWith("docker://")) continue;
      if (!ACTIONS_SHA_RE.test(ref)) {
        errors.push(`.github/workflows/${file}:${i + 1}: action "${ref}" must be pinned to a full 40-character commit SHA.`);
      }
    }
  }
  return errors;
}

/** Extracts registry package `(name, version)` pairs from `pnpm-lock.yaml` `packages:` section. */
export function parsePnpmLockPackages(lockfileText: string): Map<string, Set<string>> {
  const map = new Map<string, Set<string>>();
  let inPackages = false;
  for (const raw of lockfileText.split(/\r?\n/)) {
    if (/^packages:\s*$/.test(raw)) {
      inPackages = true;
      continue;
    }
    if (inPackages && /^\S/.test(raw)) {
      inPackages = false;
      continue;
    }
    if (!inPackages) continue;
    const match = /^  (?:'([^']+)'|"([^"]+)"|([^\s:]+)):\s*$/.exec(raw);
    if (!match) continue;
    const key = (match[1] ?? match[2] ?? match[3] ?? "").trim();
    const at = key.lastIndexOf("@");
    if (at <= 0) continue;
    const name = key.slice(0, at);
    const ver = key.slice(at + 1).replace(/\(.+\)$/, "");
    if (!isValidSemver(ver)) continue;
    let set = map.get(name);
    if (!set) {
      set = new Set<string>();
      map.set(name, set);
    }
    set.add(ver);
  }
  return map;
}

export interface DepRegistryMetadata {
  releases: TrackReleaseEntry[];
  hasLifecycleScripts?: boolean;
}

export interface DepCheckOptions {
  repoDir: string;
  baseRef?: string;
  now?: Date;
  /** Optional explicit list of changed packages to evaluate (otherwise diffed from pnpm-lock.yaml vs baseRef). */
  changedPackages?: Array<{ name: string; version: string; previousVersion?: string | null; previousHadProvenance?: boolean }>;
  /** Injectable registry metadata provider for deterministic offline testing. */
  fetchRegistryMeta?: (packageName: string) => Promise<DepRegistryMetadata | null>;
  /** Injectable OSV batch vulnerability query provider. */
  queryOsvBatch?: (queries: Array<{ name: string; version: string }>) => Promise<Map<string, string[]>>;
  exec?: GovernanceExecRunner;
}

export interface DepCheckResult {
  ok: boolean;
  policy: WorkspacePolicySnapshot;
  evaluatedPackages: PostBakeEvalResult[];
  errors: string[];
  warnings: string[];
}

async function defaultFetchNpmMeta(packageName: string): Promise<DepRegistryMetadata | null> {
  const encoded = packageName.startsWith("@") ? `@${encodeURIComponent(packageName.slice(1))}` : encodeURIComponent(packageName);
  const res = await fetch(`https://registry.npmjs.org/${encoded}`, {
    headers: { accept: "application/json" },
  });
  if (!res.ok) return null;
  const data = (await res.json()) as {
    time?: Record<string, string>;
    versions?: Record<string, { deprecated?: string; scripts?: Record<string, string>; dist?: { attestations?: unknown } }>;
  };
  const time = data.time ?? {};
  const versions = data.versions ?? {};
  const releases: TrackReleaseEntry[] = [];
  let hasLifecycleScripts = false;
  for (const [ver, publishedAt] of Object.entries(time)) {
    if (ver === "created" || ver === "modified" || !isValidSemver(ver)) continue;
    const meta = versions[ver];
    if (meta?.scripts && (meta.scripts.preinstall || meta.scripts.install || meta.scripts.postinstall)) {
      hasLifecycleScripts = true;
    }
    releases.push({
      version: ver,
      publishedAt,
      deprecated: Boolean(meta?.deprecated),
      yanked: !meta,
      hasProvenance: Boolean(meta?.dist?.attestations),
    });
  }
  return { releases, hasLifecycleScripts };
}

async function defaultQueryOsvBatch(queries: Array<{ name: string; version: string }>): Promise<Map<string, string[]>> {
  const out = new Map<string, string[]>();
  if (queries.length === 0) return out;
  const res = await fetch("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      queries: queries.map((q) => ({ package: { name: q.name, ecosystem: "npm" }, version: q.version })),
    }),
  });
  if (!res.ok) {
    throw new Error(`OSV batch query failed with HTTP ${res.status}.`);
  }
  const data = (await res.json()) as { results?: Array<{ vulns?: Array<{ id?: string }> }> };
  const results = data.results ?? [];
  for (let i = 0; i < queries.length; i++) {
    const q = queries[i]!;
    const vulns = (results[i]?.vulns ?? []).map((v) => v.id).filter((id): id is string => typeof id === "string");
    if (vulns.length > 0) {
      out.set(`${q.name}@${q.version}`, vulns);
    }
  }
  return out;
}

/**
 * Executes Gate 2 (`minnex-desktop dep-check`) enforcing `supply-chain-guard` v2.0.1.
 */
export async function runDepCheck(options: DepCheckOptions): Promise<DepCheckResult> {
  const repoDir = path.resolve(options.repoDir);
  const now = options.now ?? new Date();
  const exec = options.exec ?? defaultGovernanceExec;
  const errors: string[] = [];
  const warnings: string[] = [];

  const wsText = readLocalIfExists(path.join(repoDir, "pnpm-workspace.yaml"));
  const npmrcText = readLocalIfExists(path.join(repoDir, ".npmrc"));
  const policy = parseWorkspaceSupplyChainPolicy(wsText, npmrcText);

  const strictScriptControls = policy.ignoreScripts && policy.strictDepBuilds;
  const requiredFloorMinutes = strictScriptControls ? 10080 : 20160;

  if (wsText !== null) {
    if (!policy.ignoreScripts) {
      errors.push("Supply-chain policy requires ignore-scripts=true (.npmrc) or ignoreScripts: true (pnpm-workspace.yaml).");
    }
    if (policy.minimumReleaseAge === null || policy.minimumReleaseAge < requiredFloorMinutes) {
      errors.push(
        `pnpm-workspace.yaml minimumReleaseAge must be >= ${requiredFloorMinutes} (${strictScriptControls ? "7d with strictDepBuilds" : "14d without strictDepBuilds"}).`,
      );
    }
    if (!policy.minimumReleaseAgeStrict) {
      errors.push("pnpm-workspace.yaml must set minimumReleaseAgeStrict: true.");
    }
    if (policy.trustPolicy !== "no-downgrade") {
      errors.push('pnpm-workspace.yaml must set trustPolicy: no-downgrade.');
    }
    if (!policy.blockExoticSubdeps) {
      errors.push("pnpm-workspace.yaml must set blockExoticSubdeps: true.");
    }
    if (!policy.strictDepBuilds) {
      warnings.push("pnpm-workspace.yaml does not set strictDepBuilds: true; enforcing 14-day minimum age across all dependencies.");
    }
    errors.push(...validateCooldownExceptions(policy.cooldownExceptions, now));
  }

  // Verify 100% 40-char SHA pinning on GitHub Actions workflows.
  errors.push(...checkWorkflowActionsPinning(repoDir));

  // Determine newly introduced or bumped packages.
  let changed = options.changedPackages;
  if (changed === undefined && options.baseRef) {
    const currLock = readLocalIfExists(path.join(repoDir, "pnpm-lock.yaml"));
    const prevLock = await gitShowFile(exec, repoDir, options.baseRef, "pnpm-lock.yaml");
    if (currLock && prevLock) {
      const currPkgs = parsePnpmLockPackages(currLock);
      const prevPkgs = parsePnpmLockPackages(prevLock);
      changed = [];
      for (const [name, versions] of currPkgs) {
        if (name.startsWith("@tjalve/")) continue;
        const prevVers = prevPkgs.get(name) ?? new Set<string>();
        const prevSorted = [...prevVers].sort(compareSemver);
        const prevMax = prevSorted[prevSorted.length - 1] ?? null;
        for (const ver of versions) {
          if (!prevVers.has(ver)) {
            changed.push({ name, version: ver, previousVersion: prevMax });
          }
        }
      }
    }
  }

  const evaluatedPackages: PostBakeEvalResult[] = [];
  if (changed && changed.length > 0) {
    const fetchMeta = options.fetchRegistryMeta ?? defaultFetchNpmMeta;
    const queryOsv = options.queryOsvBatch ?? defaultQueryOsvBatch;
    const osvMap = await queryOsv(changed.map((c) => ({ name: c.name, version: c.version })));

    const waiverByPkg = new Map<string, string>();
    for (const ex of policy.cooldownExceptions) {
      if (ex.expiresDate && ex.advisoryId && Date.parse(`${ex.expiresDate}T00:00:00Z`) >= Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate())) {
        waiverByPkg.set(ex.entry, ex.advisoryId);
      }
    }

    for (const pkg of changed) {
      const meta = await fetchMeta(pkg.name);
      if (!meta) {
        errors.push(`Failed to fetch registry metadata for ${pkg.name}@${pkg.version}.`);
        continue;
      }
      if (meta.hasLifecycleScripts && !policy.allowBuilds.has(pkg.name)) {
        errors.push(
          `${pkg.name}@${pkg.version} defines install/build lifecycle scripts but is not explicitly approved in allowBuilds.`,
        );
      }
      const highRisk = isHighRiskDependency(pkg.name, {
        allowBuilds: policy.allowBuilds,
        hasLifecycleScripts: meta.hasLifecycleScripts,
      });
      const waiver = waiverByPkg.get(`${pkg.name}@${pkg.version}`) ?? waiverByPkg.get(pkg.name) ?? null;
      const evaluation = evaluatePostBakeHealth({
        packageName: pkg.name,
        candidateVersion: pkg.version,
        previousVersion: pkg.previousVersion,
        previousHadProvenance: pkg.previousHadProvenance,
        releases: meta.releases,
        openAdvisories: osvMap.get(`${pkg.name}@${pkg.version}`) ?? [],
        strictScriptControls,
        highRisk,
        waivedByAdvisoryId: waiver,
        now,
      });
      evaluatedPackages.push(evaluation);
      if (!evaluation.ok) {
        errors.push(...evaluation.reasons);
      }
    }
  }

  return {
    ok: errors.length === 0,
    policy,
    evaluatedPackages,
    errors,
    warnings,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Gate 3: `repo-audit`

export interface RepoRulesetInfo {
  name: string;
  target: "branch" | "tag";
  enforcement: string;
  conditions?: { ref_name?: { include?: string[] } };
  rules: Array<{ type: string; parameters?: Record<string, unknown> }>;
}

export interface RepoActionsSettings {
  sha_pinning_required?: boolean;
  default_workflow_permissions?: string;
  can_approve_pull_request_reviews?: boolean;
  fork_pr_contributor_approval?: string;
}

export interface RepoSecuritySettings {
  secret_scanning?: string;
  secret_scanning_push_protection?: string;
  vulnerability_alerts?: boolean;
  automated_security_fixes?: boolean;
  private_vulnerability_reporting?: boolean;
}

export interface RepoAuditSnapshot {
  repo: string;
  rulesets: RepoRulesetInfo[];
  actions: RepoActionsSettings;
  security: RepoSecuritySettings;
  /** Names of all Actions repository and environment secrets (values are never fetched). */
  secretNames: string[];
  pnpmWorkspaceYaml: string | null;
  npmrc: string | null;
  dependabotYaml: string | null;
}

export interface RepoAuditResult {
  ok: boolean;
  repo: string;
  errors: string[];
  warnings: string[];
  checks: Record<string, boolean>;
}

/** Validates `.github/dependabot.yml` against Spec §6.3 risk-tiered weekly grouped cooldown rules. */
export function auditDependabotConfig(dependabotYaml: string | null, strictScriptControls: boolean): string[] {
  if (!dependabotYaml) {
    return ["Missing .github/dependabot.yml."];
  }
  const errors: string[] = [];
  if (!/version:\s*2\b/.test(dependabotYaml)) {
    errors.push(".github/dependabot.yml must declare version: 2.");
  }
  if (!/interval:\s*["']?weekly["']?/.test(dependabotYaml)) {
    errors.push(".github/dependabot.yml must use weekly schedule interval.");
  }
  if (!/groups:\s*/.test(dependabotYaml)) {
    errors.push(".github/dependabot.yml must configure grouped PR updates (minor-and-patch / actions).");
  }
  const prLimitMatches = [...dependabotYaml.matchAll(/open-pull-requests-limit:\s*(\d+)/g)];
  if (prLimitMatches.length === 0) {
    errors.push(".github/dependabot.yml must set open-pull-requests-limit <= 5.");
  } else {
    for (const m of prLimitMatches) {
      if (Number(m[1]) > 5) {
        errors.push(`.github/dependabot.yml open-pull-requests-limit (${m[1]}) exceeds maximum of 5.`);
      }
    }
  }

  // Split by `- package-ecosystem:` blocks to verify risk-tiered cooldowns.
  const blocks = dependabotYaml.split(/(?=^\s*-\s*package-ecosystem:)/m).slice(1);
  if (blocks.length === 0) {
    errors.push(".github/dependabot.yml lists no package-ecosystem update blocks.");
    return errors;
  }
  for (const block of blocks) {
    const ecoMatch = /package-ecosystem:\s*["']?([a-z0-9_-]+)["']?/i.exec(block);
    const eco = ecoMatch?.[1] ?? "unknown";
    const cooldownMatch = /default-days:\s*(\d+)/.exec(block);
    const days = cooldownMatch ? Number(cooldownMatch[1]) : null;
    if (eco === "github-actions") {
      if (days === null || days < 14) {
        errors.push(`.github/dependabot.yml github-actions cooldown default-days must be >= 14 (got ${String(days)}).`);
      }
    } else if (eco === "npm") {
      const requiredNpmDays = strictScriptControls ? 7 : 14;
      if (days === null || days < requiredNpmDays) {
        errors.push(
          `.github/dependabot.yml npm cooldown default-days must be >= ${requiredNpmDays} (got ${String(days)}).`,
        );
      }
    }
  }
  return errors;
}

/** Pure evaluator for Gate 3 (`repo-audit`) operating on a collected repository snapshot. */
export function evaluateRepoAudit(snapshot: RepoAuditSnapshot): RepoAuditResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const checks: Record<string, boolean> = {};

  // 1. main branch ruleset
  const mainRuleset = snapshot.rulesets.find(
    (r) =>
      r.target === "branch" &&
      r.enforcement === "active" &&
      (r.name === "main" || (r.conditions?.ref_name?.include ?? []).some((i) => i === "refs/heads/main" || i === "~DEFAULT_BRANCH")),
  );
  const mainErrors: string[] = [];
  if (!mainRuleset) {
    mainErrors.push('Missing active "main" branch ruleset.');
  } else {
    const ruleTypes = new Set(mainRuleset.rules.map((r) => r.type));
    for (const req of ["deletion", "non_fast_forward", "required_linear_history", "required_signatures", "pull_request"]) {
      if (!ruleTypes.has(req)) {
        mainErrors.push(`"main" branch ruleset is missing required rule "${req}".`);
      }
    }
    const prRule = mainRuleset.rules.find((r) => r.type === "pull_request");
    const params = prRule?.parameters ?? {};
    if (typeof params.required_approving_review_count !== "number" || params.required_approving_review_count < 1) {
      mainErrors.push('"main" pull_request rule must require at least 1 approving review.');
    }
    if (params.dismiss_stale_reviews_on_push !== true) {
      mainErrors.push('"main" pull_request rule must set dismiss_stale_reviews_on_push: true.');
    }
  }
  checks.mainBranchRuleset = mainErrors.length === 0;
  errors.push(...mainErrors);

  // 2. release-tags tag ruleset
  const tagRuleset = snapshot.rulesets.find(
    (r) =>
      r.target === "tag" &&
      r.enforcement === "active" &&
      (r.name === "release-tags" || (r.conditions?.ref_name?.include ?? []).some((i) => i === "refs/tags/v*" || i === "~ALL")),
  );
  const tagErrors: string[] = [];
  if (!tagRuleset) {
    tagErrors.push('Missing active "release-tags" tag ruleset on refs/tags/v* or ~ALL.');
  } else {
    const ruleTypes = new Set(tagRuleset.rules.map((r) => r.type));
    for (const req of ["creation", "update", "deletion"]) {
      if (!ruleTypes.has(req)) {
        tagErrors.push(`"release-tags" tag ruleset is missing required rule "${req}".`);
      }
    }
  }
  checks.releaseTagsRuleset = tagErrors.length === 0;
  errors.push(...tagErrors);

  // 3. GitHub Actions hardening
  const actionsErrors: string[] = [];
  if (snapshot.actions.sha_pinning_required !== true) {
    actionsErrors.push("GitHub Actions must enforce sha_pinning_required: true.");
  }
  if (snapshot.actions.default_workflow_permissions !== "read") {
    actionsErrors.push('GitHub Actions must set default_workflow_permissions: "read".');
  }
  if (snapshot.actions.can_approve_pull_request_reviews !== false) {
    actionsErrors.push("GitHub Actions must set can_approve_pull_request_reviews: false.");
  }
  if (snapshot.actions.fork_pr_contributor_approval !== "all_external_contributors") {
    actionsErrors.push('GitHub Actions must set fork-pr-contributor-approval: "all_external_contributors".');
  }
  checks.actionsHardening = actionsErrors.length === 0;
  errors.push(...actionsErrors);

  // 4. Repository security features
  const secErrors: string[] = [];
  if (snapshot.security.secret_scanning !== "enabled") secErrors.push("secret_scanning must be enabled.");
  if (snapshot.security.secret_scanning_push_protection !== "enabled") secErrors.push("secret_scanning_push_protection must be enabled.");
  if (snapshot.security.vulnerability_alerts !== true) secErrors.push("vulnerability-alerts must be enabled.");
  if (snapshot.security.automated_security_fixes !== true) secErrors.push("automated-security-fixes must be enabled.");
  if (snapshot.security.private_vulnerability_reporting !== true) secErrors.push("private-vulnerability-reporting must be enabled.");
  checks.repositorySecurity = secErrors.length === 0;
  errors.push(...secErrors);

  // 5. Package-manager cooldown policy
  const pmErrors: string[] = [];
  const policy = parseWorkspaceSupplyChainPolicy(snapshot.pnpmWorkspaceYaml, snapshot.npmrc);
  const strictScriptControls = policy.ignoreScripts && policy.strictDepBuilds;
  if (snapshot.pnpmWorkspaceYaml !== null) {
    const floor = strictScriptControls ? 10080 : 20160;
    if (!policy.ignoreScripts) pmErrors.push("ignore-scripts=true / ignoreScripts: true is required.");
    if (policy.minimumReleaseAge === null || policy.minimumReleaseAge < floor) {
      pmErrors.push(`pnpm-workspace.yaml minimumReleaseAge must be >= ${floor}.`);
    }
    if (!policy.minimumReleaseAgeStrict) pmErrors.push("pnpm-workspace.yaml must set minimumReleaseAgeStrict: true.");
    if (policy.trustPolicy !== "no-downgrade") pmErrors.push('pnpm-workspace.yaml must set trustPolicy: no-downgrade.');
    if (!policy.blockExoticSubdeps) pmErrors.push("pnpm-workspace.yaml must set blockExoticSubdeps: true.");
    if (policy.verifyDepsBeforeRun !== "error") {
      pmErrors.push('pnpm-workspace.yaml must set verifyDepsBeforeRun: error.');
    }
  }
  checks.packageManagerPolicy = pmErrors.length === 0;
  errors.push(...pmErrors);

  // 6. Dependabot configuration
  const dependabotErrors = auditDependabotConfig(snapshot.dependabotYaml, strictScriptControls);
  checks.dependabotPolicy = dependabotErrors.length === 0;
  errors.push(...dependabotErrors);

  // 7. Zero CI update-signing secrets & zero CI OP_SERVICE_ACCOUNT_TOKEN* secrets (Decision A1)
  const forbiddenSecrets = snapshot.secretNames.filter((name) =>
    /^(?:MINNEX_UPDATE_SIGNING_KEY|OP_SERVICE_ACCOUNT_TOKEN)/i.test(name),
  );
  if (forbiddenSecrets.length > 0) {
    errors.push(
      `Forbidden CI update-signing or 1Password Service Account secrets detected (violates Decision A1 zero-CI-key invariant): ${forbiddenSecrets.join(", ")}.`,
    );
  }
  checks.zeroCiSigningSecrets = forbiddenSecrets.length === 0;

  return {
    ok: errors.length === 0,
    repo: snapshot.repo,
    errors,
    warnings,
    checks,
  };
}

export interface RunRepoAuditOptions {
  repo: string;
  localDir?: string;
  /** Optional pre-fetched snapshot (for tests or offline verification). */
  snapshot?: RepoAuditSnapshot;
  exec?: GovernanceExecRunner;
}

async function ghApiJson<T>(exec: GovernanceExecRunner, endpoint: string): Promise<T | null> {
  const res = await exec("gh", ["api", endpoint]);
  if (res.exitCode !== 0) return null;
  try {
    return JSON.parse(res.stdout) as T;
  } catch {
    return null;
  }
}

/**
 * Executes Gate 3 (`minnex-desktop repo-audit --repo <owner/repo>`).
 */
export async function runRepoAudit(options: RunRepoAuditOptions): Promise<RepoAuditResult> {
  if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(options.repo)) {
    throw new Error(`Invalid repository slug "${options.repo}": expected <owner>/<repo>.`);
  }
  if (options.snapshot) {
    return evaluateRepoAudit(options.snapshot);
  }

  const exec = options.exec ?? defaultGovernanceExec;
  const repo = options.repo;
  const rulesetSummaries = (await ghApiJson<Array<{ id: number }>>(exec, `repos/${repo}/rulesets`)) ?? [];
  const rulesets: RepoRulesetInfo[] = [];
  for (const s of rulesetSummaries) {
    const detail = await ghApiJson<RepoRulesetInfo>(exec, `repos/${repo}/rulesets/${s.id}`);
    if (detail) rulesets.push(detail);
  }

  const actionsPerms = await ghApiJson<{ sha_pinning_required?: boolean }>(exec, `repos/${repo}/actions/permissions`);
  const workflowPerms = await ghApiJson<{ default_workflow_permissions?: string; can_approve_pull_request_reviews?: boolean }>(
    exec,
    `repos/${repo}/actions/permissions/workflow`,
  );
  const forkApproval = await ghApiJson<{ approval_policy?: string }>(
    exec,
    `repos/${repo}/actions/permissions/fork-pr-contributor-approval`,
  );
  const repoInfo = await ghApiJson<{
    security_and_analysis?: {
      secret_scanning?: { status?: string };
      secret_scanning_push_protection?: { status?: string };
    };
  }>(exec, `repos/${repo}`);
  const vulnAlertsRes = await exec("gh", ["api", `repos/${repo}/vulnerability-alerts`]);
  const autoFixesRes = await exec("gh", ["api", `repos/${repo}/automated-security-fixes`]);
  const pvrInfo = await ghApiJson<{ enabled?: boolean }>(exec, `repos/${repo}/private-vulnerability-reporting`);

  const repoSecrets = await ghApiJson<{ secrets?: Array<{ name: string }> }>(exec, `repos/${repo}/actions/secrets`);
  const envs = await ghApiJson<{ environments?: Array<{ name: string }> }>(exec, `repos/${repo}/environments`);
  const secretNames: string[] = (repoSecrets?.secrets ?? []).map((s) => s.name);
  for (const env of envs?.environments ?? []) {
    const envSecrets = await ghApiJson<{ secrets?: Array<{ name: string }> }>(
      exec,
      `repos/${repo}/environments/${encodeURIComponent(env.name)}/secrets`,
    );
    for (const s of envSecrets?.secrets ?? []) {
      secretNames.push(`${env.name}:${s.name}`);
      secretNames.push(s.name);
    }
  }

  const localDir = options.localDir ? path.resolve(options.localDir) : null;
  const fetchContent = async (rel: string): Promise<string | null> => {
    if (localDir) return readLocalIfExists(path.join(localDir, rel));
    const fileObj = await ghApiJson<{ content?: string }>(exec, `repos/${repo}/contents/${rel}`);
    if (!fileObj?.content) return null;
    return Buffer.from(fileObj.content.replace(/\n/g, ""), "base64").toString("utf8");
  };

  const snapshot: RepoAuditSnapshot = {
    repo,
    rulesets,
    actions: {
      sha_pinning_required: actionsPerms?.sha_pinning_required,
      default_workflow_permissions: workflowPerms?.default_workflow_permissions,
      can_approve_pull_request_reviews: workflowPerms?.can_approve_pull_request_reviews,
      fork_pr_contributor_approval: forkApproval?.approval_policy,
    },
    security: {
      secret_scanning: repoInfo?.security_and_analysis?.secret_scanning?.status,
      secret_scanning_push_protection: repoInfo?.security_and_analysis?.secret_scanning_push_protection?.status,
      vulnerability_alerts: vulnAlertsRes.exitCode === 0,
      automated_security_fixes: autoFixesRes.exitCode === 0,
      private_vulnerability_reporting: pvrInfo?.enabled === true,
    },
    secretNames,
    pnpmWorkspaceYaml: await fetchContent("pnpm-workspace.yaml"),
    npmrc: await fetchContent(".npmrc"),
    dependabotYaml: await fetchContent(".github/dependabot.yml"),
  };

  return evaluateRepoAudit(snapshot);
}
