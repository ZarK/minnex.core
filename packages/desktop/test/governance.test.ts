import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  auditDependabotConfig,
  checkCalmTone,
  checkWorkflowActionsPinning,
  evaluatePostBakeHealth,
  evaluateRepoAudit,
  isHighRiskDependency,
  runDepCheck,
  runReleaseCheck,
  validateCooldownExceptions,
  type GovernanceExecRunner,
  type RepoAuditSnapshot,
  type TrackReleaseEntry,
} from "../src/governance.js";
import { RELEASE_MANIFEST_FORMAT, STORAGE_CONTRACT_FORMAT } from "../src/update-schemas.js";

const scratchDirs: string[] = [];
function scratch(prefix = "minnex-gov-"): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  scratchDirs.push(dir);
  return dir;
}

afterAll(() => {
  for (const dir of scratchDirs) rmSync(dir, { recursive: true, force: true });
});

describe("Gate 1: minnex-desktop release-check", () => {
  function mockGit(filesByRef: Record<string, Record<string, string>>, tags: string[]): GovernanceExecRunner {
    return async (_cmd, args) => {
      if (args[0] === "tag") {
        return { stdout: `${tags.join("\n")}\n`, stderr: "", exitCode: 0 };
      }
      if (args[0] === "show" && args[1]) {
        const colon = args[1].indexOf(":");
        const ref = args[1].slice(0, colon);
        const rel = args[1].slice(colon + 1);
        const content = filesByRef[ref]?.[rel];
        return content !== undefined ? { stdout: content, stderr: "", exitCode: 0 } : { stdout: "", stderr: "not found", exitCode: 128 };
      }
      return { stdout: "", stderr: "unsupported", exitCode: 1 };
    };
  }

  it("enforces $asd-ste100 calm-tone rules (zero em-dashes, zero prose middots, zero banned hype words)", () => {
    expect(checkCalmTone("Updates the catalog index for faster searches.", "summary")).toEqual([]);
    expect(checkCalmTone("Faster search — better results.", "summary")).toHaveLength(1);
    expect(checkCalmTone("Fast · reliable · local.", "summary")).toHaveLength(1);
    expect(checkCalmTone("Provides a seamless one-click upgrade that works 100% offline.", "summary").length).toBeGreaterThanOrEqual(3);
  });

  it("catches undeclared storage-contract.json migrations and passes matching migration manifests", async () => {
    const repo = scratch();
    mkdirSync(path.join(repo, "releases"), { recursive: true });
    writeFileSync(path.join(repo, "package.json"), JSON.stringify({ name: "photos", version: "0.9.8" }));
    const prevContract = JSON.stringify({
      format: STORAGE_CONTRACT_FORMAT,
      app: "photos",
      dataSchemaVersion: 13,
      sqliteDatabases: [{ path: "photos.sqlite", userVersion: 13 }],
      noteFormatVersion: 0,
      backupGlobs: ["photos.sqlite"],
      excludeGlobs: [".backups/**"],
    });
    const nextContract = JSON.stringify({
      format: STORAGE_CONTRACT_FORMAT,
      app: "photos",
      dataSchemaVersion: 14,
      sqliteDatabases: [{ path: "photos.sqlite", userVersion: 14 }],
      noteFormatVersion: 0,
      backupGlobs: ["photos.sqlite"],
      excludeGlobs: [".backups/**"],
    });
    writeFileSync(path.join(repo, "storage-contract.json"), nextContract);

    // 1. Undeclared migration (category: "recommended" despite schema 13 -> 14) MUST fail!
    writeFileSync(
      path.join(repo, "releases", "v0.9.8.json"),
      JSON.stringify({
        format: RELEASE_MANIFEST_FORMAT,
        app: "photos",
        version: "0.9.8",
        channel: "latest",
        releasedAt: "2027-01-15T00:00:00Z",
        category: "recommended",
        platforms: ["all"],
        summary: "Adds faster catalog search for large libraries.",
        wireProtocolVersion: 2,
      }),
    );
    const git = mockGit({ "v0.9.7": { "storage-contract.json": prevContract } }, ["v0.9.7"]);
    const undeclared = await runReleaseCheck({ repoDir: repo, tag: "v0.9.8", exec: git });
    expect(undeclared.ok).toBe(false);
    expect(undeclared.errors.some((e) => e.includes("Undeclared schema migration"))).toBe(true);

    // 2. Properly declared migration manifest passes!
    writeFileSync(
      path.join(repo, "releases", "v0.9.8.json"),
      JSON.stringify({
        format: RELEASE_MANIFEST_FORMAT,
        app: "photos",
        version: "0.9.8",
        channel: "latest",
        releasedAt: "2027-01-15T00:00:00Z",
        category: "migration",
        platforms: ["all"],
        summary: "Updates the photo catalog schema for faster person and place filters.",
        migration: {
          fromSchemaVersions: { "photos.sqlite": 13 },
          toSchemaVersions: { "photos.sqlite": 14 },
          estimatedDurationSeconds: 15,
          description: "Adds covering indexes after creating an automatic backup.",
          downgradeSupported: false,
        },
        wireProtocolVersion: 2,
      }),
    );
    const declared = await runReleaseCheck({ repoDir: repo, tag: "v0.9.8", exec: git });
    expect(declared.ok, declared.errors.join("; ")).toBe(true);
  });

  it("catches undeclared Electron major / install-root ABI breaks unless manualInstallBelowVersion is declared", async () => {
    const repo = scratch();
    mkdirSync(path.join(repo, "releases"), { recursive: true });
    writeFileSync(path.join(repo, "package.json"), JSON.stringify({ name: "photos", version: "1.0.0", devDependencies: { electron: "46.0.0" } }));
    writeFileSync(
      path.join(repo, "releases", "v1.0.0.json"),
      JSON.stringify({
        format: RELEASE_MANIFEST_FORMAT,
        app: "photos",
        version: "1.0.0",
        channel: "latest",
        releasedAt: "2027-02-01T00:00:00Z",
        category: "recommended",
        platforms: ["all"],
        summary: "Upgrades the desktop runtime for better display scaling.",
        wireProtocolVersion: 2,
      }),
    );
    const git = mockGit(
      { "v0.9.8": { "package.json": JSON.stringify({ name: "photos", version: "0.9.8", devDependencies: { electron: "45.6.1" } }) } },
      ["v0.9.8"],
    );
    const failed = await runReleaseCheck({ repoDir: repo, tag: "v1.0.0", exec: git });
    expect(failed.ok).toBe(false);
    expect(failed.errors.some((e) => e.includes("Electron major changed (45 -> 46)"))).toBe(true);

    // Declaring category: "manual" with manualInstallBelowVersion >= 1.0.0 passes!
    writeFileSync(
      path.join(repo, "releases", "v1.0.0.json"),
      JSON.stringify({
        format: RELEASE_MANIFEST_FORMAT,
        app: "photos",
        version: "1.0.0",
        channel: "latest",
        releasedAt: "2027-02-01T00:00:00Z",
        category: "manual",
        platforms: ["all"],
        summary: "Upgrades the desktop runtime for better display scaling.",
        manualInstallBelowVersion: "1.0.0",
        manualReason: "Electron runtime upgrade requires installing the new package.",
        wireProtocolVersion: 2,
      }),
    );
    const passed = await runReleaseCheck({ repoDir: repo, tag: "v1.0.0", exec: git });
    expect(passed.ok, passed.errors.join("; ")).toBe(true);
  });
});

describe("Gate 2: minnex-desktop dep-check (supply-chain-guard v2.0.1)", () => {
  const NOW = new Date("2027-03-20T12:00:00Z");
  const daysAgo = (days: number) => new Date(NOW.getTime() - days * 24 * 60 * 60 * 1000).toISOString();

  it("enforces risk-tiered 7d/14d age and survived bake window (>= 5d / >= 7d lifespan_as_tip) without weekly livelock", () => {
    expect(isHighRiskDependency("electron")).toBe(true);
    expect(isHighRiskDependency("typescript")).toBe(true);
    expect(isHighRiskDependency("@modelcontextprotocol/sdk")).toBe(true);
    expect(isHighRiskDependency("maplibre-gl")).toBe(false);
    expect(isHighRiskDependency("custom-native", { allowBuilds: new Set(["custom-native"]) })).toBe(true);

    // 1. Weekly-cadence standard library (e.g. maplibre-gl): 5.0.1 stood un-patched as tip for 7d (>= 5d)
    //    before routine 5.0.2 shipped 2d ago (still inside 7d bake) -> PASSES (zero weekly livelock!).
    const weeklySurvived = evaluatePostBakeHealth({
      packageName: "maplibre-gl",
      candidateVersion: "5.0.1",
      releases: [
        { version: "5.0.0", publishedAt: daysAgo(20) },
        { version: "5.0.1", publishedAt: daysAgo(9) },
        { version: "5.0.2", publishedAt: daysAgo(2) },
      ],
      strictScriptControls: true,
      highRisk: false,
      now: NOW,
    });
    expect(weeklySurvived.ok, weeklySurvived.reasons.join("; ")).toBe(true);
    expect(weeklySurvived.trackStatus).toBe("survived_bake_window");
    expect(weeklySurvived.lifespanAsTipDays).toBeCloseTo(7, 1);

    // 2. Rapid-hotfixed DOA release: 5.0.1 was hotfixed after only 2 days (< 5d standard) -> REJECTED!
    const doaHotfixed = evaluatePostBakeHealth({
      packageName: "maplibre-gl",
      candidateVersion: "5.0.1",
      releases: [
        { version: "5.0.1", publishedAt: daysAgo(10) },
        { version: "5.0.2", publishedAt: daysAgo(8) },
        { version: "5.0.3", publishedAt: daysAgo(1) },
      ],
      strictScriptControls: true,
      highRisk: false,
      now: NOW,
    });
    expect(doaHotfixed.ok).toBe(false);
    expect(doaHotfixed.reasons.some((r) => r.includes("rapid-hotfixed"))).toBe(true);

    // 3. Stale intermediate pick: 5.0.2 is already 8d old and settled -> picking 5.0.1 MUST fail!
    const stale = evaluatePostBakeHealth({
      packageName: "maplibre-gl",
      candidateVersion: "5.0.1",
      releases: [
        { version: "5.0.1", publishedAt: daysAgo(16) },
        { version: "5.0.2", publishedAt: daysAgo(8) },
      ],
      strictScriptControls: true,
      highRisk: false,
      now: NOW,
    });
    expect(stale.ok).toBe(false);
    expect(stale.reasons.some((r) => r.includes("stale intermediate"))).toBe(true);

    // 4. High-risk package requires 14d exact age and >= 7d survived bake window!
    const highRiskUnderage = evaluatePostBakeHealth({
      packageName: "vite",
      candidateVersion: "6.1.0",
      releases: [{ version: "6.1.0", publishedAt: daysAgo(10) }],
      strictScriptControls: true,
      highRisk: true,
      now: NOW,
    });
    expect(highRiskUnderage.ok).toBe(false);
    expect(highRiskUnderage.requiredAgeDays).toBe(14);

    const highRiskShortBake = evaluatePostBakeHealth({
      packageName: "vite",
      candidateVersion: "6.1.0",
      releases: [
        { version: "6.1.0", publishedAt: daysAgo(18) },
        { version: "6.1.1", publishedAt: daysAgo(12) }, // 6d lifespan < 7d high-risk floor!
      ],
      strictScriptControls: true,
      highRisk: true,
      now: NOW,
    });
    expect(highRiskShortBake.ok).toBe(false);
    expect(highRiskShortBake.reasons.some((r) => r.includes("lifespan_as_tip >= 7d"))).toBe(true);

    // 5. Open OSV advisory, provenance downgrade, and security-superseded patches fail closed!
    const withOsv = evaluatePostBakeHealth({
      packageName: "zod",
      candidateVersion: "4.6.6",
      releases: [{ version: "4.6.6", publishedAt: daysAgo(20), hasProvenance: false }],
      previousHadProvenance: true,
      openAdvisories: ["GHSA-1234-5678-abcd"],
      strictScriptControls: true,
      highRisk: false,
      now: NOW,
    });
    expect(withOsv.ok).toBe(false);
    expect(withOsv.reasons.some((r) => r.includes("GHSA-1234-5678-abcd"))).toBe(true);
    expect(withOsv.reasons.some((r) => r.includes("Provenance downgrade"))).toBe(true);
  });

  it("validates workspace policy, # expires: YYYY-MM-DD (<advisory-id>), Actions 40-char SHA pinning, and full runDepCheck", async () => {
    const repo = scratch();
    mkdirSync(path.join(repo, ".github", "workflows"), { recursive: true });
    writeFileSync(path.join(repo, ".npmrc"), "save-exact=true\nignore-scripts=true\nmin-release-age=7\n");
    writeFileSync(
      path.join(repo, "pnpm-workspace.yaml"),
      [
        "packages:",
        "  - packages/*",
        "ignoreScripts: true",
        "strictDepBuilds: true",
        "minimumReleaseAge: 10080",
        "minimumReleaseAgeStrict: true",
        "trustPolicy: no-downgrade",
        "blockExoticSubdeps: true",
        "verifyDepsBeforeRun: error",
        "minimumReleaseAgeExclude:",
        "  - '@tjalve/*'",
        "  - 'hono@4.13.26' # expires: 2027-04-01 (GHSA-abcd-1234-ef56)",
        "",
      ].join("\n"),
    );
    writeFileSync(
      path.join(repo, ".github", "workflows", "ci.yml"),
      "jobs:\n  test:\n    steps:\n      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n",
    );

    const releasesByPkg: Record<string, TrackReleaseEntry[]> = {
      hono: [{ version: "4.13.26", publishedAt: daysAgo(2) }],
      "maplibre-gl": [
        { version: "5.0.1", publishedAt: daysAgo(9) },
        { version: "5.0.2", publishedAt: daysAgo(2) },
      ],
    };

    const ok = await runDepCheck({
      repoDir: repo,
      now: NOW,
      changedPackages: [
        { name: "hono", version: "4.13.26" },
        { name: "maplibre-gl", version: "5.0.1" },
      ],
      fetchRegistryMeta: async (name) => ({ releases: releasesByPkg[name] ?? [] }),
      queryOsvBatch: async () => new Map(),
    });
    expect(ok.ok, ok.errors.join("; ")).toBe(true);

    // Expired or missing # expires: comment fails!
    expect(
      validateCooldownExceptions([{ entry: "foo@1.0.0", expiresDate: null, advisoryId: null, line: 10 }], NOW),
    ).toHaveLength(1);
    expect(
      validateCooldownExceptions([{ entry: "foo@1.0.0", expiresDate: "2027-03-01", advisoryId: "CVE-2027-12345", line: 11 }], NOW),
    ).toHaveLength(1);

    // Unpinned GitHub Action tag fails!
    writeFileSync(path.join(repo, ".github", "workflows", "bad.yml"), "steps:\n  - uses: actions/checkout@v4\n");
    expect(checkWorkflowActionsPinning(repo)).toHaveLength(1);
  });
});

describe("Gate 3: minnex-desktop repo-audit", () => {
  function compliantSnapshot(): RepoAuditSnapshot {
    return {
      repo: "ZarK/minnex.photos",
      rulesets: [
        {
          name: "main",
          target: "branch",
          enforcement: "active",
          conditions: { ref_name: { include: ["~DEFAULT_BRANCH"] } },
          rules: [
            { type: "deletion" },
            { type: "non_fast_forward" },
            { type: "required_linear_history" },
            { type: "required_signatures" },
            { type: "pull_request", parameters: { required_approving_review_count: 1, dismiss_stale_reviews_on_push: true } },
          ],
        },
        {
          name: "release-tags",
          target: "tag",
          enforcement: "active",
          conditions: { ref_name: { include: ["refs/tags/v*"] } },
          rules: [{ type: "creation" }, { type: "update" }, { type: "deletion" }],
        },
      ],
      actions: {
        sha_pinning_required: true,
        default_workflow_permissions: "read",
        can_approve_pull_request_reviews: false,
        fork_pr_contributor_approval: "all_external_contributors",
      },
      security: {
        secret_scanning: "enabled",
        secret_scanning_push_protection: "enabled",
        vulnerability_alerts: true,
        automated_security_fixes: true,
        private_vulnerability_reporting: true,
      },
      secretNames: ["APPLE_CERT_P12_B64", "APPLE_API_KEY_B64"],
      pnpmWorkspaceYaml: [
        "ignoreScripts: true",
        "strictDepBuilds: true",
        "minimumReleaseAge: 10080",
        "minimumReleaseAgeStrict: true",
        "trustPolicy: no-downgrade",
        "blockExoticSubdeps: true",
        "verifyDepsBeforeRun: error",
      ].join("\n"),
      npmrc: "ignore-scripts=true\nsave-exact=true\nmin-release-age=7\n",
      dependabotYaml: [
        "version: 2",
        "updates:",
        "  - package-ecosystem: npm",
        "    directory: /",
        "    schedule:",
        "      interval: weekly",
        "    open-pull-requests-limit: 5",
        "    cooldown:",
        "      default-days: 7",
        "    groups:",
        "      minor-and-patch:",
        "        update-types: [minor, patch]",
        "  - package-ecosystem: github-actions",
        "    directory: /",
        "    schedule:",
        "      interval: weekly",
        "    open-pull-requests-limit: 3",
        "    cooldown:",
        "      default-days: 14",
        "    groups:",
        "      actions:",
        "        patterns: ['*']",
      ].join("\n"),
    };
  }

  it("passes on a fully hardened repository snapshot", () => {
    const res = evaluateRepoAudit(compliantSnapshot());
    expect(res.ok, res.errors.join("; ")).toBe(true);
    expect(res.checks.zeroCiSigningSecrets).toBe(true);
    expect(res.checks.dependabotPolicy).toBe(true);
  });

  it("fails loudly if ANY MINNEX_UPDATE_SIGNING_KEY* or OP_SERVICE_ACCOUNT_TOKEN* CI secret exists or security/dependabot/ruleset controls are weakened", () => {
    const withSigningSecret = compliantSnapshot();
    withSigningSecret.secretNames.push("MINNEX_UPDATE_SIGNING_KEY_MLDSA65");
    const secretRes = evaluateRepoAudit(withSigningSecret);
    expect(secretRes.ok).toBe(false);
    expect(secretRes.checks.zeroCiSigningSecrets).toBe(false);
    expect(secretRes.errors.some((e) => e.includes("Decision A1"))).toBe(true);

    const withOpTokenSecret = compliantSnapshot();
    withOpTokenSecret.secretNames.push("OP_SERVICE_ACCOUNT_TOKEN");
    const opSecretRes = evaluateRepoAudit(withOpTokenSecret);
    expect(opSecretRes.ok).toBe(false);
    expect(opSecretRes.checks.zeroCiSigningSecrets).toBe(false);
    expect(opSecretRes.errors.some((e) => e.includes("Decision A1"))).toBe(true);

    const weakActions = compliantSnapshot();
    weakActions.actions.sha_pinning_required = false;
    expect(evaluateRepoAudit(weakActions).checks.actionsHardening).toBe(false);

    const weakDependabot = auditDependabotConfig(
      "version: 2\nupdates:\n  - package-ecosystem: github-actions\n    schedule:\n      interval: daily\n    open-pull-requests-limit: 10\n    cooldown:\n      default-days: 7\n",
      true,
    );
    expect(weakDependabot.length).toBeGreaterThanOrEqual(3);
  });
});
