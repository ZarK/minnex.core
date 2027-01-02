import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { DesktopTarget } from "../src/builder.js";
import type { BinaryInstallKind } from "../src/prev-binary.js";
import {
  RELEASE_MANIFEST_FORMAT,
  SIGNING_CERT_FORMAT,
  UPDATE_FEED_FORMAT,
  type PausedSurfaceRecord,
  type ReleaseManifest,
  type RolledBackVersionRecord,
  type UpdateFeedDocument,
} from "../src/update-schemas.js";
import {
  mergePersistedPausedSurfaces,
  resolveEffectiveUpdatePlan,
  type UpdateCapabilitiesContext,
  type UpdateChannel,
} from "../src/updates.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_PATH = path.join(HERE, "fixtures", "update-resolver-conformance.json");

interface ConformanceVector {
  id: string;
  installedVersion: string;
  channel: UpdateChannel;
  target: DesktopTarget;
  installKind: BinaryInstallKind;
  capabilities: UpdateCapabilitiesContext;
  rolledBackVersions: Record<string, RolledBackVersionRecord>;
  feed: {
    latestVersion: string;
    betaVersion?: string;
    releases: Array<Omit<ReleaseManifest, "format" | "app" | "releasedAt">>;
  };
  expected: {
    action: string;
    effectiveCategory?: string;
    requiresMigrationSnapshot?: boolean;
    autoInstallOnAppQuit?: boolean;
    applicableVersions?: string[];
    pauseSurfaces?: string[];
    pausePeerListenerUntilUpdated?: boolean;
    advisoryId?: string;
    securityRequiredVersion?: string;
  };
}

function buildFixtureFeed(vector: ConformanceVector): UpdateFeedDocument {
  const releases: ReleaseManifest[] = vector.feed.releases.map((r) => ({
    format: RELEASE_MANIFEST_FORMAT,
    app: "study",
    releasedAt: "2027-01-01T12:00:00.000Z",
    ...r,
  }));
  return {
    format: UPDATE_FEED_FORMAT,
    app: "study",
    feedSequence: 10,
    publishedAt: "2027-01-01T12:00:00.000Z",
    expiresAt: "2027-01-31T12:00:00.000Z",
    revocationsUrl: "https://minnex.app/updates/revocations.json",
    channels: {
      latest: {
        version: vector.feed.latestVersion,
        artifacts: {},
      },
      ...(vector.feed.betaVersion
        ? {
            beta: {
              version: vector.feed.betaVersion,
              artifacts: {},
            },
          }
        : {}),
    },
    releases,
    signingCert: {
      format: SIGNING_CERT_FORMAT,
      keyId: "release-2027-v1",
      issuerRootKeyId: "root-2027-v1",
      purpose: "update-feed-signing",
      notBefore: "2027-01-01T00:00:00.000Z",
      notAfter: "2028-01-01T00:00:00.000Z",
      publicKeys: {
        ed25519SpkiBase64: "A".repeat(60),
        mldsa65SpkiBase64: "B".repeat(2632),
      },
      signatures: {
        ed25519: "C".repeat(88),
        mldsa65: "D".repeat(4412),
      },
    },
    signatures: {
      ed25519: "E".repeat(88),
      mldsa65: "F".repeat(4412),
    },
  };
}

describe("Section 7 cross-platform resolver conformance suite", () => {
  const fixture = JSON.parse(readFileSync(FIXTURE_PATH, "utf8")) as {
    version: string;
    vectors: ConformanceVector[];
  };

  it("loads all 5 shared conformance vectors", () => {
    expect(fixture.vectors).toHaveLength(5);
  });

  for (const vector of fixture.vectors) {
    it(`passes conformance vector: ${vector.id}`, () => {
      const feed = buildFixtureFeed(vector);
      const plan = resolveEffectiveUpdatePlan(feed, {
        installedVersion: vector.installedVersion,
        channel: vector.channel,
        target: vector.target,
        installKind: vector.installKind,
        capabilities: vector.capabilities,
        rolledBackVersions: vector.rolledBackVersions,
      });

      expect(plan.action).toBe(vector.expected.action);

      if (plan.action === "update_available") {
        if (vector.expected.effectiveCategory !== undefined) {
          expect(plan.effectiveCategory).toBe(vector.expected.effectiveCategory);
        }
        if (vector.expected.requiresMigrationSnapshot !== undefined) {
          expect(plan.requiresMigrationSnapshot).toBe(vector.expected.requiresMigrationSnapshot);
          if (vector.expected.requiresMigrationSnapshot) {
            expect(plan.requiresPrevBinaryRetention).toBe(true);
            expect(plan.migrationMeta).not.toBeNull();
          }
        }
        if (vector.expected.autoInstallOnAppQuit !== undefined) {
          expect(plan.autoInstallOnAppQuit).toBe(vector.expected.autoInstallOnAppQuit);
        }
        if (vector.expected.applicableVersions !== undefined) {
          expect(plan.applicableReleases.map((r) => r.version)).toEqual(vector.expected.applicableVersions);
        }
        if (vector.expected.pauseSurfaces !== undefined) {
          expect(plan.pauseSurfaces).toEqual(vector.expected.pauseSurfaces);
        }
      } else if (plan.action === "suppressed_rolled_back") {
        if (vector.expected.pauseSurfaces !== undefined) {
          expect(plan.pauseSurfaces).toEqual(vector.expected.pauseSurfaces);
        }
        if (vector.expected.pausePeerListenerUntilUpdated !== undefined) {
          const pausesNode = plan.pauseSurfaces.includes("node") || plan.pauseSurfaces.includes("always");
          expect(pausesNode).toBe(vector.expected.pausePeerListenerUntilUpdated);
        }
        if (vector.expected.advisoryId !== undefined) {
          expect(plan.advisoryId).toBe(vector.expected.advisoryId);
        }
        if (vector.expected.securityRequiredVersion !== undefined) {
          expect(plan.securityRequiredVersion).toBe(vector.expected.securityRequiredVersion);
        }
      }
    });
  }

  it("preserves security pauseSurfaces on deferred_for_host and never clears persisted pauses until updated or superseded by higher verified feed", () => {
    const vector = fixture.vectors.find((v) => v.id === "security_pause_survives_rolled_back_suppression")!;
    const feed = buildFixtureFeed(vector);
    feed.releases[0]!.minCompatibleHostVersion = "0.9.8";

    const deferred = resolveEffectiveUpdatePlan(feed, {
      installedVersion: "0.9.7",
      channel: "latest",
      target: "linux-x64",
      installKind: "standalone-tarball",
      capabilities: { nodePairedOrListening: true, networkGatewayEnabled: true },
      remoteHost: { friendlyName: "Studio Host", version: "0.9.7", wireProtocolVersion: 2 },
    });
    expect(deferred.action).toBe("deferred_for_host");
    if (deferred.action === "deferred_for_host") {
      expect(deferred.pauseSurfaces).toEqual(["node"]);
      expect(deferred.advisoryId).toBe("MINNEX-SA-2027-001");
      expect(deferred.securityRequiredVersion).toBe("0.9.8");
    }

    // Merging persisted pauses across rollback, deferral, offline, and network failure (plan = null) NEVER clears the pause.
    const initial: PausedSurfaceRecord[] = [];
    const afterDefer = mergePersistedPausedSurfaces(initial, deferred, "0.9.7");
    expect(afterDefer).toEqual([{ scope: "node", requiredVersion: "0.9.8", advisoryId: "MINNEX-SA-2027-001" }]);

    const afterNetworkFail = mergePersistedPausedSurfaces(afterDefer, null, "0.9.7");
    expect(afterNetworkFail).toEqual(afterDefer);

    const afterOffline = mergePersistedPausedSurfaces(afterDefer, { action: "offline_disabled", installedVersion: "0.9.7" }, "0.9.7");
    expect(afterOffline).toEqual(afterDefer);

    // Rolled-back suppression preserves pause even if feed sequence advanced!
    const suppressed = resolveEffectiveUpdatePlan(feed, {
      installedVersion: "0.9.7",
      channel: "latest",
      target: "linux-x64",
      installKind: "standalone-tarball",
      capabilities: { nodePairedOrListening: true },
      rolledBackVersions: vector.rolledBackVersions,
    });
    expect(mergePersistedPausedSurfaces(afterDefer, suppressed, "0.9.7", { verifiedFeedSequenceAdvanced: true })).toEqual(afterDefer);

    // Once installedVersion >= requiredVersion, the pause clears cleanly!
    expect(mergePersistedPausedSurfaces(afterDefer, { action: "up_to_date", installedVersion: "0.9.8", targetVersion: "0.9.8" }, "0.9.8")).toEqual([]);

    // Higher-sequence verified feed removing the advisory also clears the pause.
    expect(
      mergePersistedPausedSurfaces(
        afterDefer,
        { action: "up_to_date", installedVersion: "0.9.7", targetVersion: "0.9.7" },
        "0.9.7",
        { verifiedFeedSequenceAdvanced: true },
      ),
    ).toEqual([]);
  });

  it("evaluates security metadata independently of UI category (manual release carrying security pause still pauses surfaces)", () => {
    const vector = fixture.vectors.find((v) => v.id === "manual_with_migration")!;
    const feed = buildFixtureFeed(vector);
    feed.releases[0]!.security = {
      scope: "node",
      advisoryId: "MINNEX-SA-2027-005",
      pauseSurfaceUntilUpdated: true,
    };

    const plan = resolveEffectiveUpdatePlan(feed, {
      installedVersion: "0.9.7",
      channel: "latest",
      target: "win-x64",
      installKind: "nsis",
      capabilities: { nodePairedOrListening: true },
    });
    expect(plan.action).toBe("update_available");
    if (plan.action === "update_available") {
      expect(plan.effectiveCategory).toBe("manual");
      expect(plan.requiresMigrationSnapshot).toBe(true);
      expect(plan.pauseSurfaces).toEqual(["node"]);
      expect(plan.advisoryId).toBe("MINNEX-SA-2027-005");
      expect(plan.securityRequiredVersion).toBe("0.9.8");
    }
  });
});
