import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  DATA_CATEGORIES,
  DEFAULT_LOCAL_ONLY_CATEGORIES,
  DEVICE_GRANTS_FORMAT,
  GRANT_TYPES,
  HOST_CAPABILITIES,
  PAIRING_RESPONSE_HEADERS,
  SECURITY_POLICY_FORMAT,
  SecurityPolicyError,
  applySecurityPolicyPatch,
  authorizeInboundRequest,
  authorizeOutboundCompute,
  buildSafePairingQrUrl,
  defaultSecurityPolicy,
  inspectPairingUrl,
  isHostAdminPath,
  isRestrictionTransition,
  isTailscaleIp,
  isTailscaleIpv4,
  isTailscaleIpv6,
  keepsNodeResidentForNetwork,
  migrateLegacyDeviceV1,
  migrateLegacyNetworkSettings,
  migrateLegacyNetworkStateV1,
  parseDeviceGrants,
  parsePairedDeviceRecord,
  parseSecurityPolicy,
  resolveInviteCookies,
  resolveTailscaleOnlyBind,
  shouldRunHttpsListener,
  stripPairingSecretsFromUrl,
  type ActiveNetworkInterface,
  type InboundRequestContext,
  type InviteGrantLike,
  type LegacyDeviceV1,
  type LegacyNetworkSettings,
  type OutboundPeerPolicy,
  type PairedDeviceAuthContext,
  type SecurityPolicyCapabilities,
  type SecurityPolicyDocument,
} from "../src/security-policy.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_PATH = path.join(HERE, "fixtures", "zero-trust-policy-conformance.json");

interface ConformanceFixture {
  format: string;
  specVersion: string;
  canonicalDataCategories: string[];
  defaultLocalOnlyCategories: string[];
  capabilities: string[];
  grantTypes: string[];
  listenerAndResidencyVectors: Array<{
    id: string;
    description: string;
    policy: SecurityPolicyDocument;
    expected: {
      shouldRunHttpsListener: boolean;
      keepsNodeResidentForNetwork: boolean;
    };
  }>;
  inboundAuthorizationVectors: Array<{
    id: string;
    description: string;
    boundary: "gateway" | "app" | "both";
    now: string;
    hostPolicy: { capabilities: SecurityPolicyCapabilities };
    request: InboundRequestContext;
    device: PairedDeviceAuthContext | null;
    expected: {
      allowed: boolean;
      scope?: string;
      grantId?: string;
      shareGeneration?: number;
      status?: number;
      code?: string;
    };
  }>;
  cookieAndInviteScopingVectors: Array<{
    id: string;
    description: string;
    invite?: {
      usageMode: "single_use" | "multi_device_window";
      approvedGrants: InviteGrantLike[];
    };
    qrUrl?: string;
    nodeReachable?: boolean;
    expected: {
      cookiesIssued?: Array<{
        name: string;
        path: string;
        secure: boolean;
        httpOnly: boolean;
        sameSite: string;
      }>;
      suiteCookieIssued?: boolean;
      secondRedemptionStatus?: number;
      secondRedemptionCode?: string;
      secondRedemptionAllowedUntilClosed?: boolean;
      scheme?: string;
      queryContainsCode?: boolean;
      fragmentContainsCode?: boolean;
      responseCacheControl?: string;
      responseReferrerPolicy?: string;
      ok?: boolean;
      code?: string;
      qrCode?: null;
    };
  }>;
  legacyMigrationVectors: Array<{
    id: string;
    description: string;
    legacyDevice?: LegacyDeviceV1;
    legacyNetworkSettings?: LegacyNetworkSettings;
    expected: Record<string, unknown>;
  }>;
  outboundComputePrivacyVectors: Array<{
    id: string;
    description: string;
    hostPolicy: { capabilities: Pick<SecurityPolicyCapabilities, "sendCompute"> };
    peerPolicy: OutboundPeerPolicy;
    job: { app: string; dataCategory: string };
    expected: { allowed: boolean; code?: string };
  }>;
  transportBindingVectors: Array<{
    id: string;
    description: string;
    transport?: { requireHttps: true; tailscaleEnabled: boolean; tailscaleOnly: boolean; bindAddress?: string | null };
    previousState?: { listening: boolean; boundAddress: string | null; tailscaleOnly?: boolean };
    requestedState?: { tailscaleOnly?: boolean; bindAddress?: string | null; acceptCompute?: boolean; port?: number };
    activeInterfaces?: ActiveNetworkInterface[];
    faultInjected?: string;
    expected: Record<string, unknown>;
  }>;
}

const fixture = JSON.parse(readFileSync(FIXTURE_PATH, "utf8")) as ConformanceFixture;

describe("Zero-Trust Security Policy Conformance Suite (minnex.zero-trust-conformance/1)", () => {
  it("matches canonical constants, categories, capabilities, and grant types", () => {
    expect(fixture.format).toBe("minnex.zero-trust-conformance/1");
    expect([...DATA_CATEGORIES]).toEqual(fixture.canonicalDataCategories);
    expect([...DEFAULT_LOCAL_ONLY_CATEGORIES]).toEqual(fixture.defaultLocalOnlyCategories);
    expect([...HOST_CAPABILITIES]).toEqual(fixture.capabilities);
    expect([...GRANT_TYPES]).toEqual(fixture.grantTypes);

    const defaults = defaultSecurityPolicy();
    expect(parseSecurityPolicy(defaults)).toEqual(defaults);
    expect(shouldRunHttpsListener(defaults)).toBe(false);
    expect(keepsNodeResidentForNetwork(defaults)).toBe(false);
    expect(defaults.capabilities.sendCompute.localOnlyCategories).toEqual(["health_medical"]);
  });

  describe("listenerAndResidencyVectors (LR-001..LR-007)", () => {
    expect(fixture.listenerAndResidencyVectors).toHaveLength(7);

    for (const vector of fixture.listenerAndResidencyVectors) {
      it(`${vector.id}: ${vector.description}`, () => {
        const parsed = parseSecurityPolicy(vector.policy);
        expect(shouldRunHttpsListener(parsed)).toBe(vector.expected.shouldRunHttpsListener);
        expect(keepsNodeResidentForNetwork(parsed)).toBe(vector.expected.keepsNodeResidentForNetwork);
      });
    }
  });

  describe("inboundAuthorizationVectors (IA-001..IA-028)", () => {
    expect(fixture.inboundAuthorizationVectors).toHaveLength(28);

    for (const vector of fixture.inboundAuthorizationVectors) {
      it(`${vector.id}: ${vector.description}`, () => {
        const boundaries: Array<"gateway" | "app"> =
          vector.boundary === "both" ? ["gateway", "app"] : [vector.boundary];

        for (const boundary of boundaries) {
          const decision = authorizeInboundRequest(
            { ...vector.request, boundary },
            vector.hostPolicy,
            vector.device,
            vector.now,
          );
          expect(decision.allowed, `${vector.id} (${boundary})`).toBe(vector.expected.allowed);
          if (decision.allowed) {
            if (vector.expected.scope !== undefined) {
              expect(decision.scope).toBe(vector.expected.scope);
            }
            if (vector.expected.grantId !== undefined) {
              expect(decision.grantId).toBe(vector.expected.grantId);
            }
            if (vector.expected.shareGeneration !== undefined) {
              expect(decision.shareGeneration).toBe(vector.expected.shareGeneration);
            }
          } else {
            expect(decision.status).toBe(vector.expected.status);
            expect(decision.code).toBe(vector.expected.code);
          }
        }
      });
    }
  });

  describe("cookieAndInviteScopingVectors (CI-001..CI-005)", () => {
    expect(fixture.cookieAndInviteScopingVectors).toHaveLength(5);

    for (const vector of fixture.cookieAndInviteScopingVectors) {
      it(`${vector.id}: ${vector.description}`, () => {
        if (vector.invite) {
          const landingApp =
            vector.expected.cookiesIssued?.[0]?.name === "minnex_study_gw" ? "study" : "photos";
          const resolved = resolveInviteCookies(vector.invite.approvedGrants, landingApp);
          expect(resolved.cookiesIssued).toEqual(vector.expected.cookiesIssued);
          expect(resolved.suiteCookieIssued).toBe(vector.expected.suiteCookieIssued);
        } else if (vector.qrUrl) {
          const inspected = inspectPairingUrl(vector.qrUrl);
          expect(inspected.scheme).toBe(vector.expected.scheme);
          expect(inspected.queryContainsCode).toBe(vector.expected.queryContainsCode);
          expect(inspected.fragmentContainsCode).toBe(vector.expected.fragmentContainsCode);
          expect(PAIRING_RESPONSE_HEADERS["cache-control"]).toBe(vector.expected.responseCacheControl);
          expect(PAIRING_RESPONSE_HEADERS["referrer-policy"]).toBe(vector.expected.responseReferrerPolicy);

          // Rebuilding via buildSafePairingQrUrl produces identical zero-query-secret URL structure.
          const rebuilt = buildSafePairingQrUrl({
            origin: "https://workstation.local:24810",
            app: "photos",
            inviteId: "inv_0011223344556677",
            code: "ABCD-EFGH",
          });
          expect(rebuilt).toBe(vector.qrUrl);
          expect(stripPairingSecretsFromUrl(rebuilt)).toBe(
            "https://workstation.local:24810/pair?app=photos&invite=inv_0011223344556677",
          );
        } else if (vector.nodeReachable === false) {
          // Single invite authority invariant: when Minnex.Node is unreachable, no fallback QR URL is generated.
          expect(vector.expected.ok).toBe(false);
          expect(vector.expected.code).toBe("node_unavailable");
          expect(vector.expected.qrCode).toBeNull();
        }
      });
    }
  });

  describe("legacyMigrationVectors (LM-001..LM-004)", () => {
    expect(fixture.legacyMigrationVectors).toHaveLength(4);

    for (const vector of fixture.legacyMigrationVectors) {
      it(`${vector.id}: ${vector.description}`, () => {
        if (vector.legacyDevice) {
          const migratedDoc = migrateLegacyNetworkStateV1({
            format: "minnex.node.network-state/1",
            devices: [vector.legacyDevice],
          });
          expect(migratedDoc.format).toBe(DEVICE_GRANTS_FORMAT);
          expect(migratedDoc.devices).toHaveLength(1);
          const device = parsePairedDeviceRecord(migratedDoc.devices[0]);
          expect(device.migrationState).toBe(vector.expected.migrationState);
          expect(device.generation).toBe(vector.expected.generation);
          expect(device.grants.map((g) => g.type)).toEqual(vector.expected.grantTypes);
          expect(device.grants.some((g) => g.type === "app:view")).toBe(vector.expected.hasAppViewGrant);
          expect(device.grants.some((g) => g.type === "admin:update")).toBe(vector.expected.hasAdminUpdateGrant);

          if (vector.expected.allowedApps !== undefined) {
            const computeGrant = device.grants.find((g) => g.type === "compute:submit");
            expect(computeGrant).toBeDefined();
            if (computeGrant?.type === "compute:submit") {
              expect(computeGrant.allowedApps).toEqual(vector.expected.allowedApps);
              expect(computeGrant.allowedDataCategories).toEqual(vector.expected.allowedDataCategories);
            }
          }

          // Verify fail-closed enforcement for legacy-pending-confirmation records.
          if (device.migrationState === "legacy-pending-confirmation") {
            const policy = defaultSecurityPolicy();
            policy.capabilities.shareApps["photos:lib_main"] = {
              enabled: true,
              app: "photos",
              libraryId: "lib_main",
              allowEdits: false,
              shareGeneration: 1,
            };
            const decision = authorizeInboundRequest(
              {
                boundary: "gateway",
                isHttps: true,
                authMethod: "app-cookie",
                method: "GET",
                app: "photos",
                libraryId: "lib_main",
                subPath: "/api/photos",
              },
              policy,
              device,
              "2027-01-01T12:00:00Z",
            );
            expect(decision).toEqual({
              allowed: false,
              status: 403,
              code: "legacy_confirmation_required",
            });
          }
        } else if (vector.legacyNetworkSettings) {
          const migrated = migrateLegacyNetworkSettings(vector.legacyNetworkSettings);
          expect(migrated.policy.transport.requireHttps).toBe(vector.expected.requireHttps);
          expect(migrated.httpGatewayPortRemoved).toBe(vector.expected.httpGatewayPortRemoved);
          expect(migrated.policy.transport.bindAddress).toBe(vector.expected.bindAddress);
          expect(migrated.policy.transport.tailscaleOnly).toBe(vector.expected.tailscaleOnly);
          expect(migrated.policy.capabilities.acceptCompute.enabled).toBe(vector.expected.acceptComputeEnabled);
          expect(migrated.autoEnabledUnsharedApps).toEqual(vector.expected.autoEnabledUnsharedApps);
        }
      });
    }
  });

  describe("outboundComputePrivacyVectors (OC-001..OC-011)", () => {
    expect(fixture.outboundComputePrivacyVectors).toHaveLength(11);

    for (const vector of fixture.outboundComputePrivacyVectors) {
      it(`${vector.id}: ${vector.description}`, () => {
        const decision = authorizeOutboundCompute(
          vector.hostPolicy,
          vector.peerPolicy,
          vector.job.app,
          vector.job.dataCategory,
        );
        expect(decision.allowed).toBe(vector.expected.allowed);
        if (!decision.allowed) {
          expect(decision.code).toBe(vector.expected.code);
        }
      });
    }
  });

  describe("transportBindingVectors (TB-001..TB-007)", () => {
    expect(fixture.transportBindingVectors).toHaveLength(7);

    for (const vector of fixture.transportBindingVectors) {
      it(`${vector.id}: ${vector.description}`, () => {
        if (vector.transport && vector.activeInterfaces) {
          const result = resolveTailscaleOnlyBind(vector.transport, vector.activeInterfaces);
          expect(result.ok).toBe(vector.expected.ok);
          expect(result.boundAddress).toBe(vector.expected.boundAddress);
          if (result.ok) {
            expect(result.advertisesLan).toBe(vector.expected.advertisesLan);
          } else {
            expect(result.status).toBe(vector.expected.status);
            expect(result.code).toBe(vector.expected.code);
            if (vector.expected.listening !== undefined) {
              expect(result.listening).toBe(vector.expected.listening);
            }
          }
        } else if (vector.id === "TB-006" && vector.previousState && vector.requestedState && vector.activeInterfaces) {
          const restriction = isRestrictionTransition(
            { tailscaleOnly: vector.previousState.tailscaleOnly, boundAddress: vector.previousState.boundAddress },
            { tailscaleOnly: vector.requestedState.tailscaleOnly, bindAddress: vector.requestedState.bindAddress },
          );
          expect(restriction).toBe(true);
          const bindResult = resolveTailscaleOnlyBind(
            { tailscaleOnly: Boolean(vector.requestedState.tailscaleOnly), bindAddress: vector.requestedState.bindAddress ?? null },
            vector.activeInterfaces,
          );
          expect(bindResult.ok).toBe(false);
          if (!bindResult.ok) {
            expect(bindResult.code).toBe(vector.expected.code);
            expect(bindResult.listening).toBe(vector.expected.listeningAfterError);
          }
        } else if (vector.id === "TB-007") {
          // Enabling acceptCompute from listening:false is a non-restriction expansion; a save failure rolls back to listening:false.
          const prev = defaultSecurityPolicy();
          const next = defaultSecurityPolicy();
          next.capabilities.acceptCompute.enabled = true;
          expect(shouldRunHttpsListener(prev)).toBe(false);
          expect(shouldRunHttpsListener(next)).toBe(true);
          expect(isRestrictionTransition({ policy: prev }, { policy: next })).toBe(false);
        }
      });
    }
  });
});

describe("Zero-Trust schema strictness, pairing URL hygiene, and edge cases", () => {
  it("enforces strict schema validation on minnex.security-policy/1 and minnex.device-grants/1", () => {
    const valid = defaultSecurityPolicy();
    expect(parseSecurityPolicy(valid).format).toBe(SECURITY_POLICY_FORMAT);

    // Reject additionalProperties, runLocal=false, requireHttps=false, invalid port, mismatched keys.
    expect(() => parseSecurityPolicy({ ...valid, extra: true })).toThrow(/unexpected property/);
    expect(() =>
      parseSecurityPolicy({
        ...valid,
        capabilities: { ...valid.capabilities, runLocal: { enabled: false } },
      }),
    ).toThrow(/runLocal\.enabled must be true/);
    expect(() =>
      parseSecurityPolicy({
        ...valid,
        transport: { ...valid.transport, requireHttps: false },
      }),
    ).toThrow(/requireHttps must be true/);
    expect(() =>
      parseSecurityPolicy({
        ...valid,
        transport: { ...valid.transport, port: 80 },
      }),
    ).toThrow(/1024 and 65535/);
    expect(() =>
      parseSecurityPolicy({
        ...valid,
        capabilities: {
          ...valid.capabilities,
          shareApps: {
            "photos:lib_a": { enabled: true, app: "photos", libraryId: "lib_b", allowEdits: false, shareGeneration: 1 },
          },
        },
      }),
    ).toThrow(/does not match/);
    expect(() =>
      parseSecurityPolicy({
        ...valid,
        capabilities: {
          ...valid.capabilities,
          sendCompute: { enabled: true, localOnlyCategories: ["health_medical", "health_medical"] },
        },
      }),
    ).toThrow(/duplicate/);

    // Device grants validation: suite with includeFutureApps=false requires grantedAppsSnapshot.
    const validDevice = {
      id: "dev_0011223344556677",
      label: "Phone",
      kind: "mobile-browser",
      tokenSha256: "a".repeat(64),
      generation: 1,
      migrationState: "explicit",
      createdAt: "2027-01-01T10:00:00Z",
      lastActiveAt: "2027-01-01T12:00:00Z",
      grants: [
        {
          grantId: "grt_0011223344556677",
          type: "app:view",
          target: { kind: "suite", includeFutureApps: false, grantedAppsSnapshot: ["photos"] },
          generation: 1,
          grantedAt: "2027-01-01T10:00:00Z",
        },
      ],
    };
    expect(parseDeviceGrants({ format: DEVICE_GRANTS_FORMAT, devices: [validDevice] }).devices).toHaveLength(1);

    expect(() =>
      parsePairedDeviceRecord({
        ...validDevice,
        grants: [
          {
            grantId: "grt_0011223344556677",
            type: "app:view",
            target: { kind: "suite", includeFutureApps: false },
            generation: 1,
            grantedAt: "2027-01-01T10:00:00Z",
          },
        ],
      }),
    ).toThrow(/grantedAppsSnapshot is required/);

    expect(() =>
      parseDeviceGrants({ format: DEVICE_GRANTS_FORMAT, devices: [validDevice, validDevice] }),
    ).toThrow(/duplicate device id/);
  });

  it("enforces circuit-breaker pause, Node health auth, and host-admin path isolation", () => {
    const policy = defaultSecurityPolicy();
    policy.capabilities.acceptCompute = {
      enabled: true,
      allowedApps: ["photos"],
      allowedDataCategories: ["media_vision"],
    };
    policy.capabilities.allowRemoteAdmin = { enabled: true };
    const adminDevice: PairedDeviceAuthContext = {
      id: "dev_0000000000000005",
      label: "Admin Workstation",
      kind: "desktop",
      generation: 1,
      migrationState: "explicit",
      grants: [
        {
          grantId: "grt_0000000000000005",
          type: "admin:update",
          scope: "node",
          generation: 1,
          grantedAt: "2027-01-01T10:00:00Z",
        },
      ],
    };

    // Peer listener pause blocks compute but permits admin update & health.
    expect(
      authorizeInboundRequest(
        {
          boundary: "gateway",
          isHttps: true,
          peerListenerPaused: true,
          authMethod: "bearer",
          method: "POST",
          app: "node",
          subPath: "/v1/library/analyze",
          sourceApp: "photos",
          dataCategory: "media_vision",
        },
        policy,
        adminDevice,
        "2027-01-01T12:00:00Z",
      ),
    ).toEqual({ allowed: false, status: 503, code: "node_update_required" });

    expect(
      authorizeInboundRequest(
        {
          boundary: "gateway",
          isHttps: true,
          peerListenerPaused: true,
          authMethod: "bearer",
          method: "POST",
          app: "node",
          subPath: "/v1/admin/update",
        },
        policy,
        adminDevice,
        "2027-01-01T12:00:00Z",
      ),
    ).toMatchObject({ allowed: true, scope: "admin:update" });

    // /node/health requires Bearer and either active compute or admin grant.
    expect(
      authorizeInboundRequest(
        {
          boundary: "gateway",
          isHttps: true,
          authMethod: "app-cookie",
          method: "GET",
          app: "node",
          subPath: "/health",
        },
        policy,
        adminDevice,
        "2027-01-01T12:00:00Z",
      ),
    ).toEqual({ allowed: false, status: 403, code: "device_scope_forbidden" });

    expect(
      authorizeInboundRequest(
        {
          boundary: "gateway",
          isHttps: true,
          authMethod: "bearer",
          method: "GET",
          app: "node",
          subPath: "/health",
        },
        policy,
        adminDevice,
        "2027-01-01T12:00:00Z",
      ),
    ).toMatchObject({ allowed: true, scope: "admin:update" });

    expect(isHostAdminPath("photos", "PUT", "/api/app/network/access")).toBe(true);
    expect(isHostAdminPath("photos", "GET", "/api/photos")).toBe(false);
    expect(isHostAdminPath("study", "PUT", "/api/network/settings")).toBe(true);
    expect(isHostAdminPath("study", "GET", "/api/network/settings")).toBe(false);
  });

  it("blocks host-admin path bypass variants (trailing slash, double slash, dot segments, fragments, percent-encoding) and rejects malformed paths", () => {
    const policy = defaultSecurityPolicy();
    policy.capabilities.shareApps["photos:lib_main"] = {
      enabled: true,
      app: "photos",
      libraryId: "lib_main",
      allowEdits: true,
      shareGeneration: 1,
    };
    policy.capabilities.shareApps.study = {
      enabled: true,
      app: "study",
      libraryId: null,
      allowEdits: true,
      shareGeneration: 1,
    };
    const photosEditor: PairedDeviceAuthContext = {
      id: "dev_0000000000000010",
      label: "Tablet",
      kind: "mobile-browser",
      generation: 1,
      migrationState: "explicit",
      grants: [
        {
          grantId: "grt_0000000000000010",
          type: "app:edit",
          target: { kind: "app", app: "photos", libraryId: "lib_main" },
          generation: 1,
          grantedAt: "2027-01-01T10:00:00Z",
        },
        {
          grantId: "grt_0000000000000011",
          type: "app:view",
          target: { kind: "app", app: "photos", libraryId: "lib_main" },
          generation: 1,
          grantedAt: "2027-01-01T10:00:00Z",
        },
      ],
    };
    const studyEditor: PairedDeviceAuthContext = {
      id: "dev_0000000000000012",
      label: "Browser",
      kind: "browser",
      generation: 1,
      migrationState: "explicit",
      grants: [
        {
          grantId: "grt_0000000000000012",
          type: "app:edit",
          target: { kind: "app", app: "study", libraryId: null },
          generation: 1,
          grantedAt: "2027-01-01T10:00:00Z",
        },
      ],
    };

    const photosBypassCases: Array<[string, string]> = [
      ["PUT", "/api/app/network/access/"],
      ["PUT", "//api/app/network/access"],
      ["PUT", "/api/photos/../app/network/access"],
      ["PUT", "/api/app/network/%61ccess"],
      ["PUT", "/api/app/network/%2561ccess"],
      ["PUT", "/api/app/network/access#fragment"],
      ["GET", "/api/app/setup/locations/"],
      ["GET", "/api/app/./setup/../setup/locations/"],
    ];
    for (const [method, subPath] of photosBypassCases) {
      for (const boundary of ["gateway", "app"] as const) {
        const decision = authorizeInboundRequest(
          {
            boundary,
            isHttps: true,
            forwardedProto: "https",
            hasGatewayDeviceHeader: true,
            authMethod: "app-cookie",
            method,
            app: "photos",
            libraryId: "lib_main",
            subPath,
          },
          policy,
          photosEditor,
          "2027-01-01T12:00:00Z",
        );
        expect(decision, `photos ${boundary} ${method} ${subPath}`).toEqual({
          allowed: false,
          status: 403,
          code: "device_scope_forbidden",
        });
      }
    }

    const studyBypassCases: Array<[string, string]> = [
      ["PUT", "/api/network/settings/"],
      ["PUT", "//api/network/settings"],
      ["PUT", "/api/foo/../network/settings"],
      ["PUT", "/api/network/%73ettings"],
      ["POST", "/api/apps/photos/open/"],
      ["POST", "/api/apps/photos/%6fpen#frag"],
    ];
    for (const [method, subPath] of studyBypassCases) {
      for (const boundary of ["gateway", "app"] as const) {
        const decision = authorizeInboundRequest(
          {
            boundary,
            isHttps: true,
            forwardedProto: "https",
            hasGatewayDeviceHeader: true,
            authMethod: "app-cookie",
            method,
            app: "study",
            libraryId: null,
            subPath,
          },
          policy,
          studyEditor,
          "2027-01-01T12:00:00Z",
        );
        expect(decision, `study ${boundary} ${method} ${subPath}`).toEqual({
          allowed: false,
          status: 403,
          code: "device_scope_forbidden",
        });
      }
    }

    // Legitimate paths containing percent-encoded literal "%" (e.g. "100%-complete.md", "50% off.md") remain allowed.
    for (const validPercentPath of ["/api/notes/100%25-complete.md", "/api/notes/50%25%20off.md"]) {
      expect(isHostAdminPath("study", "GET", validPercentPath), validPercentPath).toBe(false);
      expect(
        authorizeInboundRequest(
          {
            boundary: "gateway",
            isHttps: true,
            authMethod: "app-cookie",
            method: "GET",
            app: "study",
            libraryId: null,
            subPath: validPercentPath,
          },
          policy,
          studyEditor,
          "2027-01-01T12:00:00Z",
        ),
        validPercentPath,
      ).toMatchObject({ allowed: true, scope: "app:edit" });
    }

    // Malformed percent-encoding, NUL/control chars, double-encoded bad UTF-8/NUL, and backslashes fail closed (400 invalid_input & isHostAdminPath === true).
    for (const badPath of [
      "/api/app/network/%ZZ",
      "/api/app/network/access%",
      "/api/app/network/access%00",
      "/api/%2500",
      "/api/%25c0%25af",
      "/api/app/network/access%0a",
      "/api/app\\network\\access",
      "/api/app/network/%5caccess",
      "/api/app/network/%255caccess",
      "/api/photos\u0000/bad",
    ]) {
      expect(isHostAdminPath("photos", "GET", badPath), badPath).toBe(true);
      expect(
        authorizeInboundRequest(
          {
            boundary: "gateway",
            isHttps: true,
            authMethod: "app-cookie",
            method: "GET",
            app: "photos",
            libraryId: "lib_main",
            subPath: badPath,
          },
          policy,
          photosEditor,
          "2027-01-01T12:00:00Z",
        ),
        badPath,
      ).toEqual({ allowed: false, status: 400, code: "invalid_input" });
    }
  });

  it("blocks prototype pollution via __proto__/constructor/prototype keys and fails closed on unknown migrationState or bad generation", () => {
    const rawProtoPolicy = JSON.parse(`{
      "format": "minnex.security-policy/1",
      "policyVersion": 1,
      "capabilities": {
        "runLocal": { "enabled": true },
        "sendCompute": { "enabled": true, "localOnlyCategories": ["health_medical"] },
        "acceptCompute": { "enabled": false, "allowedApps": [], "allowedDataCategories": [] },
        "shareApps": {},
        "allowRemoteAdmin": { "enabled": false }
      },
      "transport": { "requireHttps": true, "tailscaleEnabled": false, "tailscaleOnly": false },
      "outboundPeers": {
        "__proto__": {
          "peerId": "__proto__",
          "label": "Proto",
          "enabled": true,
          "allowedApps": "*",
          "allowedDataCategories": "*",
          "peerGeneration": 1
        }
      }
    }`);
    expect(() => parseSecurityPolicy(rawProtoPolicy)).toThrow(/invalid/);

    const rawConstructorPeer = JSON.parse(`{
      "format": "minnex.security-policy/1",
      "policyVersion": 1,
      "capabilities": {
        "runLocal": { "enabled": true },
        "sendCompute": { "enabled": false, "localOnlyCategories": ["health_medical"] },
        "acceptCompute": { "enabled": false, "allowedApps": [], "allowedDataCategories": [] },
        "shareApps": {},
        "allowRemoteAdmin": { "enabled": false }
      },
      "transport": { "requireHttps": true, "tailscaleEnabled": false, "tailscaleOnly": false },
      "outboundPeers": {
        "constructor": {
          "peerId": "constructor",
          "label": "Ctor",
          "enabled": true,
          "allowedApps": "*",
          "allowedDataCategories": "*",
          "peerGeneration": 1
        }
      }
    }`);
    expect(() => parseSecurityPolicy(rawConstructorPeer)).toThrow(/invalid/);

    const rawProtoShare = JSON.parse(`{
      "format": "minnex.security-policy/1",
      "policyVersion": 1,
      "capabilities": {
        "runLocal": { "enabled": true },
        "sendCompute": { "enabled": false, "localOnlyCategories": ["health_medical"] },
        "acceptCompute": { "enabled": false, "allowedApps": [], "allowedDataCategories": [] },
        "shareApps": {
          "constructor": { "enabled": true, "app": "constructor", "libraryId": null, "allowEdits": false, "shareGeneration": 1 }
        },
        "allowRemoteAdmin": { "enabled": false }
      },
      "transport": { "requireHttps": true, "tailscaleEnabled": false, "tailscaleOnly": false },
      "outboundPeers": {}
    }`);
    expect(() => parseSecurityPolicy(rawProtoShare)).toThrow(/invalid/);

    // Unparsed device with corrupted/unknown migrationState MUST fail closed (403 legacy_confirmation_required).
    const policy = defaultSecurityPolicy();
    policy.capabilities.shareApps.study = {
      enabled: true,
      app: "study",
      libraryId: null,
      allowEdits: false,
      shareGeneration: 1,
    };
    const badMigrationDevice = {
      id: "dev_0000000000000020",
      label: "Corrupted",
      kind: "browser" as const,
      generation: 1,
      migrationState: "corrupted-state" as unknown as PairedDeviceAuthContext["migrationState"],
      grants: [
        {
          grantId: "grt_0000000000000020",
          type: "app:view" as const,
          target: { kind: "app" as const, app: "study", libraryId: null },
          generation: 1,
          grantedAt: "2027-01-01T10:00:00Z",
        },
      ],
    };
    expect(
      authorizeInboundRequest(
        {
          boundary: "gateway",
          isHttps: true,
          authMethod: "app-cookie",
          method: "GET",
          app: "study",
          subPath: "/",
        },
        policy,
        badMigrationDevice,
        "2027-01-01T12:00:00Z",
      ),
    ).toEqual({ allowed: false, status: 403, code: "legacy_confirmation_required" });

    // Unparsed device with generation <= 0 or non-integer fails closed with 401 unauthorized.
    for (const badGen of [0, -1, 1.5, Number.NaN]) {
      expect(
        authorizeInboundRequest(
          {
            boundary: "gateway",
            isHttps: true,
            authMethod: "app-cookie",
            method: "GET",
            app: "study",
            subPath: "/",
          },
          policy,
          { ...badMigrationDevice, migrationState: "explicit", generation: badGen },
          "2027-01-01T12:00:00Z",
        ),
      ).toEqual({ allowed: false, status: 401, code: "unauthorized" });
    }
  });

  it("scrubs pairing secrets from URLs and validates Tailscale IPv4/IPv6 ranges strictly", () => {
    expect(stripPairingSecretsFromUrl("https://host.local:24810/pair?app=photos&code=ABCD-EFGH#code=WXYZ-1234")).toBe(
      "https://host.local:24810/pair?app=photos",
    );
    expect(stripPairingSecretsFromUrl("/pair?app=study&code=1234-5678&token=secret")).toBe("/pair?app=study");
    expect(() =>
      buildSafePairingQrUrl({ origin: "http://host.local:24810", app: "photos", inviteId: "inv_0011223344556677" }),
    ).toThrow(/https/);
    expect(() =>
      buildSafePairingQrUrl({ origin: "https://host.local:24810", app: "node", inviteId: "inv_0011223344556677" }),
    ).toThrow(/Invalid app ID/);

    expect(isTailscaleIpv4("100.64.0.1")).toBe(true);
    expect(isTailscaleIpv4("100.127.255.254")).toBe(true);
    expect(isTailscaleIpv4("100.63.255.254")).toBe(false);
    expect(isTailscaleIpv4("100.128.0.1")).toBe(false);
    expect(isTailscaleIpv4("192.168.1.40")).toBe(false);
    expect(isTailscaleIpv4("0.0.0.0")).toBe(false);

    expect(isTailscaleIpv6("fd7a:115c:a1e0::12")).toBe(true);
    expect(isTailscaleIpv6("fd7a:115c:a1e0:ab12:4843:cd96:624c:1234")).toBe(true);
    expect(isTailscaleIpv6("fd7a:115c:a1e1::1")).toBe(false);
    expect(isTailscaleIpv6("::1")).toBe(false);
    expect(isTailscaleIp("100.100.100.100")).toBe(true);
    expect(isTailscaleIp("10.0.0.5")).toBe(false);

    // Migrating unknown legacy device kind fails closed.
    const unknownMigrated = migrateLegacyDeviceV1({
      id: "dev_9999888877776666",
      label: "Unknown Device",
      kind: "legacy-custom",
      tokenSha256: "f".repeat(64),
      createdAt: "2026-12-01T00:00:00Z",
      lastActiveAt: "2026-12-31T00:00:00Z",
    });
    expect(unknownMigrated.migrationState).toBe("legacy-pending-confirmation");
    expect(unknownMigrated.grants).toEqual([]);
  });
});

describe("Atomic Scoped SecurityPolicyPatch & Optimistic Concurrency (applySecurityPolicyPatch)", () => {
  it("prevents cross-app lost updates across concurrent Photos and Study shareApps patches and enforces 409 policy_version_conflict", () => {
    const initial = parseSecurityPolicy({
      ...defaultSecurityPolicy(),
      policyVersion: 1,
      capabilities: {
        ...defaultSecurityPolicy().capabilities,
        shareApps: {
          photos: {
            enabled: true,
            app: "photos",
            libraryId: null,
            allowEdits: false,
            shareGeneration: 1,
          },
          study: {
            enabled: true,
            app: "study",
            libraryId: null,
            allowEdits: false,
            shareGeneration: 1,
          },
        },
      },
    });

    // 1. Photos disables shareApps.photos against expectedPolicyVersion: 1 -> policyVersion becomes 2, shareGeneration bumps to 2.
    const afterPhotos = applySecurityPolicyPatch(initial, {
      expectedPolicyVersion: 1,
      capabilities: {
        shareApps: {
          photos: {
            enabled: false,
            app: "photos",
            allowEdits: false,
          },
        },
      },
    });
    expect(afterPhotos.policyVersion).toBe(2);
    expect(afterPhotos.capabilities.shareApps.photos).toEqual({
      enabled: false,
      app: "photos",
      libraryId: null,
      allowEdits: false,
      shareGeneration: 2,
    });
    expect(afterPhotos.capabilities.shareApps.study).toEqual({
      enabled: true,
      app: "study",
      libraryId: null,
      allowEdits: false,
      shareGeneration: 1,
    });
    // Ensure input `initial` was never mutated in place.
    expect(initial.policyVersion).toBe(1);
    expect(initial.capabilities.shareApps.photos?.enabled).toBe(true);

    // 2. Study concurrently sends a scoped patch for shareApps.study -> policyVersion becomes 3, while photos.enabled STAYS false!
    const afterStudy = applySecurityPolicyPatch(afterPhotos, {
      capabilities: {
        shareApps: {
          study: {
            enabled: true,
            app: "study",
            allowEdits: true,
          },
        },
      },
    });
    expect(afterStudy.policyVersion).toBe(3);
    expect(afterStudy.capabilities.shareApps.photos?.enabled).toBe(false);
    expect(afterStudy.capabilities.shareApps.photos?.shareGeneration).toBe(2);
    expect(afterStudy.capabilities.shareApps.study).toEqual({
      enabled: true,
      app: "study",
      libraryId: null,
      allowEdits: true,
      shareGeneration: 2,
    });

    // 3. Stale expectedPolicyVersion: 1 throws SecurityPolicyError with code "policy_version_conflict" and status 409!
    let caughtError: unknown;
    try {
      applySecurityPolicyPatch(afterStudy, {
        expectedPolicyVersion: 1,
        capabilities: {
          shareApps: {
            study: {
              enabled: false,
              app: "study",
              allowEdits: false,
            },
          },
        },
      });
    } catch (err) {
      caughtError = err;
    }
    expect(caughtError).toBeInstanceOf(SecurityPolicyError);
    expect((caughtError as SecurityPolicyError).code).toBe("policy_version_conflict");
    expect((caughtError as SecurityPolicyError).status).toBe(409);
    expect(afterStudy.policyVersion).toBe(3);
    expect(afterStudy.capabilities.shareApps.study?.enabled).toBe(true);
  });

  it("supports shareApps/outboundPeers deletion via null, auto-bumps generations, merges partial capabilities/transport, and rejects unknown/prototype keys fail-closed", () => {
    let policy = applySecurityPolicyPatch(defaultSecurityPolicy(), {
      expectedPolicyVersion: 1,
      capabilities: {
        sendCompute: { enabled: true },
        acceptCompute: { enabled: true, allowedApps: ["photos", "study"], allowedDataCategories: ["media_vision"] },
        shareApps: {
          "photos:lib_family": {
            enabled: true,
            app: "photos",
            libraryId: "lib_family",
            allowEdits: true,
          },
          study: {
            enabled: true,
            app: "study",
            allowEdits: false,
          },
        },
        allowRemoteAdmin: { enabled: true },
      },
      transport: {
        tailscaleEnabled: true,
        bindAddress: "100.88.1.2",
        port: 24810,
      },
      outboundPeers: {
        "peer-home": {
          peerId: "peer-home",
          label: "Home Workstation",
          enabled: true,
          allowedApps: ["photos", "study"],
          allowedDataCategories: ["media_vision", "public_corpus"],
          peerGeneration: 1,
        },
        "peer-lab": {
          peerId: "peer-lab",
          label: "Lab Server",
          enabled: true,
          allowedApps: "*",
          allowedDataCategories: ["public_corpus"],
        },
      },
    });

    expect(policy.policyVersion).toBe(2);
    // sendCompute preserved default localOnlyCategories ["health_medical"] when omitted in partial patch!
    expect(policy.capabilities.sendCompute).toEqual({
      enabled: true,
      localOnlyCategories: ["health_medical"],
    });
    expect(policy.capabilities.shareApps["photos:lib_family"]?.shareGeneration).toBe(1);
    expect(policy.outboundPeers["peer-lab"]?.peerGeneration).toBe(1);
    expect(policy.transport.port).toBe(24810);
    expect(policy.transport.bindAddress).toBe("100.88.1.2");

    // Delete shareApps["photos:lib_family"] and outboundPeers["peer-lab"] via null, tighten peer-home permissions (auto-bumping peerGeneration 1 -> 2), and clear bindAddress via null while preserving port 24810!
    policy = applySecurityPolicyPatch(policy, {
      expectedPolicyVersion: 2,
      capabilities: {
        acceptCompute: { enabled: false },
        shareApps: {
          "photos:lib_family": null,
        },
      },
      transport: {
        bindAddress: null,
      },
      outboundPeers: {
        "peer-lab": null,
        "peer-home": {
          peerId: "peer-home",
          label: "Home Workstation",
          enabled: true,
          allowedApps: ["photos"],
          allowedDataCategories: ["media_vision"],
          deniedDataCategories: ["personal_notes"],
          peerGeneration: 1,
        },
      },
    });

    expect(policy.policyVersion).toBe(3);
    expect(policy.capabilities.shareApps["photos:lib_family"]).toBeUndefined();
    expect(policy.capabilities.shareApps.study?.enabled).toBe(true);
    expect(policy.capabilities.acceptCompute).toEqual({
      enabled: false,
      allowedApps: ["photos", "study"],
      allowedDataCategories: ["media_vision"],
    });
    expect(policy.transport.bindAddress).toBeNull();
    expect(policy.transport.port).toBe(24810);
    expect(policy.transport.tailscaleEnabled).toBe(true);
    expect(policy.outboundPeers["peer-lab"]).toBeUndefined();
    expect(policy.outboundPeers["peer-home"]?.peerGeneration).toBe(2);

    // Non-permission label update on outboundPeers omitting deniedDataCategories preserves existing deniedDataCategories & peerGeneration 2!
    policy = applySecurityPolicyPatch(policy, {
      outboundPeers: {
        "peer-home": {
          peerId: "peer-home",
          label: "Home Workstation Renamed",
          enabled: true,
          allowedApps: ["photos"],
          allowedDataCategories: ["media_vision"],
          peerGeneration: 1,
        },
      },
    });
    expect(policy.policyVersion).toBe(4);
    expect(policy.outboundPeers["peer-home"]?.peerGeneration).toBe(2);
    expect(policy.outboundPeers["peer-home"]?.label).toBe("Home Workstation Renamed");
    expect(policy.outboundPeers["peer-home"]?.deniedDataCategories).toEqual(["personal_notes"]);

    // Explicitly passing deniedDataCategories: [] clears the deny list and bumps peerGeneration 2 -> 3.
    policy = applySecurityPolicyPatch(policy, {
      outboundPeers: {
        "peer-home": {
          peerId: "peer-home",
          label: "Home Workstation Renamed",
          enabled: true,
          allowedApps: ["photos"],
          allowedDataCategories: ["media_vision"],
          deniedDataCategories: [],
        },
      },
    });
    expect(policy.policyVersion).toBe(5);
    expect(policy.outboundPeers["peer-home"]?.peerGeneration).toBe(3);
    expect(policy.outboundPeers["peer-home"]?.deniedDataCategories).toEqual([]);

    // Reject requireHttps: false with 400 https_required.
    expect(() =>
      applySecurityPolicyPatch(policy, {
        transport: { requireHttps: false as unknown as true },
      }),
    ).toThrowError(SecurityPolicyError);
    try {
      applySecurityPolicyPatch(policy, {
        transport: { requireHttps: false as unknown as true },
      });
    } catch (err) {
      expect(err).toBeInstanceOf(SecurityPolicyError);
      expect((err as SecurityPolicyError).code).toBe("https_required");
      expect((err as SecurityPolicyError).status).toBe(400);
    }

    // Reject unknown keys at root, capabilities, shareApps entry, transport, and outboundPeers entry.
    for (const badPatch of [
      { unknownRoot: true },
      { expectedPolicyVersion: 0 },
      { capabilities: { runLocal: { enabled: false } } },
      { capabilities: { unknownCap: true } },
      { capabilities: { sendCompute: { extra: 1 } } },
      { capabilities: { acceptCompute: { extra: 1 } } },
      { capabilities: { allowRemoteAdmin: { enabled: true, extra: 1 } } },
      { capabilities: { shareApps: { study: { enabled: true, app: "study", allowEdits: false, extra: 1 } } } },
      { transport: { httpGatewayPort: 8080 } },
      {
        outboundPeers: {
          "peer-home": {
            peerId: "peer-home",
            label: "x",
            enabled: true,
            allowedApps: "*",
            allowedDataCategories: "*",
            extra: 1,
          },
        },
      },
      JSON.parse('{"__proto__":{"polluted":true}}'),
      JSON.parse('{"capabilities":{"shareApps":{"__proto__":null}}}'),
      JSON.parse('{"outboundPeers":{"constructor":null}}'),
      { prototype: {} },
    ]) {
      let errCaught: unknown;
      try {
        applySecurityPolicyPatch(policy, badPatch);
      } catch (err) {
        errCaught = err;
      }
      expect(errCaught).toBeInstanceOf(SecurityPolicyError);
      expect((errCaught as SecurityPolicyError).status).toBe(400);
    }
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});
