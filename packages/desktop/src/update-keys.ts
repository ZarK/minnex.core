/**
 * Compiled Cold Root trust anchors and default update distribution constants for Minnex apps.
 *
 * Private update signing keys NEVER exist in source code or CI secrets. Only the Cold Root
 * public keys (Ed25519 SPKI DER + FIPS 204 ML-DSA-65 SPKI DER) are compiled into clients.
 * Phase 0 populates `root-2027-v1` with the provisioned Cold Root public keys.
 */

export interface ColdRootTrustAnchor {
  readonly keyId: string;
  readonly ed25519SpkiBase64: string;
  readonly mldsa65SpkiBase64: string;
  readonly notBefore: string;
  readonly notAfter: string;
  /** True only once real Phase 0 Cold Root public keys are compiled into this anchor slot. */
  readonly provisioned: boolean;
}

/** Default fleet update edge base URL served by Minnexapp/minnex.app. */
export const DEFAULT_UPDATES_BASE_URL = "https://minnex.app/updates";

/** Default suite-wide revocation ledger URL. */
export const DEFAULT_REVOCATIONS_URL = `${DEFAULT_UPDATES_BASE_URL}/revocations.json`;

/** Builds the canonical default signed update feed base URL for a Minnex app id. */
export function defaultUpdateFeedUrl(app: string): string {
  if (!/^[a-z][a-z0-9]*$/.test(app)) {
    throw new Error(`Invalid Minnex app id "${app}".`);
  }
  return `${DEFAULT_UPDATES_BASE_URL}/${app}`;
}

/** Builds the canonical signed minnex-update.json URL for a Minnex app id. */
export function defaultSignedFeedManifestUrl(app: string): string {
  return `${defaultUpdateFeedUrl(app)}/minnex-update.json`;
}

/**
 * Compiled Tier-1 Cold Root trust anchors.
 *
 * NOTE: `root-2027-v1` is reserved as an unprovisioned slot until the Phase 0 owner key ceremony
 * generates the production Cold Root hybrid keypair and inserts its public keys here. Verification
 * fails closed against unprovisioned slots; tests inject ephemeral test trust anchors explicitly.
 */
export const COMPILED_COLD_ROOT_KEYS: readonly ColdRootTrustAnchor[] = Object.freeze([
  Object.freeze({
    keyId: "root-2027-v1",
    ed25519SpkiBase64: "",
    mldsa65SpkiBase64: "",
    notBefore: "2027-01-01T00:00:00Z",
    notAfter: "2037-01-01T00:00:00Z",
    provisioned: false,
  }),
]);

/**
 * Looks up a Cold Root trust anchor by keyId. Fails closed if unknown or unprovisioned.
 */
export function findColdRootAnchor(
  keyId: string,
  trustAnchors: readonly ColdRootTrustAnchor[] = COMPILED_COLD_ROOT_KEYS,
): { ok: true; anchor: ColdRootTrustAnchor } | { ok: false; code: "unknown_root_key" | "unprovisioned_root_key"; reason: string } {
  const anchor = trustAnchors.find((entry) => entry.keyId === keyId);
  if (!anchor) {
    return { ok: false, code: "unknown_root_key", reason: `Unknown Cold Root trust anchor "${keyId}".` };
  }
  if (!anchor.provisioned || anchor.ed25519SpkiBase64 === "" || anchor.mldsa65SpkiBase64 === "") {
    return {
      ok: false,
      code: "unprovisioned_root_key",
      reason: `Cold Root trust anchor "${keyId}" is not provisioned yet (Phase 0 key ceremony required).`,
    };
  }
  return { ok: true, anchor };
}
