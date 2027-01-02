/**
 * Compiled Cold Root trust anchors and default update distribution constants for Minnex apps.
 *
 * Private update signing keys NEVER exist in source code or CI secrets. Only the Cold Root
 * public keys (Ed25519 SPKI DER + FIPS 204 ML-DSA-65 SPKI DER) are compiled into clients.
 * `root-2027-v1` carries the provisioned Phase 0 Cold Root public trust anchor.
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

/** Builds the canonical signed TUF-style timestamp.json URL for a Minnex app id. */
export function defaultTimestampUrl(app: string): string {
  return `${defaultUpdateFeedUrl(app)}/timestamp.json`;
}

/**
 * Compiled Tier-1 Cold Root trust anchors.
 *
 * `root-2027-v1` holds the Phase 0 provisioned Cold Root hybrid public keys
 * (Ed25519 SPKI DER + FIPS 204 ML-DSA-65 SPKI DER). Verification fails closed
 * against unknown or unprovisioned slots; tests may inject ephemeral trust anchors explicitly.
 */
export const COMPILED_COLD_ROOT_KEYS: readonly ColdRootTrustAnchor[] = Object.freeze([
  Object.freeze({
    keyId: "root-2027-v1",
    ed25519SpkiBase64: "MCowBQYDK2VwAyEA2Gj4zHt/QxVDdQ2gmNComAn6ftJrlRJF8G/XsRIJrok=",
    mldsa65SpkiBase64:
      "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",
    notBefore: "2027-01-01T00:00:00.000Z",
    notAfter: "2036-12-29T00:00:00.000Z",
    provisioned: true,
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
