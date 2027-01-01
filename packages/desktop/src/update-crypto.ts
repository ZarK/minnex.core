import crypto, { createPrivateKey, createPublicKey, generateKeyPairSync, type KeyObject } from "node:crypto";
import { COMPILED_COLD_ROOT_KEYS, findColdRootAnchor, type ColdRootTrustAnchor } from "./update-keys.js";
import {
  KEY_REVOCATION_FORMAT,
  SIGNING_CERT_FORMAT,
  UPDATE_FEED_FORMAT,
  parseKeyRevocationList,
  parseSigningCert,
  parseUpdateFeedDocument,
  type HybridPublicKeys,
  type HybridSignatures,
  type KeyRevocationList,
  type KeyRevocationListUnsigned,
  type ReleaseSigningCert,
  type ReleaseSigningCertUnsigned,
  type UpdateFeedDocument,
  type UpdateFeedDocumentUnsigned,
} from "./update-schemas.js";

/**
 * Hybrid Post-Quantum update feed signing, canonicalization (RFC 8785 JCS), and mandatory
 * dual verification (Ed25519 AND FIPS 204 ML-DSA-65) using Node 24 native node:crypto.
 */

export const ED25519_SIGNATURE_BYTES = 64;
export const MLDSA65_SIGNATURE_BYTES = 3309;
export const ED25519_SPKI_DER_BYTES = 44;
export const MLDSA65_SPKI_DER_BYTES = 1974;

/** Canonical domain separators prepended with a NUL byte before UTF-8 JCS bytes. */
export const DOMAIN_SIGNING_CERT = SIGNING_CERT_FORMAT;
export const DOMAIN_KEY_REVOCATION = KEY_REVOCATION_FORMAT;
export const DOMAIN_UPDATE_FEED = UPDATE_FEED_FORMAT;

export interface HybridPrivateKeys {
  ed25519PrivatePkcs8Der: Buffer;
  mldsa65PrivatePkcs8Der: Buffer;
}

export interface HybridKeyPair extends HybridPrivateKeys {
  ed25519PublicSpkiDer: Buffer;
  mldsa65PublicSpkiDer: Buffer;
}

export type VerifyResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; reason: string };

// ---------------------------------------------------------------------------------------------------------------
// RFC 8785 JSON Canonicalization Scheme (JCS)

function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= text.length) return true;
      const next = text.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) return true;
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Deterministic RFC 8785 JSON Canonicalization Scheme (JCS) serializer:
 * - Object keys sorted by UTF-16 code unit order (ECMAScript code-unit lexicographic order).
 * - Finite IEEE-754 numbers serialized per ES6 Number-to-String (-0 -> "0"); NaN/Infinity rejected.
 * - Zero insignificant whitespace; undefined object properties omitted.
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) {
        throw new Error(`RFC 8785 JCS cannot serialize non-finite number: ${String(value)}.`);
      }
      return Object.is(value, -0) ? "0" : JSON.stringify(value);
    case "string":
      if (hasLoneSurrogate(value)) {
        throw new Error("RFC 8785 JCS refuses strings containing lone UTF-16 surrogates.");
      }
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) {
        const items = value.map((item) => (item === undefined ? "null" : canonicalizeJcs(item)));
        return `[${items.join(",")}]`;
      }
      const record = value as Record<string, unknown>;
      // RFC 8785 §3.2.3: sort by UTF-16 code unit values (standard JS < / > comparison, never localeCompare).
      const keys = Object.keys(record)
        .filter((k) => record[k] !== undefined)
        .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const parts: string[] = [];
      for (const key of keys) {
        if (hasLoneSurrogate(key)) {
          throw new Error("RFC 8785 JCS refuses object keys containing lone UTF-16 surrogates.");
        }
        parts.push(`${JSON.stringify(key)}:${canonicalizeJcs(record[key])}`);
      }
      return `{${parts.join(",")}}`;
    }
    default:
      throw new Error(`RFC 8785 JCS cannot serialize value of type "${typeof value}".`);
  }
}

/**
 * Builds the exact domain-separated signing input:
 *   ASCII(domainTag) || 0x00 || UTF8(JCS(document_without_signatures))
 */
export function buildSigningInput(domainTag: string, document: Record<string, unknown>): Buffer {
  if (domainTag.length === 0 || /[^\x20-\x7e]/.test(domainTag)) {
    throw new Error(`Invalid domain separator "${domainTag}": must be non-empty printable ASCII.`);
  }
  const withoutSignatures: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(document)) {
    if (k === "signatures") continue;
    withoutSignatures[k] = v;
  }
  const jcs = canonicalizeJcs(withoutSignatures);
  return Buffer.concat([Buffer.from(domainTag, "ascii"), Buffer.from([0x00]), Buffer.from(jcs, "utf8")]);
}

// ---------------------------------------------------------------------------------------------------------------
// Hybrid Ed25519 + ML-DSA-65 Key Generation, Signing & Mandatory Dual Verification

let nativeMlDsa65Cache: boolean | null = null;

/** True when the current Node.js runtime supports native FIPS 204 ML-DSA-65 signatures (Node >= 24.7.0 / OpenSSL 3.5). */
export function isNativeMlDsa65Supported(): boolean {
  if (nativeMlDsa65Cache !== null) return nativeMlDsa65Cache;
  try {
    generateKeyPairSync("ml-dsa-65");
    nativeMlDsa65Cache = true;
  } catch {
    nativeMlDsa65Cache = false;
  }
  return nativeMlDsa65Cache;
}

/** Generates a fresh hybrid Ed25519 + FIPS 204 ML-DSA-65 keypair using Node 24 native node:crypto. */
export function generateHybridKeyPair(): HybridKeyPair {
  const ed = generateKeyPairSync("ed25519");
  const dsa = generateKeyPairSync("ml-dsa-65");
  return {
    ed25519PrivatePkcs8Der: Buffer.from(ed.privateKey.export({ type: "pkcs8", format: "der" })),
    ed25519PublicSpkiDer: Buffer.from(ed.publicKey.export({ type: "spki", format: "der" })),
    mldsa65PrivatePkcs8Der: Buffer.from(dsa.privateKey.export({ type: "pkcs8", format: "der" })),
    mldsa65PublicSpkiDer: Buffer.from(dsa.publicKey.export({ type: "spki", format: "der" })),
  };
}

/** Exports base64 SPKI DER public keys from a HybridKeyPair. */
export function exportHybridPublicKeys(pair: Pick<HybridKeyPair, "ed25519PublicSpkiDer" | "mldsa65PublicSpkiDer">): HybridPublicKeys {
  return {
    ed25519SpkiBase64: pair.ed25519PublicSpkiDer.toString("base64"),
    mldsa65SpkiBase64: pair.mldsa65PublicSpkiDer.toString("base64"),
  };
}

/** Zeroes private key buffers in memory. Always call in a finally block after signing. */
export function zeroHybridPrivateKeys(keys: Partial<HybridPrivateKeys> | null | undefined): void {
  if (!keys) return;
  keys.ed25519PrivatePkcs8Der?.fill(0);
  keys.mldsa65PrivatePkcs8Der?.fill(0);
}

function decodeStrictBase64(b64: string, expectedLength: number, label: string): Buffer | null {
  if (typeof b64 !== "string" || b64.length === 0 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) {
    return null;
  }
  const buf = Buffer.from(b64, "base64");
  if (buf.length !== expectedLength) return null;
  // Reject non-canonical base64 padding / trailing bits.
  if (buf.toString("base64") !== b64) return null;
  void label;
  return buf;
}

function importPublicKeyStrict(spkiBase64: string, expectedType: "ed25519" | "ml-dsa-65", expectedBytes: number): KeyObject | null {
  const der = decodeStrictBase64(spkiBase64, expectedBytes, expectedType);
  if (!der) return null;
  try {
    const key = createPublicKey({ key: der, format: "der", type: "spki" });
    if (key.asymmetricKeyType !== expectedType) return null;
    return key;
  } catch {
    return null;
  }
}

function importPrivateKeyStrict(pkcs8Der: Buffer, expectedType: "ed25519" | "ml-dsa-65"): KeyObject {
  const key = createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" });
  if (key.asymmetricKeyType !== expectedType) {
    throw new Error(`Expected ${expectedType} PKCS#8 private key, got ${String(key.asymmetricKeyType)}.`);
  }
  return key;
}

/** Signs a JSON document with BOTH Ed25519 and ML-DSA-65 over domainTag || 0x00 || JCS(doc). */
export function signHybridDocument(
  domainTag: string,
  document: Record<string, unknown>,
  privateKeys: HybridPrivateKeys,
): HybridSignatures {
  const input = buildSigningInput(domainTag, document);
  const edKey = importPrivateKeyStrict(privateKeys.ed25519PrivatePkcs8Der, "ed25519");
  const dsaKey = importPrivateKeyStrict(privateKeys.mldsa65PrivatePkcs8Der, "ml-dsa-65");
  const edSig = crypto.sign(null, input, edKey);
  const dsaSig = crypto.sign(null, input, dsaKey);
  if (edSig.length !== ED25519_SIGNATURE_BYTES) {
    throw new Error(`Unexpected Ed25519 signature length: ${edSig.length}.`);
  }
  if (dsaSig.length !== MLDSA65_SIGNATURE_BYTES) {
    throw new Error(`Unexpected ML-DSA-65 signature length: ${dsaSig.length}.`);
  }
  return {
    ed25519: edSig.toString("base64"),
    mldsa65: dsaSig.toString("base64"),
  };
}

/**
 * Verifies BOTH Ed25519 AND ML-DSA-65 signatures over domainTag || 0x00 || JCS(doc).
 * Strict logical AND: fails closed if either signature or public key is missing, malformed, or invalid.
 */
export function verifyHybridDocument(
  domainTag: string,
  document: Record<string, unknown>,
  publicKeys: HybridPublicKeys,
): { ok: true } | { ok: false; code: string; reason: string } {
  const rawSigs = document.signatures;
  if (!rawSigs || typeof rawSigs !== "object" || Array.isArray(rawSigs)) {
    return { ok: false, code: "missing_signatures", reason: "Document is missing signatures." };
  }
  const sigs = rawSigs as Record<string, unknown>;
  if (typeof sigs.ed25519 !== "string" || typeof sigs.mldsa65 !== "string") {
    return { ok: false, code: "missing_signature_algorithm", reason: "Both ed25519 and mldsa65 signatures are required." };
  }
  const edSig = decodeStrictBase64(sigs.ed25519, ED25519_SIGNATURE_BYTES, "ed25519 signature");
  if (!edSig) {
    return { ok: false, code: "invalid_ed25519_signature", reason: "Ed25519 signature is malformed or has an invalid length." };
  }
  const dsaSig = decodeStrictBase64(sigs.mldsa65, MLDSA65_SIGNATURE_BYTES, "mldsa65 signature");
  if (!dsaSig) {
    return { ok: false, code: "invalid_mldsa65_signature", reason: "ML-DSA-65 signature is malformed or has an invalid length." };
  }
  const edPub = importPublicKeyStrict(publicKeys.ed25519SpkiBase64, "ed25519", ED25519_SPKI_DER_BYTES);
  if (!edPub) {
    return { ok: false, code: "invalid_ed25519_public_key", reason: "Ed25519 SPKI public key is invalid." };
  }
  const dsaPub = importPublicKeyStrict(publicKeys.mldsa65SpkiBase64, "ml-dsa-65", MLDSA65_SPKI_DER_BYTES);
  if (!dsaPub) {
    return { ok: false, code: "invalid_mldsa65_public_key", reason: "ML-DSA-65 SPKI public key is invalid." };
  }
  let input: Buffer;
  try {
    input = buildSigningInput(domainTag, document);
  } catch (error) {
    return { ok: false, code: "canonicalization_failed", reason: error instanceof Error ? error.message : String(error) };
  }
  let edValid = false;
  let dsaValid = false;
  try {
    edValid = crypto.verify(null, input, edPub, edSig);
  } catch {
    edValid = false;
  }
  try {
    dsaValid = crypto.verify(null, input, dsaPub, dsaSig);
  } catch {
    dsaValid = false;
  }
  if (!edValid) {
    return { ok: false, code: "ed25519_verification_failed", reason: "Ed25519 signature verification failed." };
  }
  if (!dsaValid) {
    return { ok: false, code: "mldsa65_verification_failed", reason: "ML-DSA-65 signature verification failed." };
  }
  return { ok: true };
}

// ---------------------------------------------------------------------------------------------------------------
// High-Level Signing & Verification (Certs, Revocations, Feeds)

/** Signs a minnex.signing-cert/1 release key certificate with Cold Root keys. */
export function signReleaseCertificate(
  unsignedCert: ReleaseSigningCertUnsigned,
  rootPrivateKeys: HybridPrivateKeys,
): ReleaseSigningCert {
  const signatures = signHybridDocument(DOMAIN_SIGNING_CERT, unsignedCert as unknown as Record<string, unknown>, rootPrivateKeys);
  return parseSigningCert({ ...unsignedCert, signatures });
}

export interface VerifyCertOptions {
  trustAnchors?: readonly ColdRootTrustAnchor[];
  /** Time against which certificate validity [notBefore, notAfter] is checked (e.g. feed.publishedAt). */
  referenceTime?: Date | string;
  /** Set of revoked key IDs (both root and release key IDs are checked). */
  revokedKeyIds?: ReadonlySet<string>;
}

/** Verifies a minnex.signing-cert/1 release certificate against Cold Root trust anchors. */
export function verifyReleaseCertificate(
  cert: unknown,
  options: VerifyCertOptions = {},
): VerifyResult<ReleaseSigningCert> {
  let parsed: ReleaseSigningCert;
  try {
    parsed = parseSigningCert(cert);
  } catch (error) {
    return { ok: false, code: "invalid_cert_schema", reason: error instanceof Error ? error.message : String(error) };
  }

  if (options.revokedKeyIds?.has(parsed.issuerRootKeyId)) {
    return { ok: false, code: "root_key_revoked", reason: `Issuer root key "${parsed.issuerRootKeyId}" is revoked.` };
  }
  if (options.revokedKeyIds?.has(parsed.keyId)) {
    return { ok: false, code: "release_key_revoked", reason: `Release signing key "${parsed.keyId}" is revoked.` };
  }

  const rootLookup = findColdRootAnchor(parsed.issuerRootKeyId, options.trustAnchors ?? COMPILED_COLD_ROOT_KEYS);
  if (!rootLookup.ok) {
    return rootLookup;
  }
  const root = rootLookup.anchor;

  if (options.referenceTime !== undefined) {
    const refMs = typeof options.referenceTime === "string" ? Date.parse(options.referenceTime) : options.referenceTime.getTime();
    if (!Number.isFinite(refMs)) {
      return { ok: false, code: "invalid_reference_time", reason: "Reference time is not valid." };
    }
    if (refMs < Date.parse(root.notBefore) || refMs > Date.parse(root.notAfter)) {
      return { ok: false, code: "root_key_expired", reason: `Root key "${root.keyId}" is outside its validity window.` };
    }
    if (refMs < Date.parse(parsed.notBefore) || refMs > Date.parse(parsed.notAfter)) {
      return {
        ok: false,
        code: "cert_outside_validity_window",
        reason: `Signing certificate "${parsed.keyId}" is outside its validity window [${parsed.notBefore}, ${parsed.notAfter}].`,
      };
    }
  }

  const sigCheck = verifyHybridDocument(DOMAIN_SIGNING_CERT, parsed as unknown as Record<string, unknown>, {
    ed25519SpkiBase64: root.ed25519SpkiBase64,
    mldsa65SpkiBase64: root.mldsa65SpkiBase64,
  });
  if (!sigCheck.ok) {
    return { ok: false, code: `cert_${sigCheck.code}`, reason: `Certificate verification failed: ${sigCheck.reason}` };
  }
  return { ok: true, value: parsed };
}

/** Signs a minnex.key-revocation/1 revocation list with Cold Root keys. */
export function signRevocationList(
  unsignedRevocations: KeyRevocationListUnsigned,
  rootPrivateKeys: HybridPrivateKeys,
): KeyRevocationList {
  const signatures = signHybridDocument(
    DOMAIN_KEY_REVOCATION,
    unsignedRevocations as unknown as Record<string, unknown>,
    rootPrivateKeys,
  );
  return parseKeyRevocationList({ ...unsignedRevocations, signatures });
}

export interface VerifyRevocationOptions {
  trustAnchors?: readonly ColdRootTrustAnchor[];
  /** Reject any revocation ledger with sequence < minSequence (anti-rollback). */
  minSequence?: number;
  /** Reject any revocation ledger with sequence <= strictlyGreaterThanSequence. */
  strictlyGreaterThanSequence?: number;
}

/** Verifies a minnex.key-revocation/1 ledger against Cold Root trust anchors with monotonic sequence enforcement. */
export function verifyRevocationList(
  doc: unknown,
  options: VerifyRevocationOptions = {},
): VerifyResult<KeyRevocationList> {
  let parsed: KeyRevocationList;
  try {
    parsed = parseKeyRevocationList(doc);
  } catch (error) {
    return { ok: false, code: "invalid_revocation_schema", reason: error instanceof Error ? error.message : String(error) };
  }

  if (options.minSequence !== undefined && parsed.sequence < options.minSequence) {
    return {
      ok: false,
      code: "revocation_sequence_rollback",
      reason: `Revocation sequence ${parsed.sequence} is lower than minimum monotonic sequence ${options.minSequence}.`,
    };
  }
  if (options.strictlyGreaterThanSequence !== undefined && parsed.sequence <= options.strictlyGreaterThanSequence) {
    return {
      ok: false,
      code: "revocation_sequence_not_advanced",
      reason: `Revocation sequence ${parsed.sequence} must be greater than ${options.strictlyGreaterThanSequence}.`,
    };
  }

  const rootLookup = findColdRootAnchor(parsed.issuerRootKeyId, options.trustAnchors ?? COMPILED_COLD_ROOT_KEYS);
  if (!rootLookup.ok) {
    return rootLookup;
  }
  const root = rootLookup.anchor;

  const sigCheck = verifyHybridDocument(DOMAIN_KEY_REVOCATION, parsed as unknown as Record<string, unknown>, {
    ed25519SpkiBase64: root.ed25519SpkiBase64,
    mldsa65SpkiBase64: root.mldsa65SpkiBase64,
  });
  if (!sigCheck.ok) {
    return { ok: false, code: `revocation_${sigCheck.code}`, reason: `Revocation list verification failed: ${sigCheck.reason}` };
  }
  return { ok: true, value: parsed };
}

/** Signs a minnex.update-feed/1 document with Release Signing keys. */
export function signUpdateFeed(
  unsignedFeed: UpdateFeedDocumentUnsigned,
  releasePrivateKeys: HybridPrivateKeys,
): UpdateFeedDocument {
  const signatures = signHybridDocument(DOMAIN_UPDATE_FEED, unsignedFeed as unknown as Record<string, unknown>, releasePrivateKeys);
  return parseUpdateFeedDocument({ ...unsignedFeed, signatures });
}

export interface VerifyFeedOptions {
  /** Expected app id (e.g. "photos", "node"). Fails closed if feed.app does not match. */
  expectedApp?: string;
  trustAnchors?: readonly ColdRootTrustAnchor[];
  /** Optional raw or pre-parsed minnex.key-revocation/1 document verified against trustAnchors. */
  revocations?: unknown;
  /** Additional already-known revoked key IDs (e.g. cached from prior verified revocation checks). */
  cachedRevokedKeyIds?: ReadonlySet<string>;
  /** Anti-rollback floor for feed.feedSequence. */
  minFeedSequence?: number;
  /** Anti-rollback floor for revocations.sequence when revocations is provided. */
  minRevocationSequence?: number;
}

/**
 * Verifies a signed minnex.update-feed/1 document end-to-end:
 * 1. Validates strict wire schema and optional app id parity.
 * 2. Enforces monotonic feedSequence anti-rollback.
 * 3. Verifies revocations.json (if supplied) with monotonic sequence enforcement.
 * 4. Verifies signingCert against Cold Root trust anchors (both Ed25519 AND ML-DSA-65),
 *    checks cert validity window against feed.publishedAt, and rejects if either rootKeyId or keyId is revoked.
 * 5. Verifies BOTH Ed25519 AND ML-DSA-65 signatures on the feed using signingCert.publicKeys.
 */
export function verifyFeed(
  doc: unknown,
  options: VerifyFeedOptions = {},
): VerifyResult<{ feed: UpdateFeedDocument; revocations?: KeyRevocationList }> {
  let feed: UpdateFeedDocument;
  try {
    feed = parseUpdateFeedDocument(doc);
  } catch (error) {
    return { ok: false, code: "invalid_feed_schema", reason: error instanceof Error ? error.message : String(error) };
  }

  if (options.expectedApp !== undefined && feed.app !== options.expectedApp) {
    return {
      ok: false,
      code: "feed_app_mismatch",
      reason: `Feed app "${feed.app}" does not match expected app "${options.expectedApp}".`,
    };
  }

  if (options.minFeedSequence !== undefined && feed.feedSequence < options.minFeedSequence) {
    return {
      ok: false,
      code: "feed_sequence_rollback",
      reason: `Feed sequence ${feed.feedSequence} is lower than minimum monotonic sequence ${options.minFeedSequence}.`,
    };
  }

  const revokedKeyIds = new Set<string>(options.cachedRevokedKeyIds ?? []);
  let verifiedRevocations: KeyRevocationList | undefined;
  if (options.revocations !== undefined && options.revocations !== null) {
    const revResult = verifyRevocationList(options.revocations, {
      trustAnchors: options.trustAnchors,
      minSequence: options.minRevocationSequence,
    });
    if (!revResult.ok) {
      return revResult;
    }
    verifiedRevocations = revResult.value;
    for (const entry of verifiedRevocations.revokedKeys) {
      revokedKeyIds.add(entry.keyId);
    }
  }

  const certResult = verifyReleaseCertificate(feed.signingCert, {
    trustAnchors: options.trustAnchors,
    referenceTime: feed.publishedAt,
    revokedKeyIds,
  });
  if (!certResult.ok) {
    return certResult;
  }

  const feedSigCheck = verifyHybridDocument(
    DOMAIN_UPDATE_FEED,
    feed as unknown as Record<string, unknown>,
    certResult.value.publicKeys,
  );
  if (!feedSigCheck.ok) {
    return { ok: false, code: `feed_${feedSigCheck.code}`, reason: `Update feed verification failed: ${feedSigCheck.reason}` };
  }

  return {
    ok: true,
    value: {
      feed,
      ...(verifiedRevocations ? { revocations: verifiedRevocations } : {}),
    },
  };
}
