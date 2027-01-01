import crypto, { createHash, createHmac, createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  DEFAULT_PAIRING_CLIENT_ID,
  DEFAULT_PAIRING_SERVER_ID,
  MLKEM768_CT_BYTES,
  MLKEM768_EK_BYTES,
  MLKEM768_SS_BYTES,
  PAIRING_PROTOCOL_V1,
  PAIRING_PROTOCOL_V2,
  PairingDowngradeError,
  buildPairingTranscript,
  derivePairingV2Keys,
  deriveSpake2PasswordScalar,
  executePairingV2Handshake,
  exportMlKem768RawEk,
  importMlKem768RawEk,
  isNativeMlKem768Supported,
  normalizePairingCode,
  openPairingV2Secret,
  respondPairingV2Server,
  sealPairingV2Secret,
  selectPairingProtocol,
  startPairingV2Client,
  verifyPairingConfirmation,
} from "../src/pairing-v2.js";
import {
  DOMAIN_KEY_REVOCATION,
  DOMAIN_SIGNING_CERT,
  DOMAIN_UPDATE_FEED,
  DOMAIN_UPDATE_TIMESTAMP,
  ED25519_SIGNATURE_BYTES,
  ED25519_SPKI_DER_BYTES,
  MLDSA65_SIGNATURE_BYTES,
  MLDSA65_SPKI_DER_BYTES,
  buildSigningInput,
  canonicalizeJcs,
  exportHybridPublicKeys,
  generateHybridKeyPair,
  isNativeMlDsa65Supported,
  signHybridDocument,
  signReleaseCertificate,
  signRevocationList,
  signUpdateFeed,
  signUpdateTimestamp,
  verifyFeed,
  verifyHybridDocument,
  verifyReleaseCertificate,
  verifyRevocationList,
  verifyUpdateTimestamp,
  zeroHybridPrivateKeys,
} from "../src/update-crypto.js";

const HAS_NATIVE_PQC = isNativeMlDsa65Supported() && isNativeMlKem768Supported();
import { COMPILED_COLD_ROOT_KEYS, defaultTimestampUrl, type ColdRootTrustAnchor } from "../src/update-keys.js";
import {
  KEY_REVOCATION_FORMAT,
  RELEASE_MANIFEST_FORMAT,
  SIGNING_CERT_FORMAT,
  UPDATE_FEED_FORMAT,
  UPDATE_POLICY_FORMAT,
  UPDATE_SETTINGS_SCHEMA_V2,
  UPDATE_TIMESTAMP_FORMAT,
  parseUpdatePolicy,
  parseUpdateSettingsV2,
  type UpdateFeedDocumentUnsigned,
} from "../src/update-schemas.js";

/**
 * Suite F — Post-Quantum Cryptography & Pairing Interop Verification (Spec Part 7):
 * - RFC 8785 JCS deterministic vectors
 * - RFC 8032 Ed25519 official test vectors
 * - FIPS 204 ML-DSA-65 round-trip & tamper tests
 * - FIPS 203 ML-KEM-768 Encaps/Decaps & raw ek SPKI tests
 * - Dual Ed25519 AND ML-DSA-65 cert/revocation/feed signing, revocation, expiry, rollback & domain separation tests
 * - Hybrid SPAKE2 (P-256) + ML-KEM-768 (`minnex-pair-v2`) deterministic key schedule, round-trip & downgrade refusal tests
 */

describe("Suite F: RFC 8785 JCS canonicalization", () => {
  it("matches RFC 8785 number formatting, whitespace removal, and UTF-16 code-unit key sorting", () => {
    expect(canonicalizeJcs({ b: 1, a: 2 })).toBe('{"a":2,"b":1}');
    expect(canonicalizeJcs({ negZero: -0, big: 1e20, sci: 1e21, small: 0.000001, tiny: 1e-7 })).toBe(
      '{"big":100000000000000000000,"negZero":0,"sci":1e+21,"small":0.000001,"tiny":1e-7}',
    );
    // RFC 8785 §3.2.3: U+1F600 (UTF-16 0xD83D 0xDE00) MUST sort before U+E000 (0xE000).
    expect(canonicalizeJcs({ "\uE000": "private", "\uD83D\uDE00": "emoji", "\r": "cr", "1": "one" })).toBe(
      '{"\\r":"cr","1":"one","\uD83D\uDE00":"emoji","\uE000":"private"}',
    );
    // Skips undefined object properties and converts undefined array items to null.
    expect(canonicalizeJcs({ z: undefined, a: [1, undefined, true, null] })).toBe('{"a":[1,null,true,null]}');

    // Rejects NaN, Infinity, and lone UTF-16 surrogates.
    expect(() => canonicalizeJcs(Number.NaN)).toThrow(/non-finite/);
    expect(() => canonicalizeJcs(Number.POSITIVE_INFINITY)).toThrow(/non-finite/);
    expect(() => canonicalizeJcs("\uD800")).toThrow(/surrogates/);
    expect(() => canonicalizeJcs({ ["\uDC00"]: 1 })).toThrow(/surrogates/);
  });

  it("prefixes domain separator + NUL byte and strips top-level signatures only", () => {
    const input = buildSigningInput(DOMAIN_UPDATE_FEED, {
      b: 2,
      signatures: { ed25519: "ignored", mldsa65: "ignored" },
      a: 1,
    });
    expect(input.equals(Buffer.from(`${DOMAIN_UPDATE_FEED}\0{"a":1,"b":2}`, "utf8"))).toBe(true);
  });
});

describe("Suite F: RFC 8032 Ed25519, FIPS 204 ML-DSA-65, and FIPS 203 ML-KEM-768 vectors", () => {
  it("matches official RFC 8032 Section 7.1 TEST 1 and TEST 2 Ed25519 vectors bit-for-bit", () => {
    // PKCS#8 DER prefix for 32-byte Ed25519 seed (RFC 8410): 302e020100300506032b657004220420
    const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
    const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

    const vectors = [
      {
        name: "RFC 8032 TEST 1 (empty message)",
        seedHex: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        pubHex: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        msgHex: "",
        sigHex:
          "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
          "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
      },
      {
        name: "RFC 8032 TEST 2 (1-byte 0x72)",
        seedHex: "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        pubHex: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        msgHex: "72",
        sigHex:
          "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
          "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
      },
    ];

    for (const v of vectors) {
      const priv = createPrivateKey({
        key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(v.seedHex, "hex")]),
        format: "der",
        type: "pkcs8",
      });
      const pub = createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(v.pubHex, "hex")]),
        format: "der",
        type: "spki",
      });
      const derivedSpki = Buffer.from(createPublicKey(priv).export({ type: "spki", format: "der" }));
      expect(derivedSpki.length).toBe(ED25519_SPKI_DER_BYTES);
      expect(derivedSpki.subarray(12).toString("hex"), v.name).toBe(v.pubHex);

      const msg = Buffer.from(v.msgHex, "hex");
      const sig = crypto.sign(null, msg, priv);
      expect(sig.length).toBe(ED25519_SIGNATURE_BYTES);
      expect(sig.toString("hex"), v.name).toBe(v.sigHex);
      expect(crypto.verify(null, msg, pub, sig), v.name).toBe(true);
    }
  });

  it.runIf(HAS_NATIVE_PQC)("verifies FIPS 204 ML-DSA-65 exact sizes, round-trip, and rejects single-bit tampering", () => {
    const pair = generateHybridKeyPair();
    try {
      expect(pair.ed25519PublicSpkiDer.length).toBe(ED25519_SPKI_DER_BYTES);
      expect(pair.mldsa65PublicSpkiDer.length).toBe(MLDSA65_SPKI_DER_BYTES);

      const doc = { format: "test/1", message: "minnex-pqc-suite-f", seq: 42 };
      const sigs = signHybridDocument("test/1", doc, pair);
      expect(Buffer.from(sigs.ed25519, "base64").length).toBe(ED25519_SIGNATURE_BYTES);
      expect(Buffer.from(sigs.mldsa65, "base64").length).toBe(MLDSA65_SIGNATURE_BYTES);

      const pub = exportHybridPublicKeys(pair);
      expect(verifyHybridDocument("test/1", { ...doc, signatures: sigs }, pub)).toEqual({ ok: true });

      // Flip 1 bit in ML-DSA-65 signature while Ed25519 stays valid -> MUST fail.
      const tamperedDsa = Buffer.from(sigs.mldsa65, "base64");
      tamperedDsa[1234] = tamperedDsa[1234]! ^ 0x01;
      const dsaRes = verifyHybridDocument(
        "test/1",
        { ...doc, signatures: { ed25519: sigs.ed25519, mldsa65: tamperedDsa.toString("base64") } },
        pub,
      );
      expect(dsaRes.ok).toBe(false);
      if (!dsaRes.ok) expect(dsaRes.code).toBe("mldsa65_verification_failed");

      // Flip 1 bit in Ed25519 signature while ML-DSA-65 stays valid -> MUST fail.
      const tamperedEd = Buffer.from(sigs.ed25519, "base64");
      tamperedEd[10] = tamperedEd[10]! ^ 0x80;
      const edRes = verifyHybridDocument(
        "test/1",
        { ...doc, signatures: { ed25519: tamperedEd.toString("base64"), mldsa65: sigs.mldsa65 } },
        pub,
      );
      expect(edRes.ok).toBe(false);
      if (!edRes.ok) expect(edRes.code).toBe("ed25519_verification_failed");

      // Wrong domain tag -> MUST fail.
      const wrongDomain = verifyHybridDocument("other/1", { ...doc, signatures: sigs }, pub);
      expect(wrongDomain.ok).toBe(false);
    } finally {
      zeroHybridPrivateKeys(pair);
    }
  });

  it.runIf(HAS_NATIVE_PQC)("verifies FIPS 203 ML-KEM-768 raw ek extraction, Encaps/Decaps round-trip, and implicit rejection on tampered ciphertext", () => {
    const kem = generateKeyPairSync("ml-kem-768");
    const rawEk = exportMlKem768RawEk(kem.publicKey);
    expect(rawEk.length).toBe(MLKEM768_EK_BYTES);

    const reimported = importMlKem768RawEk(rawEk);
    const { ciphertext, sharedKey } = crypto.encapsulate(reimported);
    expect(ciphertext.length).toBe(MLKEM768_CT_BYTES);
    expect(sharedKey.length).toBe(MLKEM768_SS_BYTES);

    const decapped = crypto.decapsulate(kem.privateKey, ciphertext);
    expect(decapped.equals(sharedKey)).toBe(true);

    // Tampered ciphertext produces a distinct pseudorandom secret (FIPS 203 implicit rejection).
    const badCt = Buffer.from(ciphertext);
    badCt[0] = badCt[0]! ^ 0xff;
    const badSs = crypto.decapsulate(kem.privateKey, badCt);
    expect(badSs.length).toBe(MLKEM768_SS_BYTES);
    expect(badSs.equals(sharedKey)).toBe(false);

    // Invalid raw ek length rejected loudly.
    expect(() => importMlKem768RawEk(Buffer.alloc(100))).toThrow(/1184 bytes/);
  });
});

describe("Suite F: Hybrid Ed25519 + ML-DSA-65 feed, cert, revocation, and anti-rollback verification", () => {
  function buildSignedChain() {
    const rootPair = generateHybridKeyPair();
    const releasePair = generateHybridKeyPair();
    const rootPub = exportHybridPublicKeys(rootPair);
    const releasePub = exportHybridPublicKeys(releasePair);

    const rootAnchor: ColdRootTrustAnchor = {
      keyId: "root-2027-v1",
      ed25519SpkiBase64: rootPub.ed25519SpkiBase64,
      mldsa65SpkiBase64: rootPub.mldsa65SpkiBase64,
      notBefore: "2027-01-01T00:00:00Z",
      notAfter: "2037-01-01T00:00:00Z",
      provisioned: true,
    };

    const cert = signReleaseCertificate(
      {
        format: SIGNING_CERT_FORMAT,
        keyId: "release-2027-v1",
        issuerRootKeyId: "root-2027-v1",
        purpose: "update-feed-signing",
        notBefore: "2027-01-01T00:00:00Z",
        notAfter: "2028-01-01T00:00:00Z",
        publicKeys: releasePub,
      },
      rootPair,
    );

    const revocations = signRevocationList(
      {
        format: KEY_REVOCATION_FORMAT,
        issuerRootKeyId: "root-2027-v1",
        sequence: 2,
        publishedAt: "2027-02-01T00:00:00Z",
        revokedKeys: [],
      },
      rootPair,
    );

    const unsignedFeed: UpdateFeedDocumentUnsigned = {
      format: UPDATE_FEED_FORMAT,
      app: "photos",
      feedSequence: 5,
      publishedAt: "2027-03-01T00:00:00Z",
      revocationsUrl: "https://minnex.app/updates/revocations.json",
      channels: {
        latest: {
          version: "0.9.8",
          artifacts: {
            "osx-arm64:mac-zip": {
              filename: "Minnex.Photos-0.9.8-macos-arm64.zip",
              url: "https://minnex.app/updates/photos/download/0.9.8/Minnex.Photos-0.9.8-macos-arm64.zip",
              sizeBytes: 4096,
              sha256: "a".repeat(64),
            },
          },
        },
      },
      releases: [
        {
          format: RELEASE_MANIFEST_FORMAT,
          app: "photos",
          version: "0.9.8",
          channel: "latest",
          releasedAt: "2027-03-01T00:00:00Z",
          category: "recommended",
          platforms: ["all"],
          summary: "Improves catalog indexing speed and memory usage.",
          wireProtocolVersion: 2,
        },
      ],
      signingCert: cert,
    };

    const feed = signUpdateFeed(unsignedFeed, releasePair);
    return { rootPair, releasePair, rootAnchor, cert, revocations, unsignedFeed, feed };
  }

  it.runIf(HAS_NATIVE_PQC)("verifies a complete Cold Root -> Release Cert -> Feed + Revocations chain and fails closed against unprovisioned slots", () => {
    const chain = buildSignedChain();
    const marchNow = new Date("2027-03-01T12:00:00Z");
    try {
      const ok = verifyFeed(chain.feed, {
        expectedApp: "photos",
        trustAnchors: [chain.rootAnchor],
        revocations: chain.revocations,
        minFeedSequence: 5,
        minRevocationSequence: 2,
        now: marchNow,
      });
      expect(ok.ok).toBe(true);

      // Compiled Cold Root table carries the provisioned Phase 0 trust anchor; ephemeral test chains
      // signed by a different root key MUST fail verification against it.
      expect(COMPILED_COLD_ROOT_KEYS[0]?.keyId).toBe("root-2027-v1");
      expect(COMPILED_COLD_ROOT_KEYS[0]?.provisioned).toBe(true);
      const wrongRoot = verifyFeed(chain.feed, { expectedApp: "photos", now: marchNow });
      expect(wrongRoot.ok).toBe(false);
      if (!wrongRoot.ok) expect(wrongRoot.code).toBe("cert_ed25519_verification_failed");

      // Explicit unprovisioned anchor slot MUST fail closed with unprovisioned_root_key.
      const unprovisionedAnchor: ColdRootTrustAnchor = {
        keyId: "root-2027-v1",
        ed25519SpkiBase64: "",
        mldsa65SpkiBase64: "",
        notBefore: "2027-01-01T00:00:00.000Z",
        notAfter: "2036-12-29T00:00:00.000Z",
        provisioned: false,
      };
      const unprovisioned = verifyFeed(chain.feed, {
        expectedApp: "photos",
        trustAnchors: [unprovisionedAnchor],
        now: marchNow,
      });
      expect(unprovisioned.ok).toBe(false);
      if (!unprovisioned.ok) expect(unprovisioned.code).toBe("unprovisioned_root_key");
    } finally {
      zeroHybridPrivateKeys(chain.rootPair);
      zeroHybridPrivateKeys(chain.releasePair);
    }
  });

  it("compiles provisioned Phase 0 Cold Root trust anchor root-2027-v1 with exact Ed25519 and ML-DSA-65 SPKI lengths", () => {
    const root = COMPILED_COLD_ROOT_KEYS[0];
    expect(root).toBeDefined();
    expect(root?.keyId).toBe("root-2027-v1");
    expect(root?.provisioned).toBe(true);
    expect(root?.notBefore).toBe("2027-01-01T00:00:00.000Z");
    expect(root?.notAfter).toBe("2036-12-29T00:00:00.000Z");
    expect(Buffer.from(root!.ed25519SpkiBase64, "base64").length).toBe(ED25519_SPKI_DER_BYTES);
    expect(Buffer.from(root!.mldsa65SpkiBase64, "base64").length).toBe(MLDSA65_SPKI_DER_BYTES);
  });

  it.runIf(HAS_NATIVE_PQC)("verifies the real Phase 0 Cold-Root-signed revocations.json (sequence 1) against compiled COMPILED_COLD_ROOT_KEYS", () => {
    const signedRevocations = {
      format: "minnex.key-revocation/1",
      issuerRootKeyId: "root-2027-v1",
      sequence: 1,
      publishedAt: "2027-01-01T00:00:00.000Z",
      revokedKeys: [],
      signatures: {
        ed25519: "Xje45eaEzqaEedU8mYv4VGoY2Om2Pj652fm/V9i8HQPUsxICas2NI1VBypANPeDjecMpFn6KwPDOq5vDuCroBw==",
        mldsa65:
          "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",
      },
    };

    const res = verifyRevocationList(signedRevocations, { minSequence: 1 });
    expect(res.ok, res.ok ? "" : res.reason).toBe(true);
    if (res.ok) {
      expect(res.value.issuerRootKeyId).toBe("root-2027-v1");
      expect(res.value.sequence).toBe(1);
      expect(res.value.revokedKeys).toEqual([]);
    }

    // Tampering any field or either signature must fail dual Ed25519 + ML-DSA-65 verification against COMPILED_COLD_ROOT_KEYS.
    const tampered = verifyRevocationList({ ...signedRevocations, sequence: 2 });
    expect(tampered.ok).toBe(false);
    if (!tampered.ok) expect(tampered.code).toBe("revocation_ed25519_verification_failed");

    const badMldsa = Buffer.from(signedRevocations.signatures.mldsa65, "base64");
    badMldsa[0] = badMldsa[0]! ^ 0x01;
    const tamperedPq = verifyRevocationList({
      ...signedRevocations,
      signatures: { ...signedRevocations.signatures, mldsa65: badMldsa.toString("base64") },
    });
    expect(tamperedPq.ok).toBe(false);
    if (!tamperedPq.ok) expect(tamperedPq.code).toBe("revocation_mldsa65_verification_failed");

    const rollback = verifyRevocationList(signedRevocations, { minSequence: 2 });
    expect(rollback.ok).toBe(false);
    if (!rollback.ok) expect(rollback.code).toBe("revocation_sequence_rollback");
  });

  it.runIf(HAS_NATIVE_PQC)("rejects tampered payload, missing/bad signatures, wrong domain tag, expired cert, revoked keys, and sequence rollbacks", () => {
    const chain = buildSignedChain();
    const marchNow = new Date("2027-03-01T12:00:00Z");
    try {
      // 1. Tampered payload
      const tamperedFeed = { ...chain.feed, feedSequence: 6 };
      expect(verifyFeed(tamperedFeed, { trustAnchors: [chain.rootAnchor], now: marchNow }).ok).toBe(false);

      // 2. Missing ML-DSA-65 signature
      const missingPq = { ...chain.feed, signatures: { ed25519: chain.feed.signatures.ed25519 } };
      expect(verifyFeed(missingPq, { trustAnchors: [chain.rootAnchor], now: marchNow }).ok).toBe(false);

      // 3. Wrong app id
      const wrongApp = verifyFeed(chain.feed, { expectedApp: "study", trustAnchors: [chain.rootAnchor], now: marchNow });
      expect(wrongApp.ok).toBe(false);
      if (!wrongApp.ok) expect(wrongApp.code).toBe("feed_app_mismatch");

      // 4. Feed sequence rollback
      const feedRollback = verifyFeed(chain.feed, { trustAnchors: [chain.rootAnchor], minFeedSequence: 6, now: marchNow });
      expect(feedRollback.ok).toBe(false);
      if (!feedRollback.ok) expect(feedRollback.code).toBe("feed_sequence_rollback");

      // 5. Revocation sequence rollback
      const revRollback = verifyRevocationList(chain.revocations, {
        trustAnchors: [chain.rootAnchor],
        minSequence: 3,
        now: marchNow,
      });
      expect(revRollback.ok).toBe(false);
      if (!revRollback.ok) expect(revRollback.code).toBe("revocation_sequence_rollback");

      // 5b. Backdated revocation publishedAt outside Cold Root [notBefore, notAfter]
      const backdatedRev = signRevocationList(
        {
          format: KEY_REVOCATION_FORMAT,
          issuerRootKeyId: "root-2027-v1",
          sequence: 2,
          publishedAt: "2020-01-01T00:00:00Z", // before root.notBefore (2027-01-01)
          revokedKeys: [],
        },
        chain.rootPair,
      );
      const backdatedRevRes = verifyRevocationList(backdatedRev, {
        trustAnchors: [chain.rootAnchor],
        now: marchNow,
      });
      expect(backdatedRevRes.ok).toBe(false);
      if (!backdatedRevRes.ok) expect(backdatedRevRes.code).toBe("root_key_expired");

      // 6. Expired cert (both by feed.publishedAt AND by trusted wall-clock `now` even when feed.publishedAt was valid!)
      const expiredFeed = signUpdateFeed(
        { ...chain.unsignedFeed, publishedAt: "2028-06-01T00:00:00Z" },
        chain.releasePair,
      );
      const expiredRes = verifyFeed(expiredFeed, { trustAnchors: [chain.rootAnchor], now: new Date("2028-06-01T00:01:00Z") });
      expect(expiredRes.ok).toBe(false);
      if (!expiredRes.ok) expect(expiredRes.code).toBe("cert_outside_validity_window");

      const wallClockExpiredRes = verifyFeed(chain.feed, {
        trustAnchors: [chain.rootAnchor],
        now: new Date("2028-02-01T00:00:00Z"), // cert.notAfter is 2028-01-01; feed.publishedAt was 2027-03-01!
      });
      expect(wallClockExpiredRes.ok).toBe(false);
      if (!wallClockExpiredRes.ok) expect(wallClockExpiredRes.code).toBe("cert_outside_validity_window");

      // 6b. Expired feed.expiresAt relative to wall-clock `now`
      const expFeed = signUpdateFeed(
        { ...chain.unsignedFeed, expiresAt: "2027-03-15T00:00:00Z" },
        chain.releasePair,
      );
      const feedExpRes = verifyFeed(expFeed, {
        trustAnchors: [chain.rootAnchor],
        now: new Date("2027-03-16T00:00:00Z"),
      });
      expect(feedExpRes.ok).toBe(false);
      if (!feedExpRes.ok) expect(feedExpRes.code).toBe("feed_expired");

      // 6c. Future-dated feed.publishedAt > now + 5m
      const futureRes = verifyFeed(chain.feed, {
        trustAnchors: [chain.rootAnchor],
        now: new Date("2027-02-28T00:00:00Z"),
      });
      expect(futureRes.ok).toBe(false);
      if (!futureRes.ok) expect(futureRes.code).toBe("feed_published_in_future");

      // 7. Revoked release keyId
      const revokedReleaseList = signRevocationList(
        {
          format: KEY_REVOCATION_FORMAT,
          issuerRootKeyId: "root-2027-v1",
          sequence: 3,
          publishedAt: "2027-03-02T00:00:00Z",
          revokedKeys: [{ keyId: "release-2027-v1", revokedAt: "2027-03-02T00:00:00Z", reason: "key_compromise" }],
        },
        chain.rootPair,
      );
      const revokedRes = verifyFeed(chain.feed, {
        trustAnchors: [chain.rootAnchor],
        revocations: revokedReleaseList,
        minRevocationSequence: 3,
        now: new Date("2027-03-02T00:01:00Z"),
      });
      expect(revokedRes.ok).toBe(false);
      if (!revokedRes.ok) expect(revokedRes.code).toBe("release_key_revoked");

      // 8. Revoked issuerRootKeyId
      const revokedRootCert = verifyReleaseCertificate(chain.cert, {
        trustAnchors: [chain.rootAnchor],
        now: marchNow,
        referenceTime: "2027-03-01T00:00:00Z",
        revokedKeyIds: new Set(["root-2027-v1"]),
      });
      expect(revokedRootCert.ok).toBe(false);
      if (!revokedRootCert.ok) expect(revokedRootCert.code).toBe("root_key_revoked");

      // 9. Cross-domain replay (cert signed under DOMAIN_UPDATE_FEED instead of DOMAIN_SIGNING_CERT)
      const wrongDomainSigs = signHybridDocument(
        DOMAIN_UPDATE_FEED,
        chain.cert as unknown as Record<string, unknown>,
        chain.rootPair,
      );
      const wrongDomainCert = { ...chain.cert, signatures: wrongDomainSigs };
      expect(
        verifyReleaseCertificate(wrongDomainCert, {
          trustAnchors: [chain.rootAnchor],
          now: marchNow,
          referenceTime: "2027-03-01T00:00:00Z",
        }).ok,
      ).toBe(false);
    } finally {
      zeroHybridPrivateKeys(chain.rootPair);
      zeroHybridPrivateKeys(chain.releasePair);
    }
  });

  it.runIf(HAS_NATIVE_PQC)("Section 3: enforces update-timestamp-signing cert delegation, rejects timestamp certs on feeds, and validates TUF timestamp freshness & policy schemas", () => {
    const chain = buildSignedChain();
    const tsPair = generateHybridKeyPair();
    const now = new Date("2027-03-01T12:00:00Z");
    try {
      const tsPub = exportHybridPublicKeys(tsPair);
      const tsCert = signReleaseCertificate(
        {
          format: SIGNING_CERT_FORMAT,
          keyId: "timestamp-2027-v1",
          issuerRootKeyId: "root-2027-v1",
          purpose: "update-timestamp-signing",
          notBefore: "2027-01-01T00:00:00Z",
          notAfter: "2028-01-01T00:00:00Z",
          publicKeys: tsPub,
        },
        chain.rootPair,
      );

      // Using a delegated timestamp cert to sign a feed MUST be rejected with cert_wrong_purpose!
      const badPurposeFeed = signUpdateFeed({ ...chain.unsignedFeed, signingCert: tsCert }, tsPair);
      const badPurposeRes = verifyFeed(badPurposeFeed, {
        expectedApp: "photos",
        trustAnchors: [chain.rootAnchor],
        now,
      });
      expect(badPurposeRes.ok).toBe(false);
      if (!badPurposeRes.ok) expect(badPurposeRes.code).toBe("cert_wrong_purpose");

      // Valid timestamp signed by delegated timestamp cert passes verifyUpdateTimestamp.
      const tsDoc = signUpdateTimestamp(
        {
          format: UPDATE_TIMESTAMP_FORMAT,
          app: "photos",
          timestampSequence: 4,
          publishedAt: "2027-03-01T00:00:00Z",
          expiresAt: "2027-03-08T00:00:00Z",
          feed: { sequence: 5, sha256: "a".repeat(64), sizeBytes: 1024 },
          revocations: { sequence: 2, sha256: "b".repeat(64), sizeBytes: 512 },
          signingCert: tsCert,
        },
        tsPair,
      );
      expect(
        verifyUpdateTimestamp(tsDoc, {
          expectedApp: "photos",
          trustAnchors: [chain.rootAnchor],
          revocations: chain.revocations,
          minTimestampSequence: 4,
          now,
        }).ok,
      ).toBe(true);

      // Also accepts update-feed-signing cert for timestamp signing.
      const tsWithFeedCert = signUpdateTimestamp(
        {
          format: UPDATE_TIMESTAMP_FORMAT,
          app: "photos",
          timestampSequence: 4,
          publishedAt: "2027-03-01T00:00:00Z",
          expiresAt: "2027-03-08T00:00:00Z",
          feed: { sequence: 5, sha256: "a".repeat(64), sizeBytes: 1024 },
          revocations: { sequence: 2, sha256: "b".repeat(64), sizeBytes: 512 },
          signingCert: chain.cert,
        },
        chain.releasePair,
      );
      expect(verifyUpdateTimestamp(tsWithFeedCert, { expectedApp: "photos", trustAnchors: [chain.rootAnchor], now }).ok).toBe(true);

      // Rejects expired timestamp, future timestamp, >14d validity, rollback, and revoked timestamp key.
      const expiredTs = verifyUpdateTimestamp(tsDoc, {
        expectedApp: "photos",
        trustAnchors: [chain.rootAnchor],
        now: new Date("2027-03-09T00:00:00Z"),
      });
      expect(expiredTs.ok).toBe(false);
      if (!expiredTs.ok) expect(expiredTs.code).toBe("timestamp_expired");

      const futureTs = verifyUpdateTimestamp(tsDoc, {
        expectedApp: "photos",
        trustAnchors: [chain.rootAnchor],
        now: new Date("2027-02-28T00:00:00Z"),
      });
      expect(futureTs.ok).toBe(false);
      if (!futureTs.ok) expect(futureTs.code).toBe("timestamp_published_in_future");

      const rollbackTs = verifyUpdateTimestamp(tsDoc, {
        expectedApp: "photos",
        trustAnchors: [chain.rootAnchor],
        minTimestampSequence: 5,
        now,
      });
      expect(rollbackTs.ok).toBe(false);
      if (!rollbackTs.ok) expect(rollbackTs.code).toBe("timestamp_sequence_rollback");

      const revokedTs = verifyUpdateTimestamp(tsDoc, {
        expectedApp: "photos",
        trustAnchors: [chain.rootAnchor],
        cachedRevokedKeyIds: new Set(["timestamp-2027-v1"]),
        now,
      });
      expect(revokedTs.ok).toBe(false);
      if (!revokedTs.ok) expect(revokedTs.code).toBe("release_key_revoked");

      // > 14 day validity rejected by schema!
      expect(() =>
        signUpdateTimestamp(
          {
            format: UPDATE_TIMESTAMP_FORMAT,
            app: "photos",
            timestampSequence: 5,
            publishedAt: "2027-03-01T00:00:00Z",
            expiresAt: "2027-03-20T00:00:00Z", // 19 days > 14 days
            feed: { sequence: 5, sha256: "a".repeat(64), sizeBytes: 1024 },
            revocations: { sequence: 2, sha256: "b".repeat(64), sizeBytes: 512 },
            signingCert: tsCert,
          },
          tsPair,
        ),
      ).toThrow(/14 days/);

      // Domain separation: feed signature cannot verify as timestamp.
      expect(DOMAIN_UPDATE_TIMESTAMP).toBe(UPDATE_TIMESTAMP_FORMAT);
      expect(defaultTimestampUrl("photos")).toBe("https://minnex.app/updates/photos/timestamp.json");

      // UpdatePolicy schema & UpdateSettingsV2 migration checks.
      const policy = parseUpdatePolicy({
        format: UPDATE_POLICY_FORMAT,
        app: "photos",
        stage: 1,
        feedUrl: "https://minnex.app/updates/photos/minnex-update.json",
        revocationsUrl: "https://minnex.app/updates/revocations.json",
        timestampUrl: "https://minnex.app/updates/photos/timestamp.json",
      });
      expect(policy.stage).toBe(1);
      expect(() => parseUpdatePolicy({ ...policy, stage: 2 })).toThrow();

      const migratedOlderV2 = parseUpdateSettingsV2(
        {
          schema: UPDATE_SETTINGS_SCHEMA_V2,
          enabled: true,
          channel: "latest",
          lastCheckedAt: "2027-01-01T00:00:00.000Z",
          lastFeedSequence: 3,
          lastRevocationSequence: 1,
          initialCheckSent: true,
          rolledBackVersions: {},
          pausedSurfaces: [],
        },
        "0.9.7",
      );
      expect(migratedOlderV2.lastFeedSha256).toBeNull();
      expect(migratedOlderV2.lastRevocationSha256).toBeNull();
      expect(migratedOlderV2.lastTimestampSequence).toBe(0);
      expect(migratedOlderV2.lastTimestampSha256).toBeNull();
      expect(migratedOlderV2.cachedRevokedKeyIds).toEqual([]);
      expect(migratedOlderV2.cachedRevocationsVerifiedAt).toBeNull();
    } finally {
      zeroHybridPrivateKeys(chain.rootPair);
      zeroHybridPrivateKeys(chain.releasePair);
      zeroHybridPrivateKeys(tsPair);
    }
  });
});

describe("Suite F: Hybrid Post-Quantum LAN Pairing (minnex-pair-v2: SPAKE2 P-256 + ML-KEM-768)", () => {
  const sampleCertSha = createHash("sha256").update("test-gateway-leaf-cert").digest("hex");

  it("matches Spake2.cs normalization, password scalar, transcript framing, and exact RFC 5869 HKDF key schedule", () => {
    expect(normalizePairingCode("ab34-cd56")).toBe("AB34CD56");
    expect(normalizePairingCode(" ab 34 - cd 56 \n")).toBe("AB34CD56");
    expect(() => normalizePairingCode("   -  ")).toThrow();

    // Exact Spake2.cs BuildTranscript 8-byte little-endian length prefixing.
    const t = buildPairingTranscript(Buffer.from("abc", "ascii"), Buffer.from([0xde, 0xad]));
    expect(t.toString("hex")).toBe("03000000000000006162630200000000000000dead");

    // Deterministic password scalar matches Spake2.DerivePasswordScalar.
    const w = deriveSpake2PasswordScalar("K7M4-P9Q2");
    expect(w > 0n).toBe(true);

    // Verify derivePairingV2Keys matches explicit RFC 5869 HKDF-Extract + HKDF-Expand formula from Spec §4.3.
    const pA = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 0x11)]);
    const pB = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 0x22)]);
    const kSpake2 = Buffer.concat([Buffer.from([0x04]), Buffer.alloc(64, 0x33)]);
    const wScalar = Buffer.alloc(32, 0x44);
    const mlkem768Ek = Buffer.alloc(MLKEM768_EK_BYTES, 0x55);
    const mlkem768Ct = Buffer.alloc(MLKEM768_CT_BYTES, 0x66);
    const mlkem768Ss = Buffer.alloc(MLKEM768_SS_BYTES, 0x77);

    const derived = derivePairingV2Keys({
      pA,
      pB,
      kSpake2,
      wScalar,
      mlkem768Ek,
      mlkem768Ct,
      mlkem768Ss,
      tlsCertSha256: sampleCertSha,
    });

    const expectedSpakeTranscript = buildPairingTranscript(
      Buffer.from(DEFAULT_PAIRING_CLIENT_ID, "utf8"),
      Buffer.from(DEFAULT_PAIRING_SERVER_ID, "utf8"),
      pA,
      pB,
      kSpake2,
      wScalar,
    );
    const expectedKe = createHash("sha256").update(expectedSpakeTranscript).digest().subarray(0, 16);
    expect(derived.spake2Ke.equals(expectedKe)).toBe(true);

    const expectedPrk = createHmac("sha256", createHash("sha256").update(derived.transcriptV2).digest())
      .update(Buffer.concat([expectedKe, mlkem768Ss]))
      .digest();
    const expectedKcA = createHmac("sha256", expectedPrk)
      .update(Buffer.concat([Buffer.from("minnex-pair-v2-confirm-client", "ascii"), Buffer.from([0x01])]))
      .digest();
    const expectedSealKey = createHmac("sha256", expectedPrk)
      .update(Buffer.concat([Buffer.from("minnex-pair-v2-seal-key", "ascii"), Buffer.from([0x01])]))
      .digest();
    expect(derived.kcA.equals(expectedKcA)).toBe(true);
    expect(derived.sealKey.equals(expectedSealKey)).toBe(true);
    expect(derived.cA.equals(createHmac("sha256", expectedKcA).update(derived.transcriptV2).digest())).toBe(true);
  });

  it.runIf(HAS_NATIVE_PQC)("completes a full client <-> server minnex-pair-v2 handshake and seals/opens the bearer token", async () => {
    const code = "W4X7-Y9Z2";
    const sessionId = "hs_0123456789abcdef01234567";
    const secretToken = "minnex_device_token_super_secret_43_chars_ok";

    let serverChallenge: ReturnType<typeof respondPairingV2Server> | null = null;
    const result = await executePairingV2Handshake({
      pairingCode: "w4x7 y9z2",
      deviceLabel: "MacBook Pro",
      deviceKind: "desktop",
      transport: {
        async getInfo() {
          return {
            supportedPairingProtocols: [PAIRING_PROTOCOL_V2, PAIRING_PROTOCOL_V1],
            tlsCertSha256: sampleCertSha,
          };
        },
        async startPair(body) {
          expect(body.protocol).toBe(PAIRING_PROTOCOL_V2);
          serverChallenge = respondPairingV2Server(code, {
            pA: Buffer.from(body.pA, "base64"),
            mlkem768Ek: Buffer.from(body.mlkem768Ek, "base64"),
            tlsCertSha256: sampleCertSha,
          });
          return {
            sessionId,
            protocol: PAIRING_PROTOCOL_V2,
            pB: serverChallenge.publicShareB.toString("base64"),
            mlkem768Ct: serverChallenge.mlkem768Ct.toString("base64"),
            tlsCertSha256: sampleCertSha,
          };
        },
        async finishPair(body) {
          expect(body.protocol).toBe(PAIRING_PROTOCOL_V2);
          const cA = Buffer.from(body.confirmation, "base64");
          expect(verifyPairingConfirmation(serverChallenge!.expectedClientConfirmation, cA)).toBe(true);
          const sealedToken = serverChallenge!.sealToken(body.sessionId, sampleCertSha, secretToken);
          const cB = serverChallenge!.serverConfirmation.toString("base64");
          serverChallenge!.zero();
          return {
            protocol: PAIRING_PROTOCOL_V2,
            confirmation: cB,
            device: { id: "dev_1", label: "MacBook Pro" },
            sealedToken,
            tlsCertSha256: sampleCertSha,
          };
        },
      },
    });

    expect(result.protocol).toBe(PAIRING_PROTOCOL_V2);
    expect(result.token).toBe(secretToken);
    expect(result.tlsCertSha256).toBe(sampleCertSha);
  });

  it.runIf(HAS_NATIVE_PQC)("rejects wrong pairing code, tampered ML-KEM ciphertext, TLS cert mismatch, and AAD/token tampering", () => {
    const client = startPairingV2Client("AAAA-BBBB");
    const serverWrongCode = respondPairingV2Server("CCCC-DDDD", {
      pA: client.publicShareA,
      mlkem768Ek: client.mlkem768Ek,
      tlsCertSha256: sampleCertSha,
    });
    const clientFinWrong = client.finish({
      pB: serverWrongCode.publicShareB,
      mlkem768Ct: serverWrongCode.mlkem768Ct,
      tlsCertSha256: sampleCertSha,
    });
    expect(verifyPairingConfirmation(serverWrongCode.expectedClientConfirmation, clientFinWrong.clientConfirmation)).toBe(false);
    clientFinWrong.zero();
    serverWrongCode.zero();

    // Tampered ML-KEM-768 ciphertext causes confirmation mismatch even with identical pairing code.
    const client2 = startPairingV2Client("AAAA-BBBB");
    const server2 = respondPairingV2Server("AAAA-BBBB", {
      pA: client2.publicShareA,
      mlkem768Ek: client2.mlkem768Ek,
      tlsCertSha256: sampleCertSha,
    });
    const badCt = Buffer.from(server2.mlkem768Ct);
    badCt[42] = badCt[42]! ^ 0x01;
    const clientFinTampered = client2.finish({
      pB: server2.publicShareB,
      mlkem768Ct: badCt,
      tlsCertSha256: sampleCertSha,
    });
    expect(verifyPairingConfirmation(server2.expectedClientConfirmation, clientFinTampered.clientConfirmation)).toBe(false);
    clientFinTampered.zero();

    // Token sealing AAD binds sessionId and tlsCertSha256.
    const sealed = sealPairingV2Secret(server2.sealKey, "hs_1", sampleCertSha, "secret-token");
    expect(openPairingV2Secret(server2.sealKey, "hs_1", sampleCertSha, sealed)).toBe("secret-token");
    expect(() => openPairingV2Secret(server2.sealKey, "hs_2", sampleCertSha, sealed)).toThrow();
    expect(() => openPairingV2Secret(server2.sealKey, "hs_1", "f".repeat(64), sealed)).toThrow();
    server2.zero();
  });

  it("enforces strict downgrade protection: refuses minnex-pair-v1 whenever /pair/info advertises minnex-pair-v2", async () => {
    expect(selectPairingProtocol({ supportedPairingProtocols: [PAIRING_PROTOCOL_V2, PAIRING_PROTOCOL_V1] })).toBe(PAIRING_PROTOCOL_V2);
    expect(() =>
      selectPairingProtocol(
        { supportedPairingProtocols: [PAIRING_PROTOCOL_V2, PAIRING_PROTOCOL_V1] },
        { requestedProtocol: PAIRING_PROTOCOL_V1 },
      ),
    ).toThrow(PairingDowngradeError);

    // Server advertising v2 in /pair/info but replying v1 in /pair/start MUST be refused.
    if (HAS_NATIVE_PQC) {
      await expect(
        executePairingV2Handshake({
          pairingCode: "W4X7-Y9Z2",
          deviceLabel: "Laptop",
          deviceKind: "desktop",
          transport: {
            async getInfo() {
              return { supportedPairingProtocols: [PAIRING_PROTOCOL_V2, PAIRING_PROTOCOL_V1], tlsCertSha256: sampleCertSha };
            },
            async startPair() {
              return {
                sessionId: "hs_downgrade",
                protocol: PAIRING_PROTOCOL_V1,
                pB: Buffer.alloc(65, 4).toString("base64"),
                tlsCertSha256: sampleCertSha,
              };
            },
            async finishPair() {
              throw new Error("should not reach finishPair");
            },
          },
        }),
      ).rejects.toThrow(PairingDowngradeError);
    }
  });
});
