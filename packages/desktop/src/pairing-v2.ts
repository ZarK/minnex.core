import crypto, {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPublicKey,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
  type KeyObject,
} from "node:crypto";

type MlKemCryptoModule = {
  encapsulate?: (key: KeyObject) => { ciphertext: Buffer; sharedKey: Buffer };
  decapsulate?: (key: KeyObject, ciphertext: Uint8Array) => Buffer;
};

let nativeMlKem768Cache: boolean | null = null;

/** True when the current Node.js runtime supports native FIPS 203 ML-KEM-768 encapsulation (Node >= 24.7.0 / OpenSSL 3.5). */
export function isNativeMlKem768Supported(): boolean {
  if (nativeMlKem768Cache !== null) return nativeMlKem768Cache;
  const mod = crypto as unknown as MlKemCryptoModule;
  if (typeof mod.encapsulate !== "function" || typeof mod.decapsulate !== "function") {
    nativeMlKem768Cache = false;
    return false;
  }
  try {
    generateKeyPairSync("ml-kem-768");
    nativeMlKem768Cache = true;
  } catch {
    nativeMlKem768Cache = false;
  }
  return nativeMlKem768Cache;
}

function mlKemEncapsulate(key: KeyObject): { ciphertext: Buffer; sharedKey: Buffer } {
  const fn = (crypto as unknown as MlKemCryptoModule).encapsulate;
  if (typeof fn !== "function") {
    throw new Error("Post-quantum ML-KEM-768 encapsulation requires Node.js >= 24.7.0 (OpenSSL 3.5).");
  }
  return fn(key);
}

function mlKemDecapsulate(key: KeyObject, ciphertext: Uint8Array): Buffer {
  const fn = (crypto as unknown as MlKemCryptoModule).decapsulate;
  if (typeof fn !== "function") {
    throw new Error("Post-quantum ML-KEM-768 decapsulation requires Node.js >= 24.7.0 (OpenSSL 3.5).");
  }
  return fn(key, ciphertext);
}

/**
 * Hybrid Post-Quantum LAN Pairing (`minnex-pair-v2`: RFC 9382 SPAKE2 over NIST P-256 + FIPS 203 ML-KEM-768)
 * with bit-for-bit C# `Minnex.Node.Host.Network.Spake2` compatibility and downgrade protection.
 *
 * Uses Node 24 native `node:crypto` (`ml-kem-768`, `encapsulate`, `decapsulate`, `hkdfSync`, `aes-256-gcm`)
 * with zero third-party npm dependencies.
 */

export const PAIRING_PROTOCOL_V2 = "minnex-pair-v2";
export const PAIRING_PROTOCOL_V1 = "minnex-pair-v1";
export const DEFAULT_PAIRING_CLIENT_ID = "minnex-client";
export const DEFAULT_PAIRING_SERVER_ID = "minnex-node";

export const MLKEM768_EK_BYTES = 1184;
export const MLKEM768_CT_BYTES = 1088;
export const MLKEM768_SS_BYTES = 32;
export const SPAKE2_POINT_BYTES = 65;
export const SPAKE2_SCALAR_BYTES = 32;

const SEAL_NONCE_BYTES = 12;
const SEAL_TAG_BYTES = 16;

// Fixed 22-byte X.509 SubjectPublicKeyInfo (SPKI) DER prefix for OID 2.16.840.1.101.3.4.4.2 (id-alg-ml-kem-768).
const MLKEM768_SPKI_PREFIX = Buffer.from("308204b2300b0609608648016503040402038204a100", "hex");

export class PairingDowngradeError extends Error {
  readonly code = "pairing_downgrade_refused";
  constructor(message: string) {
    super(message);
    this.name = "PairingDowngradeError";
  }
}

// ---------------------------------------------------------------------------------------------------------------
// NIST P-256 Curve Math & RFC 9382 SPAKE2 (bit-for-bit identical to Minnex.Node.Host/Network/Spake2.cs)

const P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const P256_A = P256_P - 3n;
const P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const P256_SQRT_EXP = (P256_P + 1n) >> 2n;

interface EcPoint {
  readonly x: bigint;
  readonly y: bigint;
  readonly isInfinity: boolean;
}

const EC_INFINITY: EcPoint = { x: 0n, y: 0n, isInfinity: true };

const P256_G: EcPoint = {
  x: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  y: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
  isInfinity: false,
};

function modP(value: bigint): bigint {
  const r = value % P256_P;
  return r < 0n ? r + P256_P : r;
}

function modPow(base: bigint, exp: bigint, modulus: bigint): bigint {
  let result = 1n;
  let b = ((base % modulus) + modulus) % modulus;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % modulus;
    b = (b * b) % modulus;
    e >>= 1n;
  }
  return result;
}

function modInvP(value: bigint): bigint {
  return modPow(modP(value), P256_P - 2n, P256_P);
}

function isOnP256(x: bigint, y: bigint): boolean {
  return modP(y * y) === modP(modPow(x, 3n, P256_P) + P256_A * x + P256_B);
}

function bytesToBigIntBE(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) | BigInt(byte);
  }
  return value;
}

function bigIntToFixedBE(value: bigint, length: number): Buffer {
  const out = Buffer.alloc(length, 0);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function decompressP256(hex: string): EcPoint {
  const bytes = Buffer.from(hex, "hex");
  if (bytes.length !== 33 || (bytes[0] !== 0x02 && bytes[0] !== 0x03)) {
    throw new Error("Invalid compressed P-256 point constant.");
  }
  const x = bytesToBigIntBE(bytes.subarray(1, 33));
  const rhs = modP(modPow(x, 3n, P256_P) + P256_A * x + P256_B);
  let y = modPow(rhs, P256_SQRT_EXP, P256_P);
  if (modP(y * y) !== rhs) {
    throw new Error("Constant P-256 point is not on curve.");
  }
  const isOdd = (y & 1n) === 1n;
  const wantOdd = bytes[0] === 0x03;
  if (isOdd !== wantOdd) y = P256_P - y;
  return { x, y, isInfinity: false };
}

// RFC 9382 Section 4 P-256 M and N points (exact constants from Spake2.cs).
const SPAKE2_M = decompressP256("02886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f");
const SPAKE2_N = decompressP256("03d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b49");

function ecNegate(pt: EcPoint): EcPoint {
  return pt.isInfinity ? pt : { x: pt.x, y: modP(P256_P - pt.y), isInfinity: false };
}

function ecDouble(pt: EcPoint): EcPoint {
  if (pt.isInfinity || pt.y === 0n) return EC_INFINITY;
  const slope = modP((3n * pt.x * pt.x + P256_A) * modInvP(2n * pt.y));
  const xr = modP(slope * slope - 2n * pt.x);
  const yr = modP(slope * (pt.x - xr) - pt.y);
  return { x: xr, y: yr, isInfinity: false };
}

function ecAdd(left: EcPoint, right: EcPoint): EcPoint {
  if (left.isInfinity) return right;
  if (right.isInfinity) return left;
  if (left.x === right.x) {
    return left.y === right.y ? ecDouble(left) : EC_INFINITY;
  }
  const slope = modP((right.y - left.y) * modInvP(right.x - left.x));
  const xr = modP(slope * slope - left.x - right.x);
  const yr = modP(slope * (left.x - xr) - left.y);
  return { x: xr, y: yr, isInfinity: false };
}

function ecMultiply(point: EcPoint, scalar: bigint): EcPoint {
  let k = scalar % P256_N;
  if (k < 0n) k += P256_N;
  let result = EC_INFINITY;
  let addend = point;
  while (k > 0n) {
    if ((k & 1n) === 1n) result = ecAdd(result, addend);
    addend = ecDouble(addend);
    k >>= 1n;
  }
  return result;
}

function encodeUncompressedPoint(pt: EcPoint): Buffer {
  if (pt.isInfinity) throw new Error("Cannot encode P-256 point at infinity.");
  return Buffer.concat([Buffer.from([0x04]), bigIntToFixedBE(pt.x, 32), bigIntToFixedBE(pt.y, 32)]);
}

function decodeUncompressedPoint(encoded: Buffer): EcPoint {
  if (!Buffer.isBuffer(encoded) || encoded.length !== SPAKE2_POINT_BYTES || encoded[0] !== 0x04) {
    throw new Error("Invalid P-256 uncompressed point encoding.");
  }
  const x = bytesToBigIntBE(encoded.subarray(1, 33));
  const y = bytesToBigIntBE(encoded.subarray(33, 65));
  if (x >= P256_P || y >= P256_P) {
    throw new Error("P-256 point coordinates out of field range.");
  }
  if (!isOnP256(x, y)) {
    throw new Error("Point is not on NIST P-256.");
  }
  return { x, y, isInfinity: false };
}

function randomP256Scalar(): bigint {
  for (;;) {
    const v = bytesToBigIntBE(randomBytes(32));
    if (v >= 1n && v < P256_N) return v;
  }
}

/** Normalizes a pairing code exactly as Spake2.NormalizeCode does (strips hyphens/whitespace, uppercases ASCII). */
export function normalizePairingCode(code: string): string {
  if (typeof code !== "string" || code.trim() === "") {
    throw new Error("Pairing code must not be empty.");
  }
  let out = "";
  for (const ch of code) {
    if (ch === "-" || ch === " " || ch === "\t" || ch === "\r" || ch === "\n") continue;
    out += ch.toUpperCase();
  }
  if (out.length === 0) {
    throw new Error("Pairing code must not be empty.");
  }
  return out;
}

/** Derives the SPAKE2 password scalar w matching Spake2.cs (`SHA256("minnex-spake2-v1:" + normalized)` mod (N-1) + 1). */
export function deriveSpake2PasswordScalar(pairingCode: string): bigint {
  const normalized = normalizePairingCode(pairingCode);
  const digest = createHash("sha256").update(`minnex-spake2-v1:${normalized}`, "utf8").digest();
  const raw = bytesToBigIntBE(digest);
  return (raw % (P256_N - 1n)) + 1n;
}

/**
 * Exact length-prefixed transcript builder matching Spake2.cs `BuildTranscript`:
 * 8-byte little-endian uint64 length prefix before every byte segment.
 */
export function buildPairingTranscript(...parts: readonly Buffer[]): Buffer {
  let total = 0;
  for (const part of parts) total += 8 + part.length;
  const out = Buffer.alloc(total);
  let offset = 0;
  for (const part of parts) {
    out.writeBigUInt64LE(BigInt(part.length), offset);
    offset += 8;
    part.copy(out, offset);
    offset += part.length;
  }
  return out;
}

export function isSha256Hex(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
}

// ---------------------------------------------------------------------------------------------------------------
// ML-KEM-768 Raw Encapsulation Key Helpers (FIPS 203 <-> SPKI DER)

/** Extracts the raw 1,184-byte FIPS 203 ML-KEM-768 encapsulation key from a Node KeyObject. */
export function exportMlKem768RawEk(publicKey: KeyObject): Buffer {
  if (publicKey.asymmetricKeyType !== "ml-kem-768") {
    throw new Error(`Expected ml-kem-768 public key, got ${String(publicKey.asymmetricKeyType)}.`);
  }
  const spki = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  if (spki.length !== MLKEM768_SPKI_PREFIX.length + MLKEM768_EK_BYTES || !spki.subarray(0, MLKEM768_SPKI_PREFIX.length).equals(MLKEM768_SPKI_PREFIX)) {
    throw new Error("Unexpected ML-KEM-768 SPKI DER layout.");
  }
  return Buffer.from(spki.subarray(MLKEM768_SPKI_PREFIX.length));
}

/** Imports a raw 1,184-byte FIPS 203 ML-KEM-768 encapsulation key as a Node KeyObject. */
export function importMlKem768RawEk(rawEk: Buffer): KeyObject {
  if (!Buffer.isBuffer(rawEk) || rawEk.length !== MLKEM768_EK_BYTES) {
    throw new Error(`ML-KEM-768 encapsulation key must be exactly ${MLKEM768_EK_BYTES} bytes.`);
  }
  const spki = Buffer.concat([MLKEM768_SPKI_PREFIX, rawEk]);
  const key = createPublicKey({ key: spki, format: "der", type: "spki" });
  if (key.asymmetricKeyType !== "ml-kem-768") {
    throw new Error("Failed to import ML-KEM-768 public key.");
  }
  return key;
}

// ---------------------------------------------------------------------------------------------------------------
// Exact `minnex-pair-v2` Key Schedule (Spec §4.3)

export interface PairingV2TranscriptInputs {
  clientIdentity?: string;
  serverIdentity?: string;
  pA: Buffer;
  pB: Buffer;
  kSpake2: Buffer;
  wScalar: Buffer;
  mlkem768Ek: Buffer;
  mlkem768Ct: Buffer;
  mlkem768Ss: Buffer;
  tlsCertSha256: string;
}

export interface PairingV2DerivedKeys {
  spake2Ke: Buffer;
  transcriptV2: Buffer;
  kcA: Buffer;
  kcB: Buffer;
  sealKey: Buffer;
  cA: Buffer;
  cB: Buffer;
}

/**
 * Computes the exact `minnex-pair-v2` transcript, hybrid HKDF-SHA256 keys, and HMAC confirmation MACs:
 * - spake2_Ke = SHA256(BuildTranscript(idA, idB, pA, pB, K, w))[0..16]
 * - ikm = spake2_Ke || mlkem768_ss (48 bytes)
 * - salt = SHA256(transcript_v2)
 * - kcA / kcB / sealKey = HKDF-SHA256(ikm, salt, domain info, 32)
 * - cA = HMAC-SHA256(kcA, transcript_v2), cB = HMAC-SHA256(kcB, transcript_v2)
 */
export function derivePairingV2Keys(input: PairingV2TranscriptInputs): PairingV2DerivedKeys {
  const idA = input.clientIdentity ?? DEFAULT_PAIRING_CLIENT_ID;
  const idB = input.serverIdentity ?? DEFAULT_PAIRING_SERVER_ID;
  if (input.pA.length !== SPAKE2_POINT_BYTES || input.pB.length !== SPAKE2_POINT_BYTES || input.kSpake2.length !== SPAKE2_POINT_BYTES) {
    throw new Error("SPAKE2 points must be 65-byte uncompressed P-256 encodings.");
  }
  if (input.wScalar.length !== SPAKE2_SCALAR_BYTES) {
    throw new Error("SPAKE2 scalar w must be 32 bytes.");
  }
  if (input.mlkem768Ek.length !== MLKEM768_EK_BYTES) {
    throw new Error(`mlkem768Ek must be ${MLKEM768_EK_BYTES} bytes.`);
  }
  if (input.mlkem768Ct.length !== MLKEM768_CT_BYTES) {
    throw new Error(`mlkem768Ct must be ${MLKEM768_CT_BYTES} bytes.`);
  }
  if (input.mlkem768Ss.length !== MLKEM768_SS_BYTES) {
    throw new Error(`mlkem768Ss must be ${MLKEM768_SS_BYTES} bytes.`);
  }
  if (!isSha256Hex(input.tlsCertSha256)) {
    throw new Error("tlsCertSha256 must be a 64-character lowercase hex SHA-256.");
  }

  // Classical SPAKE2 Ke (first 16 bytes of SHA-256(BuildTranscript(idA, idB, pA, pB, K, w))) matching Spake2.cs.
  const spake2Transcript = buildPairingTranscript(
    Buffer.from(idA, "utf8"),
    Buffer.from(idB, "utf8"),
    input.pA,
    input.pB,
    input.kSpake2,
    input.wScalar,
  );
  const spake2Ke = createHash("sha256").update(spake2Transcript).digest().subarray(0, 16);

  // Full hybrid v2 transcript binding both SPAKE2 points, ML-KEM-768 ek/ct, and leaf TLS cert SHA-256.
  const transcriptV2 = buildPairingTranscript(
    Buffer.from(PAIRING_PROTOCOL_V2, "ascii"),
    Buffer.from(idA, "utf8"),
    Buffer.from(idB, "utf8"),
    input.pA,
    input.pB,
    input.kSpake2,
    input.wScalar,
    input.mlkem768Ek,
    input.mlkem768Ct,
    Buffer.from(input.tlsCertSha256, "ascii"),
  );

  const salt = createHash("sha256").update(transcriptV2).digest();
  const ikm = Buffer.concat([spake2Ke, input.mlkem768Ss]);
  try {
    const kcA = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("minnex-pair-v2-confirm-client", "ascii"), 32));
    const kcB = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("minnex-pair-v2-confirm-server", "ascii"), 32));
    const sealKey = Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from("minnex-pair-v2-seal-key", "ascii"), 32));
    const cA = createHmac("sha256", kcA).update(transcriptV2).digest();
    const cB = createHmac("sha256", kcB).update(transcriptV2).digest();
    return { spake2Ke, transcriptV2, kcA, kcB, sealKey, cA, cB };
  } finally {
    ikm.fill(0);
  }
}

function sealV2Aad(sessionId: string, tlsCertSha256: string): Buffer {
  return buildPairingTranscript(
    Buffer.from("minnex-pair-seal-v2", "ascii"),
    Buffer.from(sessionId, "utf8"),
    Buffer.from(tlsCertSha256, "ascii"),
  );
}

/** Seals a bearer token under `sealKey` with AES-256-GCM bound to `(sessionId, tlsCertSha256)`. */
export function sealPairingV2Secret(sealKey: Buffer, sessionId: string, tlsCertSha256: string, secret: string): string {
  if (!Buffer.isBuffer(sealKey) || sealKey.length !== 32) {
    throw new Error("sealKey must be 32 bytes.");
  }
  if (!isSha256Hex(tlsCertSha256)) {
    throw new Error("tlsCertSha256 must be a 64-character lowercase hex SHA-256.");
  }
  const nonce = randomBytes(SEAL_NONCE_BYTES);
  const cipher = createCipheriv("aes-256-gcm", sealKey, nonce, { authTagLength: SEAL_TAG_BYTES });
  cipher.setAAD(sealV2Aad(sessionId, tlsCertSha256));
  const ciphertext = Buffer.concat([cipher.update(Buffer.from(secret, "utf8")), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([nonce, ciphertext, tag]).toString("base64");
}

/** Opens a `minnex-pair-v2` sealed bearer token. Fails closed on wrong key, session, cert pin, or tamper. */
export function openPairingV2Secret(sealKey: Buffer, sessionId: string, tlsCertSha256: string, sealedBase64: string): string {
  if (!Buffer.isBuffer(sealKey) || sealKey.length !== 32) {
    throw new Error("sealKey must be 32 bytes.");
  }
  if (!isSha256Hex(tlsCertSha256)) {
    throw new Error("tlsCertSha256 must be a 64-character lowercase hex SHA-256.");
  }
  if (typeof sealedBase64 !== "string" || sealedBase64.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(sealedBase64)) {
    throw new Error("Sealed pairing secret is not valid base64.");
  }
  const raw = Buffer.from(sealedBase64, "base64");
  if (raw.length < SEAL_NONCE_BYTES + SEAL_TAG_BYTES + 1) {
    throw new Error("Sealed pairing secret is truncated.");
  }
  const nonce = raw.subarray(0, SEAL_NONCE_BYTES);
  const tag = raw.subarray(raw.length - SEAL_TAG_BYTES);
  const ciphertext = raw.subarray(SEAL_NONCE_BYTES, raw.length - SEAL_TAG_BYTES);
  const decipher = createDecipheriv("aes-256-gcm", sealKey, nonce, { authTagLength: SEAL_TAG_BYTES });
  decipher.setAAD(sealV2Aad(sessionId, tlsCertSha256));
  decipher.setAuthTag(tag);
  const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  try {
    return plaintext.toString("utf8");
  } finally {
    plaintext.fill(0);
  }
}

export function verifyPairingConfirmation(expected: Buffer, actual: Buffer): boolean {
  return expected.length === 32 && actual.length === 32 && timingSafeEqual(expected, actual);
}

// ---------------------------------------------------------------------------------------------------------------
// Stateful Client & Reference Server Sessions (`minnex-pair-v2`)

export interface PairingV2ClientSession {
  readonly protocol: typeof PAIRING_PROTOCOL_V2;
  readonly clientIdentity: string;
  readonly serverIdentity: string;
  readonly publicShareA: Buffer;
  readonly mlkem768Ek: Buffer;
  /** Internal ephemeral secrets; finish() or destroy() zeroes intermediate buffers. */
  finish(input: { pB: Buffer; mlkem768Ct: Buffer; tlsCertSha256: string }): PairingV2ClientFinished;
}

export interface PairingV2ClientFinished {
  readonly clientConfirmation: Buffer;
  readonly expectedServerConfirmation: Buffer;
  verifyServerAndOpenToken(input: { serverConfirmation: Buffer; sessionId: string; tlsCertSha256: string; sealedToken: string }): string;
  zero(): void;
}

/** Client Step 1: generates ephemeral SPAKE2 P-256 share pA and fresh FIPS 203 ML-KEM-768 keypair. */
export function startPairingV2Client(
  pairingCode: string,
  options: {
    clientIdentity?: string;
    serverIdentity?: string;
    ephemeralScalarX?: bigint;
    mlkemKeyPair?: { publicKey: KeyObject; privateKey: KeyObject };
  } = {},
): PairingV2ClientSession {
  const clientIdentity = options.clientIdentity ?? DEFAULT_PAIRING_CLIENT_ID;
  const serverIdentity = options.serverIdentity ?? DEFAULT_PAIRING_SERVER_ID;
  const w = deriveSpake2PasswordScalar(pairingCode);
  const x = options.ephemeralScalarX ?? randomP256Scalar();
  const pA = encodeUncompressedPoint(ecAdd(ecMultiply(P256_G, x), ecMultiply(SPAKE2_M, w)));
  const kem = options.mlkemKeyPair ?? generateKeyPairSync("ml-kem-768");
  const mlkem768Ek = exportMlKem768RawEk(kem.publicKey);
  const wBytes = bigIntToFixedBE(w, SPAKE2_SCALAR_BYTES);

  return {
    protocol: PAIRING_PROTOCOL_V2,
    clientIdentity,
    serverIdentity,
    publicShareA: pA,
    mlkem768Ek,
    finish({ pB, mlkem768Ct, tlsCertSha256 }) {
      if (!Buffer.isBuffer(mlkem768Ct) || mlkem768Ct.length !== MLKEM768_CT_BYTES) {
        throw new Error(`Invalid ML-KEM-768 ciphertext length (expected ${MLKEM768_CT_BYTES} bytes).`);
      }
      const pBPoint = decodeUncompressedPoint(pB);
      const unblindedB = ecAdd(pBPoint, ecNegate(ecMultiply(SPAKE2_N, w)));
      const kPoint = ecMultiply(unblindedB, x);
      if (kPoint.isInfinity) {
        throw new Error("Invalid SPAKE2 shared point.");
      }
      const mlkem768Ss = Buffer.from(mlKemDecapsulate(kem.privateKey, mlkem768Ct));
      let derived: PairingV2DerivedKeys;
      try {
        derived = derivePairingV2Keys({
          clientIdentity,
          serverIdentity,
          pA,
          pB,
          kSpake2: encodeUncompressedPoint(kPoint),
          wScalar: wBytes,
          mlkem768Ek,
          mlkem768Ct,
          mlkem768Ss,
          tlsCertSha256,
        });
      } finally {
        mlkem768Ss.fill(0);
      }

      const zero = () => {
        derived.spake2Ke.fill(0);
        derived.kcA.fill(0);
        derived.kcB.fill(0);
        derived.sealKey.fill(0);
      };

      return {
        clientConfirmation: Buffer.from(derived.cA),
        expectedServerConfirmation: Buffer.from(derived.cB),
        verifyServerAndOpenToken({ serverConfirmation, sessionId, tlsCertSha256: finishCertSha, sealedToken }) {
          if (finishCertSha !== tlsCertSha256) {
            zero();
            throw new Error("TLS certificate SHA-256 changed between /pair/start and /pair/finish.");
          }
          if (!verifyPairingConfirmation(derived.cB, serverConfirmation)) {
            zero();
            throw new Error("Server pairing confirmation MAC verification failed.");
          }
          try {
            return openPairingV2Secret(derived.sealKey, sessionId, tlsCertSha256, sealedToken);
          } finally {
            zero();
          }
        },
        zero,
      };
    },
  };
}

export interface PairingV2ServerChallenge {
  readonly protocol: typeof PAIRING_PROTOCOL_V2;
  readonly publicShareB: Buffer;
  readonly mlkem768Ct: Buffer;
  readonly expectedClientConfirmation: Buffer;
  readonly serverConfirmation: Buffer;
  readonly sealKey: Buffer;
  sealToken(sessionId: string, tlsCertSha256: string, token: string): string;
  zero(): void;
}

/** Reference Server Step 1 (for interop verification & local tests): validates pA + mlkem768Ek, encapsulates, derives v2 keys. */
export function respondPairingV2Server(
  pairingCode: string,
  input: {
    pA: Buffer;
    mlkem768Ek: Buffer;
    tlsCertSha256: string;
    clientIdentity?: string;
    serverIdentity?: string;
    ephemeralScalarY?: bigint;
  },
): PairingV2ServerChallenge {
  const clientIdentity = input.clientIdentity ?? DEFAULT_PAIRING_CLIENT_ID;
  const serverIdentity = input.serverIdentity ?? DEFAULT_PAIRING_SERVER_ID;
  const pAPoint = decodeUncompressedPoint(input.pA);
  const ekKey = importMlKem768RawEk(input.mlkem768Ek);

  const w = deriveSpake2PasswordScalar(pairingCode);
  const y = input.ephemeralScalarY ?? randomP256Scalar();
  const pB = encodeUncompressedPoint(ecAdd(ecMultiply(P256_G, y), ecMultiply(SPAKE2_N, w)));

  const unblindedA = ecAdd(pAPoint, ecNegate(ecMultiply(SPAKE2_M, w)));
  const kPoint = ecMultiply(unblindedA, y);
  if (kPoint.isInfinity) {
    throw new Error("Invalid SPAKE2 shared point.");
  }

  const enc = mlKemEncapsulate(ekKey);
  const mlkem768Ct = Buffer.from(enc.ciphertext);
  const mlkem768Ss = Buffer.from(enc.sharedKey);
  let derived: PairingV2DerivedKeys;
  try {
    derived = derivePairingV2Keys({
      clientIdentity,
      serverIdentity,
      pA: input.pA,
      pB,
      kSpake2: encodeUncompressedPoint(kPoint),
      wScalar: bigIntToFixedBE(w, SPAKE2_SCALAR_BYTES),
      mlkem768Ek: input.mlkem768Ek,
      mlkem768Ct,
      mlkem768Ss,
      tlsCertSha256: input.tlsCertSha256,
    });
  } finally {
    mlkem768Ss.fill(0);
  }

  return {
    protocol: PAIRING_PROTOCOL_V2,
    publicShareB: pB,
    mlkem768Ct,
    expectedClientConfirmation: Buffer.from(derived.cA),
    serverConfirmation: Buffer.from(derived.cB),
    sealKey: Buffer.from(derived.sealKey),
    sealToken(sessionId: string, tlsCertSha256: string, token: string): string {
      if (tlsCertSha256 !== input.tlsCertSha256) {
        throw new Error("TLS certificate SHA-256 mismatch during token sealing.");
      }
      return sealPairingV2Secret(derived.sealKey, sessionId, tlsCertSha256, token);
    },
    zero() {
      derived.spake2Ke.fill(0);
      derived.kcA.fill(0);
      derived.kcB.fill(0);
      derived.sealKey.fill(0);
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Protocol Negotiation & Strict Downgrade Protection

export interface PairInfoResponse {
  supportedPairingProtocols?: readonly string[];
}

/**
 * Enforces strict `minnex-pair-v2` downgrade protection:
 * If `/pair/info` advertises `"minnex-pair-v2"`, refuses any attempt to negotiate `"minnex-pair-v1"`.
 */
export function selectPairingProtocol(
  info: PairInfoResponse,
  options: { requestedProtocol?: string; requireV2?: boolean } = {},
): typeof PAIRING_PROTOCOL_V2 | typeof PAIRING_PROTOCOL_V1 {
  const supported = Array.isArray(info.supportedPairingProtocols) ? info.supportedPairingProtocols : [];
  const serverSupportsV2 = supported.includes(PAIRING_PROTOCOL_V2);
  const serverSupportsV1 = supported.includes(PAIRING_PROTOCOL_V1);

  if (serverSupportsV2) {
    if (options.requestedProtocol === PAIRING_PROTOCOL_V1) {
      throw new PairingDowngradeError(
        `Refusing downgrade to "${PAIRING_PROTOCOL_V1}": host advertises "${PAIRING_PROTOCOL_V2}".`,
      );
    }
    return PAIRING_PROTOCOL_V2;
  }

  if (options.requireV2) {
    throw new PairingDowngradeError(
      `Host does not advertise "${PAIRING_PROTOCOL_V2}" (advertised: ${supported.join(", ") || "none"}).`,
    );
  }

  if (serverSupportsV1) {
    return PAIRING_PROTOCOL_V1;
  }

  throw new Error(`No supported pairing protocol advertised by host (${supported.join(", ") || "none"}).`);
}

export interface PairingV2Transport {
  getInfo(): Promise<{ supportedPairingProtocols: string[]; tlsCertSha256: string }>;
  startPair(body: {
    protocol: typeof PAIRING_PROTOCOL_V2;
    pA: string;
    mlkem768Ek: string;
    deviceLabel: string;
    deviceKind: string;
  }): Promise<{ sessionId: string; protocol: string; pB: string; mlkem768Ct?: string; tlsCertSha256: string }>;
  finishPair(body: {
    sessionId: string;
    protocol: typeof PAIRING_PROTOCOL_V2;
    confirmation: string;
  }): Promise<{ protocol: string; confirmation: string; device: unknown; sealedToken: string; tlsCertSha256: string }>;
}

/**
 * Executes a full `minnex-pair-v2` handshake against a gateway transport, enforcing:
 * - `/pair/info` protocol selection with strict downgrade refusal
 * - `/pair/start` and `/pair/finish` protocol pinning (`minnex-pair-v2` only)
 * - Leaf TLS certificate SHA-256 consistency across the entire handshake
 * - Constant-time server confirmation verification before opening the AES-256-GCM sealed bearer token
 */
export async function executePairingV2Handshake(input: {
  pairingCode: string;
  deviceLabel: string;
  deviceKind: string;
  transport: PairingV2Transport;
  clientIdentity?: string;
  serverIdentity?: string;
}): Promise<{ protocol: typeof PAIRING_PROTOCOL_V2; token: string; device: unknown; tlsCertSha256: string; sessionId: string }> {
  const info = await input.transport.getInfo();
  const chosen = selectPairingProtocol(info, { requireV2: true });
  if (chosen !== PAIRING_PROTOCOL_V2) {
    throw new PairingDowngradeError(`Expected ${PAIRING_PROTOCOL_V2}, got ${chosen}.`);
  }

  const session = startPairingV2Client(input.pairingCode, {
    clientIdentity: input.clientIdentity,
    serverIdentity: input.serverIdentity,
  });

  const startRes = await input.transport.startPair({
    protocol: PAIRING_PROTOCOL_V2,
    pA: session.publicShareA.toString("base64"),
    mlkem768Ek: session.mlkem768Ek.toString("base64"),
    deviceLabel: input.deviceLabel,
    deviceKind: input.deviceKind,
  });

  if (startRes.protocol !== PAIRING_PROTOCOL_V2 || !startRes.mlkem768Ct) {
    throw new PairingDowngradeError(
      `Server downgraded /pair/start response from ${PAIRING_PROTOCOL_V2} to "${String(startRes.protocol)}".`,
    );
  }
  if (!isSha256Hex(startRes.tlsCertSha256) || startRes.tlsCertSha256 !== info.tlsCertSha256) {
    throw new Error("Gateway TLS certificate fingerprint changed between /pair/info and /pair/start.");
  }

  const finished = session.finish({
    pB: Buffer.from(startRes.pB, "base64"),
    mlkem768Ct: Buffer.from(startRes.mlkem768Ct, "base64"),
    tlsCertSha256: startRes.tlsCertSha256,
  });

  try {
    const finishRes = await input.transport.finishPair({
      sessionId: startRes.sessionId,
      protocol: PAIRING_PROTOCOL_V2,
      confirmation: finished.clientConfirmation.toString("base64"),
    });
    if (finishRes.protocol !== PAIRING_PROTOCOL_V2) {
      throw new PairingDowngradeError(
        `Server downgraded /pair/finish response from ${PAIRING_PROTOCOL_V2} to "${String(finishRes.protocol)}".`,
      );
    }
    const token = finished.verifyServerAndOpenToken({
      serverConfirmation: Buffer.from(finishRes.confirmation, "base64"),
      sessionId: startRes.sessionId,
      tlsCertSha256: finishRes.tlsCertSha256,
      sealedToken: finishRes.sealedToken,
    });
    return {
      protocol: PAIRING_PROTOCOL_V2,
      token,
      device: finishRes.device,
      tlsCertSha256: finishRes.tlsCertSha256,
      sessionId: startRes.sessionId,
    };
  } finally {
    finished.zero();
  }
}
