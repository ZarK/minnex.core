import { createSign, generateKeyPairSync, randomBytes } from "node:crypto";
import fs from "node:fs/promises";
import https from "node:https";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  GATEWAY_SUITE_COOKIE_NAME,
  InsecureStorageBackendError,
  cookieName,
  gatewayAppCookieName,
  inspectSafeStorageBackend,
  parseGatewaySetCookieHeaders,
  remoteTokenCookieDetails,
  type AsyncSafeStorage,
  type GatewaySessionCookieDetails,
  type SyncSafeStorage,
} from "../src/cookie.js";
import { DAMAGED_REMOTE_URL, damagedRemotePageHtml, reconnectPageHtml, type ReconnectInfo } from "../src/pages.js";
import {
  REMOTE_CONNECTION_FORMAT,
  REMOTE_CONNECTION_FORMAT_V1,
  REMOTE_CREDENTIAL_SCHEME,
  RemoteConnectionController,
  archiveDamagedRemoteConnectionAndUseLocal,
  certificateFingerprintSha256,
  exchangeRemoteGatewaySession,
  isRetryableRemoteFailure,
  parseRemoteConnectionWithMeta,
  probeRemoteGateway,
  readRemoteConnection,
  readRemoteConnectionState,
  remoteConnectionFilePath,
  sealRemoteCredential,
  sealRemoteToken,
  unsealRemoteCredential,
  writeRemoteConnection,
  type RemoteGatewayConfig,
  type RemoteProbeResult,
} from "../src/remote.js";

// ---------- Pure-Node ephemeral DER/X.509 self-signed ECDSA test certificate builder ----------

function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSeq(...items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(...items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derInt(value: Buffer): Buffer {
  let start = 0;
  while (start < value.length - 1 && value[start] === 0 && (value[start + 1]! & 0x80) === 0) {
    start += 1;
  }
  const trimmed = value.subarray(start);
  const needsZero = trimmed.length === 0 || (trimmed[0]! & 0x80) !== 0;
  return derTag(0x02, needsZero ? Buffer.concat([Buffer.from([0]), trimmed]) : trimmed);
}

function derOid(oid: number[]): Buffer {
  const out = [oid[0]! * 40 + oid[1]!];
  for (let i = 2; i < oid.length; i++) {
    const parts: number[] = [];
    let v = oid[i]!;
    parts.unshift(v & 0x7f);
    v >>= 7;
    while (v > 0) {
      parts.unshift((v & 0x7f) | 0x80);
      v >>= 7;
    }
    out.push(...parts);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtcTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, "0");
  const text = `${String(date.getUTCFullYear()).slice(-2)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(text, "ascii"));
}

function derBitString(bytes: Buffer): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([0]), bytes]));
}

function generateTestTlsIdentity(commonName: string): { keyPem: string; certPem: string; certDer: Buffer; pinSha256: string } {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const sigAlg = derSeq(derOid([1, 2, 840, 10045, 4, 3, 2]));
  const name = derSeq(derSet(derSeq(derOid([2, 5, 4, 3]), derTag(0x0c, Buffer.from(commonName, "utf8")))));
  const now = new Date();
  const tbs = derSeq(
    derTag(0xa0, derInt(Buffer.from([2]))),
    derInt(randomBytes(8)),
    sigAlg,
    name,
    derSeq(derUtcTime(new Date(now.getTime() - 60_000)), derUtcTime(new Date(now.getTime() + 86_400_000))),
    name,
    spkiDer,
  );
  const signer = createSign("sha256");
  signer.update(tbs);
  signer.end();
  const certDer = derSeq(tbs, sigAlg, derBitString(signer.sign(privateKey)));
  const b64 = certDer.toString("base64").replace(/(.{64})/g, "$1\n");
  return {
    keyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    certPem: `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`,
    certDer,
    pinSha256: certificateFingerprintSha256(certDer),
  };
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const workingAsyncSafeStorage: AsyncSafeStorage = {
  isAsyncEncryptionAvailable: async () => true,
  getSelectedStorageBackend: () => "gnome_libsecret",
  encryptStringAsync: async (plainText) => Buffer.from(Buffer.from(plainText, "utf8").map((b) => b ^ 0x5a)),
  decryptStringAsync: async (sealed) => ({ result: Buffer.from(sealed.map((b) => b ^ 0x5a)).toString("utf8") }),
};

const workingSyncSafeStorage: SyncSafeStorage = {
  isEncryptionAvailable: () => true,
  getSelectedStorageBackend: () => "kwallet6",
  encryptString: (plainText) => Buffer.from(Buffer.from(plainText, "utf8").map((b) => b ^ 0x5a)),
  decryptString: (sealed) => Buffer.from(sealed.map((b) => b ^ 0x5a)).toString("utf8"),
};

let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), "minnex-remote-v2-"));
});
afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

async function makeRemoteConfig(
  url: string,
  friendlyName: string,
  token: string,
  certPinSha256: string | null = "a".repeat(64),
): Promise<RemoteGatewayConfig> {
  const credential = await sealRemoteCredential(workingAsyncSafeStorage, token);
  return {
    url,
    deviceId: "dev_0011223344556677",
    libraryId: "lib_main",
    certPinSha256,
    credential,
    friendlyName,
    lanIps: ["198.51.100.10"],
    vpnIps: ["100.64.10.5"],
    hardwareSummary: "Linux x64",
    appVersion: "1.0.0",
    itemCount: 120,
    lastConnectedAt: "2027-01-01T00:00:00Z",
  };
}

describe("Finding 6: identity-first TLS, authenticated Bearer probe, POST /pair/session, and terminal errors", () => {
  const deviceToken = "d".repeat(48);

  it("verifies pinned TLS BEFORE sending Bearer token (zero bytes leaked on cert_mismatch or cert_untrusted)", async () => {
    const serverCert = generateTestTlsIdentity("host.example");
    const wrongCert = generateTestTlsIdentity("other.example");
    let receivedRequests = 0;
    const receivedAuthHeaders: string[] = [];

    const server = https.createServer(
      { key: serverCert.keyPem, cert: serverCert.certPem, minVersion: "TLSv1.3" },
      (req, res) => {
        receivedRequests += 1;
        if (typeof req.headers.authorization === "string") {
          receivedAuthHeaders.push(req.headers.authorization);
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ status: "ok", app: "photos", version: "1.0.0" }));
      },
    );
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    const url = `https://127.0.0.1:${port}/photos/`;

    try {
      // Mismatched pin on probeRemoteGateway: ZERO HTTP requests and ZERO Bearer headers reach the server!
      const probeMismatch = await probeRemoteGateway({ url, certPinSha256: wrongCert.pinSha256 }, "photos", {
        bearerToken: deviceToken,
      });
      expect(probeMismatch.ok).toBe(false);
      if (!probeMismatch.ok) expect(probeMismatch.reasonCode).toBe("cert_mismatch");
      expect(receivedRequests).toBe(0);
      expect(receivedAuthHeaders).toEqual([]);

      // Mismatched pin on exchangeRemoteGatewaySession: ZERO HTTP requests and ZERO Bearer headers reach the server!
      const exchangeMismatch = await exchangeRemoteGatewaySession(
        { url, certPinSha256: wrongCert.pinSha256 },
        "photos",
        deviceToken,
      );
      expect(exchangeMismatch.ok).toBe(false);
      if (!exchangeMismatch.ok) expect(exchangeMismatch.reasonCode).toBe("cert_mismatch");
      expect(receivedRequests).toBe(0);
      expect(receivedAuthHeaders).toEqual([]);

      // Unpinned self-signed cert: rejected as cert_untrusted with ZERO HTTP requests sent!
      const unpinned = await probeRemoteGateway({ url, certPinSha256: null }, "photos", {
        bearerToken: deviceToken,
      });
      expect(unpinned.ok).toBe(false);
      if (!unpinned.ok) expect(unpinned.reasonCode).toBe("cert_untrusted");
      expect(receivedRequests).toBe(0);
      expect(receivedAuthHeaders).toEqual([]);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("sends Authorization: Bearer on GET /<app>/health, exchanges via POST /pair/session, and stores ONLY gateway cookies", async () => {
    const cert = generateTestTlsIdentity("studio.example");
    const observedHealthAuth: string[] = [];
    const observedSessionBodies: unknown[] = [];
    let includeSuiteCookie = false;

    const server = https.createServer(
      { key: cert.keyPem, cert: cert.certPem, minVersion: "TLSv1.3" },
      (req, res) => {
        if (req.method === "GET" && req.url === "/photos/health") {
          observedHealthAuth.push(String(req.headers.authorization ?? ""));
          if (req.headers.authorization !== `Bearer ${deviceToken}`) {
            res.writeHead(401, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: { code: "unauthorized", message: "Bearer token required." } }));
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ status: "ok", app: "photos", version: "2.1.0", itemCount: 550 }));
          return;
        }
        if (req.method === "POST" && req.url === "/pair/session") {
          if (req.headers.authorization !== `Bearer ${deviceToken}`) {
            res.writeHead(401, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: { code: "unauthorized" } }));
            return;
          }
          let raw = "";
          req.on("data", (chunk: Buffer) => {
            raw += chunk.toString("utf8");
          });
          req.on("end", () => {
            observedSessionBodies.push(JSON.parse(raw));
            const cookies = [
              `${gatewayAppCookieName("photos")}=${deviceToken}; Path=/photos/; HttpOnly; Secure; SameSite=Lax; Max-Age=34560000`,
              ...(includeSuiteCookie
                ? [`${GATEWAY_SUITE_COOKIE_NAME}=${deviceToken}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=34560000`]
                : []),
            ];
            res.writeHead(200, {
              "content-type": "application/json",
              "set-cookie": cookies,
            });
            res.end(JSON.stringify({ app: "photos", cookiePath: "/photos/" }));
          });
          return;
        }
        res.writeHead(404);
        res.end();
      },
    );
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    const gatewayUrl = `https://127.0.0.1:${port}/photos/`;

    const file = remoteConnectionFilePath(dir);
    const config = await makeRemoteConfig(gatewayUrl, "Studio Mac", deviceToken, cert.pinSha256);
    await writeRemoteConnection(file, { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: config }, "photos");

    const storedCookies: GatewaySessionCookieDetails[] = [];
    const connected: Array<{ version: string; cookieNames: string[] }> = [];

    const controller = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      retryIntervalMs: 40,
      applySessionCookies: async (cookies) => {
        storedCookies.push(...cookies);
      },
      onConnected: ({ version, cookies }) => {
        connected.push({ version, cookieNames: cookies.map((c) => c.name) });
      },
      onUnreachable: () => undefined,
      onUseLocal: () => undefined,
    });

    try {
      // Single-app grant: receives ONLY minnex_photos_gw (NEVER minnex_photos_token, NEVER minnex_gw).
      const r1 = await controller.connect(config);
      expect(r1.ok).toBe(true);
      expect(observedHealthAuth).toEqual([`Bearer ${deviceToken}`]);
      expect(observedSessionBodies).toEqual([{ app: "photos" }]);
      expect(storedCookies.map((c) => ({ name: c.name, path: c.path, secure: c.secure, httpOnly: c.httpOnly, sameSite: c.sameSite }))).toEqual([
        { name: "minnex_photos_gw", path: "/photos/", secure: true, httpOnly: true, sameSite: "lax" },
      ]);
      expect(storedCookies.some((c) => c.name === cookieName("photos"))).toBe(false);
      expect(connected[0]).toEqual({ version: "2.1.0", cookieNames: ["minnex_photos_gw"] });

      // Explicit suite grant: receives minnex_photos_gw AND minnex_gw.
      includeSuiteCookie = true;
      storedCookies.length = 0;
      const r2 = await controller.connect(config);
      expect(r2.ok).toBe(true);
      expect(storedCookies.map((c) => ({ name: c.name, path: c.path }))).toEqual([
        { name: "minnex_photos_gw", path: "/photos/" },
        { name: "minnex_gw", path: "/" },
      ]);
    } finally {
      controller.dispose();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("strictly validates Set-Cookie headers from POST /pair/session and rejects local launch cookies or non-Secure cookies", () => {
    const gatewayUrl = "https://studio.example:8443/photos/";
    expect(remoteTokenCookieDetails("photos", gatewayUrl, deviceToken)).toEqual({
      url: gatewayUrl,
      name: "minnex_photos_gw",
      value: deviceToken,
      path: "/photos/",
      httpOnly: true,
      secure: true,
      sameSite: "lax",
    });

    // Rejects local launch cookie minnex_photos_token.
    expect(() =>
      parseGatewaySetCookieHeaders(
        `minnex_photos_token=${deviceToken}; Path=/photos/; Secure; HttpOnly; SameSite=Lax`,
        gatewayUrl,
        "photos",
      ),
    ).toThrow(/local launch cookie/);

    // Rejects missing Secure flag.
    expect(() =>
      parseGatewaySetCookieHeaders(
        `minnex_photos_gw=${deviceToken}; Path=/photos/; HttpOnly; SameSite=Lax`,
        gatewayUrl,
        "photos",
      ),
    ).toThrow(/Secure/);

    // Rejects missing HttpOnly flag.
    expect(() =>
      parseGatewaySetCookieHeaders(
        `minnex_photos_gw=${deviceToken}; Path=/photos/; Secure; SameSite=Lax`,
        gatewayUrl,
        "photos",
      ),
    ).toThrow(/HttpOnly/);

    // Rejects wrong Path.
    expect(() =>
      parseGatewaySetCookieHeaders(
        `minnex_photos_gw=${deviceToken}; Path=/; Secure; HttpOnly; SameSite=Lax`,
        gatewayUrl,
        "photos",
      ),
    ).toThrow(/Path=\/photos\//);

    // Rejects another app's gateway cookie (both lowercase and mixed/uppercase MINNEX_ prefixes).
    expect(() =>
      parseGatewaySetCookieHeaders(
        [
          `minnex_photos_gw=${deviceToken}; Path=/photos/; Secure; HttpOnly; SameSite=Lax`,
          `minnex_study_gw=${deviceToken}; Path=/study/; Secure; HttpOnly; SameSite=Lax`,
        ],
        gatewayUrl,
        "photos",
      ),
    ).toThrow(/unexpected Minnex gateway cookie/);
    expect(() =>
      parseGatewaySetCookieHeaders(
        [
          `minnex_photos_gw=${deviceToken}; Path=/photos/; Secure; HttpOnly; SameSite=Lax`,
          `MINNEX_STUDY_GW=${deviceToken}; Path=/study/; Secure; HttpOnly; SameSite=Lax`,
        ],
        gatewayUrl,
        "photos",
      ),
    ).toThrow(/unexpected Minnex gateway cookie/);
  });

  it("preserves flat string error codes ({ error: 'library_sharing_disabled' }) on both /health and POST /pair/session", async () => {
    const cert = generateTestTlsIdentity("flat-error.example");
    let mode: "health_flat" | "session_flat" = "health_flat";

    const server = https.createServer(
      { key: cert.keyPem, cert: cert.certPem, minVersion: "TLSv1.3" },
      (req, res) => {
        if (req.url === "/photos/health") {
          if (mode === "health_flat") {
            res.writeHead(403, { "content-type": "application/json" });
            res.end(JSON.stringify({ error: "library_sharing_disabled" }));
            return;
          }
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ status: "ok", app: "photos", version: "2.0.0" }));
          return;
        }
        if (req.method === "POST" && req.url === "/pair/session") {
          res.writeHead(403, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "library_sharing_disabled", message: "Library sharing is off." }));
          return;
        }
        res.writeHead(404);
        res.end();
      },
    );
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    const url = `https://127.0.0.1:${port}/photos/`;

    try {
      const probeRes = await probeRemoteGateway({ url, certPinSha256: cert.pinSha256 }, "photos", {
        bearerToken: deviceToken,
      });
      expect(probeRes.ok).toBe(false);
      if (!probeRes.ok) {
        expect(probeRes.reasonCode).toBe("permission_denied");
        expect(probeRes.httpStatus).toBe(403);
        expect(probeRes.hostErrorCode).toBe("library_sharing_disabled");
      }

      mode = "session_flat";
      const exchangeRes = await exchangeRemoteGatewaySession({ url, certPinSha256: cert.pinSha256 }, "photos", deviceToken);
      expect(exchangeRes.ok).toBe(false);
      if (!exchangeRes.ok) {
        expect(exchangeRes.reasonCode).toBe("permission_denied");
        expect(exchangeRes.httpStatus).toBe(403);
        expect(exchangeRes.hostErrorCode).toBe("library_sharing_disabled");
        expect(exchangeRes.reason).toBe("Library sharing is off.");
      }
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("supports TLS 1.2 macOS-hosted gateways with identity-first pinning while rejecting untrusted certs and mismatched pins with zero bytes sent", async () => {
    const cert = generateTestTlsIdentity("macos-host.example");
    const wrongCert = generateTestTlsIdentity("other-host.example");
    let requests = 0;

    const tls12Server = https.createServer(
      { key: cert.keyPem, cert: cert.certPem, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" },
      (req, res) => {
        requests += 1;
        if (req.url === "/photos/health" && req.headers.authorization === `Bearer ${deviceToken}`) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ status: "ok", app: "photos", version: "1.9.0" }));
          return;
        }
        res.writeHead(401);
        res.end();
      },
    );
    await new Promise<void>((resolve) => tls12Server.listen(0, "127.0.0.1", resolve));
    const port = (tls12Server.address() as AddressInfo).port;
    const url = `https://127.0.0.1:${port}/photos/`;

    try {
      // Mismatched pin over TLS 1.2: 0 HTTP requests sent, terminal cert_mismatch!
      const badPin = await probeRemoteGateway({ url, certPinSha256: wrongCert.pinSha256 }, "photos", {
        bearerToken: deviceToken,
      });
      expect(badPin.ok).toBe(false);
      if (!badPin.ok) expect(badPin.reasonCode).toBe("cert_mismatch");
      expect(requests).toBe(0);

      // Unpinned self-signed over TLS 1.2: 0 HTTP requests sent, terminal cert_untrusted!
      const unpinned = await probeRemoteGateway({ url, certPinSha256: null }, "photos", {
        bearerToken: deviceToken,
      });
      expect(unpinned.ok).toBe(false);
      if (!unpinned.ok) expect(unpinned.reasonCode).toBe("cert_untrusted");
      expect(requests).toBe(0);

      // Matching pin over TLS 1.2 succeeds cleanly!
      const ok = await probeRemoteGateway({ url, certPinSha256: cert.pinSha256 }, "photos", {
        bearerToken: deviceToken,
      });
      expect(ok.ok).toBe(true);
      if (ok.ok) {
        expect(ok.negotiatedProtocol).toBe("TLSv1.2");
        expect(ok.version).toBe("1.9.0");
      }
      expect(requests).toBe(1);
    } finally {
      await new Promise<void>((resolve) => tls12Server.close(() => resolve()));
    }
  });

  it("treats 401 auth_revoked and 403 permission_denied as terminal (0 retries) while retrying transient 502/503/504", async () => {
    const cert = generateTestTlsIdentity("policy.example");
    let responseMode: { status: number; body: Record<string, unknown> } = {
      status: 401,
      body: { error: { code: "unauthorized", message: "Device revoked." } },
    };
    let hits = 0;

    const server = https.createServer(
      { key: cert.keyPem, cert: cert.certPem, minVersion: "TLSv1.3" },
      (req, res) => {
        if (req.url === "/photos/health") {
          hits += 1;
          res.writeHead(responseMode.status, { "content-type": "application/json" });
          res.end(JSON.stringify(responseMode.body));
          return;
        }
        if (req.url === "/pair/session") {
          res.writeHead(200, {
            "content-type": "application/json",
            "set-cookie": `minnex_photos_gw=${deviceToken}; Path=/photos/; Secure; HttpOnly; SameSite=Lax`,
          });
          res.end(JSON.stringify({ app: "photos", cookiePath: "/photos/" }));
          return;
        }
        res.writeHead(404);
        res.end();
      },
    );
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as AddressInfo).port;
    const url = `https://127.0.0.1:${port}/photos/`;
    const file = remoteConnectionFilePath(dir);
    const config = await makeRemoteConfig(url, "Home Host", deviceToken, cert.pinSha256);

    const unreachableLog: ReconnectInfo[] = [];
    const controller = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      retryIntervalMs: 35,
      onConnected: () => undefined,
      onUnreachable: (info) => {
        unreachableLog.push(info);
      },
      onUseLocal: () => undefined,
    });

    try {
      // 1. 401 -> auth_revoked, 0 automatic retries.
      hits = 0;
      const r401 = await controller.connect(config);
      expect(r401.ok).toBe(false);
      if (!r401.ok) {
        expect(r401.reasonCode).toBe("auth_revoked");
        expect(r401.httpStatus).toBe(401);
      }
      expect(isRetryableRemoteFailure("auth_revoked")).toBe(false);
      await new Promise((r) => setTimeout(r, 120));
      expect(hits).toBe(1);
      expect(reconnectPageHtml(unreachableLog.at(-1)!)).toContain("Pair again to reconnect");

      // 2. 403 -> permission_denied with exact host policy error codes, 0 automatic retries.
      for (const hostCode of [
        "app_sharing_disabled",
        "library_sharing_disabled",
        "grant_missing",
        "legacy_confirmation_required",
      ]) {
        hits = 0;
        responseMode = {
          status: 403,
          body: { error: { code: hostCode, message: `Denied: ${hostCode}` } },
        };
        const r403 = await controller.connect(config);
        expect(r403.ok).toBe(false);
        if (!r403.ok) {
          expect(r403.reasonCode).toBe("permission_denied");
          expect(r403.httpStatus).toBe(403);
          expect(r403.hostErrorCode).toBe(hostCode);
        }
        await new Promise((r) => setTimeout(r, 100));
        expect(hits).toBe(1);
        const html = reconnectPageHtml(unreachableLog.at(-1)!);
        expect(html).toContain(hostCode);
        expect(html).toContain("Automatic retry is paused");
      }

      // 3. Transient 502 / 503 / 504 -> unreachable, automatic retry DOES fire!
      for (const status of [502, 503, 504]) {
        hits = 0;
        responseMode = { status, body: { error: { code: "draining", message: "Restarting" } } };
        const r5xx = await controller.connect(config);
        expect(r5xx.ok).toBe(false);
        if (!r5xx.ok) {
          expect(r5xx.reasonCode).toBe("unreachable");
          expect(r5xx.httpStatus).toBe(status);
        }
        await new Promise((r) => setTimeout(r, 110));
        expect(hits).toBeGreaterThanOrEqual(2);
        controller.cancelRetry();
      }
    } finally {
      controller.dispose();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe("Finding 7: monotonic selectionId, serialized writeQueue, and overlapping selection fixtures", () => {
  const tokenA = "a".repeat(48);
  const tokenB = "b".repeat(48);

  it("Fixture 1: one successful remote probe opens selected library once and persists it as v2", async () => {
    const file = remoteConnectionFilePath(dir);
    const configA = await makeRemoteConfig("https://host-a.example:8443/photos/", "Host A", tokenA);
    await writeRemoteConnection(file, { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: configA }, "photos");

    const connected: string[] = [];
    const cookiesApplied: string[][] = [];
    const controller = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      now: () => "2027-01-01T12:00:00Z",
      probe: async () => ({
        ok: true,
        app: "photos",
        version: "1.2.0",
        negotiatedProtocol: "TLSv1.3",
        certFingerprintSha256: "a".repeat(64),
      }),
      exchangeSession: async (cfg) => ({
        ok: true,
        app: "photos",
        cookiePath: "/photos/",
        cookies: [remoteTokenCookieDetails("photos", cfg.url, tokenA)],
        negotiatedProtocol: "TLSv1.3",
        certFingerprintSha256: "a".repeat(64),
      }),
      applySessionCookies: async (cookies) => {
        cookiesApplied.push(cookies.map((c) => c.name));
      },
      onConnected: ({ config }) => {
        connected.push(config.url);
      },
      onUnreachable: () => undefined,
      onUseLocal: () => undefined,
    });

    const result = await controller.connect(configA);
    expect(result.ok).toBe(true);
    expect(connected).toEqual([configA.url]);
    expect(cookiesApplied).toEqual([["minnex_photos_gw"]]);
    const persisted = await readRemoteConnection(file, "photos");
    expect(persisted.format).toBe(REMOTE_CONNECTION_FORMAT);
    expect(persisted.mode).toBe("remote");
    expect(persisted.remote?.url).toBe(configA.url);
    expect(persisted.remote?.lastConnectedAt).toBe("2027-01-01T12:00:00Z");
    controller.dispose();
  });

  it("Fixture 2: select local while A is pending, then A succeeds -> local wins cleanly in memory and on disk", async () => {
    const file = remoteConnectionFilePath(dir);
    const configA = await makeRemoteConfig("https://host-a.example:8443/photos/", "Host A", tokenA);
    await writeRemoteConnection(file, { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: configA }, "photos");

    const probeAStarted = deferred<void>();
    const probeA = deferred<RemoteProbeResult>();
    const events: string[] = [];
    let cookieWrites = 0;
    let signalAborted = false;

    const controller = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      probe: async (_cfg, opts) => {
        opts?.signal?.addEventListener("abort", () => {
          signalAborted = true;
        });
        probeAStarted.resolve();
        return probeA.promise;
      },
      exchangeSession: async (cfg) => ({
        ok: true,
        app: "photos",
        cookiePath: "/photos/",
        cookies: [remoteTokenCookieDetails("photos", cfg.url, tokenA)],
        negotiatedProtocol: "TLSv1.3",
        certFingerprintSha256: "a".repeat(64),
      }),
      applySessionCookies: async () => {
        cookieWrites += 1;
      },
      onConnected: ({ config }) => {
        events.push(`connected:${config.friendlyName}`);
      },
      onUnreachable: () => {
        events.push("unreachable");
      },
      onUseLocal: () => {
        events.push("local");
      },
    });

    const pendingA = controller.connect(configA);
    await probeAStarted.promise;
    // Switch to local while A is in-flight inside probe.
    await controller.selectLocal();
    expect(signalAborted).toBe(true);
    expect(events).toEqual(["local"]);

    // Now stale probe A resolves successfully anyway.
    probeA.resolve({
      ok: true,
      app: "photos",
      version: "1.2.0",
      negotiatedProtocol: "TLSv1.3",
      certFingerprintSha256: "a".repeat(64),
    });
    const resA = await pendingA;
    expect(resA.ok).toBe(false);
    if (!resA.ok) expect(resA.reasonCode).toBe("aborted");

    // Zero remote callbacks, zero cookie writes, in-memory config is null, disk mode is local!
    expect(events).toEqual(["local"]);
    expect(cookieWrites).toBe(0);
    expect(controller.config).toBeNull();
    const persisted = await readRemoteConnection(file, "photos");
    expect(persisted.mode).toBe("local");
    controller.dispose();
  });

  it("Fixture 3: select local while A is pending, then A times out -> zero obsolete offline callbacks and zero retry timers", async () => {
    const file = remoteConnectionFilePath(dir);
    const configA = await makeRemoteConfig("https://host-a.example:8443/photos/", "Host A", tokenA);
    await writeRemoteConnection(file, { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: configA }, "photos");

    const probeAStarted = deferred<void>();
    const probeA = deferred<RemoteProbeResult>();
    let probeCalls = 0;
    let unreachableCalls = 0;
    let localCalls = 0;

    const controller = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      retryIntervalMs: 30,
      probe: async () => {
        probeCalls += 1;
        probeAStarted.resolve();
        return probeA.promise;
      },
      onConnected: () => undefined,
      onUnreachable: () => {
        unreachableCalls += 1;
      },
      onUseLocal: () => {
        localCalls += 1;
      },
    });

    const pendingA = controller.connect(configA);
    await probeAStarted.promise;
    await controller.useLocal();
    expect(localCalls).toBe(1);

    probeA.resolve({ ok: false, reasonCode: "timeout", reason: "Timed out" });
    await pendingA;

    // Wait > 3x retryIntervalMs to prove NO retry timer was created!
    await new Promise((r) => setTimeout(r, 110));
    expect(unreachableCalls).toBe(0);
    expect(probeCalls).toBe(1);
    expect((await readRemoteConnection(file, "photos")).mode).toBe("local");
    controller.dispose();
  });

  it("Fixture 4: save B and connect it while A is pending, finish B then A -> B wins in UI, cookies, and disk", async () => {
    const file = remoteConnectionFilePath(dir);
    const configA = await makeRemoteConfig("https://host-a.example:8443/photos/", "Host A", tokenA);
    const configB = await makeRemoteConfig("https://host-b.example:8443/photos/", "Host B", tokenB);
    await writeRemoteConnection(file, { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: configA }, "photos");

    const probeAStarted = deferred<void>();
    const probeBStarted = deferred<void>();
    const probeA = deferred<RemoteProbeResult>();
    const probeB = deferred<RemoteProbeResult>();
    const opened: string[] = [];
    const cookieUrls: string[] = [];

    const controller = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      probe: async (cfg) => {
        if (cfg.url === configA.url) {
          probeAStarted.resolve();
          return probeA.promise;
        }
        probeBStarted.resolve();
        return probeB.promise;
      },
      exchangeSession: async (cfg) => ({
        ok: true,
        app: "photos",
        cookiePath: "/photos/",
        cookies: [remoteTokenCookieDetails("photos", cfg.url, cfg.url === configA.url ? tokenA : tokenB)],
        negotiatedProtocol: "TLSv1.3",
        certFingerprintSha256: "a".repeat(64),
      }),
      applySessionCookies: async (cookies) => {
        cookieUrls.push(...cookies.map((c) => c.url));
      },
      onConnected: ({ config }) => {
        opened.push(config.url);
      },
      onUnreachable: () => undefined,
      onUseLocal: () => undefined,
    });

    const pendingA = controller.connect(configA);
    await probeAStarted.promise;
    const pendingB = controller.selectRemote(configB);
    await probeBStarted.promise;

    // Finish B first.
    probeB.resolve({
      ok: true,
      app: "photos",
      version: "2.0.0",
      negotiatedProtocol: "TLSv1.3",
      certFingerprintSha256: "b".repeat(64),
    });
    const resB = await pendingB;
    expect(resB.ok).toBe(true);
    expect(opened).toEqual([configB.url]);

    // Finish A second: must NOT open A, must NOT write A's cookies, must NOT overwrite B on disk!
    probeA.resolve({
      ok: true,
      app: "photos",
      version: "1.0.0",
      negotiatedProtocol: "TLSv1.3",
      certFingerprintSha256: "a".repeat(64),
    });
    await pendingA;

    expect(opened).toEqual([configB.url]);
    expect(cookieUrls).toEqual([configB.url]);
    expect(controller.config?.url).toBe(configB.url);
    const persisted = await readRemoteConnection(file, "photos");
    expect(persisted.mode).toBe("remote");
    expect(persisted.remote?.url).toBe(configB.url);
    expect(persisted.remote?.friendlyName).toBe("Host B");
    controller.dispose();
  });

  it("cancels stale selection across delayed cookie write, window close, and quit (dispose)", async () => {
    const file = remoteConnectionFilePath(dir);
    const configA = await makeRemoteConfig("https://host-a.example:8443/photos/", "Host A", tokenA);
    await writeRemoteConnection(file, { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: configA }, "photos");

    const delayedCookieWrite = deferred<void>();
    const opened: string[] = [];
    const localOpened: number[] = [];

    const controller = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      probe: async () => ({
        ok: true,
        app: "photos",
        version: "1.0.0",
        negotiatedProtocol: "TLSv1.3",
        certFingerprintSha256: "a".repeat(64),
      }),
      exchangeSession: async (cfg) => ({
        ok: true,
        app: "photos",
        cookiePath: "/photos/",
        cookies: [remoteTokenCookieDetails("photos", cfg.url, tokenA)],
        negotiatedProtocol: "TLSv1.3",
        certFingerprintSha256: "a".repeat(64),
      }),
      applySessionCookies: async () => delayedCookieWrite.promise,
      onConnected: ({ config }) => {
        opened.push(config.url);
      },
      onUnreachable: () => undefined,
      onUseLocal: () => {
        localOpened.push(1);
      },
    });

    const pendingA = controller.connect(configA);
    // Let probe + session exchange complete and enter delayedCookieWrite.
    await new Promise((r) => setTimeout(r, 20));
    // User switches to local while cookie write is still pending!
    await controller.useLocalLibrary();
    expect(localOpened).toEqual([1]);

    // Delayed cookie write for A finishes now: onConnected MUST NOT run!
    delayedCookieWrite.resolve();
    await pendingA;
    expect(opened).toEqual([]);
    expect((await readRemoteConnection(file, "photos")).mode).toBe("local");

    // Window close (cancelSelection) and quit (dispose) invalidate pending probes.
    const pendingClose = deferred<RemoteProbeResult>();
    let callbacksAfterClose = 0;
    const ctrl2 = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      probe: () => pendingClose.promise,
      onConnected: () => {
        callbacksAfterClose += 1;
      },
      onUnreachable: () => {
        callbacksAfterClose += 1;
      },
      onUseLocal: () => undefined,
    });
    const pClose = ctrl2.connect(configA);
    ctrl2.cancelSelection();
    pendingClose.resolve({
      ok: true,
      app: "photos",
      version: "1.0.0",
      negotiatedProtocol: "TLSv1.3",
      certFingerprintSha256: "a".repeat(64),
    });
    await pClose;
    expect(callbacksAfterClose).toBe(0);

    const pendingQuit = deferred<RemoteProbeResult>();
    const ctrl3 = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      probe: () => pendingQuit.promise,
      onConnected: () => {
        callbacksAfterClose += 1;
      },
      onUnreachable: () => {
        callbacksAfterClose += 1;
      },
      onUseLocal: () => undefined,
    });
    const pQuit = ctrl3.connect(configA);
    ctrl3.dispose();
    pendingQuit.resolve({ ok: false, reasonCode: "unreachable", reason: "offline" });
    await pQuit;
    expect(callbacksAfterClose).toBe(0);
    controller.dispose();
  });

  it("prevents TOCTOU stale disk writes when dispose() or superseding selection runs mid-read inside enqueueWrite", async () => {
    const file = remoteConnectionFilePath(dir);
    const configA = await makeRemoteConfig("https://host-a.example:8443/photos/", "Host A", tokenA);
    await writeRemoteConnection(file, { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: configA }, "photos");

    const readEntered = deferred<void>();
    const releaseRead = deferred<void>();
    const realReadFile = fs.readFile.bind(fs);
    let intercepted = false;
    const readSpy = vi.spyOn(fs, "readFile").mockImplementation((async (
      target: Parameters<typeof fs.readFile>[0],
      options?: Parameters<typeof fs.readFile>[1],
    ) => {
      if (!intercepted && String(target) === file) {
        intercepted = true;
        readEntered.resolve();
        await releaseRead.promise;
      }
      return realReadFile(target, options as never);
    }) as typeof fs.readFile);

    let connectedCount = 0;
    const controller = new RemoteConnectionController({
      file,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: workingAsyncSafeStorage,
      now: () => "2027-06-01T00:00:00Z",
      probe: async () => ({
        ok: true,
        app: "photos",
        version: "9.9.9",
        negotiatedProtocol: "TLSv1.3",
        certFingerprintSha256: "a".repeat(64),
      }),
      exchangeSession: async (cfg) => ({
        ok: true,
        app: "photos",
        cookiePath: "/photos/",
        cookies: [remoteTokenCookieDetails("photos", cfg.url, tokenA)],
        negotiatedProtocol: "TLSv1.3",
        certFingerprintSha256: "a".repeat(64),
      }),
      onConnected: () => {
        connectedCount += 1;
      },
      onUnreachable: () => undefined,
      onUseLocal: () => undefined,
    });

    try {
      const pendingA = controller.connect(configA);
      // Pause right inside enqueueWrite's fs.readFile before writeRemoteConnection runs!
      await readEntered.promise;
      controller.dispose();
      releaseRead.resolve();
      const resA = await pendingA;
      expect(resA.ok).toBe(false);
      if (!resA.ok) expect(resA.reasonCode).toBe("aborted");
      expect(connectedCount).toBe(0);

      // Disk record MUST NOT have been overwritten with version 9.9.9 or 2027-06-01!
      const persisted = await readRemoteConnection(file, "photos");
      expect(persisted.remote?.appVersion).toBe("1.0.0");
      expect(persisted.remote?.lastConnectedAt).toBe("2027-01-01T00:00:00Z");
    } finally {
      readSpy.mockRestore();
      controller.dispose();
    }
  });
});

describe("Finding 7 & Credential Hygiene: v2 schema, dual v1 migration, damaged-file preservation, 0600 writes, Linux basic_text refusal", () => {
  const token = "k".repeat(48);

  it("transparently migrates BOTH Core string v1 and Photos object v1 into minnex.remote-connection/2", async () => {
    const sealed = await sealRemoteToken(workingAsyncSafeStorage, token);
    const pin = "ab".repeat(32);

    // 1. Core v1 shape (string encryptedToken)
    const coreV1 = {
      format: REMOTE_CONNECTION_FORMAT_V1,
      mode: "remote",
      remote: {
        url: "https://core-host.example:8443/photos/",
        certPinSha256: pin,
        encryptedToken: sealed,
        friendlyName: "Core Host",
        lanIps: ["198.51.100.14"],
        vpnIps: ["100.64.1.2"],
        hardwareSummary: "macOS arm64",
        appVersion: "1.1.0",
        itemCount: 300,
        lastConnectedAt: "2026-12-31T00:00:00Z",
      },
    };
    const coreParsed = parseRemoteConnectionWithMeta(coreV1, "photos");
    expect(coreParsed.migratedFrom).toBe(REMOTE_CONNECTION_FORMAT_V1);
    expect(coreParsed.record.format).toBe(REMOTE_CONNECTION_FORMAT);
    expect(coreParsed.record.remote?.credential).toEqual({
      scheme: REMOTE_CREDENTIAL_SCHEME,
      backend: null,
      ciphertextBase64: sealed,
    });
    expect(await unsealRemoteCredential(workingAsyncSafeStorage, coreParsed.record.remote!.credential)).toBe(token);

    // 2. Photos v1 shape ({ scheme: "safeStorage", ciphertextBase64 } + sha256: prefix + empty optional strings)
    const photosV1File = remoteConnectionFilePath(path.join(dir, "photos-v1"));
    await fs.mkdir(path.dirname(photosV1File), { recursive: true });
    const photosV1 = {
      format: REMOTE_CONNECTION_FORMAT_V1,
      mode: "remote",
      remote: {
        url: "https://photos-host.example:8443/photos/",
        certPinSha256: `sha256:${pin.toUpperCase()}`,
        encryptedToken: {
          scheme: "safeStorage",
          ciphertextBase64: sealed,
        },
        friendlyName: "Photos Host",
        lanIps: ["198.51.100.20"],
        vpnIps: [],
        hardwareSummary: "",
        appVersion: "",
        itemCount: null,
        lastConnectedAt: null,
      },
    };
    await fs.writeFile(photosV1File, JSON.stringify(photosV1, null, 2), "utf8");

    const state = await readRemoteConnectionState(photosV1File, "photos");
    expect(state.status).toBe("ok");
    if (state.status === "ok") {
      expect(state.migratedFrom).toBe(REMOTE_CONNECTION_FORMAT_V1);
      expect(state.record.format).toBe(REMOTE_CONNECTION_FORMAT);
      expect(state.record.remote?.certPinSha256).toBe(pin);
      expect(state.record.remote?.credential).toEqual({
        scheme: REMOTE_CREDENTIAL_SCHEME,
        backend: null,
        ciphertextBase64: sealed,
      });
      expect(state.record.remote?.hardwareSummary).toBeNull();
      expect(await unsealRemoteCredential(workingSyncSafeStorage, state.record.remote!.credential)).toBe(token);

      // Next save writes canonical minnex.remote-connection/2 to disk.
      await writeRemoteConnection(photosV1File, state.record, "photos");
      const rawSaved = JSON.parse(await fs.readFile(photosV1File, "utf8")) as Record<string, unknown>;
      expect(rawSaved.format).toBe(REMOTE_CONNECTION_FORMAT);
    }
  });

  it("distinguishes missing vs damaged state, preserves damaged files untouched, and archives to .corrupt-<UTC> at 0600 on explicit recovery", async () => {
    const missingFile = remoteConnectionFilePath(path.join(dir, "missing-state"));
    const missingState = await readRemoteConnectionState(missingFile, "photos");
    expect(missingState).toEqual({
      status: "missing",
      path: missingFile,
      record: { format: REMOTE_CONNECTION_FORMAT, mode: "local", remote: null },
    });

    // Damaged JSON: preserved untouched, readRemoteConnection throws (never silently falls back to local!).
    const damagedDir = path.join(dir, "damaged-state");
    await fs.mkdir(damagedDir, { recursive: true });
    const damagedFile = remoteConnectionFilePath(damagedDir);
    const corruptPayload = '{ "format": "minnex.remote-connection/2", "mode": "remote", CORRUPT';
    await fs.writeFile(damagedFile, corruptPayload, "utf8");

    const damagedState = await readRemoteConnectionState(damagedFile, "photos");
    expect(damagedState.status).toBe("damaged");
    if (damagedState.status === "damaged") {
      expect(damagedState.path).toBe(damagedFile);
      expect(damagedState.code).toBe("invalid_json");
      expect(damagedState.reason).toContain("not valid JSON");
      const html = damagedRemotePageHtml({
        productName: "Minnex Photos",
        filePath: damagedState.path,
        reason: damagedState.reason,
      });
      expect(DAMAGED_REMOTE_URL).toBe("minnex-shell://app/damaged-remote");
      expect(html).toContain("Nothing was deleted.");
      expect(html).toContain("archiveDamagedRemoteAndUseLocal");

      // Verify damaged-remote page script locks all buttons on click to prevent double-archival.
      const scriptMatch = /<script>([\s\S]*?)<\/script>/.exec(html);
      expect(scriptMatch).not.toBeNull();
      const buttons: Record<string, { disabled: boolean; click?: () => void; addEventListener: (ev: string, fn: () => void) => void }> = {};
      for (const id of ["retry", "change-connection", "use-local"]) {
        buttons[id] = {
          disabled: false,
          addEventListener(_ev, fn) {
            this.click = fn;
          },
        };
      }
      const statusEl = { textContent: "", dataset: { fallback: "That action did not finish." } };
      const pendingArchive = deferred<boolean>();
      let archiveCalls = 0;
      vm.runInNewContext(scriptMatch![1]!, {
        window: {
          minnexShell: {
            retryRemote: async () => true,
            changeConnection: async () => true,
            archiveDamagedRemoteAndUseLocal: () => {
              archiveCalls += 1;
              return pendingArchive.promise;
            },
          },
        },
        document: {
          getElementById: (id: string) => (id === "status" ? statusEl : (buttons[id] ?? null)),
        },
      });
      buttons["use-local"]!.click!();
      expect(archiveCalls).toBe(1);
      expect(buttons["use-local"]!.disabled).toBe(true);
      expect(buttons["retry"]!.disabled).toBe(true);
      expect(buttons["change-connection"]!.disabled).toBe(true);
      pendingArchive.resolve(false);
      await new Promise((r) => setTimeout(r, 10));
      expect(buttons["use-local"]!.disabled).toBe(false);
      expect(statusEl.textContent).toBe("That action did not finish.");
    }
    // File was NOT modified or deleted!
    expect(await fs.readFile(damagedFile, "utf8")).toBe(corruptPayload);
    await expect(readRemoteConnection(damagedFile, "photos")).rejects.toThrow(/not valid JSON/);

    // Unseal failure on a schema-valid v2 file ALSO reports damaged without overwriting the file!
    const unsealDir = path.join(dir, "unseal-damaged");
    const unsealFile = remoteConnectionFilePath(unsealDir);
    const validCfg = await makeRemoteConfig("https://studio.example:8443/photos/", "Studio", token);
    await writeRemoteConnection(unsealFile, { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: validCfg }, "photos");
    const originalUnsealBytes = await fs.readFile(unsealFile, "utf8");
    const brokenStorage: AsyncSafeStorage = {
      ...workingAsyncSafeStorage,
      decryptStringAsync: async () => {
        throw new Error("Keychain item corrupted");
      },
    };
    const unsealState = await readRemoteConnectionState(unsealFile, "photos", { safeStorage: brokenStorage });
    expect(unsealState.status).toBe("damaged");
    if (unsealState.status === "damaged") {
      expect(unsealState.code).toBe("unseal_failed");
      expect(unsealState.reason).toContain("Keychain item corrupted");
    }
    expect(await fs.readFile(unsealFile, "utf8")).toBe(originalUnsealBytes);

    // Explicit user recovery archives to .corrupt-<UTC> at mode 0600 and writes clean v2 local mode at mode 0600.
    const recovery = await archiveDamagedRemoteConnectionAndUseLocal(
      damagedFile,
      "photos",
      () => new Date("2027-01-02T03:04:05Z"),
    );
    expect(recovery.archivedPath).toBe(`${damagedFile}.corrupt-20270102T030405Z`);
    expect(await fs.readFile(recovery.archivedPath, "utf8")).toBe(corruptPayload);
    expect(recovery.record).toEqual({ format: REMOTE_CONNECTION_FORMAT, mode: "local", remote: null });
    expect(await readRemoteConnection(damagedFile, "photos")).toEqual(recovery.record);

    if (process.platform !== "win32") {
      const archivedStat = await fs.stat(recovery.archivedPath);
      const freshStat = await fs.stat(damagedFile);
      const parentStat = await fs.stat(damagedDir);
      expect(archivedStat.mode & 0o777).toBe(0o600);
      expect(freshStat.mode & 0o777).toBe(0o600);
      expect(parentStat.mode & 0o777).toBe(0o700);

      // Unreadable EACCES damaged file (mode 0000): preserved via rename fallback and replaced with clean 0600 local v2.
      if (process.getuid?.() !== 0) {
        const eaccesDir = path.join(dir, "eacces-state");
        await fs.mkdir(eaccesDir, { recursive: true, mode: 0o700 });
        const eaccesFile = remoteConnectionFilePath(eaccesDir);
        const secretDamaged = '{"corrupt": true';
        await fs.writeFile(eaccesFile, secretDamaged, { mode: 0o600 });
        await fs.chmod(eaccesFile, 0o000);
        try {
          const unreadableState = await readRemoteConnectionState(eaccesFile, "photos");
          expect(unreadableState.status).toBe("damaged");
          if (unreadableState.status === "damaged") {
            expect(unreadableState.code).toBe("read_error");
          }
          const eaccesRecovery = await archiveDamagedRemoteConnectionAndUseLocal(
            eaccesFile,
            "photos",
            () => new Date("2027-01-02T04:05:06Z"),
          );
          expect(eaccesRecovery.archivedPath).toBe(`${eaccesFile}.corrupt-20270102T040506Z`);
          expect((await fs.stat(eaccesRecovery.archivedPath)).mode & 0o777).toBe(0o600);
          expect(await fs.readFile(eaccesRecovery.archivedPath, "utf8")).toBe(secretDamaged);
          expect(await readRemoteConnection(eaccesFile, "photos")).toEqual({
            format: REMOTE_CONNECTION_FORMAT,
            mode: "local",
            remote: null,
          });
          expect((await fs.stat(eaccesFile)).mode & 0o777).toBe(0o600);
        } finally {
          await fs.chmod(eaccesFile, 0o600).catch(() => undefined);
        }
      }
    }
  });

  it("writes remote-connection.json atomically at POSIX mode 0600 inside a 0700 directory", async () => {
    const stateDir = path.join(dir, "private-state");
    const file = remoteConnectionFilePath(stateDir);
    const config = await makeRemoteConfig("https://studio.example:8443/photos/", "Studio", token);
    await writeRemoteConnection(file, { format: REMOTE_CONNECTION_FORMAT, mode: "remote", remote: config }, "photos");

    if (process.platform !== "win32") {
      const fileStat = await fs.stat(file);
      const dirStat = await fs.stat(stateDir);
      expect(fileStat.mode & 0o777).toBe(0o600);
      expect(dirStat.mode & 0o777).toBe(0o700);
    }
  });

  it("refuses persistent remote token storage on Linux when safeStorage reports basic_text while permitting session-only connection", async () => {
    const linuxBasicTextStorage: SyncSafeStorage = {
      // Electron on Linux returns isEncryptionAvailable() === true even under basic_text!
      isEncryptionAvailable: () => true,
      getSelectedStorageBackend: () => "basic_text",
      encryptString: (plain) => Buffer.from(plain, "utf8"),
      decryptString: (buf) => buf.toString("utf8"),
    };

    const status = await inspectSafeStorageBackend(linuxBasicTextStorage, "linux");
    expect(status.persistentAllowed).toBe(false);
    expect(status.code).toBe("insecure_storage_backend");
    expect(status.backend).toBe("basic_text");

    let thrown: unknown = null;
    try {
      await sealRemoteCredential(linuxBasicTextStorage, token, { platform: "linux" });
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(InsecureStorageBackendError);
    expect((thrown as InsecureStorageBackendError).code).toBe("insecure_storage_backend");

    await expect(sealRemoteToken(linuxBasicTextStorage, token, { platform: "linux" })).rejects.toThrow(/basic_text/);

    // Session-only in-memory connection works without writing any token or state file to disk!
    const sessionFile = remoteConnectionFilePath(path.join(dir, "session-only"));
    const connectedUrls: string[] = [];
    const controller = new RemoteConnectionController({
      file: sessionFile,
      app: "photos",
      productName: "Minnex Photos",
      safeStorage: linuxBasicTextStorage,
      platform: "linux",
      probe: async (_cfg, opts) => {
        expect(opts?.bearerToken).toBe(token);
        return {
          ok: true,
          app: "photos",
          version: "1.4.0",
          negotiatedProtocol: "TLSv1.3",
          certFingerprintSha256: "c".repeat(64),
        };
      },
      exchangeSession: async (cfg, bearer) => {
        expect(bearer).toBe(token);
        return {
          ok: true,
          app: "photos",
          cookiePath: "/photos/",
          cookies: [remoteTokenCookieDetails("photos", cfg.url, bearer)],
          negotiatedProtocol: "TLSv1.3",
          certFingerprintSha256: "c".repeat(64),
        };
      },
      onConnected: ({ config }) => {
        connectedUrls.push(config.url);
      },
      onUnreachable: () => undefined,
      onUseLocal: () => undefined,
    });

    const res = await controller.connectSessionOnly(
      {
        url: "https://studio.example:8443/photos/",
        certPinSha256: "c".repeat(64),
        friendlyName: "Studio Linux",
        lanIps: ["198.51.100.30"],
        vpnIps: [],
      },
      token,
    );
    expect(res.ok).toBe(true);
    expect(connectedUrls).toEqual(["https://studio.example:8443/photos/"]);
    // Zero files written to disk during session-only connection!
    const diskState = await readRemoteConnectionState(sessionFile, "photos");
    expect(diskState.status).toBe("missing");
    controller.dispose();
  });
});
