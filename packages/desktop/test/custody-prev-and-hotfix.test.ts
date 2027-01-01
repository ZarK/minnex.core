import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { main as cliMain } from "../src/cli.js";
import {
  clearPendingMigrationUpdate,
  macPrevFallbackPath,
  packageManagerDowngradeCommand,
  packageManagerUpgradeCommand,
  prevBinaryPath,
  prunePrevBinary,
  readPendingMigrationUpdate,
  restorePrevBinary,
  retainPrevBinary,
  writePendingMigrationUpdate,
} from "../src/prev-binary.js";
import {
  applyOutOfBandNodeSecurityUpdate,
  installServices,
  installedVersions,
  pinServices,
  serviceTarget,
  stageServices,
} from "../src/services.js";
import {
  exportHybridPublicKeys,
  generateHybridKeyPair,
  isNativeMlDsa65Supported,
  signReleaseCertificate,
  signRevocationList,
  signUpdateFeed,
  verifyFeed,
  zeroHybridPrivateKeys,
} from "../src/update-crypto.js";

const HAS_NATIVE_PQC = isNativeMlDsa65Supported();
import type { ColdRootTrustAnchor } from "../src/update-keys.js";
import {
  KEY_REVOCATION_FORMAT,
  RELEASE_MANIFEST_FORMAT,
  SIGNING_CERT_FORMAT,
  UPDATE_FEED_FORMAT,
  type UpdateFeedDocumentUnsigned,
} from "../src/update-schemas.js";
import {
  OP_KEYCHAIN_ACCOUNT,
  OP_KEYCHAIN_SERVICE,
  SCRYPT_DEFAULT_N,
  buildInteractiveOpEnv,
  clearOpServiceAccountToken,
  decryptOfflineKeyBundle,
  encryptOfflineKeyBundle,
  loadOpServiceAccountToken,
  loadReleaseSigningKeys,
  provisionUpdateKeys,
  revokeSigningKey,
  signReleaseFeed,
  storeOpServiceAccountToken,
  withSigningKeys,
  type CustodyExecOptions,
  type CustodyExecResult,
  type CustodyExecRunner,
} from "../src/update-signing-custody.js";

const scratchDirs: string[] = [];
function scratch(prefix = "minnex-p1b-"): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  scratchDirs.push(dir);
  return dir;
}

afterAll(() => {
  for (const dir of scratchDirs) rmSync(dir, { recursive: true, force: true });
});

describe("3-tier anti-deadlock 1Password custody & Tier C offline vault", () => {
  it("stores, loads, and clears OP_SERVICE_ACCOUNT_TOKEN across macOS Keychain, Windows DPAPI, and Linux 0600 file", async () => {
    // 1. macOS Keychain (mocked exec runner, never touches real Keychain)
    const macCalls: Array<{ cmd: string; args: readonly string[] }> = [];
    const macExec: CustodyExecRunner = async (cmd, args) => {
      macCalls.push({ cmd, args });
      if (args[0] === "find-generic-password") return { stdout: "ops_mac_secret_token\n", stderr: "", exitCode: 0 };
      return { stdout: "", stderr: "", exitCode: 0 };
    };
    await storeOpServiceAccountToken("ops_mac_secret_token", { platform: "darwin", env: {}, exec: macExec });
    expect(macCalls[0]).toEqual({
      cmd: "security",
      args: ["add-generic-password", "-U", "-s", OP_KEYCHAIN_SERVICE, "-a", OP_KEYCHAIN_ACCOUNT, "-w", "ops_mac_secret_token"],
    });
    expect(await loadOpServiceAccountToken({ platform: "darwin", env: {}, exec: macExec })).toBe("ops_mac_secret_token");
    expect(await clearOpServiceAccountToken({ platform: "darwin", env: {}, exec: macExec })).toBe(true);

    // 2. Windows DPAPI (mocked exec runner: token MUST pass in env, never argv!)
    const winCalls: Array<{ cmd: string; args: readonly string[]; env?: NodeJS.ProcessEnv }> = [];
    const winExec: CustodyExecRunner = async (cmd, args, opts) => {
      winCalls.push({ cmd, args, env: opts?.env });
      if (args.some((a) => a.includes("Unprotect"))) return { stdout: "ops_win_dpapi_token", stderr: "", exitCode: 0 };
      return { stdout: "", stderr: "", exitCode: 0 };
    };
    const winEnv = { LOCALAPPDATA: "C:\\Users\\ada\\AppData\\Local" };
    const storedWin = await storeOpServiceAccountToken("ops_win_dpapi_token", { platform: "win32", env: winEnv, exec: winExec });
    expect(storedWin.location).toBe("C:\\Users\\ada\\AppData\\Local\\Minnex\\Signing\\op-token.dpapi");
    expect(winCalls[0]!.cmd).toBe("powershell.exe");
    expect(winCalls[0]!.args.join(" ")).toContain("ProtectedData]::Protect");
    expect(winCalls[0]!.args.join(" ")).not.toContain("ops_win_dpapi_token");
    expect(winCalls[0]!.env?.MINNEX_OP_TOKEN_INPUT).toBe("ops_win_dpapi_token");
    expect(await loadOpServiceAccountToken({ platform: "win32", env: winEnv, exec: winExec })).toBe("ops_win_dpapi_token");

    // 3. Linux 0600 XDG config (real scratch filesystem, refuses loose permissions)
    if (process.platform !== "win32") {
      const xdg = scratch("minnex-xdg-");
      const linEnv = { XDG_CONFIG_HOME: xdg };
      const storedLin = await storeOpServiceAccountToken("ops_linux_token", { platform: "linux", env: linEnv });
      expect(storedLin.location).toBe(path.join(xdg, "minnex-signing", "op-token"));
      expect(statSync(storedLin.location).mode & 0o777).toBe(0o600);
      expect(await loadOpServiceAccountToken({ platform: "linux", env: linEnv })).toBe("ops_linux_token");
      chmodSync(storedLin.location, 0o644);
      await expect(loadOpServiceAccountToken({ platform: "linux", env: linEnv })).rejects.toThrow(/0600/);
      expect(await clearOpServiceAccountToken({ platform: "linux", env: linEnv })).toBe(true);
      expect(existsSync(storedLin.location)).toBe(false);
    }
  });

  it.runIf(HAS_NATIVE_PQC)("encrypts and decrypts Tier C offline key bundles with AES-256-GCM + scrypt (N=131072, r=8, p=1) and fails closed on wrong passphrase or tamper", () => {
    const pair = generateHybridKeyPair();
    const pub = exportHybridPublicKeys(pair);
    try {
      const bundle = encryptOfflineKeyBundle(
        {
          tier: "release-signing",
          keyId: "release-2027-v1",
          ed25519PrivatePkcs8Base64: pair.ed25519PrivatePkcs8Der.toString("base64"),
          mldsa65PrivatePkcs8Base64: pair.mldsa65PrivatePkcs8Der.toString("base64"),
          publicKeys: pub,
          createdAt: "2027-01-01T00:00:00Z",
        },
        "correct-horse-battery-staple",
      );
      expect(bundle.format).toBe("minnex.encrypted-key-bundle/1");
      expect(bundle.tier).toBe("release-signing");
      expect(bundle.aad).toBe("minnex.encrypted-key-bundle/1\0release-signing\0release-2027-v1");
      expect(bundle.kdf.N).toBe(SCRYPT_DEFAULT_N);
      expect(bundle.kdf.r).toBe(8);
      expect(bundle.kdf.p).toBe(1);
      expect(bundle.kdf.keyLengthBytes).toBe(32);
      expect(Buffer.from(bundle.kdf.saltBase64, "base64").length).toBe(32);
      expect(Buffer.from(bundle.cipher.ivBase64, "base64").length).toBe(12);
      expect(Buffer.from(bundle.authTagBase64, "base64").length).toBe(16);

      const decrypted = decryptOfflineKeyBundle(bundle, "correct-horse-battery-staple");
      expect(decrypted.keyId).toBe("release-2027-v1");
      expect(decrypted.ed25519PrivatePkcs8Base64).toBe(pair.ed25519PrivatePkcs8Der.toString("base64"));

      // Wrong passphrase fails closed.
      expect(() => decryptOfflineKeyBundle(bundle, "wrong-passphrase-123")).toThrow(/Failed to decrypt/);

      // Tampered keyId/AAD fails closed.
      expect(() => decryptOfflineKeyBundle({ ...bundle, keyId: "release-2027-v2" }, "correct-horse-battery-staple")).toThrow(/AAD/);

      // Tampered ciphertext fails GCM auth tag check.
      const ct = Buffer.from(bundle.ciphertextBase64, "base64");
      ct[0] = ct[0]! ^ 0xff;
      expect(() =>
        decryptOfflineKeyBundle({ ...bundle, ciphertextBase64: ct.toString("base64") }, "correct-horse-battery-staple"),
      ).toThrow(/Failed to decrypt/);
    } finally {
      zeroHybridPrivateKeys(pair);
    }
  });

  it.runIf(HAS_NATIVE_PQC)("loads keys via Tier A (service account in env only), falls back cleanly to Tier B (anti-deadlock env strip) on Tier A failure, and zeroes buffers in finally", async () => {
    const dir = scratch("minnex-3tier-");
    const provisioned = provisionUpdateKeys({
      outDir: dir,
      offlineVaultPassphrase: "test-passphrase-vault",
      scryptN: 16384,
      now: new Date("2027-01-01T00:00:00Z"),
    });
    const relPayload = decryptOfflineKeyBundle(
      JSON.parse(readFileSync(provisioned.files.releaseVault, "utf8")),
      "test-passphrase-vault",
    );

    const invocations: Array<{ args: readonly string[]; hasServiceToken: boolean; hasConnectHost: boolean }> = [];
    const makeFakeOp = (rejectServiceToken: boolean): CustodyExecRunner => async (_cmd, args, opts?: CustodyExecOptions): Promise<CustodyExecResult> => {
      const env = opts?.env ?? {};
      const hasServiceToken = typeof env.OP_SERVICE_ACCOUNT_TOKEN === "string" && env.OP_SERVICE_ACCOUNT_TOKEN.length > 0;
      const hasConnectHost = typeof env.OP_CONNECT_HOST === "string" && env.OP_CONNECT_HOST.length > 0;
      invocations.push({ args, hasServiceToken, hasConnectHost });

      // Token must NEVER appear in argv.
      expect(args.join(" ")).not.toContain("ops_expired_token");
      expect(args.join(" ")).not.toContain("ops_valid_token");

      if (hasServiceToken && rejectServiceToken) {
        return { stdout: "", stderr: "401 Unauthorized: service account token revoked", exitCode: 1 };
      }
      const ref = args[1] ?? "";
      if (ref.endsWith("/ed25519_pkcs8_b64")) return { stdout: relPayload.ed25519PrivatePkcs8Base64, stderr: "", exitCode: 0 };
      if (ref.endsWith("/mldsa65_pkcs8_b64")) return { stdout: relPayload.mldsa65PrivatePkcs8Base64, stderr: "", exitCode: 0 };
      if (ref.endsWith("/certificate_json")) return { stdout: JSON.stringify(provisioned.signingCert), stderr: "", exitCode: 0 };
      return { stdout: "", stderr: "not found", exitCode: 1 };
    };

    // Tier A succeeds when valid service account token is present in env.
    let capturedEdBuf: Buffer | null = null;
    let capturedDsaBuf: Buffer | null = null;
    await withSigningKeys(
      {
        env: { OP_SERVICE_ACCOUNT_TOKEN: "ops_valid_token" },
        exec: makeFakeOp(false),
        interactive: false,
      },
      async (loaded) => {
        expect(loaded.tier).toBe("A");
        expect(loaded.signingCert?.keyId).toBe("release-2027-v1");
        capturedEdBuf = loaded.privateKeys.ed25519PrivatePkcs8Der;
        capturedDsaBuf = loaded.privateKeys.mldsa65PrivatePkcs8Der;
        expect(capturedEdBuf.some((b) => b !== 0)).toBe(true);
      },
    );
    // Private key buffers MUST be zeroed after withSigningKeys finishes!
    expect(capturedEdBuf!.every((b) => b === 0)).toBe(true);
    expect(capturedDsaBuf!.every((b) => b === 0)).toBe(true);

    // Tier A fails (revoked token) -> Anti-Deadlock Tier B strips OP_SERVICE_ACCOUNT_TOKEN & OP_CONNECT_*!
    invocations.length = 0;
    const tierBLoaded = await loadReleaseSigningKeys({
      env: {
        OP_SERVICE_ACCOUNT_TOKEN: "ops_expired_token",
        OP_CONNECT_HOST: "https://connect.local",
        OP_CONNECT_TOKEN: "connect_tok",
        PATH: process.env.PATH,
      },
      exec: makeFakeOp(true),
      interactive: true,
    });
    expect(tierBLoaded.tier).toBe("B");
    tierBLoaded.zero();
    // First call was Tier A (had token), subsequent calls were Tier B (both token AND OP_CONNECT_* stripped!).
    expect(invocations[0]!.hasServiceToken).toBe(true);
    expect(invocations[1]!.hasServiceToken).toBe(false);
    expect(invocations[1]!.hasConnectHost).toBe(false);

    const stripped = buildInteractiveOpEnv({
      OP_SERVICE_ACCOUNT_TOKEN: "secret",
      OP_CONNECT_HOST: "http://x",
      OP_CONNECT_TOKEN: "tok",
      HOME: "/home/ada",
    });
    expect(stripped.OP_SERVICE_ACCOUNT_TOKEN).toBeUndefined();
    expect(stripped.OP_CONNECT_HOST).toBeUndefined();
    expect(stripped.OP_CONNECT_TOKEN).toBeUndefined();
    expect(stripped.HOME).toBe("/home/ada");

    // Non-interactive with failing Tier A fails loudly without hanging.
    await expect(
      loadReleaseSigningKeys({
        env: { OP_SERVICE_ACCOUNT_TOKEN: "ops_expired_token" },
        exec: makeFakeOp(true),
        interactive: false,
      }),
    ).rejects.toThrow(/non-interactive/);

    // Tier C offline vault bypasses `op` completely (exec is never called).
    const neverExec: CustodyExecRunner = async () => {
      throw new Error("op must never be called in Tier C offline mode");
    };
    const tierC = await loadReleaseSigningKeys({
      offlineVaultPath: provisioned.files.releaseVault,
      passphrase: "test-passphrase-vault",
      exec: neverExec,
    });
    expect(tierC.tier).toBe("C");
    expect(tierC.keyId).toBe("release-2027-v1");
    tierC.zero();
  });

  it.runIf(HAS_NATIVE_PQC)("executes full provision -> sign-release -> revoke-signing-key flow via Tier C offline vault and CLI", async () => {
    const dir = scratch("minnex-ceremony-");
    const keysDir = path.join(dir, "keys");
    const pass = "ceremony-offline-passphrase";

    expect(
      await cliMain(["provision-update-keys", "--out", keysDir, "--root-key-id", "root-2027-v1", "--release-key-id", "release-2027-v1", "--passphrase", pass]),
    ).toBe(0);
    expect(existsSync(path.join(keysDir, "cold", "root-2027-v1.enc.json"))).toBe(true);
    expect(existsSync(path.join(keysDir, "release", "release-2027-v1.enc.json"))).toBe(true);
    const rootAnchor = JSON.parse(readFileSync(path.join(keysDir, "root-anchor.public.json"), "utf8")) as ColdRootTrustAnchor;

    const unsignedFeed: Omit<UpdateFeedDocumentUnsigned, "signingCert"> = {
      format: UPDATE_FEED_FORMAT,
      app: "photos",
      feedSequence: 1,
      publishedAt: new Date(Date.now() + 60_000).toISOString(),
      revocationsUrl: "https://minnex.app/updates/revocations.json",
      channels: {
        latest: {
          version: "0.9.8",
          artifacts: {
            "win-x64:nsis": {
              filename: "Minnex.Photos-0.9.8-windows-x64.exe",
              url: "https://minnex.app/updates/photos/download/0.9.8/Minnex.Photos-0.9.8-windows-x64.exe",
              sizeBytes: 1234,
              sha256: "b".repeat(64),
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
          releasedAt: new Date(Date.now() + 60_000).toISOString(),
          category: "recommended",
          platforms: ["all"],
          summary: "Adds faster catalog search for large libraries.",
          wireProtocolVersion: 2,
        },
      ],
    };

    const signedPath = path.join(dir, "minnex-update.json");
    const signed = await signReleaseFeed({
      unsignedFeed,
      sha256SumsText: `${"b".repeat(64)}  Minnex.Photos-0.9.8-windows-x64.exe\n`,
      minFeedSequence: 1,
      trustAnchors: [rootAnchor],
      outFile: signedPath,
      custody: {
        offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"),
        passphrase: pass,
      },
    });
    expect(signed.tier).toBe("C");
    expect(existsSync(`${signedPath}.sig`)).toBe(true);
    expect(verifyFeed(signed.feed, { expectedApp: "photos", trustAnchors: [rootAnchor] }).ok).toBe(true);

    // Revoking the release key increments revocations sequence 1 -> 2 and invalidates the signed feed!
    const prevRev = JSON.parse(readFileSync(path.join(keysDir, "revocations.json"), "utf8"));
    const revoked = await revokeSigningKey({
      previousRevocations: prevRev,
      issuerRootKeyId: "root-2027-v1",
      keyIdToRevoke: "release-2027-v1",
      reason: "key_compromise",
      trustAnchors: [rootAnchor],
      outFile: path.join(dir, "revocations.next.json"),
      custody: {
        offlineVaultPath: path.join(keysDir, "cold", "root-2027-v1.enc.json"),
        passphrase: pass,
      },
    });
    expect(revoked.revocations.sequence).toBe(2);
    const verifyAfterRevoke = verifyFeed(signed.feed, {
      expectedApp: "photos",
      trustAnchors: [rootAnchor],
      revocations: revoked.revocations,
      minRevocationSequence: 2,
    });
    expect(verifyAfterRevoke.ok).toBe(false);
    if (!verifyAfterRevoke.ok) expect(verifyAfterRevoke.code).toBe("release_key_revoked");
  });
});

describe(".prev binary retention & < 1 s offline atomic restore", () => {
  it("computes canonical .prev paths across platforms and OS package downgrade commands", () => {
    expect(prevBinaryPath({ platform: "win32", activePath: "C:\\Local\\Minnex\\Programs\\Photos", installKind: "nsis" })).toBe(
      "C:\\Local\\Minnex\\Programs\\Photos.prev",
    );
    expect(prevBinaryPath({ platform: "darwin", activePath: "/Applications/Minnex Photos.app", installKind: "mac-zip" })).toBe(
      "/Applications/.Minnex Photos.app.prev",
    );
    expect(prevBinaryPath({ platform: "linux", activePath: "/home/ada/Apps/Minnex.Photos.AppImage", installKind: "appimage" })).toBe(
      "/home/ada/Apps/Minnex.Photos.AppImage.prev",
    );
    expect(prevBinaryPath({ platform: "linux", activePath: "/opt/minnex/photos", installKind: "deb" })).toBeNull();
    expect(prevBinaryPath({ platform: "linux", activePath: "/var/services/node", installKind: "service" })).toBe(
      "/var/services/node.prev",
    );

    expect(packageManagerUpgradeCommand("deb", "minnex-photos")).toBe("sudo apt update && sudo apt install --only-upgrade minnex-photos");
    expect(packageManagerUpgradeCommand("rpm", "minnex-photos")).toBe("sudo dnf upgrade minnex-photos");
    expect(packageManagerUpgradeCommand("pacman", "minnex-photos")).toBe("sudo pacman -Syu minnex-photos");
    expect(packageManagerDowngradeCommand("deb", "minnex-photos", "0.9.7")).toBe("sudo apt install minnex-photos=0.9.7");
    expect(packageManagerDowngradeCommand("rpm", "minnex-photos", "0.9.7")).toBe("sudo dnf downgrade minnex-photos-0.9.7");
    expect(packageManagerDowngradeCommand("pacman", "minnex-photos", "0.9.7")).toContain("minnex-photos-0.9.7");
  });

  it("retains and restores binaries atomically in < 1 s, handles macOS EACCES fallback to <state>/app-prev/, and recovers from mid-swap failure", () => {
    const dir = scratch("minnex-prev-");
    const stateDir = path.join(dir, "state");

    // 1. Directory install (Windows/macOS bundle) retain -> upgrade -> atomic restore.
    const appDir = path.join(dir, "Minnex Photos.app");
    mkdirSync(path.join(appDir, "Contents"), { recursive: true });
    writeFileSync(path.join(appDir, "Contents", "version.txt"), "0.9.7");

    const retained = retainPrevBinary({ platform: "darwin", activePath: appDir, stateDir, installKind: "mac-zip" });
    expect(retained.retained).toBe(true);
    expect(retained.prevPath).toBe(path.join(dir, ".Minnex Photos.app.prev"));
    expect(existsSync(appDir)).toBe(false);

    // Simulate new broken v0.9.8 installed into appDir.
    mkdirSync(path.join(appDir, "Contents"), { recursive: true });
    writeFileSync(path.join(appDir, "Contents", "version.txt"), "0.9.8-broken");

    writePendingMigrationUpdate(stateDir, {
      app: "photos",
      fromVersion: "0.9.7",
      toVersion: "0.9.8",
      activeBinaryPath: appDir,
      prevBinaryPath: retained.prevPath,
      installKind: "mac-zip",
      createdAt: "2027-01-15T00:00:00Z",
    });
    expect(readPendingMigrationUpdate(stateDir)?.fromVersion).toBe("0.9.7");

    const restored = restorePrevBinary({ platform: "darwin", activePath: appDir, prevPath: retained.prevPath!, installKind: "mac-zip" });
    expect(restored.restored).toBe(true);
    expect(restored.elapsedMs).toBeLessThan(1000);
    expect(readFileSync(path.join(appDir, "Contents", "version.txt"), "utf8")).toBe("0.9.7");
    expect(existsSync(retained.prevPath!)).toBe(false);
    clearPendingMigrationUpdate(stateDir);
    expect(readPendingMigrationUpdate(stateDir)).toBeNull();

    // 2. macOS EACCES fallback to <state>/app-prev/<App>.app
    let attempts = 0;
    const macFallback = retainPrevBinary({
      platform: "darwin",
      activePath: appDir,
      stateDir,
      installKind: "mac-zip",
      renameFn: (from, to) => {
        attempts++;
        if (attempts === 1) {
          const err = new Error("EACCES") as NodeJS.ErrnoException;
          err.code = "EACCES";
          throw err;
        }
        renameSync(from, to);
      },
    });
    expect(macFallback.usedFallbackPath).toBe(true);
    expect(macFallback.prevPath).toBe(macPrevFallbackPath(stateDir, appDir));
    expect(prunePrevBinary(macFallback.prevPath)).toBe(true);

    // 3. Crash-safe restore rollback when second rename throws (activePath must stay intact!).
    const activeBin = path.join(dir, "Minnex.Photos.AppImage");
    const prevBin = `${activeBin}.prev`;
    writeFileSync(activeBin, "v2");
    writeFileSync(prevBin, "v1");
    let step = 0;
    expect(() =>
      restorePrevBinary({
        platform: "linux",
        activePath: activeBin,
        prevPath: prevBin,
        installKind: "appimage",
        renameFn: (from, to) => {
          step++;
          if (step === 2) throw new Error("simulated EIO on second rename");
          renameSync(from, to);
        },
      }),
    ).toThrow(/simulated EIO/);
    expect(readFileSync(activeBin, "utf8")).toBe("v2");
    expect(readFileSync(prevBin, "utf8")).toBe("v1");
  });
});

describe("Out-of-band hybrid-PQC-verified Minnex.Node security hot-swap", () => {
  function makeNodeArchive(archivesDir: string, version: string, target: string): { archive: string; sha256: string; bytes: Buffer } {
    const work = scratch("minnex-node-pkg-");
    const topName = `minnex-node-${version}-${target}`;
    const folder = path.join(work, topName);
    mkdirSync(folder, { recursive: true });
    const binName = process.platform === "win32" ? "minnex-node.exe" : "minnex-node";
    writeFileSync(path.join(folder, binName), `#!/bin/sh\necho node-${version}\n`, { mode: 0o755 });
    writeFileSync(
      path.join(folder, "service.json"),
      JSON.stringify({ format: "minnex.service/1", app: "node", version, command: binName, args: [] }, null, 2),
    );
    const archive = `${topName}.tar.gz`;
    const outPath = path.join(archivesDir, archive);
    const tar = process.platform === "win32" ? path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe") : "tar";
    const res = spawnSync(tar, ["-czf", outPath, "-C", work, topName], { encoding: "utf8" });
    if (res.status !== 0) throw new Error(`tar failed: ${res.stderr}`);
    const bytes = readFileSync(outPath);
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    writeFileSync(
      path.join(archivesDir, `${topName}.json`),
      JSON.stringify({ app: "node", version, target, archive, sha256 }, null, 2),
    );
    return { archive, sha256, bytes };
  }

  it.runIf(HAS_NATIVE_PQC)("hot-swaps installed Minnex.Node on a dual-PQC-signed security feed, retains node.prev, and rejects tampering/revocations", async () => {
    const target = serviceTarget();
    const dir = scratch("minnex-hotfix-");
    const servicesDir = path.join(dir, "services");
    const archivesDir = path.join(dir, "archives");
    const resourcesDir = path.join(dir, "resources");
    const fakeProgram = path.join(dir, "MinnexPhotos");
    mkdirSync(archivesDir, { recursive: true });
    writeFileSync(fakeProgram, "app");

    // Install initial carried node 0.9.1
    makeNodeArchive(archivesDir, "0.9.1", target);
    const pinsFile = path.join(dir, "services.json");
    pinServices({ from: archivesDir, file: pinsFile });
    stageServices({ pins: pinsFile, from: archivesDir, target, out: path.join(resourcesDir, "services") });
    await installServices({
      services: servicesDir,
      resources: resourcesDir,
      client: { app: "photos", productName: "Minnex Photos", version: "0.9.1", program: fakeProgram },
    });
    expect(installedVersions(servicesDir, "node")).toEqual(["0.9.1"]);

    // Prepare dual-PQC-signed node 0.9.2 security hotfix
    const v092 = makeNodeArchive(archivesDir, "0.9.2", target);
    const rootPair = generateHybridKeyPair();
    const releasePair = generateHybridKeyPair();
    try {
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
      const feed = signUpdateFeed(
        {
          format: UPDATE_FEED_FORMAT,
          app: "node",
          feedSequence: 2,
          publishedAt: "2027-02-01T00:00:00Z",
          revocationsUrl: "https://minnex.app/updates/revocations.json",
          channels: {
            latest: {
              version: "0.9.2",
              artifacts: {
                [`${target}:standalone-tarball`]: {
                  filename: v092.archive,
                  url: `https://minnex.app/updates/node/download/0.9.2/${v092.archive}`,
                  sizeBytes: v092.bytes.length,
                  sha256: v092.sha256,
                },
              },
            },
          },
          releases: [
            {
              format: RELEASE_MANIFEST_FORMAT,
              app: "node",
              version: "0.9.2",
              channel: "latest",
              releasedAt: "2027-02-01T00:00:00Z",
              category: "security",
              platforms: ["all"],
              summary: "Fixes peer framing validation in the local network gateway.",
              security: { scope: "node", advisoryId: "MINNEX-SA-2027-002", pauseSurfaceUntilUpdated: true },
              wireProtocolVersion: 2,
            },
          ],
          signingCert: cert,
        },
        releasePair,
      );

      // 1. Tampered archive bytes are rejected before staging!
      const badBytes = await applyOutOfBandNodeSecurityUpdate({
        services: servicesDir,
        signedFeed: feed,
        trustAnchors: [rootAnchor],
        downloadArtifact: async () => Buffer.concat([v092.bytes.subarray(0, v092.bytes.length - 1), Buffer.from([v092.bytes[v092.bytes.length - 1]! ^ 0xff])]),
      });
      expect(badBytes).toMatchObject({ status: "rejected", code: "artifact_sha256_mismatch" });
      expect(installedVersions(servicesDir, "node")).toEqual(["0.9.1"]);

      // 2. Revoked signing key is rejected!
      const revList = signRevocationList(
        {
          format: KEY_REVOCATION_FORMAT,
          issuerRootKeyId: "root-2027-v1",
          sequence: 2,
          publishedAt: "2027-02-01T01:00:00Z",
          revokedKeys: [{ keyId: "release-2027-v1", revokedAt: "2027-02-01T01:00:00Z", reason: "key_compromise" }],
        },
        rootPair,
      );
      const revoked = await applyOutOfBandNodeSecurityUpdate({
        services: servicesDir,
        signedFeed: feed,
        revocations: revList,
        trustAnchors: [rootAnchor],
        downloadArtifact: async () => v092.bytes,
      });
      expect(revoked).toMatchObject({ status: "rejected", code: "release_key_revoked" });

      // 3. Valid dual-signed security update hot-swaps node 0.9.1 -> 0.9.2 and retains node.prev!
      const ok = await applyOutOfBandNodeSecurityUpdate({
        services: servicesDir,
        signedFeed: feed,
        trustAnchors: [rootAnchor],
        downloadArtifact: async () => v092.bytes,
      });
      expect(ok).toMatchObject({ status: "updated", fromVersion: "0.9.1", toVersion: "0.9.2", prevPath: path.join(servicesDir, "node.prev") });
      expect(installedVersions(servicesDir, "node")).toEqual(["0.9.2"]);
      expect(existsSync(path.join(servicesDir, "node.prev", "service.json"))).toBe(true);
    } finally {
      zeroHybridPrivateKeys(rootPair);
      zeroHybridPrivateKeys(releasePair);
    }
  });
});
