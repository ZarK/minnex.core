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
  verifyUpdateTimestamp,
  zeroHybridPrivateKeys,
} from "../src/update-crypto.js";

const HAS_NATIVE_PQC = isNativeMlDsa65Supported();
import type { ColdRootTrustAnchor } from "../src/update-keys.js";
import {
  KEY_REVOCATION_FORMAT,
  RELEASE_MANIFEST_FORMAT,
  SIGNING_CERT_FORMAT,
  UPDATE_FEED_FORMAT,
  parseFeedChannelHead,
  type FeedArtifactEntry,
  type ReleaseManifest,
  type UpdateFeedDocumentUnsigned,
} from "../src/update-schemas.js";
import {
  OP_KEYCHAIN_ACCOUNT,
  OP_KEYCHAIN_SERVICE,
  SCRYPT_DEFAULT_N,
  buildInteractiveOpEnv,
  clearOpServiceAccountToken,
  collectSiblingReleaseArtifacts,
  decryptOfflineKeyBundle,
  encryptOfflineKeyBundle,
  isExecutableArtifactFilename,
  loadOpServiceAccountToken,
  loadReleaseSigningKeys,
  mintTimestampCertificate,
  provisionUpdateKeys,
  reencryptOfflineKeyBundle,
  revokeSigningKey,
  signReleaseFeed,
  storeOpServiceAccountToken,
  withSigningKeys,
  type CustodyExecOptions,
  type CustodyExecResult,
  type CustodyExecRunner,
  type ReleaseProvenanceSpec,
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
  it("stores, loads, and clears OP_SERVICE_ACCOUNT_TOKEN with ZERO secrets in argv (macOS security -i stdin, Windows DPAPI, Linux secret-tool default)", async () => {
    // 1. macOS Keychain (mocked exec runner: secret MUST go via stdin to `security -i`, NEVER in argv!)
    const macCalls: Array<{ cmd: string; args: readonly string[]; input?: string }> = [];
    const macExec: CustodyExecRunner = async (cmd, args, opts) => {
      macCalls.push({ cmd, args, input: opts?.input });
      if (args[0] === "find-generic-password") return { stdout: "ops_mac_secret_token\n", stderr: "", exitCode: 0 };
      return { stdout: "", stderr: "", exitCode: 0 };
    };
    await storeOpServiceAccountToken("ops_mac_secret_token", { platform: "darwin", env: {}, exec: macExec });
    expect(macCalls[0]!.cmd).toBe("security");
    expect(macCalls[0]!.args).toEqual(["-i"]);
    expect(macCalls[0]!.args.join(" ")).not.toContain("ops_mac_secret_token");
    expect(macCalls[0]!.input).toContain("add-generic-password -U");
    expect(macCalls[0]!.input).toContain(OP_KEYCHAIN_SERVICE);
    expect(macCalls[0]!.input).toContain(OP_KEYCHAIN_ACCOUNT);
    expect(macCalls[0]!.input).toContain("ops_mac_secret_token");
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

    // 3. Linux: tries secret-tool by default, refuses plaintext 0600 file unless explicitly opted in!
    const linCalls: Array<{ cmd: string; args: readonly string[]; input?: string }> = [];
    const secretToolOk: CustodyExecRunner = async (cmd, args, opts) => {
      linCalls.push({ cmd, args, input: opts?.input });
      if (args[0] === "lookup") return { stdout: "ops_linux_libsecret\n", stderr: "", exitCode: 0 };
      return { stdout: "", stderr: "", exitCode: 0 };
    };
    const storedLibsecret = await storeOpServiceAccountToken("ops_linux_libsecret", { platform: "linux", env: {}, exec: secretToolOk });
    expect(storedLibsecret.location).toBe(`libsecret:${OP_KEYCHAIN_SERVICE}/${OP_KEYCHAIN_ACCOUNT}`);
    expect(linCalls[0]!.cmd).toBe("secret-tool");
    expect(linCalls[0]!.args.join(" ")).not.toContain("ops_linux_libsecret");
    expect(linCalls[0]!.input).toBe("ops_linux_libsecret");
    expect(await loadOpServiceAccountToken({ platform: "linux", env: {}, exec: secretToolOk })).toBe("ops_linux_libsecret");

    if (process.platform !== "win32") {
      const xdg = scratch("minnex-xdg-");
      const linEnv = { XDG_CONFIG_HOME: xdg };
      const secretToolUnavailable: CustodyExecRunner = async () => ({ stdout: "", stderr: "secret-tool not found", exitCode: 127 });
      // Default without allowPlaintextFileFallback MUST throw and write NO file!
      await expect(
        storeOpServiceAccountToken("ops_linux_token", { platform: "linux", env: linEnv, exec: secretToolUnavailable }),
      ).rejects.toThrow(/allowPlaintextFileFallback/);
      expect(existsSync(path.join(xdg, "minnex-signing", "op-token"))).toBe(false);

      // Explicit allowPlaintextFileFallback: true writes 0600 file and enforces strict 0600 check on load.
      const storedLin = await storeOpServiceAccountToken("ops_linux_token", {
        platform: "linux",
        env: linEnv,
        exec: secretToolUnavailable,
        allowPlaintextFileFallback: true,
      });
      expect(storedLin.location).toBe(path.join(xdg, "minnex-signing", "op-token"));
      expect(statSync(storedLin.location).mode & 0o777).toBe(0o600);
      expect(await loadOpServiceAccountToken({ platform: "linux", env: linEnv, exec: secretToolUnavailable })).toBe("ops_linux_token");
      chmodSync(storedLin.location, 0o644);
      await expect(loadOpServiceAccountToken({ platform: "linux", env: linEnv, exec: secretToolUnavailable })).rejects.toThrow(/0600/);
      expect(await clearOpServiceAccountToken({ platform: "linux", env: linEnv, exec: secretToolUnavailable })).toBe(true);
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
  }, 20_000);

  it.runIf(HAS_NATIVE_PQC)("loads keys via Tier A (service account in env only), falls back cleanly to Tier B (anti-deadlock env strip) on Tier A failure, and zeroes buffers in finally", async () => {
    const dir = scratch("minnex-3tier-");
    // Provisioning MUST reject identical recovery passphrases!
    expect(() =>
      provisionUpdateKeys({
        outDir: dir,
        coldRootVaultPassphrase: "same-passphrase-bad",
        releaseVaultPassphrase: "same-passphrase-bad",
        scryptN: 16384,
      }),
    ).toThrow(/distinct/i);

    const provisioned = provisionUpdateKeys({
      outDir: dir,
      coldRootVaultPassphrase: "cold-root-passphrase-1",
      releaseVaultPassphrase: "release-vault-passphrase-2",
      scryptN: 16384,
      now: new Date("2027-01-01T00:00:00Z"),
    });
    // Cross-passphrase decryption MUST fail!
    const rawRootBundle = JSON.parse(readFileSync(provisioned.files.coldRootVault, "utf8"));
    const rawRelBundle = JSON.parse(readFileSync(provisioned.files.releaseVault, "utf8"));
    expect(() => decryptOfflineKeyBundle(rawRootBundle, "release-vault-passphrase-2")).toThrow(/Failed to decrypt/);
    const relPayload = decryptOfflineKeyBundle(rawRelBundle, "release-vault-passphrase-2");

    // Re-encryption rotates passphrase cleanly and rejects reusing same passphrase.
    expect(() => reencryptOfflineKeyBundle(rawRelBundle, "release-vault-passphrase-2", "release-vault-passphrase-2", { scryptN: 16384 })).toThrow(/differ/);
    const reencrypted = reencryptOfflineKeyBundle(rawRelBundle, "release-vault-passphrase-2", "rotated-release-passphrase-3", { scryptN: 16384 });
    expect(decryptOfflineKeyBundle(reencrypted, "rotated-release-passphrase-3").keyId).toBe("release-2027-v1");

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
      passphrase: "release-vault-passphrase-2",
      exec: neverExec,
    });
    expect(tierC.tier).toBe("C");
    expect(tierC.keyId).toBe("release-2027-v1");
    tierC.zero();
  }, 20_000);

  it.runIf(HAS_NATIVE_PQC)("Section 4: rejects CLI secret flags, enforces fail-closed provenance/checksums/history in sign-release, mints timestamp cert, and writes sibling timestamp.json", async () => {
    const dir = scratch("minnex-ceremony-");
    const keysDir = path.join(dir, "keys");
    const coldPass = "cold-root-recovery-secret-1";
    const relPass = "release-signing-recovery-secret-2";
    const tsPass = "timestamp-delegation-secret-3";

    // 1. CLI MUST refuse --token and --passphrase flags with exit code 2 (UsageError)!
    expect(await cliMain(["store-op-token", "--token", "leaked_secret"])).toBe(2);
    expect(await cliMain(["provision-update-keys", "--out", keysDir, "--passphrase", "leaked_secret"])).toBe(2);
    expect(await cliMain(["sign-release", "--unsigned", "a", "--out", "b", "--passphrase", "leaked_secret"])).toBe(2);
    expect(await cliMain(["revoke-signing-key", "--issuer", "root-2027-v1", "--revoke", "release-2027-v1", "--reason", "key_compromise", "--out", "r", "--passphrase", "leaked_secret"])).toBe(2);

    // 2. Provision via stdin (zero secrets in argv, distinct cold + release passphrases).
    expect(
      await cliMain(
        [
          "provision-update-keys",
          "--out",
          keysDir,
          "--root-key-id",
          "root-2027-v1",
          "--release-key-id",
          "release-2027-v1",
          "--cold-passphrase-stdin",
          "--release-passphrase-stdin",
        ],
        { stdinText: `${coldPass}\n${relPass}\n`, env: {} },
      ),
    ).toBe(0);
    expect(existsSync(path.join(keysDir, "cold", "root-2027-v1.enc.json"))).toBe(true);
    expect(existsSync(path.join(keysDir, "release", "release-2027-v1.enc.json"))).toBe(true);
    const rootAnchor = JSON.parse(readFileSync(path.join(keysDir, "root-anchor.public.json"), "utf8")) as ColdRootTrustAnchor;

    // 3. Mint delegated update-timestamp-signing certificate via Cold Root Tier C vault.
    const mintedTs = await mintTimestampCertificate({
      issuerRootKeyId: "root-2027-v1",
      timestampKeyId: "timestamp-2027-v1",
      outDir: keysDir,
      timestampVaultPassphrase: tsPass,
      scryptN: 16384,
      trustAnchors: [rootAnchor],
      custody: {
        offlineVaultPath: path.join(keysDir, "cold", "root-2027-v1.enc.json"),
        passphrase: coldPass,
      },
    });
    expect(mintedTs.signingCert.purpose).toBe("update-timestamp-signing");
    expect(mintedTs.signingCert.keyId).toBe("timestamp-2027-v1");
    expect(existsSync(mintedTs.files!.timestampVault)).toBe(true);

    // Capture release timestamp AFTER provisioning & minting so publishedAt >= cert/root notBefore.
    const now = new Date();

    // 4. Prepare real artifact bytes, SHA256SUMS.txt, and committed release manifest for v0.9.8 (sequence 1).
    const artifactsDir = path.join(dir, "artifacts-098");
    mkdirSync(artifactsDir, { recursive: true });
    const exeName = "Minnex.Photos-0.9.8-windows-x64.exe";
    const exeBytes = Buffer.from("MZ real release installer bytes for 0.9.8");
    writeFileSync(path.join(artifactsDir, exeName), exeBytes);
    const exeSha256 = createHash("sha256").update(exeBytes).digest("hex");

    const manifest098: ReleaseManifest = {
      format: RELEASE_MANIFEST_FORMAT,
      app: "photos",
      version: "0.9.8",
      channel: "latest",
      releasedAt: now.toISOString(),
      category: "migration",
      platforms: ["all"],
      summary: "Upgrades catalog indexing and adds automatic pre-migration backups.",
      migration: {
        fromSchemaVersions: { "photos.sqlite": 1 },
        toSchemaVersions: { "photos.sqlite": 2 },
        estimatedDurationSeconds: 15,
        description: "Upgrades library catalog index tables to v2.",
        downgradeSupported: false,
      },
      wireProtocolVersion: 2,
    };

    const unsignedFeed098: Omit<UpdateFeedDocumentUnsigned, "signingCert" | "feedSequence" | "expiresAt"> = {
      format: UPDATE_FEED_FORMAT,
      app: "photos",
      publishedAt: now.toISOString(),
      revocationsUrl: "https://minnex.app/updates/revocations.json",
      channels: {
        latest: {
          version: "0.9.8",
          artifacts: {
            "win-x64:nsis": {
              filename: exeName,
              url: `https://minnex.app/updates/photos/download/0.9.8/${exeName}`,
              sizeBytes: exeBytes.length,
              sha256: exeSha256,
            },
          },
        },
      },
      releases: [manifest098],
    };

    const provenance098: ReleaseProvenanceSpec = {
      repo: "ZarK/minnex.photos",
      commit: "1".repeat(40),
      tag: "v0.9.8",
      workflow: "ZarK/minnex.photos/.github/workflows/desktop-release.yml",
    };
    const revRawBytes = readFileSync(path.join(keysDir, "revocations.json"));
    const goodChecksums = `${exeSha256}  ${exeName}\n`;
    const okProvenance = async () => {};

    // Fail-closed negative checks:
    // (a) Missing entry in SHA256SUMS.txt MUST be rejected (fixes old `if (expectedHash !== undefined)` bypass!)
    await expect(
      signReleaseFeed({
        unsignedFeed: unsignedFeed098,
        expectedReleaseManifest: manifest098,
        sha256SumsText: `${"0".repeat(64)}  other.yml\n`,
        artifactsDir,
        revocations: revRawBytes,
        minFeedSequence: 1,
        provenance: provenance098,
        provenanceVerifier: okProvenance,
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/Missing SHA256SUMS\.txt entry/);

    // (b) Extra undeclared executable in SHA256SUMS.txt MUST be rejected!
    await expect(
      signReleaseFeed({
        unsignedFeed: unsignedFeed098,
        expectedReleaseManifest: manifest098,
        sha256SumsText: `${goodChecksums}${"f".repeat(64)}  Extra-Hidden-Installer.exe\n`,
        artifactsDir,
        revocations: revRawBytes,
        minFeedSequence: 1,
        provenance: provenance098,
        provenanceVerifier: okProvenance,
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/Undeclared executable artifact/);

    // (c) Size/digest mismatch against actual bytes on disk MUST be rejected!
    await expect(
      signReleaseFeed({
        unsignedFeed: {
          ...unsignedFeed098,
          channels: {
            latest: {
              version: "0.9.8",
              artifacts: {
                "win-x64:nsis": { ...unsignedFeed098.channels.latest.artifacts["win-x64:nsis"]!, sizeBytes: exeBytes.length + 10 },
              },
            },
          },
        },
        expectedReleaseManifest: manifest098,
        sha256SumsText: goodChecksums,
        artifactsDir,
        revocations: revRawBytes,
        minFeedSequence: 1,
        provenance: provenance098,
        provenanceVerifier: okProvenance,
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/sizeBytes/);

    // (d) Provenance failure MUST reject signing!
    await expect(
      signReleaseFeed({
        unsignedFeed: unsignedFeed098,
        expectedReleaseManifest: manifest098,
        sha256SumsText: goodChecksums,
        artifactsDir,
        revocations: revRawBytes,
        minFeedSequence: 1,
        provenance: provenance098,
        provenanceVerifier: async () => {
          throw new Error("gh attestation verify failed: untrusted workflow");
        },
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/untrusted workflow/);

    // 5. Valid CLI sign-release (sequence 1) writes minnex-update.json + .sig + sibling timestamp.json!
    const unsignedPath = path.join(dir, "unsigned-098.json");
    const manifestPath = path.join(dir, "v0.9.8.json");
    const sumsPath = path.join(dir, "SHA256SUMS.txt");
    const signedPath = path.join(dir, "publish", "minnex-update.json");
    writeFileSync(unsignedPath, JSON.stringify(unsignedFeed098, null, 2));
    writeFileSync(manifestPath, JSON.stringify(manifest098, null, 2));
    writeFileSync(sumsPath, goodChecksums);

    expect(
      await cliMain(
        [
          "sign-release",
          "--unsigned",
          unsignedPath,
          "--out",
          signedPath,
          "--manifest",
          manifestPath,
          "--checksums",
          sumsPath,
          "--artifacts-dir",
          artifactsDir,
          "--revocations",
          path.join(keysDir, "revocations.json"),
          "--min-seq",
          "1",
          "--repo",
          provenance098.repo,
          "--commit",
          provenance098.commit,
          "--tag",
          provenance098.tag,
          "--workflow",
          provenance098.workflow,
          "--trust-anchor",
          path.join(keysDir, "root-anchor.public.json"),
          "--offline-vault",
          path.join(keysDir, "release", "release-2027-v1.enc.json"),
          "--timestamp-offline-vault",
          mintedTs.files!.timestampVault,
          "--passphrase-stdin",
        ],
        {
          stdinText: `${relPass}\n`,
          env: { MINNEX_TIMESTAMP_VAULT_PASSPHRASE: tsPass },
          provenanceVerifier: okProvenance,
        },
      ),
    ).toBe(0);

    expect(existsSync(signedPath)).toBe(true);
    expect(existsSync(`${signedPath}.sig`)).toBe(true);
    const siblingTsPath = path.join(dir, "publish", "timestamp.json");
    expect(existsSync(siblingTsPath)).toBe(true);

    const signedFeed1 = JSON.parse(readFileSync(signedPath, "utf8"));
    const signedTs1 = JSON.parse(readFileSync(siblingTsPath, "utf8"));
    expect(signedFeed1.feedSequence).toBe(1);
    expect(signedFeed1.expiresAt).toBeDefined();
    expect(signedFeed1.channels.latest.artifacts["win-x64:nsis"].sha512).toBeDefined();
    expect(signedTs1.signingCert.keyId).toBe("timestamp-2027-v1");
    expect(signedTs1.feed.sha256).toBe(createHash("sha256").update(readFileSync(signedPath)).digest("hex"));
    expect(signedTs1.revocations.sha256).toBe(createHash("sha256").update(revRawBytes).digest("hex"));
    expect(verifyFeed(signedFeed1, { expectedApp: "photos", trustAnchors: [rootAnchor], now }).ok).toBe(true);
    expect(verifyUpdateTimestamp(signedTs1, { expectedApp: "photos", trustAnchors: [rootAnchor], now }).ok).toBe(true);

    // 6. Sequence 2 (beta channel release retaining latest 0.9.8):
    //    - Dropping historical migration 0.9.8 MUST fail!
    //    - Mutating retained latest head MUST fail!
    //    - Valid contiguous history + bit-for-bit retained latest auto-derives feedSequence = 2!
    const betaDir = path.join(dir, "artifacts-099b1");
    mkdirSync(betaDir, { recursive: true });
    const betaExe = "Minnex.Photos-0.9.9-beta.1-windows-x64.exe";
    const betaBytes = Buffer.from("MZ beta installer bytes 0.9.9-beta.1");
    writeFileSync(path.join(betaDir, betaExe), betaBytes);
    const betaSha256 = createHash("sha256").update(betaBytes).digest("hex");
    const manifestBeta: ReleaseManifest = {
      format: RELEASE_MANIFEST_FORMAT,
      app: "photos",
      version: "0.9.9-beta.1",
      channel: "beta",
      releasedAt: now.toISOString(),
      category: "recommended",
      platforms: ["all"],
      summary: "Preview build for upcoming gallery filter improvements.",
      wireProtocolVersion: 2,
    };

    const droppedHistoryFeed = {
      ...unsignedFeed098,
      channels: {
        latest: signedFeed1.channels.latest,
        beta: {
          version: "0.9.9-beta.1",
          artifacts: {
            "win-x64:nsis": {
              filename: betaExe,
              url: `https://minnex.app/updates/photos/download/0.9.9-beta.1/${betaExe}`,
              sizeBytes: betaBytes.length,
              sha256: betaSha256,
            },
          },
        },
      },
      releases: [manifestBeta], // dropped migration 0.9.8!
    };
    await expect(
      signReleaseFeed({
        unsignedFeed: droppedHistoryFeed,
        expectedReleaseManifest: manifestBeta,
        sha256SumsText: `${betaSha256}  ${betaExe}\n`,
        artifactsDir: betaDir,
        revocations: revRawBytes,
        previousFeed: signedFeed1,
        provenance: { ...provenance098, tag: "v0.9.9-beta.1" },
        provenanceVerifier: okProvenance,
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/Release history gap/);

    const tamperedRetainedFeed = {
      ...droppedHistoryFeed,
      channels: {
        ...droppedHistoryFeed.channels,
        latest: {
          ...signedFeed1.channels.latest,
          artifacts: {
            "win-x64:nsis": { ...signedFeed1.channels.latest.artifacts["win-x64:nsis"], url: "https://evil.example/a.exe" },
          },
        },
      },
      releases: [manifest098, manifestBeta],
    };
    await expect(
      signReleaseFeed({
        unsignedFeed: tamperedRetainedFeed,
        expectedReleaseManifest: manifestBeta,
        sha256SumsText: `${betaSha256}  ${betaExe}\n`,
        artifactsDir: betaDir,
        revocations: revRawBytes,
        previousFeed: signedFeed1,
        provenance: { ...provenance098, tag: "v0.9.9-beta.1" },
        provenanceVerifier: okProvenance,
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/Retained channel head "latest" .* does not match previousFeed/);

    const validSeq2 = await signReleaseFeed({
      unsignedFeed: { ...droppedHistoryFeed, releases: [manifest098, manifestBeta] },
      expectedReleaseManifest: manifestBeta,
      sha256SumsText: `${betaSha256}  ${betaExe}\n`,
      artifactsDir: betaDir,
      revocations: revRawBytes,
      previousFeed: signedFeed1,
      provenance: { ...provenance098, tag: "v0.9.9-beta.1" },
      provenanceVerifier: okProvenance,
      trustAnchors: [rootAnchor],
      now,
      custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
    });
    expect(validSeq2.feed.feedSequence).toBe(2);
    expect(validSeq2.timestamp.timestampSequence).toBe(2);

    // 6b. Fail-closed regressions: forged previousFeed, beta on latest, channel downgrade, missing declared blockmap, forged previousRevocations!
    const forgedPrevFeed = {
      ...signedFeed1,
      signatures: { ed25519: "A".repeat(86) + "==", mldsa65: signedFeed1.signatures.mldsa65 },
    };
    await expect(
      signReleaseFeed({
        unsignedFeed: { ...droppedHistoryFeed, releases: [manifest098, manifestBeta] },
        expectedReleaseManifest: manifestBeta,
        sha256SumsText: `${betaSha256}  ${betaExe}\n`,
        artifactsDir: betaDir,
        revocations: revRawBytes,
        previousFeed: forgedPrevFeed,
        provenance: { ...provenance098, tag: "v0.9.9-beta.1" },
        provenanceVerifier: okProvenance,
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/previousFeed failed/);

    // Beta prerelease on channels.latest MUST be rejected!
    await expect(
      signReleaseFeed({
        unsignedFeed: {
          ...unsignedFeed098,
          channels: {
            latest: {
              version: "0.9.9-beta.1",
              artifacts: {
                "win-x64:nsis": {
                  filename: betaExe,
                  url: `https://minnex.app/updates/photos/download/0.9.9-beta.1/${betaExe}`,
                  sizeBytes: betaBytes.length,
                  sha256: betaSha256,
                },
              },
            },
          },
          releases: [manifest098, manifestBeta],
        },
        expectedReleaseManifest: manifestBeta,
        sha256SumsText: `${betaSha256}  ${betaExe}\n`,
        artifactsDir: betaDir,
        revocations: revRawBytes,
        previousFeed: signedFeed1,
        provenance: { ...provenance098, tag: "v0.9.9-beta.1" },
        provenanceVerifier: okProvenance,
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/prerelease/);

    // Downgrading channels.latest (0.9.8 -> 0.9.7) relative to previousFeed MUST be rejected!
    const manifest097: ReleaseManifest = { ...manifest098, version: "0.9.7", category: "recommended", migration: undefined };
    const exe097 = "Minnex.Photos-0.9.7-windows-x64.exe";
    const dir097 = path.join(dir, "artifacts-097");
    mkdirSync(dir097, { recursive: true });
    writeFileSync(path.join(dir097, exe097), exeBytes);
    await expect(
      signReleaseFeed({
        unsignedFeed: {
          ...unsignedFeed098,
          channels: {
            latest: {
              version: "0.9.7",
              artifacts: {
                "win-x64:nsis": {
                  filename: exe097,
                  url: `https://minnex.app/updates/photos/download/0.9.7/${exe097}`,
                  sizeBytes: exeBytes.length,
                  sha256: exeSha256,
                },
              },
            },
          },
          releases: [manifest097, manifest098],
        },
        expectedReleaseManifest: manifest097,
        sha256SumsText: `${exeSha256}  ${exe097}\n`,
        artifactsDir: dir097,
        revocations: revRawBytes,
        previousFeed: signedFeed1,
        provenance: { ...provenance098, tag: "v0.9.7" },
        provenanceVerifier: okProvenance,
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/strictly greater than previousFeed/);

    // Missing declared blockmap in artifactsDir MUST fail closed!
    await expect(
      signReleaseFeed({
        unsignedFeed: {
          ...unsignedFeed098,
          channels: {
            latest: {
              version: "0.9.8",
              artifacts: {
                "win-x64:nsis": {
                  ...unsignedFeed098.channels.latest.artifacts["win-x64:nsis"]!,
                  blockmapSha256: "c".repeat(64),
                },
              },
            },
          },
        },
        expectedReleaseManifest: manifest098,
        sha256SumsText: goodChecksums,
        artifactsDir,
        revocations: revRawBytes,
        minFeedSequence: 1,
        provenance: provenance098,
        provenanceVerifier: okProvenance,
        trustAnchors: [rootAnchor],
        now,
        custody: { offlineVaultPath: path.join(keysDir, "release", "release-2027-v1.enc.json"), passphrase: relPass },
      }),
    ).rejects.toThrow(/Declared blockmap .* is missing/);

    // 7. Forged previousRevocations MUST fail closed; genuine revocations increments seq 1 -> 2!
    const prevRev = JSON.parse(readFileSync(path.join(keysDir, "revocations.json"), "utf8"));
    await expect(
      revokeSigningKey({
        previousRevocations: {
          ...prevRev,
          signatures: { ed25519: "A".repeat(86) + "==", mldsa65: prevRev.signatures.mldsa65 },
        },
        issuerRootKeyId: "root-2027-v1",
        keyIdToRevoke: "release-2027-v1",
        reason: "key_compromise",
        now,
        trustAnchors: [rootAnchor],
        custody: { offlineVaultPath: path.join(keysDir, "cold", "root-2027-v1.enc.json"), passphrase: coldPass },
      }),
    ).rejects.toThrow(/previousRevocations failed cryptographic verification/);

    const revoked = await revokeSigningKey({
      previousRevocations: prevRev,
      issuerRootKeyId: "root-2027-v1",
      keyIdToRevoke: "release-2027-v1",
      reason: "key_compromise",
      now,
      trustAnchors: [rootAnchor],
      outFile: path.join(dir, "revocations.next.json"),
      custody: {
        offlineVaultPath: path.join(keysDir, "cold", "root-2027-v1.enc.json"),
        passphrase: coldPass,
      },
    });
    expect(revoked.revocations.sequence).toBe(2);
    const verifyAfterRevoke = verifyFeed(signedFeed1, {
      expectedApp: "photos",
      trustAnchors: [rootAnchor],
      revocations: revoked.revocations,
      minRevocationSequence: 2,
      now,
    });
    expect(verifyAfterRevoke.ok).toBe(false);
    if (!verifyAfterRevoke.ok) expect(verifyAfterRevoke.code).toBe("release_key_revoked");
  }, 20_000);

  it("Section 4: defaultVerifyReleaseProvenance enforces signed tag, exact commit, and gh attestation verify for every artifact", async () => {
    const { defaultVerifyReleaseProvenance } = await import("../src/update-signing-custody.js");
    const calls: Array<{ cmd: string; args: readonly string[] }> = [];
    const commit = "a".repeat(40);
    const mockExec: CustodyExecRunner = async (cmd, args) => {
      calls.push({ cmd, args });
      if (cmd === "gh" && args[0] === "api" && args[1]?.includes("/git/ref/tags/")) {
        return { stdout: JSON.stringify({ object: { type: "tag", sha: "b".repeat(40) } }), stderr: "", exitCode: 0 };
      }
      if (cmd === "gh" && args[0] === "api" && args[1]?.includes("/git/tags/")) {
        return {
          stdout: JSON.stringify({
            object: { sha: commit },
            tagger: { name: "Release Maintainer", email: "release@example.com" },
            verification: { verified: true },
          }),
          stderr: "",
          exitCode: 0,
        };
      }
      if (cmd === "gh" && args[0] === "attestation" && args[1] === "verify") {
        return { stdout: JSON.stringify([{ commit }]), stderr: "", exitCode: 0 };
      }
      return { stdout: "", stderr: "unexpected", exitCode: 1 };
    };

    await defaultVerifyReleaseProvenance({
      provenance: {
        repo: "ZarK/minnex.photos",
        commit,
        tag: "v0.9.8",
        workflow: "ZarK/minnex.photos/.github/workflows/desktop-release.yml",
        expectedTagSigner: "release@example.com",
      },
      artifactPaths: ["/tmp/a.exe", "/tmp/b.zip"],
      exec: mockExec,
    });
    expect(calls.filter((c) => c.cmd === "gh" && c.args[0] === "attestation")).toHaveLength(2);

    // Wrong expectedTagSigner MUST fail closed.
    await expect(
      defaultVerifyReleaseProvenance({
        provenance: {
          repo: "ZarK/minnex.photos",
          commit,
          tag: "v0.9.8",
          workflow: "ZarK/minnex.photos/.github/workflows/desktop-release.yml",
          expectedTagSigner: "other@example.com",
        },
        artifactPaths: ["/tmp/a.exe"],
        exec: mockExec,
      }),
    ).rejects.toThrow(/expected tag signer/);

    // Empty stdout from gh attestation verify MUST fail closed!
    const emptyAttExec: CustodyExecRunner = async (cmd, args) => {
      if (cmd === "gh" && args[0] === "attestation") return { stdout: "", stderr: "", exitCode: 0 };
      return mockExec(cmd, args);
    };
    await expect(
      defaultVerifyReleaseProvenance({
        provenance: {
          repo: "ZarK/minnex.photos",
          commit,
          tag: "v0.9.8",
          workflow: "ZarK/minnex.photos/.github/workflows/desktop-release.yml",
        },
        artifactPaths: ["/tmp/a.exe"],
        exec: emptyAttExec,
      }),
    ).rejects.toThrow(/empty JSON output/);

    // Unverified tag MUST fail closed.
    const unverifiedTagExec: CustodyExecRunner = async (cmd, args) => {
      if (cmd === "gh" && args[1]?.includes("/git/ref/tags/")) {
        return { stdout: JSON.stringify({ object: { type: "tag", sha: "b".repeat(40) } }), stderr: "", exitCode: 0 };
      }
      return { stdout: JSON.stringify({ object: { sha: commit }, verification: { verified: false, reason: "unsigned" } }), stderr: "", exitCode: 0 };
    };
    await expect(
      defaultVerifyReleaseProvenance({
        provenance: {
          repo: "ZarK/minnex.photos",
          commit,
          tag: "v0.9.8",
          workflow: "ZarK/minnex.photos/.github/workflows/desktop-release.yml",
        },
        artifactPaths: ["/tmp/a.exe"],
        exec: unverifiedTagExec,
      }),
    ).rejects.toThrow(/signature is not verified/);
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

      const validRevList = signRevocationList(
        {
          format: KEY_REVOCATION_FORMAT,
          issuerRootKeyId: "root-2027-v1",
          sequence: 1,
          publishedAt: "2027-02-01T00:00:00Z",
          revokedKeys: [],
        },
        rootPair,
      );
      const febNow = new Date("2027-02-01T02:00:00Z");

      // 0. Missing revocations ledger fails closed!
      const missingRev = await applyOutOfBandNodeSecurityUpdate({
        services: servicesDir,
        signedFeed: feed,
        revocations: null,
        trustAnchors: [rootAnchor],
        now: febNow,
        downloadArtifact: async () => v092.bytes,
      });
      expect(missingRev).toMatchObject({ status: "rejected", code: "missing_revocations" });

      // 1. Tampered archive bytes are rejected before staging AND return active pauseSurfaces!
      const badBytes = await applyOutOfBandNodeSecurityUpdate({
        services: servicesDir,
        signedFeed: feed,
        revocations: validRevList,
        trustAnchors: [rootAnchor],
        now: febNow,
        downloadArtifact: async () => Buffer.concat([v092.bytes.subarray(0, v092.bytes.length - 1), Buffer.from([v092.bytes[v092.bytes.length - 1]! ^ 0xff])]),
      });
      expect(badBytes).toMatchObject({
        status: "rejected",
        code: "artifact_sha256_mismatch",
        pauseSurfaces: ["node"],
        advisoryId: "MINNEX-SA-2027-002",
        securityRequiredVersion: "0.9.2",
      });
      expect(installedVersions(servicesDir, "node")).toEqual(["0.9.1"]);

      // 1b. Rolled-back suppression skips installation while preserving active pauseSurfaces!
      const rolledBackSkip = await applyOutOfBandNodeSecurityUpdate({
        services: servicesDir,
        signedFeed: feed,
        revocations: validRevList,
        trustAnchors: [rootAnchor],
        now: febNow,
        rolledBackVersions: {
          "0.9.2": { fromVersion: "0.9.1", rolledBackAt: "2027-02-01T01:30:00Z", reason: "health_check_failed" },
        },
        downloadArtifact: async () => v092.bytes,
      });
      expect(rolledBackSkip).toMatchObject({
        status: "skipped",
        pauseSurfaces: ["node"],
        advisoryId: "MINNEX-SA-2027-002",
        securityRequiredVersion: "0.9.2",
      });

      // 1c. Pending skipped migration + security MUST refuse automatic hot-swap while preserving pauseSurfaces!
      let migrationDownloadCalls = 0;
      const migPlusSecFeed = signUpdateFeed(
        {
          format: UPDATE_FEED_FORMAT,
          app: "node",
          feedSequence: 3,
          publishedAt: "2027-02-01T00:00:00Z",
          revocationsUrl: "https://minnex.app/updates/revocations.json",
          channels: {
            latest: {
              version: "0.9.3",
              artifacts: {
                [`${target}:standalone-tarball`]: {
                  filename: v092.archive,
                  url: `https://minnex.app/updates/node/download/0.9.3/${v092.archive}`,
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
              category: "migration",
              platforms: ["all"],
              summary: "Migrates Node state store schema to v2.",
              migration: {
                fromSchemaVersions: { "node.sqlite": 1 },
                toSchemaVersions: { "node.sqlite": 2 },
                estimatedDurationSeconds: 10,
                description: "Migrates Node state store tables to v2.",
                downgradeSupported: false,
              },
              wireProtocolVersion: 2,
            },
            {
              format: RELEASE_MANIFEST_FORMAT,
              app: "node",
              version: "0.9.3",
              channel: "latest",
              releasedAt: "2027-02-01T00:00:00Z",
              category: "security",
              platforms: ["all"],
              summary: "Fixes peer framing validation in the local network gateway.",
              security: { scope: "node", advisoryId: "MINNEX-SA-2027-003", pauseSurfaceUntilUpdated: true },
              wireProtocolVersion: 2,
            },
          ],
          signingCert: cert,
        },
        releasePair,
      );
      const skippedMigSec = await applyOutOfBandNodeSecurityUpdate({
        services: servicesDir,
        signedFeed: migPlusSecFeed,
        revocations: validRevList,
        trustAnchors: [rootAnchor],
        now: febNow,
        downloadArtifact: async () => {
          migrationDownloadCalls += 1;
          return v092.bytes;
        },
      });
      expect(skippedMigSec).toMatchObject({
        status: "skipped",
        pauseSurfaces: ["node"],
        advisoryId: "MINNEX-SA-2027-003",
        securityRequiredVersion: "0.9.3",
      });
      expect(migrationDownloadCalls).toBe(0);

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
        now: febNow,
        downloadArtifact: async () => v092.bytes,
      });
      expect(revoked).toMatchObject({ status: "rejected", code: "release_key_revoked" });

      // 3. Valid dual-signed security update hot-swaps node 0.9.1 -> 0.9.2 and retains node.prev!
      const ok = await applyOutOfBandNodeSecurityUpdate({
        services: servicesDir,
        signedFeed: feed,
        revocations: validRevList,
        trustAnchors: [rootAnchor],
        now: febNow,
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

describe("Multi-package SHA256SUMS.txt (additionalArtifacts, collectSiblingReleaseArtifacts, and LGPL source tarballs)", () => {
  it("validates FeedChannelHead.additionalArtifacts, omits key when undefined, and rejects duplicate filenames", () => {
    const winEntry: FeedArtifactEntry = {
      filename: "Minnex.Study-1.0.0-windows-x64.exe",
      url: "https://minnex.app/updates/study/download/1.0.0/Minnex.Study-1.0.0-windows-x64.exe",
      sizeBytes: 1024,
      sha256: "a".repeat(64),
    };
    const debEntry: FeedArtifactEntry = {
      filename: "Minnex.Study-1.0.0-linux-x64.deb",
      url: "https://minnex.app/updates/study/download/1.0.0/Minnex.Study-1.0.0-linux-x64.deb",
      sizeBytes: 2048,
      sha256: "b".repeat(64),
    };

    const withoutAdditional = parseFeedChannelHead({
      version: "1.0.0",
      artifacts: { "win-x64:nsis": winEntry },
    });
    expect("additionalArtifacts" in withoutAdditional).toBe(false);

    const withAdditional = parseFeedChannelHead({
      version: "1.0.0",
      artifacts: { "win-x64:nsis": winEntry },
      additionalArtifacts: [debEntry],
    });
    expect(withAdditional.additionalArtifacts).toEqual([debEntry]);

    // Reject duplicate filename across artifacts and additionalArtifacts.
    expect(() =>
      parseFeedChannelHead({
        version: "1.0.0",
        artifacts: { "win-x64:nsis": winEntry },
        additionalArtifacts: [winEntry],
      }),
    ).toThrow(/duplicates artifact filename/);

    // Reject duplicate filename within additionalArtifacts.
    expect(() =>
      parseFeedChannelHead({
        version: "1.0.0",
        artifacts: { "win-x64:nsis": winEntry },
        additionalArtifacts: [debEntry, debEntry],
      }),
    ).toThrow(/duplicates artifact filename/);

    // Reject non-array additionalArtifacts.
    expect(() =>
      parseFeedChannelHead({
        version: "1.0.0",
        artifacts: { "win-x64:nsis": winEntry },
        additionalArtifacts: "not-an-array",
      }),
    ).toThrow(/must be an array/);
  });

  it("excludes LGPL and source-code archives from isExecutableArtifactFilename while keeping executables fail-closed", () => {
    expect(isExecutableArtifactFilename("lgpl-sources-1.0.0.tar.gz")).toBe(false);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-lgpl.tar.gz")).toBe(false);
    expect(isExecutableArtifactFilename("ffmpeg_lgpl_1.0.0.tgz")).toBe(false);
    expect(isExecutableArtifactFilename("libvips-source-8.18.3.tar.gz")).toBe(false);
    expect(isExecutableArtifactFilename("ffmpeg-lgpl-source-7.1.tar.gz")).toBe(false);
    expect(isExecutableArtifactFilename("libraw-lgpl-source-0.21.3.tar.gz")).toBe(false);
    expect(isExecutableArtifactFilename("foo-sources-1.2.3-rc.1.tar.gz")).toBe(false);
    expect(isExecutableArtifactFilename("foo-source-1.2.3.tar.bz2")).toBe(false);
    expect(isExecutableArtifactFilename("foo-source-1.2.3.tar.xz")).toBe(false);
    expect(isExecutableArtifactFilename("Minnex.Study-1.0.0-sources.tar.gz")).toBe(false);
    expect(isExecutableArtifactFilename("Minnex.Study-1.0.0-source.zip")).toBe(false);
    expect(isExecutableArtifactFilename("PKGBUILD")).toBe(false);
    expect(isExecutableArtifactFilename("latest-mac.yml")).toBe(false);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-macos-arm64.zip.blockmap")).toBe(false);

    // Executable formats (including rogue archives or platform-tuple archives containing "lgpl"/"source" in their name) MUST return true!
    expect(isExecutableArtifactFilename("minnex-source-0.9.8-linux-x64.tar.gz")).toBe(true);
    expect(isExecutableArtifactFilename("minnex-source-tool-0.9.8-linux-x64.tar.gz")).toBe(true);
    expect(isExecutableArtifactFilename("minnex-source-0.9.8-x64-linux.tar.gz")).toBe(true);
    expect(isExecutableArtifactFilename("minnex-source-0.9.8.pkg.tar.zst")).toBe(true);
    expect(isExecutableArtifactFilename("rogue-payload-1.0.0.tar.gz")).toBe(true);
    expect(isExecutableArtifactFilename("libvips-source-unversioned.tar.gz")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-macos-arm64.dmg")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-macos-arm64.zip")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-lgpl-macos-arm64.zip")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-x64-linux-lgpl.tar.gz")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-windows-x64.exe")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-linux-x64.AppImage")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-linux-x64.deb")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-linux-x64.rpm")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos-1.0.0-linux-x64.pkg.tar.zst")).toBe(true);
    expect(isExecutableArtifactFilename("Minnex.Photos.Server-1.0.0-linux-x64.deb")).toBe(true);
    expect(isExecutableArtifactFilename("evil-lgpl.exe")).toBe(true);
    expect(isExecutableArtifactFilename("evil-lgpl.pkg.tar.zst")).toBe(true);
  });

  it.runIf(HAS_NATIVE_PQC)(
    "signs a realistic 6-arch multi-package bundle (primary + sibling formats + headless server + LGPL tarball) with full SLSA provenance, while STILL failing closed on rogue evil.exe",
    async () => {
      const dir = scratch("minnex-6arch-bundle-");
      const keysDir = path.join(dir, "keys");
      const coldPass = "cold-root-6arch-passphrase-1";
      const relPass = "release-6arch-passphrase-2";
      const provisioned = provisionUpdateKeys({
        outDir: keysDir,
        rootKeyId: "root-2027-v1",
        releaseKeyId: "release-2027-v1",
        coldRootVaultPassphrase: coldPass,
        releaseVaultPassphrase: relPass,
        scryptN: 16384,
      });

      const now = new Date();
      const artifactsDir = path.join(dir, "release-set");
      mkdirSync(artifactsDir, { recursive: true });
      const baseUrl = "https://minnex.app/updates/photos/download/1.0.0";

      const checksumLines: string[] = [];
      const writeReleaseFile = (filename: string, contents: string): { sizeBytes: number; sha256: string; sha512: string } => {
        const buf = Buffer.from(contents, "utf8");
        writeFileSync(path.join(artifactsDir, filename), buf);
        const sha256 = createHash("sha256").update(buf).digest("hex");
        const sha512 = createHash("sha512").update(buf).digest("base64");
        checksumLines.push(`${sha256}  ${filename}`);
        return { sizeBytes: buf.length, sha256, sha512 };
      };

      // Primary 6-arch self-update installers + blockmaps.
      const macArmZip = writeReleaseFile("Minnex.Photos-1.0.0-macos-arm64.zip", "PK-macos-arm64-zip-1.0.0");
      const macArmZipBm = writeReleaseFile("Minnex.Photos-1.0.0-macos-arm64.zip.blockmap", "bm-macos-arm64-zip");
      const macX64Zip = writeReleaseFile("Minnex.Photos-1.0.0-macos-x64.zip", "PK-macos-x64-zip-1.0.0");
      const macX64ZipBm = writeReleaseFile("Minnex.Photos-1.0.0-macos-x64.zip.blockmap", "bm-macos-x64-zip");
      const winX64Exe = writeReleaseFile("Minnex.Photos-1.0.0-windows-x64.exe", "MZ-win-x64-exe-1.0.0");
      const winX64ExeBm = writeReleaseFile("Minnex.Photos-1.0.0-windows-x64.exe.blockmap", "bm-win-x64-exe");
      const winArmExe = writeReleaseFile("Minnex.Photos-1.0.0-windows-arm64.exe", "MZ-win-arm64-exe-1.0.0");
      const winArmExeBm = writeReleaseFile("Minnex.Photos-1.0.0-windows-arm64.exe.blockmap", "bm-win-arm64-exe");
      const linX64AppImage = writeReleaseFile("Minnex.Photos-1.0.0-linux-x64.AppImage", "ELF-linux-x64-appimage");
      const linArmAppImage = writeReleaseFile("Minnex.Photos-1.0.0-linux-arm64.AppImage", "ELF-linux-arm64-appimage");

      // Sibling distributed packages (macOS .dmg + blockmap, Linux .deb/.rpm/.pkg.tar.zst x 2 arches, headless Server packages).
      writeReleaseFile("Minnex.Photos-1.0.0-macos-arm64.dmg", "UDIF-macos-arm64-dmg");
      const macArmDmgBm = writeReleaseFile("Minnex.Photos-1.0.0-macos-arm64.dmg.blockmap", "bm-macos-arm64-dmg");
      writeReleaseFile("Minnex.Photos-1.0.0-macos-x64.dmg", "UDIF-macos-x64-dmg");
      writeReleaseFile("Minnex.Photos-1.0.0-linux-x64.deb", "DEB-linux-x64");
      writeReleaseFile("Minnex.Photos-1.0.0-linux-x64.rpm", "RPM-linux-x64");
      writeReleaseFile("Minnex.Photos-1.0.0-linux-x64.pkg.tar.zst", "ZST-linux-x64");
      writeReleaseFile("Minnex.Photos-1.0.0-linux-arm64.deb", "DEB-linux-arm64");
      writeReleaseFile("Minnex.Photos-1.0.0-linux-arm64.rpm", "RPM-linux-arm64");
      writeReleaseFile("Minnex.Photos-1.0.0-linux-arm64.pkg.tar.zst", "ZST-linux-arm64");
      writeReleaseFile("Minnex.Photos.Server-1.0.0-linux-x64.deb", "DEB-server-linux-x64");
      writeReleaseFile("Minnex.Photos.Server-1.0.0-linux-arm64.tar.gz", "TGZ-server-linux-arm64");

      // LGPL source archive + PKGBUILD + latest-mac.yml in SHA256SUMS.txt (non-executables).
      writeReleaseFile("lgpl-sources-1.0.0.tar.gz", "GZIP-lgpl-ffmpeg-sources-1.0.0");
      writeReleaseFile("PKGBUILD", "# Maintainer: Minnex Release Engineering\n");
      writeReleaseFile("latest-mac.yml", "version: 1.0.0\n");

      const sha256SumsText = `${checksumLines.join("\n")}\n`;

      const primaryArtifacts: Record<string, FeedArtifactEntry> = {
        "osx-arm64:mac-zip": {
          filename: "Minnex.Photos-1.0.0-macos-arm64.zip",
          url: `${baseUrl}/Minnex.Photos-1.0.0-macos-arm64.zip`,
          sizeBytes: macArmZip.sizeBytes,
          sha256: macArmZip.sha256,
          blockmapUrl: `${baseUrl}/Minnex.Photos-1.0.0-macos-arm64.zip.blockmap`,
          blockmapSha256: macArmZipBm.sha256,
        },
        "osx-x64:mac-zip": {
          filename: "Minnex.Photos-1.0.0-macos-x64.zip",
          url: `${baseUrl}/Minnex.Photos-1.0.0-macos-x64.zip`,
          sizeBytes: macX64Zip.sizeBytes,
          sha256: macX64Zip.sha256,
          blockmapUrl: `${baseUrl}/Minnex.Photos-1.0.0-macos-x64.zip.blockmap`,
          blockmapSha256: macX64ZipBm.sha256,
        },
        "win-x64:nsis": {
          filename: "Minnex.Photos-1.0.0-windows-x64.exe",
          url: `${baseUrl}/Minnex.Photos-1.0.0-windows-x64.exe`,
          sizeBytes: winX64Exe.sizeBytes,
          sha256: winX64Exe.sha256,
          blockmapUrl: `${baseUrl}/Minnex.Photos-1.0.0-windows-x64.exe.blockmap`,
          blockmapSha256: winX64ExeBm.sha256,
        },
        "win-arm64:nsis": {
          filename: "Minnex.Photos-1.0.0-windows-arm64.exe",
          url: `${baseUrl}/Minnex.Photos-1.0.0-windows-arm64.exe`,
          sizeBytes: winArmExe.sizeBytes,
          sha256: winArmExe.sha256,
          blockmapUrl: `${baseUrl}/Minnex.Photos-1.0.0-windows-arm64.exe.blockmap`,
          blockmapSha256: winArmExeBm.sha256,
        },
        "linux-x64:appimage": {
          filename: "Minnex.Photos-1.0.0-linux-x64.AppImage",
          url: `${baseUrl}/Minnex.Photos-1.0.0-linux-x64.AppImage`,
          sizeBytes: linX64AppImage.sizeBytes,
          sha256: linX64AppImage.sha256,
        },
        "linux-arm64:appimage": {
          filename: "Minnex.Photos-1.0.0-linux-arm64.AppImage",
          url: `${baseUrl}/Minnex.Photos-1.0.0-linux-arm64.AppImage`,
          sizeBytes: linArmAppImage.sizeBytes,
          sha256: linArmAppImage.sha256,
        },
      };

      const siblings = collectSiblingReleaseArtifacts({
        sha256SumsText,
        artifactsDir,
        primaryArtifacts,
        downloadBaseUrl: `${baseUrl}/`,
        version: "1.0.0",
      });
      expect(siblings.map((s) => s.filename)).toEqual([
        "Minnex.Photos-1.0.0-linux-arm64.deb",
        "Minnex.Photos-1.0.0-linux-arm64.pkg.tar.zst",
        "Minnex.Photos-1.0.0-linux-arm64.rpm",
        "Minnex.Photos-1.0.0-linux-x64.deb",
        "Minnex.Photos-1.0.0-linux-x64.pkg.tar.zst",
        "Minnex.Photos-1.0.0-linux-x64.rpm",
        "Minnex.Photos-1.0.0-macos-arm64.dmg",
        "Minnex.Photos-1.0.0-macos-x64.dmg",
        "Minnex.Photos.Server-1.0.0-linux-arm64.tar.gz",
        "Minnex.Photos.Server-1.0.0-linux-x64.deb",
      ]);
      const armDmgSibling = siblings.find((s) => s.filename === "Minnex.Photos-1.0.0-macos-arm64.dmg")!;
      expect(armDmgSibling.blockmapSha256).toBe(macArmDmgBm.sha256);
      expect(armDmgSibling.blockmapUrl).toBe(`${baseUrl}/Minnex.Photos-1.0.0-macos-arm64.dmg.blockmap`);

      // Direct collectSiblingReleaseArtifacts MUST fail closed if a version-matching executable in SHA256SUMS.txt is missing on disk.
      expect(() =>
        collectSiblingReleaseArtifacts({
          sha256SumsText: `${sha256SumsText}${"e".repeat(64)}  Minnex.Photos-1.0.0-linux-x64.msi\n`,
          artifactsDir,
          primaryArtifacts,
          downloadBaseUrl: baseUrl,
          version: "1.0.0",
        }),
      ).toThrow(/not found in artifactsDir/);

      const manifest100: ReleaseManifest = {
        format: RELEASE_MANIFEST_FORMAT,
        app: "photos",
        version: "1.0.0",
        channel: "latest",
        releasedAt: now.toISOString(),
        category: "recommended",
        platforms: ["all"],
        summary: "Adds full six-architecture desktop and headless server distribution support.",
        wireProtocolVersion: 2,
      };

      const unsignedWithoutSiblings: Omit<UpdateFeedDocumentUnsigned, "signingCert" | "feedSequence" | "expiresAt"> = {
        format: UPDATE_FEED_FORMAT,
        app: "photos",
        publishedAt: now.toISOString(),
        revocationsUrl: "https://minnex.app/updates/revocations.json",
        channels: {
          latest: {
            version: "1.0.0",
            artifacts: primaryArtifacts,
          },
        },
        releases: [manifest100],
      };

      const provenance100: ReleaseProvenanceSpec = {
        repo: "ZarK/minnex.photos",
        commit: "a".repeat(40),
        tag: "v1.0.0",
        workflow: "ZarK/minnex.photos/.github/workflows/desktop-release.yml",
      };
      const revRawBytes = readFileSync(provisioned.files.revocations);

      // Without additionalArtifacts (and without includeSiblingArtifacts), signReleaseFeed MUST fail closed on sibling executables!
      await expect(
        signReleaseFeed({
          unsignedFeed: unsignedWithoutSiblings,
          expectedReleaseManifest: manifest100,
          sha256SumsText,
          artifactsDir,
          revocations: revRawBytes,
          minFeedSequence: 1,
          provenance: provenance100,
          provenanceVerifier: async () => {},
          trustAnchors: [provisioned.rootAnchor],
          now,
          custody: { offlineVaultPath: provisioned.files.releaseVault, passphrase: relPass },
        }),
      ).rejects.toThrow(/Undeclared executable artifact/);

      // Negative additionalArtifacts verification: wrong sha256, wrong sizeBytes, or wrong blockmapSha256 on an additional entry MUST fail closed!
      const badShaSiblings = siblings.map((s, idx) => (idx === 0 ? { ...s, sha256: "0".repeat(64) } : s));
      await expect(
        signReleaseFeed({
          unsignedFeed: {
            ...unsignedWithoutSiblings,
            channels: { latest: { ...unsignedWithoutSiblings.channels.latest, additionalArtifacts: badShaSiblings } },
          },
          expectedReleaseManifest: manifest100,
          sha256SumsText,
          artifactsDir,
          revocations: revRawBytes,
          minFeedSequence: 1,
          provenance: provenance100,
          provenanceVerifier: async () => {},
          trustAnchors: [provisioned.rootAnchor],
          now,
          custody: { offlineVaultPath: provisioned.files.releaseVault, passphrase: relPass },
        }),
      ).rejects.toThrow(/feed sha256 .* disagrees with actual file bytes/);

      const badSizeSiblings = siblings.map((s, idx) => (idx === 0 ? { ...s, sizeBytes: s.sizeBytes + 42 } : s));
      await expect(
        signReleaseFeed({
          unsignedFeed: {
            ...unsignedWithoutSiblings,
            channels: { latest: { ...unsignedWithoutSiblings.channels.latest, additionalArtifacts: badSizeSiblings } },
          },
          expectedReleaseManifest: manifest100,
          sha256SumsText,
          artifactsDir,
          revocations: revRawBytes,
          minFeedSequence: 1,
          provenance: provenance100,
          provenanceVerifier: async () => {},
          trustAnchors: [provisioned.rootAnchor],
          now,
          custody: { offlineVaultPath: provisioned.files.releaseVault, passphrase: relPass },
        }),
      ).rejects.toThrow(/feed sizeBytes .* disagrees with actual file size/);

      const badBlockmapSiblings = siblings.map((s) =>
        s.filename === "Minnex.Photos-1.0.0-macos-arm64.dmg" ? { ...s, blockmapSha256: "f".repeat(64) } : s,
      );
      await expect(
        signReleaseFeed({
          unsignedFeed: {
            ...unsignedWithoutSiblings,
            channels: { latest: { ...unsignedWithoutSiblings.channels.latest, additionalArtifacts: badBlockmapSiblings } },
          },
          expectedReleaseManifest: manifest100,
          sha256SumsText,
          artifactsDir,
          revocations: revRawBytes,
          minFeedSequence: 1,
          provenance: provenance100,
          provenanceVerifier: async () => {},
          trustAnchors: [provisioned.rootAnchor],
          now,
          custody: { offlineVaultPath: provisioned.files.releaseVault, passphrase: relPass },
        }),
      ).rejects.toThrow(/Blockmap .* disagrees with feed blockmapSha256/);

      // With explicit additionalArtifacts, signReleaseFeed attests ALL 16 executables (6 primary + 10 additional) and verifies cleanly!
      const attestedBasenames: string[] = [];
      const signedExplicit = await signReleaseFeed({
        unsignedFeed: {
          ...unsignedWithoutSiblings,
          channels: {
            latest: {
              ...unsignedWithoutSiblings.channels.latest,
              additionalArtifacts: siblings,
            },
          },
        },
        expectedReleaseManifest: manifest100,
        sha256SumsText,
        artifactsDir,
        revocations: revRawBytes,
        minFeedSequence: 1,
        provenance: provenance100,
        provenanceVerifier: async ({ artifactPaths }) => {
          attestedBasenames.push(...artifactPaths.map((p) => path.basename(p)));
        },
        trustAnchors: [provisioned.rootAnchor],
        now,
        custody: { offlineVaultPath: provisioned.files.releaseVault, passphrase: relPass },
      });
      expect(attestedBasenames).toHaveLength(16);
      expect(attestedBasenames).toContain("Minnex.Photos-1.0.0-macos-arm64.dmg");
      expect(attestedBasenames).toContain("Minnex.Photos.Server-1.0.0-linux-x64.deb");
      expect(attestedBasenames).not.toContain("lgpl-sources-1.0.0.tar.gz");
      expect(signedExplicit.feed.channels.latest.additionalArtifacts).toHaveLength(10);
      expect(
        verifyFeed(signedExplicit.feed, {
          expectedApp: "photos",
          trustAnchors: [provisioned.rootAnchor],
          now,
        }).ok,
      ).toBe(true);

      // Tampering with an additionalArtifacts entry AFTER signing invalidates the JCS dual signature!
      const tamperedAdditionalFeed = structuredClone(signedExplicit.feed);
      tamperedAdditionalFeed.channels.latest.additionalArtifacts![0]!.sizeBytes += 1;
      expect(
        verifyFeed(tamperedAdditionalFeed, {
          expectedApp: "photos",
          trustAnchors: [provisioned.rootAnchor],
          now,
        }).ok,
      ).toBe(false);

      // CLI sign-release --include-sibling-artifacts --download-base-url <url> populates additionalArtifacts automatically!
      const unsignedPath = path.join(dir, "unsigned-100.json");
      const manifestPath = path.join(dir, "v1.0.0.json");
      const sumsPath = path.join(dir, "SHA256SUMS.txt");
      const cliSignedPath = path.join(dir, "cli-out", "minnex-update.json");
      writeFileSync(unsignedPath, JSON.stringify(unsignedWithoutSiblings, null, 2));
      writeFileSync(manifestPath, JSON.stringify(manifest100, null, 2));
      writeFileSync(sumsPath, sha256SumsText);

      // Missing --download-base-url with --include-sibling-artifacts fails with exit code 2.
      expect(
        await cliMain([
          "sign-release",
          "--unsigned",
          unsignedPath,
          "--out",
          cliSignedPath,
          "--manifest",
          manifestPath,
          "--checksums",
          sumsPath,
          "--artifacts-dir",
          artifactsDir,
          "--revocations",
          provisioned.files.revocations,
          "--min-seq",
          "1",
          "--repo",
          provenance100.repo,
          "--commit",
          provenance100.commit,
          "--tag",
          provenance100.tag,
          "--workflow",
          provenance100.workflow,
          "--include-sibling-artifacts",
        ]),
      ).toBe(2);

      const cliAttested: string[] = [];
      expect(
        await cliMain(
          [
            "sign-release",
            "--unsigned",
            unsignedPath,
            "--out",
            cliSignedPath,
            "--manifest",
            manifestPath,
            "--checksums",
            sumsPath,
            "--artifacts-dir",
            artifactsDir,
            "--revocations",
            provisioned.files.revocations,
            "--min-seq",
            "1",
            "--repo",
            provenance100.repo,
            "--commit",
            provenance100.commit,
            "--tag",
            provenance100.tag,
            "--workflow",
            provenance100.workflow,
            "--include-sibling-artifacts",
            "--download-base-url",
            baseUrl,
            "--trust-anchor",
            provisioned.files.publicAnchor,
            "--offline-vault",
            provisioned.files.releaseVault,
            "--passphrase-stdin",
          ],
          {
            stdinText: `${relPass}\n`,
            env: {},
            provenanceVerifier: async ({ artifactPaths }) => {
              cliAttested.push(...artifactPaths.map((p) => path.basename(p)));
            },
          },
        ),
      ).toBe(0);
      expect(cliAttested).toHaveLength(16);
      const cliFeed = JSON.parse(readFileSync(cliSignedPath, "utf8"));
      expect(cliFeed.channels.latest.additionalArtifacts).toHaveLength(10);
      expect(verifyFeed(cliFeed, { expectedApp: "photos", trustAnchors: [provisioned.rootAnchor], now }).ok).toBe(true);

      // Undeclared rogue evil.exe in SHA256SUMS.txt MUST STILL fail closed even when includeSiblingArtifacts is enabled!
      writeFileSync(path.join(artifactsDir, "evil.exe"), "MZ-rogue-payload");
      const evilSha = createHash("sha256").update("MZ-rogue-payload").digest("hex");
      const poisonedSums = `${sha256SumsText}${evilSha}  evil.exe\n`;
      await expect(
        signReleaseFeed({
          unsignedFeed: unsignedWithoutSiblings,
          expectedReleaseManifest: manifest100,
          sha256SumsText: poisonedSums,
          artifactsDir,
          revocations: revRawBytes,
          minFeedSequence: 1,
          provenance: provenance100,
          provenanceVerifier: async () => {},
          includeSiblingArtifacts: true,
          downloadBaseUrl: baseUrl,
          trustAnchors: [provisioned.rootAnchor],
          now,
          custody: { offlineVaultPath: provisioned.files.releaseVault, passphrase: relPass },
        }),
      ).rejects.toThrow(/Undeclared executable artifact "evil\.exe"/);
    },
    20_000,
  );

  it.runIf(HAS_NATIVE_PQC)(
    "signReleaseFeed with includeSiblingArtifacts: true succeeds cleanly when SHA256SUMS.txt includes versioned source tarballs (libvips-source-8.18.3.tar.gz) while rejecting rogue tarballs",
    async () => {
      const dir = scratch("minnex-versioned-src-");
      const keysDir = path.join(dir, "keys");
      const coldPass = "cold-root-vsrc-passphrase-1";
      const relPass = "release-vsrc-passphrase-2";
      const provisioned = provisionUpdateKeys({
        outDir: keysDir,
        rootKeyId: "root-2027-v1",
        releaseKeyId: "release-2027-v1",
        coldRootVaultPassphrase: coldPass,
        releaseVaultPassphrase: relPass,
        scryptN: 16384,
      });

      const now = new Date();
      const artifactsDir = path.join(dir, "release-098");
      mkdirSync(artifactsDir, { recursive: true });
      const baseUrl = "https://minnex.app/updates/photos/download/0.9.8";

      const checksumLines: string[] = [];
      const writeReleaseFile = (filename: string, contents: string): { sizeBytes: number; sha256: string } => {
        const buf = Buffer.from(contents, "utf8");
        writeFileSync(path.join(artifactsDir, filename), buf);
        const sha256 = createHash("sha256").update(buf).digest("hex");
        checksumLines.push(`${sha256}  ${filename}`);
        return { sizeBytes: buf.length, sha256 };
      };

      const winExe = writeReleaseFile("Minnex.Photos-0.9.8-windows-x64.exe", "MZ-photos-0.9.8-win-x64");
      const linDeb = writeReleaseFile("Minnex.Photos-0.9.8-linux-x64.deb", "DEB-photos-0.9.8-linux-x64");
      // Versioned LGPL / third-party source tarballs shipped alongside release binaries in SHA256SUMS.txt.
      writeReleaseFile("libvips-source-8.18.3.tar.gz", "GZIP-libvips-source-8.18.3");
      writeReleaseFile("ffmpeg-lgpl-source-7.1.tar.gz", "GZIP-ffmpeg-lgpl-source-7.1");
      writeReleaseFile("libraw-lgpl-source-0.21.3.tar.gz", "GZIP-libraw-lgpl-source-0.21.3");

      const sha256SumsText = `${checksumLines.join("\n")}\n`;
      const manifest098: ReleaseManifest = {
        format: RELEASE_MANIFEST_FORMAT,
        app: "photos",
        version: "0.9.8",
        channel: "latest",
        releasedAt: now.toISOString(),
        category: "recommended",
        platforms: ["all"],
        summary: "Ships updated RAW and HEIF image decoding libraries.",
        wireProtocolVersion: 2,
      };
      const unsignedFeed098: Omit<UpdateFeedDocumentUnsigned, "signingCert" | "feedSequence" | "expiresAt"> = {
        format: UPDATE_FEED_FORMAT,
        app: "photos",
        publishedAt: now.toISOString(),
        revocationsUrl: "https://minnex.app/updates/revocations.json",
        channels: {
          latest: {
            version: "0.9.8",
            artifacts: {
              "win-x64:nsis": {
                filename: "Minnex.Photos-0.9.8-windows-x64.exe",
                url: `${baseUrl}/Minnex.Photos-0.9.8-windows-x64.exe`,
                sizeBytes: winExe.sizeBytes,
                sha256: winExe.sha256,
              },
            },
          },
        },
        releases: [manifest098],
      };
      const provenance098: ReleaseProvenanceSpec = {
        repo: "ZarK/minnex.photos",
        commit: "b".repeat(40),
        tag: "v0.9.8",
        workflow: "ZarK/minnex.photos/.github/workflows/desktop-release.yml",
      };
      const revRawBytes = readFileSync(provisioned.files.revocations);

      const attestedFiles: string[] = [];
      const signed = await signReleaseFeed({
        unsignedFeed: unsignedFeed098,
        expectedReleaseManifest: manifest098,
        sha256SumsText,
        artifactsDir,
        revocations: revRawBytes,
        minFeedSequence: 1,
        provenance: provenance098,
        provenanceVerifier: async ({ artifactPaths }) => {
          attestedFiles.push(...artifactPaths.map((p) => path.basename(p)));
        },
        includeSiblingArtifacts: true,
        downloadBaseUrl: baseUrl,
        trustAnchors: [provisioned.rootAnchor],
        now,
        custody: { offlineVaultPath: provisioned.files.releaseVault, passphrase: relPass },
      });

      expect(signed.feed.channels.latest.additionalArtifacts?.map((a) => a.filename)).toEqual([
        "Minnex.Photos-0.9.8-linux-x64.deb",
      ]);
      expect(signed.feed.channels.latest.additionalArtifacts?.[0]?.sha256).toBe(linDeb.sha256);
      expect(attestedFiles.sort()).toEqual([
        "Minnex.Photos-0.9.8-linux-x64.deb",
        "Minnex.Photos-0.9.8-windows-x64.exe",
      ]);
      expect(verifyFeed(signed.feed, { expectedApp: "photos", trustAnchors: [provisioned.rootAnchor], now }).ok).toBe(
        true,
      );

      // Rogue non-source tarball in SHA256SUMS.txt MUST still fail closed!
      writeFileSync(path.join(artifactsDir, "rogue-payload-1.0.0.tar.gz"), "TGZ-rogue-payload");
      const rogueSha = createHash("sha256").update("TGZ-rogue-payload").digest("hex");
      await expect(
        signReleaseFeed({
          unsignedFeed: unsignedFeed098,
          expectedReleaseManifest: manifest098,
          sha256SumsText: `${sha256SumsText}${rogueSha}  rogue-payload-1.0.0.tar.gz\n`,
          artifactsDir,
          revocations: revRawBytes,
          minFeedSequence: 1,
          provenance: provenance098,
          provenanceVerifier: async () => {},
          includeSiblingArtifacts: true,
          downloadBaseUrl: baseUrl,
          trustAnchors: [provisioned.rootAnchor],
          now,
          custody: { offlineVaultPath: provisioned.files.releaseVault, passphrase: relPass },
        }),
      ).rejects.toThrow(/Undeclared executable artifact "rogue-payload-1\.0\.0\.tar\.gz"/);
    },
    20_000,
  );
});
