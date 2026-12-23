import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  cleanupMacSigningKeychain,
  electronBuilderMacIdentity,
  findMachOFiles,
  isMachOFile,
  resolveMacNotaryConfig,
  resolveMacSignIdentity,
  setupMacSigningKeychain,
  signAndNotarizeMacDmg,
  signMachOInDirectory,
  type CommandRunner,
} from "../src/mac-signing.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("mac-signing", () => {
  it("resolves signing identity from config first, then env, ignoring ad-hoc '-'", () => {
    expect(resolveMacSignIdentity(undefined, {})).toBeUndefined();
    expect(resolveMacSignIdentity("-", { MINNEX_MAC_SIGN_IDENTITY: "-" })).toBeUndefined();
    expect(resolveMacSignIdentity(undefined, { MINNEX_MAC_SIGN_IDENTITY: "Developer ID Application: Example (TEAM123456)" })).toBe(
      "Developer ID Application: Example (TEAM123456)",
    );
    expect(
      resolveMacSignIdentity("Developer ID Application: Config (CFG1234567)", {
        MINNEX_MAC_SIGN_IDENTITY: "Developer ID Application: Env (ENV1234567)",
      }),
    ).toBe("Developer ID Application: Config (CFG1234567)");
    expect(electronBuilderMacIdentity("Developer ID Application: Example Corp (TEAM123456)")).toBe("Example Corp (TEAM123456)");
    expect(electronBuilderMacIdentity("Example Corp (TEAM123456)")).toBe("Example Corp (TEAM123456)");
  });

  it("resolves notarization config from Keychain profile or App Store Connect API key env vars", () => {
    expect(resolveMacNotaryConfig({})).toBeNull();
    expect(resolveMacNotaryConfig({ MINNEX_MAC_NOTARY_PROFILE: "minnex-notary" })).toEqual({
      mode: "keychain-profile",
      profile: "minnex-notary",
    });
    expect(
      resolveMacNotaryConfig({
        APPLE_API_KEY_ID: "KEY1234567",
        APPLE_API_ISSUER_ID: "00000000-0000-0000-0000-000000000000",
        APPLE_API_KEY_B64: Buffer.from("dummy-key").toString("base64"),
      }),
    ).toEqual({
      mode: "api-key",
      keyId: "KEY1234567",
      issuerId: "00000000-0000-0000-0000-000000000000",
      keyB64: Buffer.from("dummy-key").toString("base64"),
    });
    expect(resolveMacNotaryConfig({ APPLE_API_KEY_ID: "KEY1234567" })).toBeNull();
  });

  it("detects Mach-O and universal binaries, skips symlinks, and orders libraries before executables", () => {
    const dir = makeTempDir("minnex-macho-");
    const sub = path.join(dir, "tools");
    mkdirSync(sub, { recursive: true });

    const macho64LE = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00, 0x00, 0x00]);
    const fatBE = Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x02]);

    const libFile = path.join(dir, "libvips.42.dylib");
    const nodeAddon = path.join(sub, "native.node");
    const execFile = path.join(sub, "minnex-photos");
    const textFile = path.join(dir, "README.txt");
    const linkFile = path.join(dir, "libvips.dylib");

    writeFileSync(libFile, macho64LE);
    writeFileSync(nodeAddon, fatBE);
    writeFileSync(execFile, macho64LE);
    writeFileSync(textFile, "not a binary");
    symlinkSync(libFile, linkFile);

    expect(isMachOFile(libFile)).toBe(true);
    expect(isMachOFile(nodeAddon)).toBe(true);
    expect(isMachOFile(textFile)).toBe(false);
    expect(isMachOFile(linkFile)).toBe(false);

    const found = findMachOFiles(dir);
    expect(found.libraries).toEqual([libFile, nodeAddon]);
    expect(found.executables).toEqual([execFile]);
  });

  it("signs libraries without entitlements and executables with hardened runtime and entitlements", () => {
    const dir = makeTempDir("minnex-sign-dir-");
    const macho = Buffer.from([0xcf, 0xfa, 0xed, 0xfe, 0x00, 0x00, 0x00, 0x00]);
    const lib = path.join(dir, "libcoreclr.dylib");
    const bin = path.join(dir, "minnex-photos");
    writeFileSync(lib, macho);
    writeFileSync(bin, macho);

    const calls: Array<{ command: string; args: readonly string[] }> = [];
    const run: CommandRunner = (command, args) => {
      calls.push({ command, args });
      return { status: 0, stdout: "", stderr: "" };
    };

    const result = signMachOInDirectory(dir, "Developer ID Application: Example (TEAM123456)", "/tmp/entitlements.plist", {
      keychainPath: "/tmp/temp.keychain-db",
      run,
    });

    expect(result).toEqual({ libraries: 1, executables: 1 });
    expect(calls).toEqual([
      {
        command: "codesign",
        args: ["--force", "--timestamp", "--sign", "Developer ID Application: Example (TEAM123456)", "--keychain", "/tmp/temp.keychain-db", lib],
      },
      {
        command: "codesign",
        args: [
          "--force",
          "--options",
          "runtime",
          "--timestamp",
          "--entitlements",
          "/tmp/entitlements.plist",
          "--sign",
          "Developer ID Application: Example (TEAM123456)",
          "--keychain",
          "/tmp/temp.keychain-db",
          bin,
        ],
      },
    ]);
  });

  it("signs dmg without notarization when notary config is null", () => {
    const calls: Array<{ command: string; args: readonly string[] }> = [];
    const run: CommandRunner = (command, args) => {
      calls.push({ command, args });
      return { status: 0, stdout: "", stderr: "" };
    };

    const out = signAndNotarizeMacDmg("/tmp/Minnex.Photos-1.0.0-macos-arm64.dmg", "Developer ID Application: Example (TEAM123456)", null, { run });
    expect(out).toEqual({ signed: true, notarized: false });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toEqual({
      command: "codesign",
      args: ["--force", "--timestamp", "--sign", "Developer ID Application: Example (TEAM123456)", "/tmp/Minnex.Photos-1.0.0-macos-arm64.dmg"],
    });
  });

  it("submits, staples, validates, and deletes temp API key when using APPLE_API_KEY_B64", () => {
    let observedTempKeyPath = "";
    const calls: Array<{ command: string; args: readonly string[] }> = [];
    const run: CommandRunner = (command, args) => {
      calls.push({ command, args });
      if (command === "xcrun" && args[0] === "notarytool" && args[1] === "submit") {
        const keyIndex = args.indexOf("--key");
        observedTempKeyPath = args[keyIndex + 1] ?? "";
        expect(existsSync(observedTempKeyPath)).toBe(true);
        expect(readFileSync(observedTempKeyPath, "utf8")).toBe("test-notary-key-payload\n");
        return { status: 0, stdout: JSON.stringify({ id: "sub-123", status: "Accepted" }), stderr: "" };
      }
      return { status: 0, stdout: "", stderr: "" };
    };

    const out = signAndNotarizeMacDmg(
      "/tmp/Minnex.Photos-1.0.0-macos-arm64.dmg",
      "Developer ID Application: Example (TEAM123456)",
      {
        mode: "api-key",
        keyId: "KEY1234567",
        issuerId: "11111111-2222-3333-4444-555555555555",
        keyB64: Buffer.from("test-notary-key-payload\n").toString("base64"),
      },
      { run },
    );

    expect(out).toEqual({ signed: true, notarized: true, submissionId: "sub-123" });
    expect(observedTempKeyPath).not.toBe("");
    expect(existsSync(observedTempKeyPath)).toBe(false);
    expect(calls.map((c) => `${c.command} ${c.args[0]}`)).toEqual(["codesign --force", "xcrun notarytool", "xcrun stapler", "xcrun stapler"]);
  });

  it("fetches notarytool log and throws when Apple rejects notarization", () => {
    const run: CommandRunner = (command, args) => {
      if (command === "xcrun" && args[0] === "notarytool" && args[1] === "submit") {
        return { status: 0, stdout: JSON.stringify({ id: "bad-456", status: "Invalid", message: "Processing complete" }), stderr: "" };
      }
      if (command === "xcrun" && args[0] === "notarytool" && args[1] === "log") {
        return { status: 0, stdout: '{"issues":[{"path":"foo.dylib","message":"The binary is not signed."}]}', stderr: "" };
      }
      return { status: 0, stdout: "", stderr: "" };
    };

    expect(() =>
      signAndNotarizeMacDmg(
        "/tmp/Minnex.Photos-1.0.0-macos-arm64.dmg",
        "Developer ID Application: Example (TEAM123456)",
        { mode: "keychain-profile", profile: "minnex-notary" },
        { run },
      ),
    ).toThrow(/The binary is not signed/);
  });

  it("sets up and cleans up an ephemeral CI signing keychain and writes GITHUB_ENV", () => {
    const envDir = makeTempDir("minnex-gh-env-");
    const ghEnv = path.join(envDir, "github.env");
    writeFileSync(ghEnv, "");
    const calls: Array<{ command: string; args: readonly string[] }> = [];

    const run: CommandRunner = (command, args) => {
      calls.push({ command, args });
      if (command === "security" && args[0] === "list-keychains" && !args.includes("-s")) {
        return { status: 0, stdout: '    "/Users/runner/Library/Keychains/login.keychain-db"\n', stderr: "" };
      }
      if (command === "security" && args[0] === "find-identity") {
        return {
          status: 0,
          stdout: '  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "Developer ID Application: Example Corp (TEAM123456)"\n     1 valid identities found\n',
          stderr: "",
        };
      }
      return { status: 0, stdout: "", stderr: "" };
    };

    const result = setupMacSigningKeychain(
      {
        APPLE_CERT_P12_B64: Buffer.from("fake-p12").toString("base64"),
        APPLE_CERT_PASSWORD: "secret-password",
        APPLE_TEAM_ID: "TEAM123456",
      },
      { run, githubEnvPath: ghEnv },
    );

    expect(result.identity).toBe("Developer ID Application: Example Corp (TEAM123456)");
    expect(existsSync(path.join(path.dirname(result.keychainPath), "developer-id.p12"))).toBe(false);
    const writtenEnv = readFileSync(ghEnv, "utf8");
    expect(writtenEnv).toContain("MINNEX_MAC_SIGN_IDENTITY=Developer ID Application: Example Corp (TEAM123456)");
    expect(writtenEnv).toContain(`MINNEX_MAC_TEMP_KEYCHAIN=${result.keychainPath}`);

    cleanupMacSigningKeychain(result.keychainPath, { run });
    expect(existsSync(path.dirname(result.keychainPath))).toBe(false);
    expect(calls.some((c) => c.command === "security" && c.args[0] === "delete-keychain")).toBe(true);
  });
});
