import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { probe } from "@tjalve/minnex-node-client";
import { builderConfig } from "../src/builder.js";
import {
  SERVICES_BUNDLE_FORMAT,
  defaultServicesStageMode,
  installServices,
  pinServices,
  readClients,
  repackStagedServices,
  servicesAction,
  servicesStatus,
  serviceTarget,
  stageServices,
  uninstallServices,
  withServicesLock,
  type ServicesProgress,
} from "../src/services.js";

const tar = process.platform === "win32" ? path.join(process.env.SystemRoot ?? process.env.windir ?? "", "System32", "tar.exe") : "tar";

function scratch(): { root: string; env: NodeJS.ProcessEnv; services: string } {
  const root = mkdtempSync(path.join(os.tmpdir(), "minnex-services-"));
  const env: NodeJS.ProcessEnv = {
    MINNEX_HOME: path.join(root, "Minnex"),
    MINNEX_APPS_DIR: path.join(root, "apps"),
    MINNEX_PACKS_DIR: path.join(root, "packs"),
    MINNEX_ARCHIVE_HOME: path.join(root, "archive"),
    LOCALAPPDATA: path.join(root, "local"),
  };
  return { root, env, services: path.join(root, "services") };
}

/** A packaged service as the packaging scripts write it: the folder, its .tar.gz and the .json record. */
function packageService(out: string, app: string, version: string, target: string): void {
  const name = `minnex-${app}-${version}-${target}`;
  const folder = path.join(out, name);
  mkdirSync(path.join(folder, "lib"), { recursive: true });
  writeFileSync(path.join(folder, "service.json"), JSON.stringify({ format: "minnex.service/1", app, version, command: `minnex-${app}.exe`, args: [] }));
  writeFileSync(path.join(folder, `minnex-${app}.exe`), `${app} ${version}`);
  writeFileSync(path.join(folder, "lib", "part.txt"), "a part");
  const archive = path.join(out, `${name}.tar.gz`);
  const result = spawnSync(tar, ["-czf", archive, "-C", out, name]);
  expect(result.status).toBe(0);
  const sha256 = createHash("sha256").update(readFileSync(archive)).digest("hex");
  writeFileSync(path.join(out, `${name}.json`), JSON.stringify({ app, version, target, archive: path.basename(archive), sha256 }));
}

/** An app's resources folder with staged services, as pack makes it. */
function resourcesWith(
  root: string,
  versions: Record<string, string>,
  target = serviceTarget(),
  mode?: "unpacked" | "archive",
): string {
  const payloads = mkdtempSync(path.join(root, "payloads-"));
  for (const [app, version] of Object.entries(versions)) packageService(payloads, app, version, target);
  const pins = path.join(payloads, "services.json");
  pinServices({ from: payloads, file: pins });
  const resources = mkdtempSync(path.join(root, "resources-"));
  stageServices({ pins, from: payloads, target, out: path.join(resources, "services"), ...(mode ? { mode } : {}) });
  return resources;
}

function program(root: string, name: string): string {
  const file = path.join(root, "programs", name, `${name}.exe`);
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, "");
  return file;
}

describe("services.json and staging", () => {
  it("selects unpacked staging on macOS and archive staging on Windows and Linux", () => {
    expect(defaultServicesStageMode("osx-arm64")).toBe("unpacked");
    expect(defaultServicesStageMode("osx-x64")).toBe("unpacked");
    expect(defaultServicesStageMode("win-x64")).toBe("archive");
    expect(defaultServicesStageMode("win-arm64")).toBe("archive");
    expect(defaultServicesStageMode("linux-x64")).toBe("archive");
    expect(defaultServicesStageMode("linux-arm64")).toBe("archive");
  });

  it("pins the packaged archives per target and stages archive-mode on Windows/Linux (3 files) and unpacked-mode on macOS", () => {
    const { root } = scratch();
    const payloads = path.join(root, "payloads");
    mkdirSync(payloads);
    packageService(payloads, "node", "0.1.0", "win-x64");
    packageService(payloads, "user", "0.1.0", "win-x64");
    packageService(payloads, "node", "0.1.0", "linux-x64");
    packageService(payloads, "user", "0.1.0", "linux-x64");
    packageService(payloads, "node", "0.1.0", "osx-arm64");
    const pins = pinServices({ from: payloads, file: path.join(root, "services.json") });
    expect(Object.keys(pins.services.node!.targets).sort()).toEqual(["linux-x64", "osx-arm64", "win-x64"]);
    expect(pins.services.user!.targets["win-x64"]!.sha256).toMatch(/^[0-9a-f]{64}$/);

    // Windows stages exactly 3 files: services.json + the 2 verified .tar.gz archives (no loose folders).
    const winOut = path.join(root, "staged-win");
    const winBundle = stageServices({ pins: path.join(root, "services.json"), from: payloads, target: "win-x64", out: winOut });
    expect(winBundle.format).toBe(SERVICES_BUNDLE_FORMAT);
    expect(readdirSync(winOut).sort()).toEqual([
      "minnex-node-0.1.0-win-x64.tar.gz",
      "minnex-user-0.1.0-win-x64.tar.gz",
      "services.json",
    ]);
    expect(JSON.parse(readFileSync(path.join(winOut, "services.json"), "utf8")).services.user.version).toBe("0.1.0");

    // Linux also stages 3 files in archive mode.
    const linuxOut = path.join(root, "staged-linux");
    stageServices({ pins: path.join(root, "services.json"), from: payloads, target: "linux-x64", out: linuxOut });
    expect(readdirSync(linuxOut).sort()).toEqual([
      "minnex-node-0.1.0-linux-x64.tar.gz",
      "minnex-user-0.1.0-linux-x64.tar.gz",
      "services.json",
    ]);

    // user has no osx-arm64 archive
    expect(() => stageServices({ pins: path.join(root, "services.json"), from: payloads, target: "osx-arm64", out: path.join(root, "staged-mac-fail") })).toThrow(/pins no osx-arm64 archive for user/);

    // macOS stages unpacked directories so Mach-O signing can sign binaries before notarization.
    packageService(payloads, "user", "0.1.0", "osx-arm64");
    pinServices({ from: payloads, file: path.join(root, "services.json") });
    const macOut = path.join(root, "staged-mac");
    const macBundle = stageServices({ pins: path.join(root, "services.json"), from: payloads, target: "osx-arm64", out: macOut });
    expect(macBundle.format).toBe(SERVICES_BUNDLE_FORMAT);
    expect(readdirSync(macOut).sort()).toEqual(["node", "services.json", "user"]);
    expect(readFileSync(path.join(macOut, "node", "minnex-node.exe"), "utf8")).toBe("node 0.1.0");
    expect(existsSync(path.join(macOut, "node", "0.1.0"))).toBe(false);
  });

  it("repacks signed services deterministically for Windows/Linux archive mode and updates SHA-256", async () => {
    const { root, env, services } = scratch();
    const payloads = path.join(root, "payloads");
    mkdirSync(payloads);
    packageService(payloads, "node", "0.1.0", "win-x64");
    packageService(payloads, "user", "0.1.0", "win-x64");
    const pinsFile = path.join(root, "services.json");
    pinServices({ from: payloads, file: pinsFile });

    // Simulate pack.ts signing hook: stage unpacked, sign binary in place, add a long >100-char nested file
    // (verifying POSIX PAX path headers), then repack into archive mode across a wall-clock tick.
    const signWork = path.join(root, "sign-work");
    const unpackedBundle = stageServices({ pins: pinsFile, from: payloads, target: "win-x64", out: signWork, mode: "unpacked" });
    writeFileSync(path.join(signWork, "node", "minnex-node.exe"), "node 0.1.0 [signed]");
    const longRelDir = path.join("nested", "deeply-nested-segment-alpha", "deeply-nested-segment-beta", "deeply-nested-segment-gamma");
    mkdirSync(path.join(signWork, "node", longRelDir), { recursive: true });
    writeFileSync(path.join(signWork, "node", longRelDir, "payload-manifest-entry.txt"), "long-path-ok");

    const repacked1 = path.join(root, "repacked-1", "services");
    const repacked2 = path.join(root, "repacked-2", "services");
    const bundle1 = repackStagedServices({ unpackedDir: signWork, out: repacked1, bundle: unpackedBundle });
    await new Promise((r) => setTimeout(r, 1100));
    const bundle2 = repackStagedServices({ unpackedDir: signWork, out: repacked2, bundle: unpackedBundle });

    expect(readdirSync(repacked1).sort()).toEqual([
      "minnex-node-0.1.0-win-x64.tar.gz",
      "minnex-user-0.1.0-win-x64.tar.gz",
      "services.json",
    ]);
    expect(bundle1.services.node!.sha256).not.toBe(unpackedBundle.services.node!.sha256);
    expect(bundle1.services.node!.sha256).toBe(bundle2.services.node!.sha256);
    expect(bundle1.services.user!.sha256).toBe(bundle2.services.user!.sha256);

    const installed = await installServices({
      resources: path.dirname(repacked1),
      services,
      env,
      client: { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") },
    });
    expect(installed!.copies.map((c) => `${c.app} ${c.action}`)).toEqual(["node installed", "user installed"]);
    expect(readFileSync(path.join(services, "node", "minnex-node.exe"), "utf8")).toBe("node 0.1.0 [signed]");
    expect(readFileSync(path.join(services, "node", longRelDir, "payload-manifest-entry.txt"), "utf8")).toBe("long-path-ok");
  });

  it("refuses an archive whose SHA-256 is not the pinned one", () => {
    const { root } = scratch();
    const payloads = path.join(root, "payloads");
    mkdirSync(payloads);
    packageService(payloads, "node", "0.1.0", "win-x64");
    pinServices({ from: payloads, file: path.join(root, "services.json") });
    writeFileSync(path.join(payloads, "minnex-node-0.1.0-win-x64.tar.gz"), "changed");
    expect(() => stageServices({ pins: path.join(root, "services.json"), from: payloads, target: "win-x64", out: path.join(root, "staged") })).toThrow(/not the pinned/);
  });

  it.runIf(process.platform !== "win32")("rejects archives containing symbolic links during archive-mode staging", () => {
    const { root } = scratch();
    const payloads = path.join(root, "payloads");
    const name = "minnex-node-0.1.0-linux-x64";
    const folder = path.join(payloads, name);
    mkdirSync(folder, { recursive: true });
    writeFileSync(path.join(folder, "service.json"), JSON.stringify({ format: "minnex.service/1", app: "node", version: "0.1.0", command: "minnex-node.exe", args: [] }));
    writeFileSync(path.join(folder, "minnex-node.exe"), "node 0.1.0");
    symlinkSync("/etc/hosts", path.join(folder, "evil-link"));
    const archive = path.join(payloads, `${name}.tar.gz`);
    expect(spawnSync(tar, ["-czf", archive, "-C", payloads, name]).status).toBe(0);
    const sha256 = createHash("sha256").update(readFileSync(archive)).digest("hex");
    writeFileSync(path.join(payloads, `${name}.json`), JSON.stringify({ app: "node", version: "0.1.0", target: "linux-x64", archive: path.basename(archive), sha256 }));
    pinServices({ from: payloads, file: path.join(root, "services.json") });

    const out = path.join(root, "staged");
    expect(() => stageServices({ pins: path.join(root, "services.json"), from: payloads, target: "linux-x64", out })).toThrow(/is a link/);
    expect(existsSync(path.join(out, ".unpack-node"))).toBe(false);
  });

  it("packs the staged services with the NSIS hooks and the dmg note", () => {
    const config = builderConfig({ app: "hello", productName: "Minnex Hello", files: ["main.mjs"], services: "build/services" });
    expect(config.extraResources).toContainEqual({ from: "build/services", to: "services", filter: ["**/*"] });
    expect(String((config.nsis as { include?: string }).include)).toMatch(/installer\.nsh$/);
    expect(JSON.stringify((config.dmg as { contents?: unknown }).contents)).toMatch(/About Minnex services\.txt/);
    const without = builderConfig({ app: "hello", productName: "Minnex Hello", files: ["main.mjs"] });
    // NSIS include is always present to set the per-user zero-space install folder; dmg services note is only added when services are bundled.
    expect(String((without.nsis as { include?: string }).include)).toMatch(/installer\.nsh$/);
    expect((without.dmg as { contents?: unknown }).contents).toBeUndefined();
  });

  it("reads the installer hook from the command line", () => {
    expect(servicesAction(["app.exe", "--minnex-services=install"])).toBe("install");
    expect(servicesAction(["app.exe", "--minnex-services=uninstall"])).toBe("uninstall");
    expect(servicesAction(["app.exe", "--minnex-services"])).toBeNull();
  });
});

describe("the services folder", () => {
  it("installs the carried copies into stable paths, lists the app as a client, and a second app reuses them", async () => {
    const { root, env, services } = scratch();
    const resources = resourcesWith(root, { node: "0.1.0", user: "0.1.0" });
    const hello = program(root, "hello");
    const first = await installServices({ resources, services, env, client: { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: hello } });
    expect(first!.copies.map((c) => `${c.app} ${c.action}`)).toEqual(["node installed", "user installed"]);
    expect(readFileSync(path.join(services, "user", "lib", "part.txt"), "utf8")).toBe("a part");
    expect(readFileSync(path.join(services, "node", "minnex-node.exe"), "utf8")).toBe("node 0.1.0");
    expect(JSON.parse(readFileSync(path.join(services, "node", "service.json"), "utf8")).version).toBe("0.1.0");
    expect(existsSync(path.join(services, "node", "0.1.0"))).toBe(false);

    const two = program(root, "hellotwo");
    const second = await installServices({ resources, services, env, client: { app: "hellotwo", productName: "Minnex Hello Two", version: "0.1.0", program: two } });
    expect(second!.copies.map((c) => c.action)).toEqual(["present", "present"]);
    expect(second!.clients).toEqual(["hello", "hellotwo"]);
    expect(readdirSync(path.join(services, "node")).sort()).toEqual(["lib", "minnex-node.exe", "service.json"]);
  });

  it("upgrades in place at the exact same stable path and refuses downgrades (monotonic version safety)", async () => {
    const { root, env, services } = scratch();
    const client = { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") };
    const stableBinary = path.join(services, "user", "minnex-user.exe");
    for (const version of ["1.0.0", "1.1.0", "1.2.0"]) {
      const res = await installServices({ resources: resourcesWith(root, { user: version }), services, env, client });
      expect(res!.copies[0]!.action).toBe("installed");
      expect(readFileSync(stableBinary, "utf8")).toBe(`user ${version}`);
      expect(JSON.parse(readFileSync(path.join(services, "user", "service.json"), "utf8")).version).toBe(version);
    }
    expect(servicesStatus({ services, env }).installed.user).toEqual(["1.2.0"]);
    expect(readdirSync(services).some((n) => n.endsWith(".staging") || n.includes(".backup-"))).toBe(false);

    const old = await installServices({ resources: resourcesWith(root, { user: "1.0.0" }), services, env, client });
    expect(old!.copies[0]!.action).toBe("skipped");
    expect(servicesStatus({ services, env }).installed.user).toEqual(["1.2.0"]);
    expect(readFileSync(stableBinary, "utf8")).toBe("user 1.2.0");
  });

  it("refuses a directory without a root service.json even when it contains a versioned subfolder", async () => {
    const { root, env, services } = scratch();
    const client = { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") };
    mkdirSync(services, { recursive: true });
    writeFileSync(path.join(services, "minnex-services.json"), JSON.stringify({ format: "minnex.services-folder/1" }));

    const versionedDir = path.join(services, "user", "0.9.0");
    mkdirSync(versionedDir, { recursive: true });
    writeFileSync(path.join(versionedDir, "service.json"), JSON.stringify({ format: "minnex.service/1", app: "user", version: "0.9.0", command: "minnex-user.exe", args: [] }));
    writeFileSync(path.join(versionedDir, "minnex-user.exe"), "user 0.9.0");

    const lines: string[] = [];
    const res = await installServices({ resources: resourcesWith(root, { user: "1.0.0" }), services, env, client, log: (l) => lines.push(l) });
    expect(res!.copies[0]!.action).toBe("refused");
    expect(existsSync(versionedDir)).toBe(true);
    expect(servicesStatus({ services, env }).installed.user).toBeUndefined();
    expect(lines.some((l) => /user 1\.0\.0 is not installed: .* not a Minnex service/.test(l))).toBe(true);
  });

  it("rolls back cleanly when the atomic swap fails and leaves the previous version intact", async () => {
    const { root, env, services } = scratch();
    const client = { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") };
    await installServices({ resources: resourcesWith(root, { user: "1.0.0" }), services, env, client });
    expect(readFileSync(path.join(services, "user", "minnex-user.exe"), "utf8")).toBe("user 1.0.0");

    let calls = 0;
    const fsPromises = await import("node:fs/promises");
    await expect(
      installServices({
        resources: resourcesWith(root, { user: "1.1.0" }),
        services,
        env,
        client,
        swapRename: async (from, to) => {
          calls++;
          if (calls === 2) throw new Error("simulated rename failure");
          await fsPromises.default.rename(from, to);
        },
      }),
    ).rejects.toThrow(/simulated rename failure/);

    expect(calls).toBe(2);
    expect(readFileSync(path.join(services, "user", "minnex-user.exe"), "utf8")).toBe("user 1.0.0");
    expect(JSON.parse(readFileSync(path.join(services, "user", "service.json"), "utf8")).version).toBe("1.0.0");
    expect(existsSync(path.join(services, "user.staging"))).toBe(false);
    expect(readdirSync(services).some((n) => n.includes(".backup-"))).toBe(false);
  });

  it("drains a running older service before swapping in the new version at the stable path", async () => {
    const { root, env, services } = scratch();
    const client = { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") };
    await installServices({ resources: resourcesWith(root, { node: "1.0.0" }), services, env, client });

    // Start fake-service.mjs inside Services/node so runningCopy detects it as inside the service folder.
    const fakeSrc = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "node-client", "test", "fixtures", "fake-service.mjs");
    const fakeDest = path.join(services, "node", "fake-service.mjs");
    writeFileSync(fakeDest, readFileSync(fakeSrc));
    const child = spawn(process.execPath, [fakeDest, "--version", "1.0.0"], {
      env: { ...process.env, ...env, FAKE_STATE: path.join(root, "fake-state"), FAKE_LIFETIME_MS: "20000" },
      stdio: "ignore",
    });
    const pid = child.pid!;
    try {
      const until = Date.now() + 10_000;
      let running = false;
      while (Date.now() < until) {
        const found = await probe("node", { apps: env.MINNEX_APPS_DIR });
        if (found.state === "running") {
          running = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(running).toBe(true);

      // fake-service.mjs writes executable: "not-a-program"; point the app record at the stable path as a real service does.
      const recordPath = path.join(env.MINNEX_APPS_DIR!, "node.json");
      const rec = JSON.parse(readFileSync(recordPath, "utf8")) as { executable: string };
      rec.executable = path.join(services, "node", "minnex-node.exe");
      writeFileSync(recordPath, JSON.stringify(rec, null, 2) + "\n");

      const upgraded = await installServices({
        resources: resourcesWith(root, { node: "1.1.0" }),
        services,
        env,
        client,
        stopTimeoutMs: 10_000,
      });
      expect(upgraded!.copies[0]!.action).toBe("installed");
      expect(readFileSync(path.join(services, "node", "minnex-node.exe"), "utf8")).toBe("node 1.1.0");
      expect(JSON.parse(readFileSync(path.join(services, "node", "service.json"), "utf8")).version).toBe("1.1.0");
      expect(() => process.kill(pid, 0)).toThrow();
    } finally {
      try {
        process.kill(pid);
      } catch {
        // already stopped
      }
      rmSync(fakeDest, { force: true });
    }
  });

  it("refuses a services folder inside the Minnex folder or the pack store", async () => {
    const { root, env } = scratch();
    const resources = resourcesWith(root, { user: "0.1.0" });
    const client = { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") };
    await expect(installServices({ resources, services: path.join(env.MINNEX_HOME!, "Services"), env, client })).rejects.toThrow(/outside the Minnex folder/);
    await expect(installServices({ resources, services: path.join(env.MINNEX_PACKS_DIR!, "x"), env, client })).rejects.toThrow(/outside the pack store/);
  });

  it("the last uninstaller removes the services and nothing else; an app removed without one stops counting", async () => {
    const { root, env, services } = scratch();
    mkdirSync(path.join(env.MINNEX_HOME!, "User"), { recursive: true });
    writeFileSync(path.join(env.MINNEX_HOME!, "User", "user.db"), "data");
    mkdirSync(env.MINNEX_PACKS_DIR!, { recursive: true });
    writeFileSync(path.join(env.MINNEX_PACKS_DIR!, "packs.json"), "{}");
    const resources = resourcesWith(root, { node: "0.1.0", user: "0.1.0" });
    const hello = program(root, "hello");
    const two = program(root, "hellotwo");
    const gone = path.join(root, "programs", "removed", "removed.exe");
    await installServices({ resources, services, env, client: { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: hello } });
    await installServices({ resources, services, env, client: { app: "hellotwo", productName: "Minnex Hello Two", version: "0.1.0", program: two } });
    mkdirSync(path.join(services, "clients"), { recursive: true });
    writeFileSync(path.join(services, "clients", "removed.json"), JSON.stringify({ format: "minnex.services-client/1", app: "removed", productName: "Removed", version: "0.1.0", program: gone, services: {}, updatedAt: "" }));

    const firstOut = await uninstallServices({ app: "hellotwo", services, env });
    expect(firstOut.clients).toEqual(["hello"]);
    expect(firstOut.removed).toEqual([]);
    expect(existsSync(path.join(services, "minnex-services.json"))).toBe(true);
    expect(readClients(services).map((c) => c.app)).toEqual(["hello"]);

    const lastOut = await uninstallServices({ app: "hello", services, env });
    expect(lastOut.clients).toEqual([]);
    expect(lastOut.removed).toEqual(["node", "user"]);
    expect(existsSync(services)).toBe(false);
    expect(readFileSync(path.join(env.MINNEX_HOME!, "User", "user.db"), "utf8")).toBe("data");
    expect(readFileSync(path.join(env.MINNEX_PACKS_DIR!, "packs.json"), "utf8")).toBe("{}");
  });

  it("never changes or removes what is not a service, and refuses a folder that is not a services folder", async () => {
    const { root, env, services } = scratch();
    const client = { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") };
    // A folder a person uses for other files is refused: it is not empty and has no marker.
    const used = path.join(root, "used");
    mkdirSync(path.join(used, "notes"), { recursive: true });
    writeFileSync(path.join(used, "notes", "todo.txt"), "mine");
    const resources = resourcesWith(root, { user: "1.0.0" });
    await expect(installServices({ resources, services: used, env, client })).rejects.toThrow(/not a Minnex services folder/);
    const refusedOut = await uninstallServices({ app: "hello", services: used, env });
    expect(refusedOut.removed).toEqual([]);
    expect(readdirSync(used)).toEqual(["notes"]);

    // In a services folder, other files put there later stay: through pruning and through the last uninstall.
    await installServices({ resources, services, env, client });
    expect(readFileSync(path.join(services, "minnex-services.json"), "utf8")).toContain("minnex.services-folder/1");
    mkdirSync(path.join(services, "projects"), { recursive: true });
    writeFileSync(path.join(services, "projects", "chapter1.txt"), "text");
    for (const version of ["1.0.0", "2.0.0", "3.0.0"]) {
      mkdirSync(path.join(services, "projects2", version), { recursive: true });
      writeFileSync(path.join(services, "projects2", version, "data.txt"), version);
    }
    // A service folder with a foreign file in it is not a service either.
    mkdirSync(path.join(services, "node", "0.1.0"), { recursive: true });
    writeFileSync(path.join(services, "node", "0.1.0", "service.json"), JSON.stringify({ format: "minnex.service/1", app: "node", version: "0.1.0", command: "n.exe", args: [] }));
    writeFileSync(path.join(services, "node", "readme.txt"), "not a version");
    const lines: string[] = [];
    for (const version of ["1.1.0", "1.2.0"]) {
      await installServices({ resources: resourcesWith(root, { user: version, node: "0.2.0" }), services, env, client, log: (l) => lines.push(l) });
    }
    expect(servicesStatus({ services, env }).installed.user).toEqual(["1.2.0"]);
    expect(readdirSync(path.join(services, "projects2")).sort()).toEqual(["1.0.0", "2.0.0", "3.0.0"]);
    expect(readdirSync(path.join(services, "node")).sort()).toEqual(["0.1.0", "readme.txt"]);
    expect(lines.some((l) => /node 0.2.0 is not installed: .* not a Minnex service/.test(l))).toBe(true);

    const lastOut = await uninstallServices({ app: "hello", services, env, log: (l) => lines.push(l) });
    expect(lastOut.removed).toEqual(["user"]);
    expect(readdirSync(services).sort()).toEqual(["minnex-services.json", "node", "projects", "projects2"]);
    expect(readFileSync(path.join(services, "projects", "chapter1.txt"), "utf8")).toBe("text");
    expect(readFileSync(path.join(services, "node", "readme.txt"), "utf8")).toBe("not a version");
    expect(lines.some((l) => l.includes("stays: it also holds"))).toBe(true);
  });

  it("lets one installer at a time hold the lock and takes over a lock whose process is gone", async () => {
    const { services } = scratch();
    const order: string[] = [];
    await Promise.all([
      withServicesLock(services, 5000, async () => {
        order.push("a start");
        await new Promise((r) => setTimeout(r, 300));
        order.push("a end");
      }),
      new Promise((r) => setTimeout(r, 50)).then(() => withServicesLock(services, 5000, async () => void order.push("b"))),
    ]);
    expect(order).toEqual(["a start", "a end", "b"]);
    writeFileSync(path.join(services, "services.lock"), JSON.stringify({ pid: 2 ** 22 + 12345, hostname: os.hostname(), startedAt: "" }));
    expect(await withServicesLock(services, 2000, async () => "taken over")).toBe("taken over");
    // A lock whose number is a live process that started after the lock was written is another process: it is taken over too.
    writeFileSync(path.join(services, "services.lock"), JSON.stringify({ pid: process.pid, hostname: os.hostname(), startedAt: "2020-01-01T00:00:00.000Z" }));
    expect(await withServicesLock(services, 2000, async () => "taken over again")).toBe("taken over again");
  });

  it("installs archive-mode bundles (win-x64/linux-x64), emits progress only when work runs, and supports atomic upgrades and rollback", async () => {
    const { root, env, services } = scratch();
    const client = { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") };

    const winResources = resourcesWith(root, { node: "1.0.0", user: "1.0.0" }, "win-x64");
    expect(readdirSync(path.join(winResources, "services")).sort()).toEqual([
      "minnex-node-1.0.0-win-x64.tar.gz",
      "minnex-user-1.0.0-win-x64.tar.gz",
      "services.json",
    ]);

    const events: ServicesProgress[] = [];
    const first = await installServices({
      resources: winResources,
      services,
      env,
      client,
      onProgress: (p) => events.push(p),
    });
    expect(first!.copies.map((c) => `${c.app} ${c.action}`)).toEqual(["node installed", "user installed"]);
    expect(readFileSync(path.join(services, "node", "minnex-node.exe"), "utf8")).toBe("node 1.0.0");
    expect(readFileSync(path.join(services, "user", "lib", "part.txt"), "utf8")).toBe("a part");
    expect(events).toEqual([
      { step: "verifying", index: 1, total: 2, app: "node" },
      { step: "extracting", index: 1, total: 2, app: "node" },
      { step: "installing", index: 1, total: 2, app: "node" },
      { step: "verifying", index: 2, total: 2, app: "user" },
      { step: "extracting", index: 2, total: 2, app: "user" },
      { step: "installing", index: 2, total: 2, app: "user" },
    ]);
    expect(readdirSync(services).some((n) => n.includes(".staging") || n.includes(".backup-"))).toBe(false);

    // Re-running when already present is an instant no-op and emits zero progress events.
    const secondEvents: ServicesProgress[] = [];
    const second = await installServices({
      resources: winResources,
      services,
      env,
      client,
      onProgress: (p) => secondEvents.push(p),
    });
    expect(second!.copies.map((c) => c.action)).toEqual(["present", "present"]);
    expect(secondEvents).toEqual([]);

    // Upgrading only 1 of 2 services reports index 1 of 1 for the single pending upgrade.
    const upgradeResources = resourcesWith(root, { node: "1.0.0", user: "1.1.0" }, "win-x64");
    const upgradeEvents: ServicesProgress[] = [];
    const upgraded = await installServices({
      resources: upgradeResources,
      services,
      env,
      client,
      onProgress: (p) => upgradeEvents.push(p),
    });
    expect(upgraded!.copies.map((c) => `${c.app} ${c.action}`)).toEqual(["node present", "user installed"]);
    expect(upgradeEvents).toEqual([
      { step: "verifying", index: 1, total: 1, app: "user" },
      { step: "extracting", index: 1, total: 1, app: "user" },
      { step: "installing", index: 1, total: 1, app: "user" },
    ]);
    expect(readFileSync(path.join(services, "user", "minnex-user.exe"), "utf8")).toBe("user 1.1.0");

    // Rollback on swap failure in archive mode leaves 1.1.0 intact with zero staging/backup leftovers.
    let calls = 0;
    const fsPromises = await import("node:fs/promises");
    await expect(
      installServices({
        resources: resourcesWith(root, { user: "1.2.0" }, "win-x64"),
        services,
        env,
        client,
        swapRename: async (from, to) => {
          calls++;
          if (calls === 2) throw new Error("simulated archive swap failure");
          await fsPromises.default.rename(from, to);
        },
      }),
    ).rejects.toThrow(/simulated archive swap failure/);
    expect(readFileSync(path.join(services, "user", "minnex-user.exe"), "utf8")).toBe("user 1.1.0");
    expect(readdirSync(services).some((n) => n.includes(".staging") || n.includes(".backup-"))).toBe(false);
  });

  it("rejects tampered archive SHA-256, traversal archive names, and symlink payloads at install time", async () => {
    const { root, env, services } = scratch();
    const client = { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") };

    // 1. Tampered .tar.gz inside resources/services/
    const tampered = resourcesWith(root, { node: "1.0.0" }, "win-x64");
    writeFileSync(path.join(tampered, "services", "minnex-node-1.0.0-win-x64.tar.gz"), "corrupted-bytes");
    await expect(installServices({ resources: tampered, services, env, client })).rejects.toThrow(/not the pinned/);
    expect(existsSync(path.join(services, "node"))).toBe(false);
    expect(readdirSync(services).some((n) => n.includes(".staging"))).toBe(false);

    // 2. Path traversal in services.json archive field
    const traversal = resourcesWith(root, { node: "1.0.0" }, "linux-x64");
    const bundlePath = path.join(traversal, "services", "services.json");
    const bundle = JSON.parse(readFileSync(bundlePath, "utf8")) as { services: { node: { archive: string } } };
    bundle.services.node.archive = "../escape.tar.gz";
    writeFileSync(bundlePath, JSON.stringify(bundle));
    await expect(installServices({ resources: traversal, services, env, client })).rejects.toThrow(/invalid archive name/);

    // 3. Symlink inside archive even if bundle sha256 matches
    if (process.platform !== "win32") {
      const evilRoot = mkdtempSync(path.join(root, "evil-archive-"));
      const name = "minnex-node-1.0.0-linux-x64";
      const folder = path.join(evilRoot, name);
      mkdirSync(folder, { recursive: true });
      writeFileSync(path.join(folder, "service.json"), JSON.stringify({ format: "minnex.service/1", app: "node", version: "1.0.0", command: "minnex-node.exe", args: [] }));
      writeFileSync(path.join(folder, "minnex-node.exe"), "node 1.0.0");
      symlinkSync("/etc/hosts", path.join(folder, "bad-link"));
      const resources = path.join(evilRoot, "resources");
      mkdirSync(path.join(resources, "services"), { recursive: true });
      const archive = path.join(resources, "services", `${name}.tar.gz`);
      expect(spawnSync(tar, ["-czf", archive, "-C", evilRoot, name]).status).toBe(0);
      const sha256 = createHash("sha256").update(readFileSync(archive)).digest("hex");
      writeFileSync(
        path.join(resources, "services", "services.json"),
        JSON.stringify({ format: SERVICES_BUNDLE_FORMAT, target: "linux-x64", services: { node: { version: "1.0.0", archive: path.basename(archive), sha256 } } }),
      );
      await expect(installServices({ resources, services, env, client })).rejects.toThrow(/is a link/);
      expect(existsSync(path.join(services, "node"))).toBe(false);
      expect(readdirSync(services).some((n) => n.includes(".staging"))).toBe(false);
    }
  });

  it("installs macOS unpacked-mode bundles with onProgress events", async () => {
    const { root, env, services } = scratch();
    const client = { app: "hello", productName: "Minnex Hello", version: "0.1.0", program: program(root, "hello") };
    const macResources = resourcesWith(root, { node: "1.0.0" }, "osx-arm64");
    expect(readdirSync(path.join(macResources, "services")).sort()).toEqual(["node", "services.json"]);
    const events: ServicesProgress[] = [];
    const res = await installServices({ resources: macResources, services, env, client, onProgress: (p) => events.push(p) });
    expect(res!.copies[0]!.action).toBe("installed");
    expect(events).toEqual([
      { step: "copying", index: 1, total: 1, app: "node" },
      { step: "installing", index: 1, total: 1, app: "node" },
    ]);
    expect(readFileSync(path.join(services, "node", "minnex-node.exe"), "utf8")).toBe("node 1.0.0");
  });
});
