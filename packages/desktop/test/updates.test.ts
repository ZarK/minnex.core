import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import http, { createServer, type ClientRequest, type IncomingMessage, type RequestOptions, type Server } from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  UPDATES_ENV,
  UPDATE_INTERVAL_MS,
  UPDATE_JITTER_MAX_MS,
  UPDATE_SETTINGS_SCHEMA,
  UPDATE_SETTINGS_V2_SCHEMA,
  UpdateController,
  authorizeSignedDesktopUpdate,
  canSelfUpdate,
  channelOfVersion,
  defaultUpdateFeed,
  parseUpdateFeed,
  readUpdateSettings,
  readUpdateStateFile,
  resolveEffectiveUpdatePlan,
  updateSupport,
  verifyDownloadedArtifact,
  writeUpdateSettings,
  writeUpdateStateFile,
  type UpdateState,
  type UpdaterLike,
} from "../src/updates.js";
import { builderConfig } from "../src/builder.js";
import { checkUpdateFiles, updateFileName } from "../src/release.js";
import {
  exportHybridPublicKeys,
  generateHybridKeyPair,
  isNativeMlDsa65Supported,
  signReleaseCertificate,
  signRevocationList,
  signUpdateFeed,
  signUpdateTimestamp,
  zeroHybridPrivateKeys,
} from "../src/update-crypto.js";
import type { ColdRootTrustAnchor } from "../src/update-keys.js";
import {
  KEY_REVOCATION_FORMAT,
  RELEASE_MANIFEST_FORMAT,
  SIGNING_CERT_FORMAT,
  UPDATE_FEED_FORMAT,
  UPDATE_POLICY_FORMAT,
  UPDATE_TIMESTAMP_FORMAT,
  defaultUpdateSettingsV2,
  type ReleaseManifest,
  type UpdateFeedDocument,
  type UpdatePolicyDocument,
} from "../src/update-schemas.js";

const HAS_NATIVE_PQC = isNativeMlDsa65Supported();

const scratchDirs: string[] = [];

function scratch(): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "minnex-updates-"));
  scratchDirs.push(dir);
  return dir;
}

afterAll(() => {
  for (const dir of scratchDirs) rmSync(dir, { recursive: true, force: true });
});

describe("update feed and support", () => {
  it("tells the channel from the version", () => {
    expect(channelOfVersion("1.0.0")).toBe("latest");
    expect(channelOfVersion("1.0.0-rc.2")).toBe("beta");
    expect(channelOfVersion("0.1.0-beta.1")).toBe("beta");
  });

  it("checks a feed", () => {
    expect(parseUpdateFeed({ provider: "github", owner: "ZarK", repo: "minnex.photos" })).toEqual({ provider: "github", owner: "ZarK", repo: "minnex.photos" });
    expect(parseUpdateFeed({ provider: "github", owner: "ZarK", repo: "x", host: "127.0.0.1:8080", protocol: "http" })).toMatchObject({ host: "127.0.0.1:8080", protocol: "http" });
    expect(parseUpdateFeed({ provider: "generic", url: "https://example.com/updates/" })).toEqual({ provider: "generic", url: "https://example.com/updates/" });
    for (const bad of [null, {}, { provider: "s3" }, { provider: "github", owner: "a/b", repo: "x" }, { provider: "github", owner: "a", repo: "" }, { provider: "github", owner: "a", repo: "x", protocol: "ftp" }, { provider: "github", owner: "a", repo: "x", host: "h/evil" }, { provider: "generic", url: "file:///etc" }, { provider: "generic" }]) {
      expect(() => parseUpdateFeed(bad), JSON.stringify(bad)).toThrow();
    }
  });

  it("updates an installed Windows app and a Linux AppImage only", () => {
    const base = { packaged: true, env: {} as Record<string, string | undefined> };
    expect(updateSupport({ ...base, platform: "win32" }).supported).toBe(true);
    expect(updateSupport({ ...base, platform: "linux", env: { APPIMAGE: "/home/ada/Minnex.AppImage" } }).supported).toBe(true);
    expect(updateSupport({ ...base, platform: "linux" })).toMatchObject({ supported: false, reason: expect.stringContaining("deb") });
    expect(updateSupport({ ...base, platform: "darwin" })).toMatchObject({ supported: false, reason: expect.stringContaining("macOS") });
    expect(updateSupport({ ...base, platform: "win32", packaged: false }).supported).toBe(false);
    expect(updateSupport({ ...base, platform: "win32", env: { [UPDATES_ENV]: "off" } }).supported).toBe(false);
    expect(updateSupport({ ...base, platform: "win32", env: { MINNEX_DESKTOP_SMOKE: "/tmp/smoke" } }).supported).toBe(false);
  });
});

describe("update settings", () => {
  it("starts on, on the channel of the version", () => {
    const file = path.join(scratch(), "updates.json");
    expect(readUpdateSettings(file, "1.0.0")).toEqual({ enabled: true, channel: "latest" });
    expect(readUpdateSettings(file, "1.0.0-rc.1")).toEqual({ enabled: true, channel: "beta" });
  });

  it("keeps what the person set, and ignores a file that is not ours", () => {
    const dir = scratch();
    const file = path.join(dir, "state", "updates.json");
    writeUpdateSettings(file, { enabled: false, channel: "beta" });
    expect(readUpdateSettings(file, "1.0.0")).toEqual({ enabled: false, channel: "beta" });
    expect(readdirSync(path.join(dir, "state"))).toEqual(["updates.json"]);
    const lines: string[] = [];
    writeFileSync(file, "{ not json");
    expect(readUpdateSettings(file, "1.0.0", (l) => lines.push(l))).toEqual({ enabled: true, channel: "latest" });
    writeFileSync(file, JSON.stringify({ schema: "other/1", enabled: false }));
    expect(readUpdateSettings(file, "1.0.0", (l) => lines.push(l))).toEqual({ enabled: true, channel: "latest" });
    writeFileSync(file, JSON.stringify({ schema: UPDATE_SETTINGS_SCHEMA, enabled: "no", channel: "nightly" }));
    expect(readUpdateSettings(file, "1.0.0")).toEqual({ enabled: true, channel: "latest" });
    expect(lines).toHaveLength(2);
  });
});

interface Call {
  allowPrerelease: boolean;
}

class FakeUpdater implements UpdaterLike {
  autoDownload = true;
  autoInstallOnAppQuit = false;
  allowPrerelease = false;
  allowDowngrade = true;
  feed: unknown = null;
  calls: Call[] = [];
  downloads = 0;
  installs: Array<[boolean | undefined, boolean | undefined]> = [];
  /** The answer for each pass: a version string for an update, null for none, an Error to fail. */
  answers: Array<string | null | Error> = [];
  gate: Promise<void> | null = null;
  setFeedURL(feed: unknown): void {
    this.feed = feed;
  }
  async checkForUpdates() {
    this.calls.push({ allowPrerelease: this.allowPrerelease });
    if (this.gate) await this.gate;
    const answer = this.answers.shift();
    if (answer instanceof Error) throw answer;
    if (answer === undefined || answer === null) return { isUpdateAvailable: false, updateInfo: { version: "0.0.0" } };
    return { isUpdateAvailable: true, updateInfo: { version: answer } };
  }
  async downloadUpdate() {
    this.downloads += 1;
  }
  quitAndInstall(isSilent?: boolean, isForceRunAfter?: boolean) {
    this.installs.push([isSilent, isForceRunAfter]);
  }
  on() {
    return this;
  }
}

function controller(version: string, extra: Partial<ConstructorParameters<typeof UpdateController>[0]> = {}) {
  const dir = scratch();
  const updater = new FakeUpdater();
  const timers: Array<{ callback: () => void; ms: number; cleared: boolean }> = [];
  const states: UpdateState[] = [];
  const logs: string[] = [];
  const c = new UpdateController({
    updater,
    feed: { provider: "github", owner: "ZarK", repo: "minnex.photos" },
    version,
    settingsFile: path.join(dir, "updates.json"),
    allowUnsignedProviderForTests: true,
    log: (line) => logs.push(line),
    onState: (state) => states.push(state),
    setTimer: (callback, ms) => {
      // a timer that fired is spent, like a cleared one
      const timer = {
        callback: () => {
          timer.cleared = true;
          callback();
        },
        ms,
        cleared: false,
      };
      timers.push(timer);
      return timer;
    },
    clearTimer: (timer) => {
      (timer as { cleared: boolean }).cleared = true;
    },
    now: () => new Date("2026-12-15T10:00:00Z"),
    ...extra,
  });
  const live = () => timers.filter((t) => !t.cleared);
  return { c, updater, timers, live, states, logs, dir, file: path.join(dir, "updates.json") };
}

describe("update controller", () => {
  it("sets the updater up: its own download step, install-on-quit disabled until verified ready, no downgrade, the feed", () => {
    const { updater } = controller("1.0.0");
    expect(updater.autoDownload).toBe(false);
    expect(updater.autoInstallOnAppQuit).toBe(false);
    expect(updater.allowDowngrade).toBe(false);
    expect(updater.feed).toEqual({ provider: "github", owner: "ZarK", repo: "minnex.photos" });
  });

  it("checks soon after the start and then every 24 hours (+ [0, 30m] jitter)", async () => {
    const t = controller("1.0.0", { random: () => 0.5 });
    t.c.start();
    expect(t.live().map((x) => x.ms)).toEqual([30_000]);
    t.live()[0]?.callback();
    await vi_flush();
    expect(t.updater.calls).toHaveLength(1);
    expect(t.live().map((x) => x.ms)).toEqual([UPDATE_INTERVAL_MS + Math.floor(0.5 * UPDATE_JITTER_MAX_MS)]);
    t.live()[0]?.callback();
    await vi_flush();
    expect(t.updater.calls).toHaveLength(2);
    expect(t.live().map((x) => x.ms)).toEqual([UPDATE_INTERVAL_MS + Math.floor(0.5 * UPDATE_JITTER_MAX_MS)]);
    t.c.stop();
    expect(t.live()).toHaveLength(0);
  });

  it("respects Offline-only mode by stopping polling and blocking checkNow/installNow", async () => {
    const t = controller("1.0.0", { offlineOnly: true });
    expect(t.c.state).toEqual({ status: "off" });
    expect(t.updater.autoInstallOnAppQuit).toBe(false);
    t.c.start();
    t.live()[0]?.callback();
    await vi_flush();
    expect(t.updater.calls).toHaveLength(0);
    expect(await t.c.checkNow()).toEqual({ status: "off" });

    // Turning Offline-only off resumes polling cleanly.
    t.c.setOfflineOnly(false);
    expect(t.c.state).toEqual({ status: "idle" });
    expect(t.live().map((x) => x.ms)).toEqual([0]);
    t.c.setOfflineOnly(true);
    expect(t.c.state).toEqual({ status: "off" });
    expect(t.live()).toHaveLength(0);
  });

  it("downloads an update and waits for the quit", async () => {
    const t = controller("0.1.0");
    t.updater.answers = ["0.1.1"];
    const state = await t.c.checkNow();
    expect(state).toEqual({ status: "ready", version: "0.1.1" });
    expect(t.updater.downloads).toBe(1);
    expect(t.states.map((s) => s.status)).toEqual(["checking", "downloading", "ready"]);
    expect(t.updater.autoInstallOnAppQuit).toBe(true);
    // a ready update is not downloaded twice
    expect(await t.c.checkNow()).toEqual({ status: "ready", version: "0.1.1" });
    expect(t.updater.calls).toHaveLength(1);
    let stopped = 0;
    const withHook = controller("0.1.0", { beforeInstall: async () => void (stopped += 1) });
    withHook.updater.answers = ["0.1.1"];
    await withHook.c.checkNow();
    expect(await withHook.c.installNow()).toBe(true);
    expect(stopped).toBe(1);
    expect(withHook.updater.installs).toEqual([[true, true]]);
    expect(await t.c.installNow()).toBe(true);
    expect(t.updater.installs).toEqual([[true, true]]);
  });

  it("looks only at stable releases on the latest channel", async () => {
    const t = controller("1.0.0");
    t.updater.answers = [null];
    expect(await t.c.checkNow()).toEqual({ status: "idle", checkedAt: "2026-12-15T10:00:00.000Z" });
    expect(t.updater.calls).toEqual([{ allowPrerelease: false }]);
  });

  it("looks at stable first and then at release candidates on the beta channel", async () => {
    const t = controller("1.0.0-rc.1");
    expect(t.c.settings.channel).toBe("beta");
    t.updater.answers = [null, "1.0.0-rc.2"];
    expect(await t.c.checkNow()).toEqual({ status: "ready", version: "1.0.0-rc.2" });
    expect(t.updater.calls).toEqual([{ allowPrerelease: false }, { allowPrerelease: true }]);
    // a stable release wins and the candidates are not asked
    const u = controller("1.0.0-rc.2");
    u.updater.answers = ["1.0.0"];
    expect(await u.c.checkNow()).toEqual({ status: "ready", version: "1.0.0" });
    expect(u.updater.calls).toEqual([{ allowPrerelease: false }]);
  });

  it("goes on to the release candidates when a repository has no stable release yet", async () => {
    const t = controller("1.0.0-rc.1");
    t.updater.answers = [new Error("Unable to find latest version on GitHub"), "1.0.0-rc.2"];
    expect(await t.c.checkNow()).toEqual({ status: "ready", version: "1.0.0-rc.2" });
    // on the latest channel the same failure is an error
    const u = controller("1.0.0");
    u.updater.answers = [new Error("Unable to find latest version on GitHub\nstack")];
    expect(await u.c.checkNow()).toEqual({ status: "error", message: "Unable to find latest version on GitHub", checkedAt: "2026-12-15T10:00:00.000Z" });
    // and a failure of the last pass is an error
    const v = controller("1.0.0-rc.1");
    v.updater.answers = [null, new Error("offline")];
    expect(await v.c.checkNow()).toMatchObject({ status: "error", message: "offline" });
  });

  it("runs one check at a time", async () => {
    const t = controller("1.0.0");
    let open!: () => void;
    t.updater.gate = new Promise<void>((resolve) => (open = resolve));
    const first = t.c.checkNow();
    const second = t.c.checkNow();
    open();
    await Promise.all([first, second]);
    expect(t.updater.calls).toHaveLength(1);
  });

  it("has an off switch that is kept, stops the schedule and stops the install on quit", async () => {
    const t = controller("1.0.0");
    t.c.start();
    t.c.setEnabled(false);
    expect(t.live()).toHaveLength(0);
    expect(t.c.state).toEqual({ status: "off" });
    expect(t.updater.autoInstallOnAppQuit).toBe(false);
    expect(await t.c.checkNow()).toEqual({ status: "off" });
    expect(t.updater.calls).toHaveLength(0);
    expect(JSON.parse(readFileSync(t.file, "utf8"))).toMatchObject({ enabled: false });
    // a new start reads the switch and schedules zero polling timers while disabled
    const again = controller("1.0.0", { settingsFile: t.file });
    expect(again.c.settings.enabled).toBe(false);
    expect(again.c.state).toEqual({ status: "off" });
    again.c.start();
    expect(again.live()).toHaveLength(0);
    expect(again.updater.calls).toHaveLength(0);
    // on again: a check soon, and autoInstallOnAppQuit stays false until a verified update is ready
    t.c.setEnabled(true);
    expect(t.updater.autoInstallOnAppQuit).toBe(false);
    expect(t.live().map((x) => x.ms)).toEqual([0]);
  });

  it("does not install a downloaded update after the switch went off during the download", async () => {
    const t = controller("1.0.0");
    t.updater.answers = ["1.0.1"];
    let open!: () => void;
    t.updater.gate = new Promise<void>((resolve) => (open = resolve));
    const running = t.c.checkNow();
    t.c.setEnabled(false);
    open();
    expect(await running).toEqual({ status: "off" });
    expect(await t.c.installNow()).toBe(false);
  });

  it("checks the new channel after a check that began on the old one, and keeps a downloaded update across the switch", async () => {
    const t = controller("1.0.0");
    t.c.start();
    let open!: () => void;
    t.updater.gate = new Promise<void>((resolve) => (open = resolve));
    t.updater.answers = [null];
    const running = t.c.checkNow();
    t.c.setChannel("beta");
    expect(t.live().map((x) => x.ms)).toEqual([30_000]); // no second check yet
    open();
    await running;
    await vi_flush();
    expect(t.live().map((x) => x.ms)).toEqual([0]);
    // a downloaded update stays when updates go off and on
    const u = controller("1.0.0");
    u.updater.answers = ["1.0.1"];
    await u.c.checkNow();
    u.c.setEnabled(false);
    u.c.setEnabled(true);
    expect(u.c.state).toEqual({ status: "ready", version: "1.0.1" });
    // a release candidate is dropped when the person goes back to stable releases
    const v = controller("1.0.0-rc.1");
    v.updater.answers = [null, "1.0.0-rc.2"];
    await v.c.checkNow();
    v.c.setChannel("latest");
    expect(v.c.state.status).toBe("idle");
    expect(v.updater.autoInstallOnAppQuit).toBe(false);
  });

  it("keeps the channel and checks again at once", async () => {
    const t = controller("1.0.0");
    t.c.start();
    t.c.setChannel("beta");
    expect(JSON.parse(readFileSync(t.file, "utf8"))).toMatchObject({ channel: "beta" });
    expect(t.live().map((x) => x.ms)).toEqual([0]);
  });
});

function vi_flush(): Promise<void> {
  return new Promise((resolve) => setImmediate(resolve)).then(() => new Promise<void>((resolve) => setImmediate(resolve)));
}

// ---------------------------------------------------------------------------------------------------------------
// The real electron-updater against a local server that answers as GitHub does. No release exists anywhere.

interface FakeRelease {
  tag: string;
  prerelease: boolean;
  /** The bytes of the Windows installer. */
  installer: Buffer;
  /** Lie about the digest. */
  badDigest?: boolean;
}

const OWNER = "ZarK";
const REPO = "minnex.example";

function digest512(bytes: Buffer): string {
  return createHash("sha512").update(bytes).digest("base64");
}

/** Serves releases.atom, releases/latest and the downloads of releases, newest first. */
function githubServer(releases: FakeRelease[]): Promise<{ server: Server; host: string; requests: string[] }> {
  const requests: string[] = [];
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://x");
    requests.push(url.pathname);
    const base = `/${OWNER}/${REPO}/releases`;
    if (url.pathname === `${base}.atom`) {
      const entries = releases
        .map((r) => `<entry><id>tag:github.com,2008:Repository/1/${r.tag}</id><link rel="alternate" type="text/html" href="http://${request.headers.host}${base}/tag/${r.tag}"/><title>${r.tag}</title><content type="html"></content></entry>`)
        .join("");
      response.setHeader("content-type", "application/atom+xml");
      response.end(`<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom">${entries}</feed>`);
      return;
    }
    // github.com answers /releases/latest on its web host; any other host (this server) on the Enterprise API path.
    if (url.pathname === `${base}/latest` || url.pathname === `/api/v3/repos/${OWNER}/${REPO}/releases/latest`) {
      const latest = releases.find((r) => !r.prerelease);
      if (!latest) {
        response.statusCode = 404;
        response.end("none");
        return;
      }
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({ tag_name: latest.tag }));
      return;
    }
    const match = url.pathname.match(new RegExp(`^${base}/download/([^/]+)/(.+)$`));
    const release = match ? releases.find((r) => r.tag === match[1]) : undefined;
    if (match && release) {
      const version = release.tag.replace(/^v/, "");
      const installerName = `Minnex.Example-${version}-windows-x64.exe`;
      const channel = /-([a-z]+)/.exec(version)?.[1] ?? "latest";
      // electron-updater asks for latest.yml on Windows, latest-linux.yml on Linux and latest-mac.yml on macOS: the test serves the same file for all three.
      if (["", "-linux", "-mac"].some((suffix) => match[2] === `${channel}${suffix}.yml`)) {
        const sha512 = release.badDigest ? digest512(Buffer.from("other")) : digest512(release.installer);
        response.setHeader("content-type", "text/yaml");
        response.end(`version: ${version}\nfiles:\n  - url: ${installerName}\n    sha512: ${sha512}\n    size: ${release.installer.length}\npath: ${installerName}\nsha512: ${sha512}\nreleaseDate: '2026-12-15T09:00:00.000Z'\n`);
        return;
      }
      if (match[2] === installerName) {
        response.setHeader("content-length", String(release.installer.length));
        response.end(release.installer);
        return;
      }
    }
    response.statusCode = 404;
    response.end("not found");
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve({ server, host: `127.0.0.1:${(server.address() as AddressInfo).port}`, requests }));
  });
}

async function realUpdater(version: string, cache: string): Promise<UpdaterLike> {
  const module = (await import("electron-updater")) as unknown as { NsisUpdater?: new (options: unknown, app: unknown) => UpdaterLike; default?: { NsisUpdater: new (options: unknown, app: unknown) => UpdaterLike } };
  const NsisUpdater = module.NsisUpdater ?? module.default?.NsisUpdater;
  if (!NsisUpdater) throw new Error("electron-updater has no NsisUpdater.");
  // The builder writes app-update.yml into an installed app (the download step reads it); this stands in for it.
  mkdirSync(cache, { recursive: true });
  writeFileSync(path.join(cache, "app-update.yml"), `provider: github
owner: ${OWNER}
repo: ${REPO}
`);
  const adapter = {
    version,
    name: "minnex-example",
    isPackaged: true,
    appUpdateConfigPath: path.join(cache, "app-update.yml"),
    userDataPath: cache,
    baseCachePath: cache,
    whenReady: () => Promise.resolve(),
    relaunch: () => {},
    quit: () => {},
    onQuit: () => {},
  };
  const runtime = (await import("builder-util-runtime")) as unknown as { HttpExecutor?: HttpExecutorClass; default?: { HttpExecutor: HttpExecutorClass } };
  const HttpExecutor = runtime.HttpExecutor ?? runtime.default?.HttpExecutor;
  if (!HttpExecutor) throw new Error("builder-util-runtime has no HttpExecutor.");
  // Outside Electron the updater has no way to make requests; the app's own updater gets Electron's net module.
  const { configureRequestOptions, configureRequestUrl } = runtime as unknown as { configureRequestOptions: (o: object) => void; configureRequestUrl: (u: URL, o: object) => void };
  class NodeExecutor extends HttpExecutor {
    // The download of ElectronHttpExecutor with node's http: the library's own digest check runs in doDownload.
    async download(url: URL, destination: string, options: { cancellationToken: { createPromise: <T>(f: (resolve: (v: T) => void, reject: (e: Error) => void, onCancel: (f: () => void) => void) => void) => Promise<T> }; headers?: object | null }): Promise<string> {
      return await options.cancellationToken.createPromise<string>((resolve, reject, onCancel) => {
        const requestOptions = { headers: options.headers || undefined, redirect: "manual" };
        configureRequestUrl(url, requestOptions);
        configureRequestOptions(requestOptions);
        (this as unknown as { doDownload: (o: object, t: object, n: number) => void }).doDownload(requestOptions, { destination, options, onCancel, callback: (error: Error | null) => (error == null ? resolve(destination) : reject(error)), responseHandler: null }, 0);
      });
    }
    createRequest(options: RequestOptions, callback: (response: IncomingMessage) => void): ClientRequest {
      return (options.protocol === "https:" ? https : http).request(options, callback);
    }
  }
  const updater = new NsisUpdater(undefined, adapter);
  (updater as unknown as { httpExecutor: unknown }).httpExecutor = new NodeExecutor();
  return updater;
}

type HttpExecutorClass = new () => { download: unknown; createRequest(options: RequestOptions, callback: (response: IncomingMessage) => void): ClientRequest };

describe("electron-updater against a local GitHub-style feed", () => {
  let server: Server | null = null;
  beforeEach(() => {
    server = null;
  });
  afterEach(() => {
    server?.close();
  });

  async function run(current: string, releases: FakeRelease[], channel?: "latest" | "beta") {
    const hosted = await githubServer(releases);
    server = hosted.server;
    const dir = scratch();
    const updater = await realUpdater(current, path.join(dir, "cache"));
    const settingsFile = path.join(dir, "updates.json");
    if (channel) writeUpdateSettings(settingsFile, { enabled: true, channel });
    const logs: string[] = [];
    const c = new UpdateController({ updater, feed: { provider: "github", owner: OWNER, repo: REPO, host: hosted.host, protocol: "http" }, version: current, settingsFile, allowUnsignedProviderForTests: true, log: (l) => logs.push(l) });
    return { c, dir, logs, requests: hosted.requests, updater };
  }

  function downloaded(dir: string): string[] {
    const pending = path.join(dir, "cache", "minnex-example", "pending");
    // The updater downloads into temp-<name> and renames the file after the digest matched; it removes a temp file a moment after it refuses one.
    return existsSync(pending) ? readdirSync(pending).filter((n) => n.endsWith(".exe") && !n.startsWith("temp-")) : [];
  }

  it("answers the update file of every platform the updater can run on", async () => {
    const hosted = await githubServer([
      { tag: "v1.0.0", prerelease: false, installer: Buffer.from("final") },
      { tag: "v1.1.0-rc.1", prerelease: true, installer: Buffer.from("rc") },
    ]);
    server = hosted.server;
    // electron-updater names the file after the platform it runs on: latest.yml, latest-linux.yml, latest-mac.yml.
    const files = new Map<string, string>();
    for (const [tag, channel] of [["v1.0.0", "latest"], ["v1.1.0-rc.1", "rc"]] as const) {
      for (const suffix of ["", "-linux", "-mac"]) {
        const response = await fetch(`http://${hosted.host}/${OWNER}/${REPO}/releases/download/${tag}/${channel}${suffix}.yml`);
        expect(response.status, `${channel}${suffix}.yml`).toBe(200);
        files.set(`${channel}${suffix}`, await response.text());
      }
      expect(files.get(`${channel}-mac`)).toBe(files.get(channel));
    }
  });

  it("downloads a stable update and checks its digest", async () => {
    const installer = Buffer.from("MZ stable installer 0.1.1");
    const t = await run("0.1.0", [{ tag: "v0.1.1", prerelease: false, installer }]);
    expect(await t.c.checkNow()).toEqual({ status: "ready", version: "0.1.1" });
    const [name] = downloaded(t.dir);
    expect(name).toBe("Minnex.Example-0.1.1-windows-x64.exe");
    expect(readFileSync(path.join(t.dir, "cache", "minnex-example", "pending", name ?? ""))).toEqual(installer);
  });

  it("finds nothing when the app is the newest", async () => {
    const t = await run("0.1.1", [{ tag: "v0.1.1", prerelease: false, installer: Buffer.from("same") }]);
    expect((await t.c.checkNow()).status).toBe("idle");
    expect(downloaded(t.dir)).toEqual([]);
  });

  it("refuses an installer whose digest differs from the feed", async () => {
    const t = await run("0.1.0", [{ tag: "v0.1.1", prerelease: false, installer: Buffer.from("tampered"), badDigest: true }]);
    const state = await t.c.checkNow();
    expect(state.status).toBe("error");
    expect(downloaded(t.dir)).toEqual([]);
  });

  it("takes rc.1 to rc.2 on the beta channel and ignores it on the latest channel", async () => {
    const releases: FakeRelease[] = [
      { tag: "v1.0.0-rc.2", prerelease: true, installer: Buffer.from("rc2") },
      { tag: "v1.0.0-rc.1", prerelease: true, installer: Buffer.from("rc1") },
    ];
    const beta = await run("1.0.0-rc.1", releases);
    expect(beta.c.settings.channel).toBe("beta");
    expect(await beta.c.checkNow()).toEqual({ status: "ready", version: "1.0.0-rc.2" });
    expect(downloaded(beta.dir)).toEqual(["Minnex.Example-1.0.0-rc.2-windows-x64.exe"]);
    server?.close();
    const stable = await run("1.0.0-rc.1", releases, "latest");
    expect((await stable.c.checkNow()).status).toBe("error"); // no stable release exists yet
    expect(downloaded(stable.dir)).toEqual([]);
  });

  it("takes rc.2 to 1.0.0 when the stable release is out", async () => {
    const t = await run("1.0.0-rc.2", [
      { tag: "v1.0.0", prerelease: false, installer: Buffer.from("final") },
      { tag: "v1.0.0-rc.2", prerelease: true, installer: Buffer.from("rc2") },
    ]);
    expect(await t.c.checkNow()).toEqual({ status: "ready", version: "1.0.0" });
    expect(downloaded(t.dir)).toEqual(["Minnex.Example-1.0.0-windows-x64.exe"]);
  });

  it("takes a stable app to the next release candidate on the beta channel only", async () => {
    const releases: FakeRelease[] = [
      { tag: "v1.1.0-rc.1", prerelease: true, installer: Buffer.from("rc") },
      { tag: "v1.0.0", prerelease: false, installer: Buffer.from("final") },
    ];
    const latest = await run("1.0.0", releases);
    expect((await latest.c.checkNow()).status).toBe("idle");
    server?.close();
    const beta = await run("1.0.0", releases, "beta");
    expect(await beta.c.checkNow()).toEqual({ status: "ready", version: "1.1.0-rc.1" });
  });
});

describe("5-category urgency resolver, macOS .zip self-update, minnex.updates/2, and artifact digest verification", () => {
  function sampleRelease(overrides: Partial<ReleaseManifest> & { version: string; category: ReleaseManifest["category"] }): ReleaseManifest {
    return {
      format: RELEASE_MANIFEST_FORMAT,
      app: "photos",
      channel: "latest",
      releasedAt: "2027-01-10T00:00:00Z",
      platforms: ["all"],
      summary: "General stability and performance improvements for the library.",
      wireProtocolVersion: 2,
      ...overrides,
    };
  }

  function sampleFeed(releases: ReleaseManifest[], latestVersion: string, betaVersion?: string): UpdateFeedDocument {
    return {
      format: UPDATE_FEED_FORMAT,
      app: "photos",
      feedSequence: 4,
      publishedAt: "2027-01-15T12:00:00Z",
      revocationsUrl: "https://minnex.app/updates/revocations.json",
      channels: {
        latest: {
          version: latestVersion,
          artifacts: {
            "osx-arm64:mac-zip": {
              filename: `Minnex.Photos-${latestVersion}-macos-arm64.zip`,
              url: `https://minnex.app/updates/photos/download/${latestVersion}/Minnex.Photos-${latestVersion}-macos-arm64.zip`,
              sizeBytes: 1024,
              sha256: "a".repeat(64),
            },
            "win-x64:nsis": {
              filename: `Minnex.Photos-${latestVersion}-windows-x64.exe`,
              url: `https://minnex.app/updates/photos/download/${latestVersion}/Minnex.Photos-${latestVersion}-windows-x64.exe`,
              sizeBytes: 2048,
              sha256: "b".repeat(64),
            },
          },
        },
        ...(betaVersion
          ? {
              beta: {
                version: betaVersion,
                artifacts: {},
              },
            }
          : {}),
      },
      releases,
      signingCert: {
        format: SIGNING_CERT_FORMAT,
        keyId: "release-2027-v1",
        issuerRootKeyId: "root-2027-v1",
        purpose: "update-feed-signing",
        notBefore: "2027-01-01T00:00:00Z",
        notAfter: "2028-01-01T00:00:00Z",
        publicKeys: {
          ed25519SpkiBase64: "A".repeat(60),
          mldsa65SpkiBase64: "B".repeat(2632),
        },
        signatures: {
          ed25519: "C".repeat(88),
          mldsa65: "D".repeat(4412),
        },
      },
      signatures: {
        ed25519: "E".repeat(88),
        mldsa65: "F".repeat(4412),
      },
    };
  }

  it("provides default https://minnex.app/updates/<app> feed URL and migrates minnex.updates/1 to minnex.updates/2", () => {
    expect(defaultUpdateFeed("photos")).toEqual({ provider: "generic", url: "https://minnex.app/updates/photos" });
    const file = path.join(scratch(), "updates.json");
    writeFileSync(file, JSON.stringify({ schema: UPDATE_SETTINGS_SCHEMA, enabled: false, channel: "beta" }));
    const migrated = readUpdateStateFile(file, "1.0.0");
    expect(migrated.schema).toBe(UPDATE_SETTINGS_V2_SCHEMA);
    expect(migrated.enabled).toBe(false);
    expect(migrated.channel).toBe("beta");
    expect(migrated.rolledBackVersions).toEqual({});
    expect(migrated.lastFeedSequence).toBe(0);

    writeUpdateStateFile(file, {
      ...migrated,
      lastFeedSequence: 7,
      rolledBackVersions: {
        "0.9.8": { fromVersion: "0.9.7", rolledBackAt: "2027-01-16T00:00:00Z", reason: "disk_full" },
      },
    });
    expect(readUpdateStateFile(file, "1.0.0").lastFeedSequence).toBe(7);
    expect(readUpdateStateFile(file, "1.0.0").rolledBackVersions["0.9.8"]?.fromVersion).toBe("0.9.7");
    // Backward-compatible writeUpdateSettings preserves v2 metadata.
    writeUpdateSettings(file, { enabled: true, channel: "latest" });
    const afterCompatWrite = readUpdateStateFile(file, "1.0.0");
    expect(afterCompatWrite.enabled).toBe(true);
    expect(afterCompatWrite.lastFeedSequence).toBe(7);
    expect(afterCompatWrite.rolledBackVersions["0.9.8"]?.reason).toBe("disk_full");
  });

  it("enables macOS .zip alongside .dmg for Developer ID signed builds and checks canSelfUpdate accurately", () => {
    const signedWithUpdates = builderConfig({
      app: "photos",
      productName: "Minnex Photos",
      files: ["main.mjs"],
      macIdentity: "Developer ID Application: Minnex (TEAM123456)",
      updates: { url: "https://minnex.app/updates/photos" },
    }) as Record<string, any>;
    expect(signedWithUpdates.mac.target).toEqual([
      { target: "dmg", arch: ["arm64", "x64"] },
      { target: "zip", arch: ["arm64", "x64"] },
    ]);

    expect(updateFileName("1.0.0", "darwin", "arm64", { macZip: true })).toBe("latest-mac.yml");
    expect(updateFileName("1.0.0-rc.1", "darwin", "arm64", { macZip: true })).toBe("rc-mac.yml");
    const macReleaseDir = scratch();
    const zipBytes = Buffer.from("PK mac zip payload");
    const sha512 = digest512(zipBytes);
    writeFileSync(path.join(macReleaseDir, "Minnex.Photos-1.0.0-macos-arm64.zip"), zipBytes);
    writeFileSync(path.join(macReleaseDir, "Minnex.Photos-1.0.0-macos-arm64.zip.blockmap"), "bm");
    writeFileSync(
      path.join(macReleaseDir, "latest-mac.yml"),
      `version: 1.0.0\nfiles:\n  - url: Minnex.Photos-1.0.0-macos-arm64.zip\n    sha512: ${sha512}\n    size: ${zipBytes.length}\n`,
    );
    expect(checkUpdateFiles(macReleaseDir, "1.0.0", "darwin", "arm64", { macZip: true })).toEqual([
      "latest-mac.yml",
      "Minnex.Photos-1.0.0-macos-arm64.zip.blockmap",
    ]);

    const writableDir = scratch();
    const appPath = path.join(writableDir, "Minnex Photos.app");
    expect(canSelfUpdate({ packaged: true, platform: "darwin", env: {}, macSigned: true, bundlePath: appPath })).toEqual({
      supported: true,
      installKind: "mac-zip",
    });
    expect(canSelfUpdate({ packaged: true, platform: "darwin", env: {}, macSigned: true, bundlePath: "/Volumes/Minnex Photos/Minnex Photos.app" })).toMatchObject({
      supported: false,
      installKind: "dmg-readonly",
    });
    expect(canSelfUpdate({ packaged: true, platform: "darwin", env: {}, macSigned: true, bundlePath: "/private/var/folders/xx/AppTranslocation/ABC/d/Minnex Photos.app" })).toMatchObject({
      supported: false,
      installKind: "dmg-readonly",
    });
    expect(canSelfUpdate({ packaged: true, platform: "darwin", env: {}, macSigned: true, bundlePath: appPath, bundleWritable: false }).supported).toBe(false);
    expect(canSelfUpdate({ packaged: true, platform: "win32", env: {}, offlineOnly: true }).supported).toBe(false);
  });

  it("verifies downloaded artifact SHA-256/SHA-512 against signed feed and deletes tampered files", () => {
    const dir = scratch();
    const payload = Buffer.from("verified installer payload");
    const file = path.join(dir, "update.zip");
    writeFileSync(file, payload);
    const sha256 = createHash("sha256").update(payload).digest("hex");
    const sha512 = digest512(payload);

    expect(verifyDownloadedArtifact(file, { sha256, sha512, sizeBytes: payload.length })).toEqual({ ok: true });
    expect(existsSync(file)).toBe(true);

    // Tampered digest deletes file immediately.
    const bad = verifyDownloadedArtifact(file, { sha256: "0".repeat(64), sha512, sizeBytes: payload.length });
    expect(bad.ok).toBe(false);
    expect(existsSync(file)).toBe(false);
  });

  it("resolves effective urgency across skipped versions, inactive scopes, sticky migrations, rollbacks, OS packages, and host alignment", () => {
    const r096 = sampleRelease({ version: "0.9.6", category: "recommended", platforms: ["win-x64"] });
    const r097 = sampleRelease({
      version: "0.9.7",
      category: "migration",
      migration: {
        fromSchemaVersions: { "photos.sqlite": 13 },
        toSchemaVersions: { "photos.sqlite": 14 },
        estimatedDurationSeconds: 15,
        description: "Updates the catalog schema after creating an automatic backup.",
        downgradeSupported: false,
      },
    });
    const r098 = sampleRelease({
      version: "0.9.8",
      category: "security",
      security: { scope: "network", advisoryId: "MINNEX-SA-2027-001", pauseSurfaceUntilUpdated: true },
      minCompatibleHostVersion: "0.9.8",
    });

    const feed = sampleFeed([r098, r097, r096], "0.9.8");

    // 1. Skipped migration + active-scope security -> security urgency WITH sticky migration safety!
    const sticky = resolveEffectiveUpdatePlan(feed, {
      installedVersion: "0.9.5",
      channel: "latest",
      target: "osx-arm64",
      installKind: "mac-zip",
      capabilities: { networkGatewayEnabled: true },
    });
    expect(sticky.action).toBe("update_available");
    if (sticky.action === "update_available") {
      expect(sticky.effectiveCategory).toBe("security");
      expect(sticky.requiresMigrationSnapshot).toBe(true);
      expect(sticky.requiresPrevBinaryRetention).toBe(true);
      expect(sticky.autoInstallOnAppQuit).toBe(false);
      expect(sticky.requireUserConfirmBeforeInstall).toBe(true);
      expect(sticky.pauseSurfaces).toEqual(["network"]);
      expect(sticky.migrationMeta?.toSchemaVersions).toEqual({ "photos.sqlite": 14 });
      expect(sticky.artifact?.filename).toBe("Minnex.Photos-0.9.8-macos-arm64.zip");
    }

    // 2. Inactive security scope downgrades security -> recommended (when no migration in range).
    const inactiveSec = resolveEffectiveUpdatePlan(feed, {
      installedVersion: "0.9.7",
      channel: "latest",
      target: "osx-arm64",
      installKind: "mac-zip",
      capabilities: { networkGatewayEnabled: false, onlineEnabled: false },
    });
    expect(inactiveSec).toMatchObject({
      action: "update_available",
      effectiveCategory: "recommended",
      pauseSurfaces: [],
      requiresMigrationSnapshot: false,
      autoInstallOnAppQuit: true,
    });

    // 3. Platform filtering: win-x64-only recommended release is silent on osx-arm64.
    const winOnlyFeed = sampleFeed([r096], "0.9.6");
    const macOnWinOnly = resolveEffectiveUpdatePlan(winOnlyFeed, {
      installedVersion: "0.9.5",
      channel: "latest",
      target: "osx-arm64",
      installKind: "mac-zip",
    });
    expect(macOnWinOnly).toMatchObject({ action: "update_available", effectiveCategory: "silent", autoInstallOnAppQuit: false });

    // 4. Rolled-back version suppression and un-suppression on newer release > max(rolledBackVersions).
    const suppressed = resolveEffectiveUpdatePlan(feed, {
      installedVersion: "0.9.5",
      channel: "latest",
      target: "osx-arm64",
      installKind: "mac-zip",
      rolledBackVersions: {
        "0.9.8": { fromVersion: "0.9.5", rolledBackAt: "2027-01-16T00:00:00Z", reason: "migration_failed" },
      },
    });
    expect(suppressed).toMatchObject({ action: "suppressed_rolled_back", rolledBackVersion: "0.9.8" });

    const r099 = sampleRelease({ version: "0.9.9", category: "recommended" });
    const newerFeed = sampleFeed([r099, r098, r097], "0.9.9");
    const unsuppressed = resolveEffectiveUpdatePlan(newerFeed, {
      installedVersion: "0.9.5",
      channel: "latest",
      target: "osx-arm64",
      installKind: "mac-zip",
      rolledBackVersions: {
        "0.9.8": { fromVersion: "0.9.5", rolledBackAt: "2027-01-16T00:00:00Z", reason: "migration_failed" },
      },
    });
    expect(unsuppressed.action).toBe("update_available");

    // 5. Thin-client remote host deferral when client update requires newer host.
    const deferred = resolveEffectiveUpdatePlan(feed, {
      installedVersion: "0.9.7",
      channel: "latest",
      target: "osx-arm64",
      installKind: "mac-zip",
      remoteHost: { friendlyName: "Studio Mac", version: "0.9.7", wireProtocolVersion: 2 },
    });
    expect(deferred).toMatchObject({
      action: "deferred_for_host",
      hostName: "Studio Mac",
      hostVersion: "0.9.7",
      targetVersion: "0.9.8",
    });

    // 6. OS package manager installs (deb/rpm/pacman) upgrade to manual with exact copyable command.
    const debPlan = resolveEffectiveUpdatePlan(feed, {
      installedVersion: "0.9.7",
      channel: "latest",
      target: "linux-x64",
      installKind: "deb",
    });
    expect(debPlan).toMatchObject({
      action: "update_available",
      effectiveCategory: "manual",
      manualCommand: "sudo apt update && sudo apt install --only-upgrade minnex-photos",
    });

    // 7. manualInstallBelowVersion upgrades to manual.
    const manualFeed = sampleFeed(
      [
        sampleRelease({
          version: "1.0.0",
          category: "manual",
          manualInstallBelowVersion: "1.0.0",
          manualReason: "Electron runtime upgrade requires running the new installer.",
        }),
      ],
      "1.0.0",
    );
    const manualPlan = resolveEffectiveUpdatePlan(manualFeed, {
      installedVersion: "0.9.8",
      channel: "latest",
      target: "win-x64",
      installKind: "nsis",
    });
    expect(manualPlan).toMatchObject({
      action: "update_available",
      effectiveCategory: "manual",
      manualReason: "Electron runtime upgrade requires running the new installer.",
      autoInstallOnAppQuit: false,
    });
  });
});

describe("Sections 1, 2, 3: Unified signed UpdateController (Stage 0/1 policy, 24h budget, TUF timestamp, artifact & before-quit verification)", () => {
  it("refuses to construct UpdateController without signed options unless Stage 0 or explicit legacy test opt-in", () => {
    const dir = scratch();
    const updater = new FakeUpdater();
    expect(
      () =>
        new UpdateController({
          updater,
          feed: { provider: "generic", url: "https://minnex.app/updates/study" },
          version: "0.9.1",
          settingsFile: path.join(dir, "updates.json"),
        }),
    ).toThrow(/Unsigned update feeds are forbidden/);
  });

  it("Stage 0 baked-in policy produces zero network calls and keeps autoInstallOnAppQuit strictly false", async () => {
    const dir = scratch();
    const updater = new FakeUpdater();
    let fetchCalls = 0;
    const timers: Array<{ callback: () => void; ms: number; cleared: boolean }> = [];
    const stage0Policy: UpdatePolicyDocument = {
      format: UPDATE_POLICY_FORMAT,
      app: "study",
      stage: 0,
      feedUrl: "https://minnex.app/updates/study/minnex-update.json",
      revocationsUrl: "https://minnex.app/updates/revocations.json",
      timestampUrl: "https://minnex.app/updates/study/timestamp.json",
    };

    const ctrl = new UpdateController({
      updater,
      feed: { provider: "generic", url: "https://minnex.app/updates/study" },
      version: "0.9.1",
      settingsFile: path.join(dir, "updates.json"),
      policy: stage0Policy,
      signed: {
        app: "study",
        policy: stage0Policy,
        target: "linux-x64",
        installKind: "appimage",
        fetch: (async () => {
          fetchCalls += 1;
          throw new Error("Stage 0 must never call fetch");
        }) as unknown as typeof fetch,
      },
      setTimer: (cb, ms) => {
        const t = { callback: cb, ms, cleared: false };
        timers.push(t);
        return t;
      },
      clearTimer: (t) => {
        (t as { cleared: boolean }).cleared = true;
      },
    });

    expect(ctrl.state).toEqual({ status: "off" });
    expect(updater.autoInstallOnAppQuit).toBe(false);
    ctrl.start();
    expect(timers).toHaveLength(0);
    expect(await ctrl.checkNow()).toEqual({ status: "off" });
    ctrl.setEnabled(true);
    expect(ctrl.state).toEqual({ status: "off" });
    expect(fetchCalls).toBe(0);
    expect(updater.calls).toHaveLength(0);
    expect(updater.autoInstallOnAppQuit).toBe(false);
  });

  it.runIf(HAS_NATIVE_PQC)(
    "runs full revocations -> timestamp -> feed -> provider -> artifact digest -> before-quit/installNow pipeline, enforces 24h restart budget, and fails closed on every attack vector",
    async () => {
      const baseNow = new Date("2027-01-10T12:00:00.000Z");
      const rootPair = generateHybridKeyPair();
      const rel1Pair = generateHybridKeyPair();
      const rel2Pair = generateHybridKeyPair();
      const tsPair = generateHybridKeyPair();

      try {
        const rootPub = exportHybridPublicKeys(rootPair);
        const rel1Pub = exportHybridPublicKeys(rel1Pair);
        const rel2Pub = exportHybridPublicKeys(rel2Pair);
        const tsPub = exportHybridPublicKeys(tsPair);

        const rootAnchor: ColdRootTrustAnchor = {
          keyId: "root-2027-v1",
          ed25519SpkiBase64: rootPub.ed25519SpkiBase64,
          mldsa65SpkiBase64: rootPub.mldsa65SpkiBase64,
          notBefore: "2027-01-01T00:00:00.000Z",
          notAfter: "2037-01-01T00:00:00.000Z",
          provisioned: true,
        };

        const rel1Cert = signReleaseCertificate(
          {
            format: SIGNING_CERT_FORMAT,
            keyId: "release-2027-v1",
            issuerRootKeyId: "root-2027-v1",
            purpose: "update-feed-signing",
            notBefore: "2027-01-01T00:00:00.000Z",
            notAfter: "2028-01-01T00:00:00.000Z",
            publicKeys: rel1Pub,
          },
          rootPair,
        );
        const rel2Cert = signReleaseCertificate(
          {
            format: SIGNING_CERT_FORMAT,
            keyId: "release-2027-v2",
            issuerRootKeyId: "root-2027-v1",
            purpose: "update-feed-signing",
            notBefore: "2027-01-01T00:00:00.000Z",
            notAfter: "2028-01-01T00:00:00.000Z",
            publicKeys: rel2Pub,
          },
          rootPair,
        );
        const tsCert = signReleaseCertificate(
          {
            format: SIGNING_CERT_FORMAT,
            keyId: "timestamp-2027-v1",
            issuerRootKeyId: "root-2027-v1",
            purpose: "update-timestamp-signing",
            notBefore: "2027-01-01T00:00:00.000Z",
            notAfter: "2028-01-01T00:00:00.000Z",
            publicKeys: tsPub,
          },
          rootPair,
        );

        const artifactBytes = Buffer.from("ELF-signed-minnex-study-0.9.3-appimage-payload");
        const artifactSha256 = createHash("sha256").update(artifactBytes).digest("hex");
        const artifactSha512 = digest512(artifactBytes);

        function buildMetadataSet(opts: {
          revSeq: number;
          revokedKeys?: Array<{ keyId: string; revokedAt: string; reason: "key_compromise" | "scheduled_rotation" }>;
          feedSeq: number;
          tsSeq: number;
          version: string;
          category?: ReleaseManifest["category"];
          useRel2?: boolean;
          publishedAt?: string;
          tsExpiresAt?: string;
          feedExpiresAt?: string;
        }) {
          const publishedAt = opts.publishedAt ?? baseNow.toISOString();
          const revObj = signRevocationList(
            {
              format: KEY_REVOCATION_FORMAT,
              issuerRootKeyId: "root-2027-v1",
              sequence: opts.revSeq,
              publishedAt,
              revokedKeys: opts.revokedKeys ?? [],
            },
            rootPair,
          );
          const revText = `${JSON.stringify(revObj, null, 2)}\n`;
          const revBuf = Buffer.from(revText, "utf8");

          const isMig = opts.category === "migration";
          const feedObj = signUpdateFeed(
            {
              format: UPDATE_FEED_FORMAT,
              app: "study",
              feedSequence: opts.feedSeq,
              publishedAt,
              expiresAt: opts.feedExpiresAt ?? new Date(Date.parse(publishedAt) + 30 * 86_400_000).toISOString(),
              revocationsUrl: "https://minnex.app/updates/revocations.json",
              channels: {
                latest: {
                  version: opts.version,
                  artifacts: {
                    "linux-x64:appimage": {
                      filename: `Minnex.Study-${opts.version}-linux-x64.AppImage`,
                      url: `https://minnex.app/updates/study/download/${opts.version}/Minnex.Study-${opts.version}-linux-x64.AppImage`,
                      sizeBytes: artifactBytes.length,
                      sha256: artifactSha256,
                      sha512: artifactSha512,
                    },
                  },
                },
              },
              releases: [
                {
                  format: RELEASE_MANIFEST_FORMAT,
                  app: "study",
                  version: opts.version,
                  channel: "latest",
                  releasedAt: publishedAt,
                  category: opts.category ?? "recommended",
                  platforms: ["all"],
                  summary: "Updates Study runtime and indexing reliability.",
                  ...(isMig
                    ? {
                        migration: {
                          fromSchemaVersions: { "study.sqlite": 1 },
                          toSchemaVersions: { "study.sqlite": 2 },
                          estimatedDurationSeconds: 10,
                          description: "Migrates Study library database to schema v2.",
                          downgradeSupported: false as const,
                        },
                      }
                    : {}),
                  wireProtocolVersion: 2,
                },
              ],
              signingCert: opts.useRel2 ? rel2Cert : rel1Cert,
            },
            opts.useRel2 ? rel2Pair : rel1Pair,
          );
          const feedText = `${JSON.stringify(feedObj, null, 2)}\n`;
          const feedBuf = Buffer.from(feedText, "utf8");

          const tsObj = signUpdateTimestamp(
            {
              format: UPDATE_TIMESTAMP_FORMAT,
              app: "study",
              timestampSequence: opts.tsSeq,
              publishedAt,
              expiresAt: opts.tsExpiresAt ?? new Date(Date.parse(publishedAt) + 7 * 86_400_000).toISOString(),
              feed: {
                sequence: feedObj.feedSequence,
                sha256: createHash("sha256").update(feedBuf).digest("hex"),
                sizeBytes: feedBuf.length,
              },
              revocations: {
                sequence: revObj.sequence,
                sha256: createHash("sha256").update(revBuf).digest("hex"),
                sizeBytes: revBuf.length,
              },
              signingCert: tsCert,
            },
            tsPair,
          );
          const tsText = `${JSON.stringify(tsObj, null, 2)}\n`;
          return { revText, tsText, feedText, revObj, tsObj, feedObj };
        }

        // Helper for an in-memory mock UpdaterLike that records autoInstallOnAppQuit DURING downloadUpdate()
        // and writes real staged artifact bytes to disk!
        class VerifiableUpdater implements UpdaterLike {
          autoDownload = true;
          autoInstallOnAppQuit = true;
          allowPrerelease = false;
          allowDowngrade = true;
          providerVersion: string | null = "0.9.3";
          stagedFileToWrite: string | null = null;
          stagedPayload: Buffer = artifactBytes;
          autoInstallSeenDuringDownload: boolean | null = null;
          checkCalls = 0;
          downloadCalls = 0;
          quitAndInstallCalls = 0;
          private listeners = new Map<string, Array<(...a: any[]) => void>>();

          setFeedURL() {}
          async checkForUpdates() {
            this.checkCalls += 1;
            if (!this.providerVersion) return { isUpdateAvailable: false, updateInfo: { version: "0.9.2" } };
            return { isUpdateAvailable: true, updateInfo: { version: this.providerVersion } };
          }
          async downloadUpdate() {
            this.downloadCalls += 1;
            this.autoInstallSeenDuringDownload = this.autoInstallOnAppQuit;
            if (!this.stagedFileToWrite) return [];
            mkdirSync(path.dirname(this.stagedFileToWrite), { recursive: true });
            writeFileSync(this.stagedFileToWrite, this.stagedPayload);
            for (const fn of this.listeners.get("update-downloaded") ?? []) {
              fn({ version: this.providerVersion, downloadedFile: this.stagedFileToWrite });
            }
            return [this.stagedFileToWrite];
          }
          quitAndInstall() {
            this.quitAndInstallCalls += 1;
          }
          on(event: string, listener: (...args: any[]) => void) {
            const list = this.listeners.get(event) ?? [];
            list.push(listener);
            this.listeners.set(event, list);
            return this;
          }
        }

        const routes = new Map<string, () => Response>();
        const mockFetch = (async (input: string | URL) => {
          const url = String(input);
          const handler = routes.get(url);
          if (!handler) return new Response("not found", { status: 404 });
          return handler();
        }) as unknown as typeof fetch;

        const stage1Policy: UpdatePolicyDocument = {
          format: UPDATE_POLICY_FORMAT,
          app: "study",
          stage: 1,
          feedUrl: "https://minnex.app/updates/study/minnex-update.json",
          revocationsUrl: "https://minnex.app/updates/revocations.json",
          timestampUrl: "https://minnex.app/updates/study/timestamp.json",
        };

        // --- Case 1: Full valid signed update + before-quit & installNow re-verification ---
        {
          const dir = scratch();
          const settingsFile = path.join(dir, "updates.json");
          const meta = buildMetadataSet({ revSeq: 1, feedSeq: 1, tsSeq: 1, version: "0.9.3" });
          routes.set(stage1Policy.revocationsUrl, () => new Response(meta.revText, { status: 200 }));
          routes.set(stage1Policy.timestampUrl, () => new Response(meta.tsText, { status: 200 }));
          routes.set(stage1Policy.feedUrl, () => new Response(meta.feedText, { status: 200 }));

          const updater = new VerifiableUpdater();
          updater.stagedFileToWrite = path.join(dir, "cache", "Minnex.Study-0.9.3-linux-x64.AppImage");
          let beforeInstallCalled = 0;

          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile,
            policy: stage1Policy,
            signed: {
              app: "study",
              policy: stage1Policy,
              trustAnchors: [rootAnchor],
              target: "linux-x64",
              installKind: "appimage",
              fetch: mockFetch,
            },
            now: () => baseNow,
            beforeInstall: async () => {
              beforeInstallCalled += 1;
            },
          });

          expect(updater.autoInstallOnAppQuit).toBe(false);
          const state = await ctrl.checkNow();
          expect(state).toEqual({ status: "ready", version: "0.9.3" });
          // autoInstallOnAppQuit MUST have been false throughout downloadUpdate() and armed ONLY after digest verification!
          expect(updater.autoInstallSeenDuringDownload).toBe(false);
          expect(updater.autoInstallOnAppQuit).toBe(true);
          expect(ctrl.handleBeforeQuit()).toEqual({ allowAutoInstall: true });
          expect(await ctrl.installNow()).toBe(true);
          expect(beforeInstallCalled).toBe(1);
          expect(updater.quitAndInstallCalls).toBe(1);

          // Persisted 24-hour check budget across TWO restarts within 24 hours: 0 extra automatic checks!
          const timers2: Array<{ ms: number }> = [];
          const restart2 = new UpdateController({
            updater: new VerifiableUpdater(),
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile,
            policy: stage1Policy,
            signed: { app: "study", policy: stage1Policy, trustAnchors: [rootAnchor], target: "linux-x64", installKind: "appimage", fetch: mockFetch },
            now: () => new Date(baseNow.getTime() + 2 * 60 * 60 * 1000), // +2h
            random: () => 0.5,
            setTimer: (_cb, ms) => {
              timers2.push({ ms });
              return {};
            },
            clearTimer: () => {},
          });
          restart2.start();
          expect(timers2[0]!.ms).toBe(22 * 60 * 60 * 1000 + Math.floor(0.5 * UPDATE_JITTER_MAX_MS));

          const timers3: Array<{ ms: number }> = [];
          const restart3 = new UpdateController({
            updater: new VerifiableUpdater(),
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile,
            policy: stage1Policy,
            signed: { app: "study", policy: stage1Policy, trustAnchors: [rootAnchor], target: "linux-x64", installKind: "appimage", fetch: mockFetch },
            now: () => new Date(baseNow.getTime() + 5 * 60 * 60 * 1000), // +5h
            random: () => 0,
            setTimer: (_cb, ms) => {
              timers3.push({ ms });
              return {};
            },
            clearTimer: () => {},
          });
          restart3.start();
          expect(timers3[0]!.ms).toBe(19 * 60 * 60 * 1000);
        }

        // --- Case 2: Post-download TOCTOU tamper fails handleBeforeQuit() and installNow() ---
        {
          const dir = scratch();
          const meta = buildMetadataSet({ revSeq: 1, feedSeq: 1, tsSeq: 1, version: "0.9.3" });
          routes.set(stage1Policy.revocationsUrl, () => new Response(meta.revText, { status: 200 }));
          routes.set(stage1Policy.timestampUrl, () => new Response(meta.tsText, { status: 200 }));
          routes.set(stage1Policy.feedUrl, () => new Response(meta.feedText, { status: 200 }));

          const updater = new VerifiableUpdater();
          const stagedFile = path.join(dir, "cache", "Minnex.Study-0.9.3-linux-x64.AppImage");
          updater.stagedFileToWrite = stagedFile;

          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile: path.join(dir, "updates.json"),
            policy: stage1Policy,
            signed: { app: "study", policy: stage1Policy, trustAnchors: [rootAnchor], target: "linux-x64", installKind: "appimage", fetch: mockFetch },
            now: () => baseNow,
          });
          expect((await ctrl.checkNow()).status).toBe("ready");
          // Tamper staged file on disk before quit!
          writeFileSync(stagedFile, Buffer.from("tampered-after-download"));
          expect(ctrl.handleBeforeQuit()).toMatchObject({ allowAutoInstall: false, reason: "artifact_reverify_failed" });
          expect(updater.autoInstallOnAppQuit).toBe(false);
          expect(ctrl.state.status).toBe("error");
          expect(existsSync(stagedFile)).toBe(false);
          expect(await ctrl.installNow()).toBe(false);
          expect(updater.quitAndInstallCalls).toBe(0);

          // If quit is cancelled, ctrl is NOT stuck in "ready": subsequent checkNow() re-runs and recovers!
          updater.stagedPayload = artifactBytes;
          expect(await ctrl.checkNow()).toEqual({ status: "ready", version: "0.9.3" });
          expect(updater.autoInstallOnAppQuit).toBe(true);
        }

        // --- Case 3: HTTP 503 revocations endpoint fails closed (0 provider calls) ---
        {
          const dir = scratch();
          routes.set(stage1Policy.revocationsUrl, () => new Response("unavailable", { status: 503 }));
          const updater = new VerifiableUpdater();
          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile: path.join(dir, "updates.json"),
            policy: stage1Policy,
            signed: { app: "study", policy: stage1Policy, trustAnchors: [rootAnchor], target: "linux-x64", installKind: "appimage", fetch: mockFetch },
            now: () => baseNow,
          });
          const res = await ctrl.checkNow();
          expect(res.status).toBe("error");
          if (res.status === "error") expect(res.message).toContain("revocations_http_status_503");
          expect(updater.checkCalls).toBe(0);
          expect(updater.autoInstallOnAppQuit).toBe(false);
        }

        // --- Case 4: Revocations persist IMMEDIATELY even when feed is rejected as signed by revoked key, then key rotation succeeds! ---
        {
          const dir = scratch();
          const settingsFile = path.join(dir, "updates.json");
          const revokedMeta = buildMetadataSet({
            revSeq: 2,
            revokedKeys: [{ keyId: "release-2027-v1", revokedAt: baseNow.toISOString(), reason: "key_compromise" }],
            feedSeq: 2,
            tsSeq: 2,
            version: "0.9.3",
            useRel2: false, // still signed by revoked rel1!
          });
          routes.set(stage1Policy.revocationsUrl, () => new Response(revokedMeta.revText, { status: 200 }));
          routes.set(stage1Policy.timestampUrl, () => new Response(revokedMeta.tsText, { status: 200 }));
          routes.set(stage1Policy.feedUrl, () => new Response(revokedMeta.feedText, { status: 200 }));

          const updater = new VerifiableUpdater();
          updater.stagedFileToWrite = path.join(dir, "cache", "Minnex.Study-0.9.3-linux-x64.AppImage");
          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile,
            policy: stage1Policy,
            signed: { app: "study", policy: stage1Policy, trustAnchors: [rootAnchor], target: "linux-x64", installKind: "appimage", fetch: mockFetch },
            now: () => baseNow,
          });
          const rejected = await ctrl.checkNow();
          expect(rejected.status).toBe("error");
          if (rejected.status === "error") expect(rejected.message).toContain("release_key_revoked");
          expect(updater.autoInstallOnAppQuit).toBe(false);
          // Revocation state MUST already be persisted in updates.json!
          const saved = readUpdateStateFile(settingsFile, "0.9.2");
          expect(saved.lastRevocationSequence).toBe(2);
          expect(saved.cachedRevokedKeyIds).toContain("release-2027-v1");
          expect(saved.lastRevocationSha256).toMatch(/^[0-9a-f]{64}$/);

          // Anti-equivocation: conflicting revocations at sequence 2 MUST be rejected!
          const equivRev = signRevocationList(
            {
              format: KEY_REVOCATION_FORMAT,
              issuerRootKeyId: "root-2027-v1",
              sequence: 2,
              publishedAt: new Date(baseNow.getTime() + 1000).toISOString(),
              revokedKeys: [{ keyId: "release-2027-v1", revokedAt: baseNow.toISOString(), reason: "scheduled_rotation" }],
            },
            rootPair,
          );
          routes.set(stage1Policy.revocationsUrl, () => new Response(`${JSON.stringify(equivRev, null, 2)}\n`, { status: 200 }));
          const eqRes = await ctrl.checkNow();
          expect(eqRes.status).toBe("error");
          if (eqRes.status === "error") expect(eqRes.message).toContain("revocation_equivocation");

          // Valid key rotation: feed signed by release-2027-v2 with revocations seq 3 succeeds!
          const rotatedMeta = buildMetadataSet({
            revSeq: 3,
            revokedKeys: [{ keyId: "release-2027-v1", revokedAt: baseNow.toISOString(), reason: "key_compromise" }],
            feedSeq: 3,
            tsSeq: 3,
            version: "0.9.3",
            useRel2: true,
          });
          routes.set(stage1Policy.revocationsUrl, () => new Response(rotatedMeta.revText, { status: 200 }));
          routes.set(stage1Policy.timestampUrl, () => new Response(rotatedMeta.tsText, { status: 200 }));
          routes.set(stage1Policy.feedUrl, () => new Response(rotatedMeta.feedText, { status: 200 }));
          expect(await ctrl.checkNow()).toEqual({ status: "ready", version: "0.9.3" });
          expect(updater.autoInstallOnAppQuit).toBe(true);
        }

        // --- Case 5: Cross-origin redirect & HTTPS->HTTP downgrade rejected; provider version mismatch & bad digest rejected ---
        {
          const dir = scratch();
          const meta = buildMetadataSet({ revSeq: 1, feedSeq: 1, tsSeq: 1, version: "0.9.3" });
          const updater = new VerifiableUpdater();
          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile: path.join(dir, "updates.json"),
            policy: stage1Policy,
            signed: { app: "study", policy: stage1Policy, trustAnchors: [rootAnchor], target: "linux-x64", installKind: "appimage", fetch: mockFetch },
            now: () => baseNow,
          });

          routes.set(stage1Policy.revocationsUrl, () => new Response(null, { status: 302, headers: { location: "https://evil.example/revocations.json" } }));
          const crossOrigin = await ctrl.checkNow();
          expect(crossOrigin.status).toBe("error");
          if (crossOrigin.status === "error") expect(crossOrigin.message).toContain("redirect_cross_origin");

          routes.set(stage1Policy.revocationsUrl, () => new Response(null, { status: 302, headers: { location: "http://minnex.app/updates/revocations.json" } }));
          const downgrade = await ctrl.checkNow();
          expect(downgrade.status).toBe("error");
          if (downgrade.status === "error") expect(downgrade.message).toContain("redirect_protocol_downgrade");

          // Restore valid metadata, make provider offer wrong version 0.9.4 -> provider_version_mismatch!
          routes.set(stage1Policy.revocationsUrl, () => new Response(meta.revText, { status: 200 }));
          routes.set(stage1Policy.timestampUrl, () => new Response(meta.tsText, { status: 200 }));
          routes.set(stage1Policy.feedUrl, () => new Response(meta.feedText, { status: 200 }));
          updater.providerVersion = "0.9.4";
          const mismatch = await ctrl.checkNow();
          expect(mismatch.status).toBe("error");
          if (mismatch.status === "error") expect(mismatch.message).toContain("provider_version_mismatch");
          expect(updater.downloadCalls).toBe(0);
          expect(updater.autoInstallOnAppQuit).toBe(false);

          // Correct provider version, tampered download bytes -> artifact_verification_failed & deleted!
          updater.providerVersion = "0.9.3";
          const badFile = path.join(dir, "cache", "Minnex.Study-0.9.3-linux-x64.AppImage");
          updater.stagedFileToWrite = badFile;
          updater.stagedPayload = Buffer.from("wrong-bytes-wrong-digest-payload");
          const badDigest = await ctrl.checkNow();
          expect(badDigest.status).toBe("error");
          if (badDigest.status === "error") expect(badDigest.message).toContain("artifact_verification_failed");
          expect(existsSync(badFile)).toBe(false);
          expect(updater.autoInstallOnAppQuit).toBe(false);
        }

        // --- Case 6: Migration release NEVER arms autoInstallOnAppQuit, blocks handleBeforeQuit, and runs beforeMigrationInstall in installNow ---
        {
          const dir = scratch();
          const migMeta = buildMetadataSet({ revSeq: 1, feedSeq: 1, tsSeq: 1, version: "0.9.3", category: "migration" });
          routes.set(stage1Policy.revocationsUrl, () => new Response(migMeta.revText, { status: 200 }));
          routes.set(stage1Policy.timestampUrl, () => new Response(migMeta.tsText, { status: 200 }));
          routes.set(stage1Policy.feedUrl, () => new Response(migMeta.feedText, { status: 200 }));

          const updater = new VerifiableUpdater();
          updater.stagedFileToWrite = path.join(dir, "cache", "Minnex.Study-0.9.3-linux-x64.AppImage");
          let prevRetained = 0;

          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile: path.join(dir, "updates.json"),
            policy: stage1Policy,
            signed: {
              app: "study",
              policy: stage1Policy,
              trustAnchors: [rootAnchor],
              target: "linux-x64",
              installKind: "appimage",
              fetch: mockFetch,
              beforeMigrationInstall: async () => {
                prevRetained += 1;
              },
            },
            now: () => baseNow,
          });

          // Automatic background check does NOT download migration update automatically.
          expect((await ctrl.checkNow()).status).toBe("idle");
          expect(updater.downloadCalls).toBe(0);
          expect(updater.autoInstallOnAppQuit).toBe(false);

          // User-approved migration download reaches ready, STILL keeps autoInstallOnAppQuit = false!
          expect(await ctrl.checkNow({ userInitiated: true, approveMigrationDownload: true })).toEqual({ status: "ready", version: "0.9.3" });
          expect(updater.autoInstallOnAppQuit).toBe(false);
          expect(ctrl.handleBeforeQuit()).toMatchObject({ allowAutoInstall: false, reason: "migration_or_manual_requires_explicit_install" });

          // Explicit installNow() runs .prev retention callback before quitAndInstall!
          expect(await ctrl.installNow()).toBe(true);
          expect(prevRetained).toBe(1);
          expect(updater.quitAndInstallCalls).toBe(1);
        }

        // --- Case 7: Stale/expired timestamp rejected; long-offline client recovers cleanly on fresh metadata ---
        {
          const dir = scratch();
          const settingsFile = path.join(dir, "updates.json");
          const staleMeta = buildMetadataSet({
            revSeq: 1,
            feedSeq: 1,
            tsSeq: 1,
            version: "0.9.3",
            publishedAt: "2027-01-01T00:00:00.000Z",
            tsExpiresAt: "2027-01-08T00:00:00.000Z", // expired relative to baseNow (2027-01-10)
          });
          routes.set(stage1Policy.revocationsUrl, () => new Response(staleMeta.revText, { status: 200 }));
          routes.set(stage1Policy.timestampUrl, () => new Response(staleMeta.tsText, { status: 200 }));
          routes.set(stage1Policy.feedUrl, () => new Response(staleMeta.feedText, { status: 200 }));

          const updater = new VerifiableUpdater();
          updater.stagedFileToWrite = path.join(dir, "cache", "Minnex.Study-0.9.3-linux-x64.AppImage");

          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile,
            policy: stage1Policy,
            signed: { app: "study", policy: stage1Policy, trustAnchors: [rootAnchor], target: "linux-x64", installKind: "appimage", fetch: mockFetch },
            now: () => baseNow,
          });
          const staleRes = await ctrl.checkNow();
          expect(staleRes.status).toBe("error");
          if (staleRes.status === "error") expect(staleRes.message).toContain("timestamp_expired");
          expect(updater.autoInstallOnAppQuit).toBe(false);

          // Client reconnects 60 days later with newer revocations + fresh timestamp + newer feed -> succeeds!
          const laterNow = new Date("2027-03-10T12:00:00.000Z");
          const freshMeta = buildMetadataSet({
            revSeq: 4,
            feedSeq: 12,
            tsSeq: 20,
            version: "0.9.3",
            publishedAt: laterNow.toISOString(),
          });
          routes.set(stage1Policy.revocationsUrl, () => new Response(freshMeta.revText, { status: 200 }));
          routes.set(stage1Policy.timestampUrl, () => new Response(freshMeta.tsText, { status: 200 }));
          routes.set(stage1Policy.feedUrl, () => new Response(freshMeta.feedText, { status: 200 }));

          const recoveredCtrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/study" },
            version: "0.9.2",
            settingsFile,
            policy: stage1Policy,
            signed: { app: "study", policy: stage1Policy, trustAnchors: [rootAnchor], target: "linux-x64", installKind: "appimage", fetch: mockFetch },
            now: () => laterNow,
          });
          expect(await recoveredCtrl.checkNow()).toEqual({ status: "ready", version: "0.9.3" });
          expect(recoveredCtrl.persistedState.lastFeedSequence).toBe(12);
          expect(recoveredCtrl.persistedState.lastTimestampSequence).toBe(20);
          expect(recoveredCtrl.persistedState.lastRevocationSequence).toBe(4);
        }
      } finally {
        zeroHybridPrivateKeys(rootPair);
        zeroHybridPrivateKeys(rel1Pair);
        zeroHybridPrivateKeys(rel2Pair);
        zeroHybridPrivateKeys(tsPair);
      }
    },
  );
});

describe("bounded update check and download transition headers", () => {
  function createSignedMetadataFixture(opts: {
    app: string;
    targetKey: string;
    filename: string;
    downloadUrl: string;
    artifactBytes: Buffer;
    version: string;
    nowIso: string;
  }) {
    const rootPair = generateHybridKeyPair();
    const relPair = generateHybridKeyPair();
    const tsPair = generateHybridKeyPair();
    const rootPub = exportHybridPublicKeys(rootPair);
    const relPub = exportHybridPublicKeys(relPair);
    const tsPub = exportHybridPublicKeys(tsPair);

    const rootAnchor: ColdRootTrustAnchor = {
      keyId: "root-2027-v1",
      ed25519SpkiBase64: rootPub.ed25519SpkiBase64,
      mldsa65SpkiBase64: rootPub.mldsa65SpkiBase64,
      notBefore: "2027-01-01T00:00:00.000Z",
      notAfter: "2037-01-01T00:00:00.000Z",
      provisioned: true,
    };
    const relCert = signReleaseCertificate(
      {
        format: SIGNING_CERT_FORMAT,
        keyId: "release-2027-v1",
        issuerRootKeyId: "root-2027-v1",
        purpose: "update-feed-signing",
        notBefore: "2027-01-01T00:00:00.000Z",
        notAfter: "2028-01-01T00:00:00.000Z",
        publicKeys: relPub,
      },
      rootPair,
    );
    const tsCert = signReleaseCertificate(
      {
        format: SIGNING_CERT_FORMAT,
        keyId: "timestamp-2027-v1",
        issuerRootKeyId: "root-2027-v1",
        purpose: "update-timestamp-signing",
        notBefore: "2027-01-01T00:00:00.000Z",
        notAfter: "2028-01-01T00:00:00.000Z",
        publicKeys: tsPub,
      },
      rootPair,
    );

    const artifactSha256 = createHash("sha256").update(opts.artifactBytes).digest("hex");
    const artifactSha512 = digest512(opts.artifactBytes);

    function buildDocs(seq: number) {
      const revObj = signRevocationList(
        {
          format: KEY_REVOCATION_FORMAT,
          issuerRootKeyId: "root-2027-v1",
          sequence: seq,
          publishedAt: opts.nowIso,
          revokedKeys: [],
        },
        rootPair,
      );
      const revText = `${JSON.stringify(revObj, null, 2)}\n`;
      const revBuf = Buffer.from(revText, "utf8");

      const feedObj = signUpdateFeed(
        {
          format: UPDATE_FEED_FORMAT,
          app: opts.app,
          feedSequence: seq,
          publishedAt: opts.nowIso,
          expiresAt: new Date(Date.parse(opts.nowIso) + 30 * 86_400_000).toISOString(),
          revocationsUrl: "https://minnex.app/updates/revocations.json",
          channels: {
            latest: {
              version: opts.version,
              artifacts: {
                [opts.targetKey]: {
                  filename: opts.filename,
                  url: opts.downloadUrl,
                  sizeBytes: opts.artifactBytes.length,
                  sha256: artifactSha256,
                  sha512: artifactSha512,
                },
              },
            },
          },
          releases: [
            {
              format: RELEASE_MANIFEST_FORMAT,
              app: opts.app,
              version: opts.version,
              channel: "latest",
              releasedAt: opts.nowIso,
              category: "recommended",
              platforms: ["all"],
              summary: "Recommended desktop release.",
              wireProtocolVersion: 2,
            },
          ],
          signingCert: relCert,
        },
        relPair,
      );
      const feedText = `${JSON.stringify(feedObj, null, 2)}\n`;
      const feedBuf = Buffer.from(feedText, "utf8");

      const tsObj = signUpdateTimestamp(
        {
          format: UPDATE_TIMESTAMP_FORMAT,
          app: opts.app,
          timestampSequence: seq,
          publishedAt: opts.nowIso,
          expiresAt: new Date(Date.parse(opts.nowIso) + 7 * 86_400_000).toISOString(),
          feed: {
            sequence: feedObj.feedSequence,
            sha256: createHash("sha256").update(feedBuf).digest("hex"),
            sizeBytes: feedBuf.length,
          },
          revocations: {
            sequence: revObj.sequence,
            sha256: createHash("sha256").update(revBuf).digest("hex"),
            sizeBytes: revBuf.length,
          },
          signingCert: tsCert,
        },
        tsPair,
      );
      const tsText = `${JSON.stringify(tsObj, null, 2)}\n`;
      return { revText, tsText, feedText };
    }

    return {
      rootAnchor,
      buildDocs,
      cleanup() {
        zeroHybridPrivateKeys(rootPair);
        zeroHybridPrivateKeys(relPair);
        zeroHybridPrivateKeys(tsPair);
      },
    };
  }

  function normalizeHeaders(headersInit: RequestInit["headers"]): Record<string, string> {
    const normalized: Record<string, string> = {};
    const h = new Headers(headersInit);
    h.forEach((value, key) => {
      normalized[key.toLowerCase()] = value;
    });
    return normalized;
  }

  it.runIf(HAS_NATIVE_PQC)(
    "sends x-minnex-version, x-minnex-target, and x-minnex-initial ('1' then '0') strictly on hop 0 of minnex-update.json and never on revocations.json, timestamp.json, or redirect hops",
    async () => {
      const baseNow = new Date("2027-01-12T10:00:00.000Z");
      const artifactBytes = Buffer.from("ELF-signed-study-0.9.3-appimage");
      const fixture = createSignedMetadataFixture({
        app: "study",
        targetKey: "linux-x64:appimage",
        filename: "Minnex.Study-0.9.3-linux-x64.AppImage",
        downloadUrl: "https://minnex.app/updates/study/download/0.9.3/Minnex.Study-0.9.3-linux-x64.AppImage",
        artifactBytes,
        version: "0.9.3",
        nowIso: baseNow.toISOString(),
      });

      try {
        const dir = scratch();
        const settingsFile = path.join(dir, "updates.json");
        const revocationsUrl = "https://minnex.app/updates/revocations.json";
        const timestampUrl = "https://minnex.app/updates/study/timestamp.json";
        const feedUrl = "https://minnex.app/updates/study/minnex-update.json";
        const redirectedFeedUrl = "https://minnex.app/updates/study/v1/minnex-update.json";

        const observed: Array<{ url: string; headers: Record<string, string> }> = [];
        const routes = new Map<string, () => Response>();
        const mockFetch = (async (input: string | URL, init?: RequestInit) => {
          const url = String(input);
          observed.push({ url, headers: normalizeHeaders(init?.headers) });
          const handler = routes.get(url);
          if (!handler) return new Response("not found", { status: 404 });
          return handler();
        }) as unknown as typeof fetch;

        const docs1 = fixture.buildDocs(1);

        // 1. Negative case: failed minnex-update.json fetch sends x-minnex-initial: "1" on hop 0,
        // omits x-minnex-* on revocations.json and timestamp.json, and does NOT persist initialCheckSent: true.
        routes.set(revocationsUrl, () => new Response(docs1.revText, { status: 200 }));
        routes.set(timestampUrl, () => new Response(docs1.tsText, { status: 200 }));
        routes.set(feedUrl, () => new Response("unavailable", { status: 503 }));

        const failedAuth = await authorizeSignedDesktopUpdate({
          version: "0.9.2",
          channel: "latest",
          stateFile: defaultUpdateSettingsV2("0.9.2"),
          persistState: (next) => writeUpdateStateFile(settingsFile, next),
          signed: {
            app: "study",
            revocationsUrl,
            timestampUrl,
            feedUrl,
            trustAnchors: [fixture.rootAnchor],
            target: "linux-x64",
            installKind: "appimage",
            fetch: mockFetch,
          },
          now: baseNow,
        });
        expect(failedAuth.ok).toBe(false);
        expect(failedAuth.stateFile.initialCheckSent).toBe(false);
        expect(readUpdateStateFile(settingsFile, "0.9.2").initialCheckSent).toBe(false);
        expect(observed).toEqual([
          { url: revocationsUrl, headers: { accept: "application/json" } },
          { url: timestampUrl, headers: { accept: "application/json" } },
          {
            url: feedUrl,
            headers: {
              accept: "application/json",
              "x-minnex-version": "0.9.2",
              "x-minnex-target": "linux-x64",
              "x-minnex-initial": "1",
            },
          },
        ]);

        // 2. First successful check WITH a same-origin 302 redirect on minnex-update.json:
        // hop 0 receives x-minnex-version, x-minnex-target, and x-minnex-initial: "1";
        // hop 1 (redirect destination) receives ZERO x-minnex-* headers;
        // initialCheckSent: true is persisted in updates.json.
        observed.length = 0;
        routes.set(
          feedUrl,
          () => new Response(null, { status: 302, headers: { location: redirectedFeedUrl } }),
        );
        routes.set(redirectedFeedUrl, () => new Response(docs1.feedText, { status: 200 }));

        const firstAuth = await authorizeSignedDesktopUpdate({
          version: "0.9.2",
          channel: "latest",
          stateFile: readUpdateStateFile(settingsFile, "0.9.2"),
          persistState: (next) => writeUpdateStateFile(settingsFile, next),
          signed: {
            app: "study",
            revocationsUrl,
            timestampUrl,
            feedUrl,
            trustAnchors: [fixture.rootAnchor],
            target: "linux-x64",
            installKind: "appimage",
            fetch: mockFetch,
          },
          now: baseNow,
        });
        expect(firstAuth.ok).toBe(true);
        expect(firstAuth.stateFile.initialCheckSent).toBe(true);
        expect(readUpdateStateFile(settingsFile, "0.9.2").initialCheckSent).toBe(true);
        expect(observed).toEqual([
          { url: revocationsUrl, headers: { accept: "application/json" } },
          { url: timestampUrl, headers: { accept: "application/json" } },
          {
            url: feedUrl,
            headers: {
              accept: "application/json",
              "x-minnex-version": "0.9.2",
              "x-minnex-target": "linux-x64",
              "x-minnex-initial": "1",
            },
          },
          {
            url: redirectedFeedUrl,
            headers: {
              accept: "application/json",
            },
          },
        ]);

        // 3. Second check reads persisted initialCheckSent: true and sends x-minnex-initial: "0"
        // strictly on hop 0 of minnex-update.json (and still omits x-minnex-* on revocations.json and timestamp.json).
        observed.length = 0;
        const docs2 = fixture.buildDocs(2);
        routes.set(revocationsUrl, () => new Response(docs2.revText, { status: 200 }));
        routes.set(timestampUrl, () => new Response(docs2.tsText, { status: 200 }));
        routes.set(feedUrl, () => new Response(docs2.feedText, { status: 200 }));

        const secondAuth = await authorizeSignedDesktopUpdate({
          version: "0.9.2",
          channel: "latest",
          stateFile: readUpdateStateFile(settingsFile, "0.9.2"),
          persistState: (next) => writeUpdateStateFile(settingsFile, next),
          signed: {
            app: "study",
            revocationsUrl,
            timestampUrl,
            feedUrl,
            trustAnchors: [fixture.rootAnchor],
            target: "linux-x64",
            installKind: "appimage",
            fetch: mockFetch,
          },
          now: new Date(baseNow.getTime() + UPDATE_INTERVAL_MS),
        });
        expect(secondAuth.ok).toBe(true);
        expect(secondAuth.stateFile.initialCheckSent).toBe(true);
        expect(observed).toEqual([
          { url: revocationsUrl, headers: { accept: "application/json" } },
          { url: timestampUrl, headers: { accept: "application/json" } },
          {
            url: feedUrl,
            headers: {
              accept: "application/json",
              "x-minnex-version": "0.9.2",
              "x-minnex-target": "linux-x64",
              "x-minnex-initial": "0",
            },
          },
        ]);
      } finally {
        fixture.cleanup();
      }
    },
  );

  it.runIf(HAS_NATIVE_PQC)(
    "sets updater.requestHeaders with x-minnex-from-version and x-minnex-target before downloadUpdate(), forwards them via real electron-updater, and never sets them in Stage 0, offlineOnly, or rejected checks",
    async () => {
      const baseNow = new Date("2027-01-12T10:00:00.000Z");
      const installerBytes = Buffer.from("MZ-signed-minnex-example-0.9.3-windows-x64-installer");
      const installerName = `Minnex.Example-0.9.3-windows-x64.exe`;
      const fixture = createSignedMetadataFixture({
        app: "example",
        targetKey: "win-x64:nsis",
        filename: installerName,
        downloadUrl: `https://minnex.app/updates/example/download/0.9.3/${installerName}`,
        artifactBytes: installerBytes,
        version: "0.9.3",
        nowIso: baseNow.toISOString(),
      });

      let localServer: Server | null = null;
      try {
        class HeaderTrackingUpdater implements UpdaterLike {
          autoDownload = true;
          autoInstallOnAppQuit = false;
          allowPrerelease = false;
          allowDowngrade = true;
          requestHeaders?: Record<string, string> | null;
          providerVersion: string | null = "0.9.3";
          stagedFileToWrite: string | null = null;
          headersDuringCheck: Record<string, string> | null | undefined;
          headersDuringDownload: Record<string, string> | null | undefined;
          downloadCalls = 0;
          private listeners = new Map<string, Array<(...a: any[]) => void>>();

          setFeedURL() {}
          async checkForUpdates() {
            this.headersDuringCheck = this.requestHeaders ? { ...this.requestHeaders } : this.requestHeaders;
            if (!this.providerVersion) return { isUpdateAvailable: false, updateInfo: { version: "0.9.2" } };
            return { isUpdateAvailable: true, updateInfo: { version: this.providerVersion } };
          }
          async downloadUpdate() {
            this.downloadCalls += 1;
            this.headersDuringDownload = this.requestHeaders ? { ...this.requestHeaders } : this.requestHeaders;
            if (!this.stagedFileToWrite) return [];
            mkdirSync(path.dirname(this.stagedFileToWrite), { recursive: true });
            writeFileSync(this.stagedFileToWrite, installerBytes);
            for (const fn of this.listeners.get("update-downloaded") ?? []) {
              fn({ version: this.providerVersion, downloadedFile: this.stagedFileToWrite });
            }
            return [this.stagedFileToWrite];
          }
          quitAndInstall() {}
          on(event: string, listener: (...args: any[]) => void) {
            const list = this.listeners.get(event) ?? [];
            list.push(listener);
            this.listeners.set(event, list);
            return this;
          }
        }

        const docs = fixture.buildDocs(1);
        const stage1Policy: UpdatePolicyDocument = {
          format: UPDATE_POLICY_FORMAT,
          app: "example",
          stage: 1,
          feedUrl: "https://minnex.app/updates/example/minnex-update.json",
          revocationsUrl: "https://minnex.app/updates/revocations.json",
          timestampUrl: "https://minnex.app/updates/example/timestamp.json",
        };
        const stage0Policy: UpdatePolicyDocument = {
          ...stage1Policy,
          stage: 0,
        };
        const mockFetch = (async (input: string | URL) => {
          const url = String(input);
          if (url === stage1Policy.revocationsUrl) return new Response(docs.revText, { status: 200 });
          if (url === stage1Policy.timestampUrl) return new Response(docs.tsText, { status: 200 });
          if (url === stage1Policy.feedUrl) return new Response(docs.feedText, { status: 200 });
          return new Response("not found", { status: 404 });
        }) as unknown as typeof fetch;

        // 1. Negative case: Stage 0 policy never sets updater.requestHeaders.
        {
          const dir = scratch();
          const updater = new HeaderTrackingUpdater();
          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/example" },
            version: "0.9.2",
            settingsFile: path.join(dir, "updates.json"),
            policy: stage0Policy,
            signed: {
              app: "example",
              policy: stage0Policy,
              trustAnchors: [fixture.rootAnchor],
              target: "win-x64",
              installKind: "nsis",
              fetch: mockFetch,
            },
            now: () => baseNow,
          });
          ctrl.start();
          expect(await ctrl.checkNow()).toEqual({ status: "off" });
          expect(updater.downloadCalls).toBe(0);
          expect(updater.requestHeaders).toBeUndefined();
        }

        // 2. Negative case: offlineOnly mode never sets updater.requestHeaders.
        {
          const dir = scratch();
          const updater = new HeaderTrackingUpdater();
          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/example" },
            version: "0.9.2",
            settingsFile: path.join(dir, "updates.json"),
            policy: stage1Policy,
            offlineOnly: true,
            signed: {
              app: "example",
              policy: stage1Policy,
              trustAnchors: [fixture.rootAnchor],
              target: "win-x64",
              installKind: "nsis",
              fetch: mockFetch,
            },
            now: () => baseNow,
          });
          ctrl.start();
          expect(await ctrl.checkNow()).toEqual({ status: "off" });
          expect(updater.downloadCalls).toBe(0);
          expect(updater.requestHeaders).toBeUndefined();
        }

        // 3. Negative case: provider version mismatch aborts before downloadUpdate() and leaves requestHeaders unset.
        {
          const dir = scratch();
          const updater = new HeaderTrackingUpdater();
          updater.providerVersion = "0.9.9";
          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/example" },
            version: "0.9.2",
            settingsFile: path.join(dir, "updates.json"),
            policy: stage1Policy,
            signed: {
              app: "example",
              policy: stage1Policy,
              trustAnchors: [fixture.rootAnchor],
              target: "win-x64",
              installKind: "nsis",
              fetch: mockFetch,
            },
            now: () => baseNow,
          });
          const res = await ctrl.checkNow();
          expect(res.status).toBe("error");
          expect(updater.downloadCalls).toBe(0);
          expect(updater.requestHeaders).toBeUndefined();
        }

        // 4. Positive case: authorized signed download leaves requestHeaders unset during checkForUpdates()
        // and sets { "x-minnex-from-version", "x-minnex-target" } right before downloadUpdate().
        {
          const dir = scratch();
          const updater = new HeaderTrackingUpdater();
          updater.stagedFileToWrite = path.join(dir, "cache", installerName);
          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: "https://minnex.app/updates/example" },
            version: "0.9.2",
            settingsFile: path.join(dir, "updates.json"),
            policy: stage1Policy,
            signed: {
              app: "example",
              policy: stage1Policy,
              trustAnchors: [fixture.rootAnchor],
              target: "win-x64",
              installKind: "nsis",
              fetch: mockFetch,
            },
            now: () => baseNow,
          });
          expect(await ctrl.checkNow()).toEqual({ status: "ready", version: "0.9.3" });
          expect(updater.downloadCalls).toBe(1);
          expect(updater.headersDuringCheck).toBeUndefined();
          expect(updater.headersDuringDownload).toEqual({
            "x-minnex-from-version": "0.9.2",
            "x-minnex-target": "win-x64",
          });
          expect(updater.requestHeaders).toEqual({
            "x-minnex-from-version": "0.9.2",
            "x-minnex-target": "win-x64",
          });

          // Enabling offlineOnly clears requestHeaders to null.
          ctrl.setOfflineOnly(true);
          expect(updater.requestHeaders).toBeNull();
        }

        // 5. End-to-end integration with real electron-updater (NsisUpdater) over a local HTTP server:
        // verifies actual wire headers on minnex-update.json, latest.yml, and the downloaded .exe binary.
        {
          const wireRequests: Array<{ pathname: string; headers: http.IncomingHttpHeaders }> = [];
          localServer = createServer((req, res) => {
            const url = new URL(req.url ?? "/", "http://127.0.0.1");
            wireRequests.push({ pathname: url.pathname, headers: req.headers });

            if (url.pathname === "/updates/revocations.json") {
              res.writeHead(200, { "content-type": "application/json" });
              res.end(docs.revText);
              return;
            }
            if (url.pathname === "/updates/example/timestamp.json") {
              res.writeHead(200, { "content-type": "application/json" });
              res.end(docs.tsText);
              return;
            }
            if (url.pathname === "/updates/example/minnex-update.json") {
              res.writeHead(200, { "content-type": "application/json" });
              res.end(docs.feedText);
              return;
            }
            if (
              url.pathname === "/updates/example/latest.yml" ||
              url.pathname === "/updates/example/latest-linux.yml" ||
              url.pathname === "/updates/example/latest-mac.yml"
            ) {
              const sha512 = digest512(installerBytes);
              res.writeHead(200, { "content-type": "text/yaml" });
              res.end(
                `version: 0.9.3\nfiles:\n  - url: ${installerName}\n    sha512: ${sha512}\n    size: ${installerBytes.length}\npath: ${installerName}\nsha512: ${sha512}\nreleaseDate: '2027-01-12T10:00:00.000Z'\n`,
              );
              return;
            }
            if (url.pathname === `/updates/example/${installerName}`) {
              res.writeHead(200, { "content-length": String(installerBytes.length) });
              res.end(installerBytes);
              return;
            }
            res.writeHead(404);
            res.end("not found");
          });

          const host = await new Promise<string>((resolve) => {
            localServer!.listen(0, "127.0.0.1", () => {
              resolve(`127.0.0.1:${(localServer!.address() as AddressInfo).port}`);
            });
          });

          const dir = scratch();
          const updater = await realUpdater("0.9.2", path.join(dir, "cache"));
          const loopbackPolicy: UpdatePolicyDocument = {
            format: UPDATE_POLICY_FORMAT,
            app: "example",
            stage: 1,
            feedUrl: `http://${host}/updates/example/minnex-update.json`,
            revocationsUrl: `http://${host}/updates/revocations.json`,
            timestampUrl: `http://${host}/updates/example/timestamp.json`,
          };
          const ctrl = new UpdateController({
            updater,
            feed: { provider: "generic", url: `http://${host}/updates/example` },
            version: "0.9.2",
            settingsFile: path.join(dir, "updates.json"),
            policy: loopbackPolicy,
            signed: {
              app: "example",
              policy: loopbackPolicy,
              trustAnchors: [fixture.rootAnchor],
              target: "win-x64",
              installKind: "nsis",
              allowLoopbackHttp: true,
            },
            now: () => baseNow,
          });

          expect(await ctrl.checkNow()).toEqual({ status: "ready", version: "0.9.3" });

          const revReq = wireRequests.find((r) => r.pathname === "/updates/revocations.json");
          const tsReq = wireRequests.find((r) => r.pathname === "/updates/example/timestamp.json");
          const feedReq = wireRequests.find((r) => r.pathname === "/updates/example/minnex-update.json");
          const ymlReq = wireRequests.find((r) => r.pathname.endsWith(".yml"));
          const exeReq = wireRequests.find((r) => r.pathname.endsWith(`/${installerName}`));

          expect(revReq?.headers["x-minnex-version"]).toBeUndefined();
          expect(tsReq?.headers["x-minnex-version"]).toBeUndefined();
          expect(feedReq?.headers["x-minnex-version"]).toBe("0.9.2");
          expect(feedReq?.headers["x-minnex-target"]).toBe("win-x64");
          expect(feedReq?.headers["x-minnex-initial"]).toBe("1");
          expect(ymlReq?.headers["x-minnex-from-version"]).toBeUndefined();
          expect(ymlReq?.headers["x-minnex-target"]).toBeUndefined();
          expect(exeReq?.headers["x-minnex-from-version"]).toBe("0.9.2");
          expect(exeReq?.headers["x-minnex-target"]).toBe("win-x64");
        }
      } finally {
        localServer?.close();
        fixture.cleanup();
      }
    },
  );
});
