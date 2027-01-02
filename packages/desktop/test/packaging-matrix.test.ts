import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";
import {
  DESKTOP_TARGETS,
  LINUX_DEB_DEPENDS,
  LINUX_FORMATS,
  LINUX_PACMAN_DEPENDS,
  LINUX_RPM_DEPENDS,
  PACMAN_DEPEND_PATTERN,
  SERVICES_NSIS_INCLUDE,
  WAYLAND_OZONE_FLAG,
  appFolderName,
  applyNsisFastExtractOptions,
  builderConfig,
  desktopAsset,
  executableName,
  installPaths,
  linuxAfterInstallScript,
  linuxAfterRemoveScript,
  linuxAppArmorProfile,
  macAppBundleName,
  macEntitlements,
  nsisInstallerScript,
  parseBuildArch,
  parseDesktopTarget,
  prepareNsisFastExtractOverride,
  resolveAppBuilderNsisDir,
  rewriteLinuxFpmOptions,
  rewriteNsisExtractAppPackage,
} from "../src/builder.js";
import { main as cliMain } from "../src/cli.js";
import { cliShimName, unixCliShim, windowsCliLauncherSource } from "../src/cli-shim.js";
import { electronExecutablePath } from "../src/fetch-electron.js";
import { packagedInstallDirectory } from "../src/home.js";
import { resolvePackTarget } from "../src/pack.js";
import {
  RUNNER_PROFILES,
  artifactPattern,
  checkUpdateFiles,
  generatePkgbuild,
  hashFileSync,
  mergeBuilderChecksums,
  mergeUpdateFiles,
  normalizeLinuxArtifactNames,
  resolveRunnerProfile,
  updateFileName,
  writeChecksums,
  writePkgbuild,
} from "../src/release.js";
import { serviceTarget } from "../src/services.js";
import { smokeLaunchCommand } from "../src/smoke-run.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");

function assertBalancedNsisBlocks(script: string): void {
  const stack: Array<{ kind: "macro" | "function" | "preproc" | "logic"; line: number; sawElse?: boolean }> = [];
  const lines = script.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (trimmed === "" || trimmed.startsWith(";") || trimmed.startsWith("#")) continue;
    if (/^!macro\s+\w+/i.test(trimmed)) {
      stack.push({ kind: "macro", line: i + 1 });
    } else if (/^!macroend\b/i.test(trimmed)) {
      const top = stack.pop();
      expect(top?.kind, `unmatched !macroend at line ${i + 1}`).toBe("macro");
    } else if (/^Function\s+[\w.]+/i.test(trimmed)) {
      stack.push({ kind: "function", line: i + 1 });
    } else if (/^FunctionEnd\b/i.test(trimmed)) {
      const top = stack.pop();
      expect(top?.kind, `unmatched FunctionEnd at line ${i + 1}`).toBe("function");
    } else if (/^!if(?:n?def|macrodef|macrondef)?\b/i.test(trimmed)) {
      stack.push({ kind: "preproc", line: i + 1, sawElse: false });
    } else if (/^!else\b/i.test(trimmed)) {
      const top = stack[stack.length - 1];
      expect(top?.kind, `unmatched !else at line ${i + 1}`).toBe("preproc");
      expect(top?.sawElse, `duplicate !else at line ${i + 1}`).toBe(false);
      if (top) top.sawElse = true;
    } else if (/^!endif\b/i.test(trimmed)) {
      const top = stack.pop();
      expect(top?.kind, `unmatched !endif at line ${i + 1}`).toBe("preproc");
    } else if (/^\$\{(?:If|IfNot)\b/i.test(trimmed)) {
      stack.push({ kind: "logic", line: i + 1, sawElse: false });
    } else if (/^\$\{(?:AndIf|AndIfNot|OrIf|OrIfNot)\b/i.test(trimmed)) {
      const top = stack[stack.length - 1];
      expect(top?.kind, `dangling LogicLib conjunction at line ${i + 1}`).toBe("logic");
      expect(top?.sawElse, `conjunction after Else at line ${i + 1}`).toBe(false);
    } else if (/^\$\{ElseIf(?:Not)?\b/i.test(trimmed)) {
      const top = stack[stack.length - 1];
      expect(top?.kind, `unmatched ElseIf at line ${i + 1}`).toBe("logic");
      expect(top?.sawElse, `ElseIf after Else at line ${i + 1}`).toBe(false);
    } else if (/^\$\{Else\}/i.test(trimmed)) {
      const top = stack[stack.length - 1];
      expect(top?.kind, `unmatched Else at line ${i + 1}`).toBe("logic");
      expect(top?.sawElse, `duplicate Else at line ${i + 1}`).toBe(false);
      if (top) top.sawElse = true;
    } else if (/^\$\{EndIf\}/i.test(trimmed)) {
      const top = stack.pop();
      expect(top?.kind, `unmatched EndIf at line ${i + 1}`).toBe("logic");
    }
  }
  expect(stack, `unclosed NSIS blocks: ${JSON.stringify(stack)}`).toEqual([]);
}

function findMakensis(): string | undefined {
  const exeName = process.platform === "win32" ? "makensis.exe" : "makensis";
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, exeName);
    if (existsSync(candidate)) return candidate;
  }
  if (process.platform === "win32") {
    for (const root of [process.env["ProgramFiles(x86)"], process.env.ProgramFiles]) {
      if (!root) continue;
      const candidate = path.join(root, "NSIS", "makensis.exe");
      if (existsSync(candidate)) return candidate;
    }
    const localAppData = process.env.LOCALAPPDATA;
    if (localAppData) {
      const cacheRoot = path.join(localAppData, "electron-builder", "Cache");
      if (existsSync(cacheRoot)) {
        for (const entry of readdirSync(cacheRoot, { withFileTypes: true })) {
          if (!entry.isDirectory() || !entry.name.startsWith("nsis-")) continue;
          const outer = path.join(cacheRoot, entry.name);
          const direct = path.join(outer, "makensis.exe");
          if (existsSync(direct)) return direct;
          for (const inner of readdirSync(outer, { withFileTypes: true })) {
            if (!inner.isDirectory()) continue;
            const nested = path.join(outer, inner.name, "makensis.exe");
            if (existsSync(nested)) return nested;
          }
        }
      }
    }
  }
  return undefined;
}

const MAKENSIS_BIN = findMakensis();

describe("zero-space installation paths", () => {
  it("computes Windows/Linux zero-space paths and standard macOS spaced bundle names for standard apps and home", () => {
    expect(installPaths({ app: "photos" })).toEqual({
      folder: "Photos",
      windowsInstallDir: "%LOCALAPPDATA%\\Minnex\\Programs\\Photos",
      windowsNsisInstallDir: "$LOCALAPPDATA\\Minnex\\Programs\\Photos",
      windowsExecutableStem: "MinnexPhotos",
      windowsExecutable: "MinnexPhotos.exe",
      macAppName: "Minnex Photos.app",
      macInstallPath: "/Applications/Minnex Photos.app",
      macExecutable: "Minnex Photos",
      linuxInstallDir: "/opt/minnex/photos",
      linuxExecutable: "minnex-photos",
      linuxSymlink: "/usr/bin/minnex-photos",
      linuxWmClass: "minnex-photos",
    });

    expect(installPaths({ app: "home" })).toEqual({
      folder: "Home",
      windowsInstallDir: "%LOCALAPPDATA%\\Minnex\\Programs\\Home",
      windowsNsisInstallDir: "$LOCALAPPDATA\\Minnex\\Programs\\Home",
      windowsExecutableStem: "Minnex",
      windowsExecutable: "Minnex.exe",
      macAppName: "Minnex.app",
      macInstallPath: "/Applications/Minnex.app",
      macExecutable: "Minnex",
      linuxInstallDir: "/opt/minnex/home",
      linuxExecutable: "minnex",
      linuxSymlink: "/usr/bin/minnex",
      linuxWmClass: "minnex-home",
    });

    expect(appFolderName({ app: "codesessions" })).toBe("CodeSessions");
    expect(macAppBundleName({ app: "photos" })).toBe("Minnex Photos.app");
    expect(macAppBundleName({ app: "photos", productName: "Minnex Photos" })).toBe("Minnex Photos.app");
    expect(macAppBundleName({ app: "codesessions" })).toBe("Minnex Code Sessions.app");
    expect(macAppBundleName({ app: "home" })).toBe("Minnex.app");

    // Windows and Linux install paths and executables stay zero-space.
    for (const app of ["photos", "home", "codesessions", "hello"]) {
      const p = installPaths({ app });
      for (const value of [
        p.folder,
        p.windowsInstallDir,
        p.windowsNsisInstallDir,
        p.windowsExecutableStem,
        p.windowsExecutable,
        p.linuxInstallDir,
        p.linuxExecutable,
        p.linuxSymlink,
        p.linuxWmClass,
      ]) {
        expect(value).not.toContain(" ");
      }
    }
  });

  it("generates streamlined 1-step per-user NSIS config and script with zero-space default folder, live progress, and uninstall-only services hook", () => {
    const script = nsisInstallerScript({ app: "photos" });
    expect(script).toContain('!define MINNEX_INSTALL_FOLDER "Photos"');
    expect(script).toContain("!macro minnexSetBannerText TEXT");
    expect(script).toContain("!macro minnexApplyDefaultInstDir");
    expect(script).toContain('StrCpy $INSTDIR "$LOCALAPPDATA\\Minnex\\Programs\\${MINNEX_INSTALL_FOLDER}"');
    expect(script).toContain("!macro customHeader");
    expect(script).toContain("Function minnexExtractProgressCallback");
    expect(script).toContain("!macro customInit");
    expect(script).toContain("!macro customInstallMode");
    expect(script).toContain("Function minnexInstFilesPre");
    expect(script).toContain("!macro customPageAfterChangeDir");
    expect(script).toContain("!macro customUnInstallCheck");
    expect(script).toContain("!insertmacro GetDParameter $R0");
    expect(script).toContain('${if} ${FileExists} "$INSTDIR\\resources\\services\\services.json"');
    // Freeze #2 eliminated: installer never runs a blocking headless Electron boot during install,
    // while uninstallation still runs --minnex-services=uninstall when not updating.
    expect(script).not.toContain("--minnex-services=install");
    expect(script).toContain("--minnex-services=uninstall");

    const config = builderConfig({ app: "photos", productName: "Minnex Photos", files: ["main.mjs"] }) as Record<string, any>;
    expect(config.nsis).toMatchObject({
      oneClick: true,
      perMachine: false,
      allowElevation: false,
      runAfterFinish: true,
      deleteAppDataOnUninstall: false,
      createDesktopShortcut: true,
      createStartMenuShortcut: true,
      shortcutName: "Minnex Photos",
      include: desktopAsset(SERVICES_NSIS_INCLUDE),
    });
    expect(config.nsis.allowToChangeInstallationDirectory).toBeUndefined();
    expect(config.mac).toMatchObject({
      executableName: "Minnex Photos",
      extendInfo: { CFBundleDisplayName: "Minnex Photos" },
    });

    const homeConfig = builderConfig({ app: "home", productName: "Minnex", files: ["main.mjs"], cliShims: "build/cli-shims" }) as Record<string, any>;
    expect(homeConfig.win.executableName).toBe("Minnex");
    expect(homeConfig.mac.executableName).toBe("Minnex");
    expect(homeConfig.mac.extendInfo).toEqual({ CFBundleDisplayName: "Minnex" });
    expect(homeConfig.linux.executableName).toBe("minnex");
    expect(homeConfig.win.extraResources).toEqual([{ from: "build/cli-shims/win32", to: "bin", filter: ["minnex.exe"] }]);
    expect(homeConfig.linux.extraResources).toEqual([{ from: "build/cli-shims/linux", to: "bin", filter: ["minnex"] }]);
  });

  it("rewrites app-builder-lib extractAppPackage.nsh to single-pass direct extraction with live progress and injects fast-extract options", () => {
    const nsisIncludeDir = path.join(resolveAppBuilderNsisDir(path.join(REPO_ROOT, "packages", "desktop", "examples", "hello")), "include");
    const rawExtract = readFileSync(path.join(nsisIncludeDir, "extractAppPackage.nsh"), "utf8");
    expect(rawExtract).toContain("$PLUGINSDIR\\7z-out");
    expect(rawExtract).toContain("CopyFiles /SILENT");

    const rewritten = rewriteNsisExtractAppPackage(rawExtract);
    assertBalancedNsisBlocks(rewritten);
    expect(rewritten).not.toContain("$PLUGINSDIR\\7z-out");
    expect(rewritten).not.toContain("CopyFiles /SILENT");
    expect(rewritten).toContain("!macro extractEmbeddedAppPackage");
    expect(rewritten).toContain("!macro extractUsing7za FILE");
    expect(rewritten).toContain('Nsis7z::ExtractWithCallback "${FILE}" $R8');
    expect(rewritten).toContain('Nsis7z::Extract "${FILE}"');
    expect(rewritten).toContain('${If} ${FileExists} "$OUTDIR\\${APP_EXECUTABLE_FILENAME}"');
    expect(rewritten).toContain("$(decompressionFailed)");

    // Negative: missing macro fails loudly instead of emitting a broken template.
    expect(() => rewriteNsisExtractAppPackage("!macro somethingElse\n!macroend\n")).toThrow(/extractUsing7za/);

    // Staging override dir copies installer.nsh verbatim and writes rewritten extractAppPackage.nsh.
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), "minnex-nsis-override-"));
    try {
      const staged = prepareNsisFastExtractOverride(nsisIncludeDir, path.join(tmpDir, "nsis-override"));
      expect(readFileSync(staged.installerPath, "utf8")).toBe(readFileSync(path.join(nsisIncludeDir, "installer.nsh"), "utf8"));
      expect(readFileSync(staged.extractPath, "utf8")).toBe(rewritten);

      const defines: Record<string, unknown> = { APP_FILENAME: "MinnexPhotos" };
      const commands: Record<string, unknown> = { OutFile: '"out.exe"' };
      applyNsisFastExtractOptions(defines, commands, staged.dir);
      expect(defines.MINNEX_FAST_EXTRACT).toBeNull();
      expect(commands["!addincludedir"]).toBe(`"${staged.dir.replaceAll("$", () => "$$")}"`);

      // Escapes bare $ and prepends ahead of existing !addincludedir entries; rejects unsafe paths.
      const defines2: Record<string, unknown> = {};
      const commands2: Record<string, unknown> = { "!addincludedir": '"C:\\existing"' };
      applyNsisFastExtractOptions(defines2, commands2, "C:\\build$dir\\override");
      expect(commands2["!addincludedir"]).toEqual(['"C:\\build$$dir\\override"', '"C:\\existing"']);
      expect(() => applyNsisFastExtractOptions({}, {}, 'C:\\bad"path')).toThrow(/Invalid NSIS override/);
      expect(() => applyNsisFastExtractOptions({}, {}, "C:\\bad\npath")).toThrow(/Invalid NSIS override/);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("aligns NSIS one-click and assisted hooks with electron-builder templates, preserves error-level 2 on real uninstall failure, and rejects invalid install folders", () => {
    const script = nsisInstallerScript({ app: "photos" });
    expect(script).not.toContain("\r");

    // Strict stack-based check over every !macro, Function, preprocessor conditional, and LogicLib branch
    // (including ${AndIf}, ${AndIfNot}, ${ElseIf}, and ${Else}).
    assertBalancedNsisBlocks(script);

    // Verify exact hook integration points against installed app-builder-lib NSIS templates.
    const nsisTemplatesDir = resolveAppBuilderNsisDir(path.join(REPO_ROOT, "packages", "desktop", "examples", "hello"));
    const installerNsi = readFileSync(path.join(nsisTemplatesDir, "installer.nsi"), "utf8");
    const oneClick = readFileSync(path.join(nsisTemplatesDir, "oneClick.nsh"), "utf8");
    const installSection = readFileSync(path.join(nsisTemplatesDir, "installSection.nsh"), "utf8");
    const multiUser = readFileSync(path.join(nsisTemplatesDir, "multiUser.nsh"), "utf8");
    const multiUserUi = readFileSync(path.join(nsisTemplatesDir, "multiUserUi.nsh"), "utf8");
    const assistedInstaller = readFileSync(path.join(nsisTemplatesDir, "assistedInstaller.nsh"), "utf8");
    const installUtil = readFileSync(path.join(nsisTemplatesDir, "include", "installUtil.nsh"), "utf8");

    expect(installerNsi).toContain("!insertmacro customHeader");
    expect(installerNsi).toContain("!insertmacro customInit");
    expect(oneClick).toContain("!insertmacro setInstallModePerUser");
    expect(multiUser).toContain("Var PerUserInstallationFolder");
    expect(multiUser).toContain("!macro GetDParameter");
    expect(installSection).toContain("SpiderBanner::Show /MODERN");
    expect(installSection).toContain("GetDlgItem $0 $0 1000");
    expect(installSection).toContain("!insertmacro customInstall");
    expect(multiUserUi).toContain("!insertmacro customInstallMode");
    expect(assistedInstaller).toContain("Function instFilesPre");
    expect(assistedInstaller).toContain("!insertmacro customPageAfterChangeDir");
    expect(installUtil).toContain("!insertmacro customUnInstallCheck");

    // customHeader defines the 64-bit progress callback only when MINNEX_FAST_EXTRACT is set and not building uninstaller.
    const headerBlock = script.slice(
      script.indexOf("!macro customHeader"),
      script.indexOf("!macroend", script.indexOf("!macro customHeader")) + "!macroend".length,
    );
    expect(headerBlock).toContain("!ifndef BUILD_UNINSTALLER");
    expect(headerBlock).toContain("!ifdef MINNEX_FAST_EXTRACT");
    expect(headerBlock).toContain("System::Int64Op $R8 * 100");
    expect(headerBlock).toContain("System::Int64Op $R6 / $R9");

    // customInstallMode must be skipped under ONE_CLICK and re-apply minnexApplyDefaultInstDir AFTER setInstallModePerUser
    // in assisted installer builds, while forcing current-user mode without installer-only macros in uninstaller builds.
    const installModeGuardStart = script.indexOf("!ifndef ONE_CLICK");
    const installModeBlock = script.slice(
      installModeGuardStart,
      script.indexOf("!endif", script.indexOf("!macroend", script.indexOf("!macro customInstallMode"))) + "!endif".length,
    );
    const setPerUserIdx = installModeBlock.indexOf("!insertmacro setInstallModePerUser");
    const applyDefaultIdx = installModeBlock.indexOf("!insertmacro minnexApplyDefaultInstDir");
    const abortIdx = installModeBlock.indexOf("Abort");
    expect(setPerUserIdx).toBeGreaterThan(0);
    expect(applyDefaultIdx).toBeGreaterThan(setPerUserIdx);
    expect(abortIdx).toBeGreaterThan(applyDefaultIdx);
    expect(installModeBlock).toContain("!ifndef BUILD_UNINSTALLER");
    expect(installModeBlock).toContain('StrCpy $isForceCurrentInstall "1"');

    // customPageAfterChangeDir must remain guarded by allowToChangeInstallationDirectory so ONE_CLICK stays clean.
    const afterChangeDirBlock = script.slice(
      script.indexOf("!macro customPageAfterChangeDir"),
      script.indexOf("!macroend", script.indexOf("!macro customPageAfterChangeDir")) + "!macroend".length,
    );
    expect(afterChangeDirBlock).toContain("!ifdef allowToChangeInstallationDirectory");
    expect(afterChangeDirBlock).toContain('${If} $0 != "\\${MINNEX_INSTALL_FOLDER}"');
    expect(afterChangeDirBlock).toContain('${AndIf} $3 != "\\${MINNEX_INSTALL_FOLDER}\\"');
    expect(afterChangeDirBlock).toContain("Call instFilesPre");
    expect(afterChangeDirBlock).toContain("!undef MUI_PAGE_CUSTOMFUNCTION_PRE");
    expect(afterChangeDirBlock).toContain("!define MUI_PAGE_CUSTOMFUNCTION_PRE minnexInstFilesPre");

    // customInstall must update the banner text without blocking on headless Electron --minnex-services=install.
    const customInstallBlock = script.slice(
      script.indexOf("!macro customInstall\n"),
      script.indexOf("!macroend", script.indexOf("!macro customInstall\n")) + "!macroend".length,
    );
    expect(customInstallBlock).toContain('!insertmacro minnexSetBannerText "Starting ${PRODUCT_NAME}..."');
    expect(customInstallBlock).not.toContain("ExecWait");
    expect(customInstallBlock).not.toContain("--minnex-services=install");

    // customUnInstall must preserve --minnex-services=uninstall guarded by ${ifNot} ${isUpdated}.
    const customUnInstallBlock = script.slice(
      script.indexOf("!macro customUnInstall\n"),
      script.indexOf("!macroend", script.indexOf("!macro customUnInstall\n")) + "!macroend".length,
    );
    expect(customUnInstallBlock).toContain("${ifNot} ${isUpdated}");
    expect(customUnInstallBlock).toContain('ExecWait \'"$INSTDIR\\${APP_EXECUTABLE_FILENAME}" --minnex-services=uninstall\' $0');

    // customUnInstallCheck must tolerate a deleted old uninstaller on disk, capture IfErrors before ReadRegStr,
    // and fail loudly with error level 2 (no false-success coercion) when an existing uninstaller exits non-zero.
    const uninstallCheckBlock = script.slice(
      script.indexOf("!macro customUnInstallCheck"),
      script.indexOf("!macroend", script.indexOf("!macro customUnInstallCheck")) + "!macroend".length,
    );
    const ifErrorsIdx = uninstallCheckBlock.indexOf("IfErrors 0 +2");
    const readRegIdx = uninstallCheckBlock.indexOf("ReadRegStr $R1 SHELL_CONTEXT");
    expect(ifErrorsIdx).toBeGreaterThan(0);
    expect(readRegIdx).toBeGreaterThan(ifErrorsIdx);
    expect(uninstallCheckBlock).toContain('${AndIfNot} ${FileExists} "$R1"');
    expect(uninstallCheckBlock).toContain("${ElseIf} $R0 != 0");
    expect(uninstallCheckBlock).toContain("/SD IDOK");
    expect(uninstallCheckBlock).toContain("SetErrorLevel 2");
    expect(uninstallCheckBlock).toContain("Quit");

    // Negative cases: nsisInstallerScript rejects unsafe or spaced app ids and install folders.
    for (const badApp of ["", "Photos", "photos app", "../photos", "photos/sub"]) {
      expect(() => nsisInstallerScript({ app: badApp })).toThrow();
    }
    for (const badFolder of ["", "Minnex Photos", "../Photos", "Photos\\Sub", 'Photos"\nQuit']) {
      expect(() => nsisInstallerScript({ app: "photos", installFolder: badFolder })).toThrow();
    }
  });

  it.runIf(MAKENSIS_BIN !== undefined)(
    "compiles installer.nsh cleanly under makensis -WX (installer and uninstaller modes) and executes wizard path hooks in a scratch harness",
    () => {
      const tmpDir = mkdtempSync(path.join(os.tmpdir(), "minnex-nsis-wx-"));
      try {
        const nsisIncludeDir = path.join(resolveAppBuilderNsisDir(path.join(REPO_ROOT, "packages", "desktop", "examples", "hello")), "include");

        const generatedInclude = path.join(tmpDir, "minnex-installer.nsh");
        writeFileSync(generatedInclude, nsisInstallerScript({ app: "photos" }), "utf8");

        const compileHarnessPath = path.join(tmpDir, "compile-harness.nsi");
        const compiledInstallerExe = path.join(tmpDir, "compile-installer.exe");
        const compiledUninstallerExe = path.join(tmpDir, "compile-uninstaller.exe");

        // Full compile harness exercising every macro and function in installer.nsh (and app-builder-lib's
        // StrContains.nsh + GetInQuotes + instFilesPre) under makensis -WX for installer, ONE_CLICK, and BUILD_UNINSTALLER.
        const compileHarness = [
          "Unicode true",
          "RequestExecutionLevel user",
          `OutFile "${compiledInstallerExe}"`,
          '!include "LogicLib.nsh"',
          `!addincludedir "${nsisIncludeDir}"`,
          '!define PRODUCT_NAME "Minnex Photos"',
          '!define APP_FILENAME "MinnexPhotos"',
          '!define APP_EXECUTABLE_FILENAME "MinnexPhotos.exe"',
          '!define UNINSTALL_REGISTRY_KEY "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\app.minnex.photos"',
          '!define UNINSTALL_REGISTRY_KEY_2 "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\app.minnex.photos.legacy"',
          "!ifndef ONE_CLICK",
          "  !define allowToChangeInstallationDirectory",
          "!endif",
          "Var perUserInstallationFolder",
          "Var hasPerMachineInstallation",
          "Var hasPerUserInstallation",
          "Var isForceCurrentInstall",
          "Var isUpdatedFlag",
          "Var simulatedDParam",
          '!define isUpdated "$isUpdatedFlag == 1"',
          "!ifndef BUILD_UNINSTALLER",
          '  !include "StrContains.nsh"',
          '  LangString uninstallFailed 1033 "Uninstall failed"',
          "  !macro GetDParameter outVar",
          "    StrCpy ${outVar} $simulatedDParam",
          "  !macroend",
          "  !macro setInstallModePerUser",
          '    ${if} $perUserInstallationFolder != ""',
          "      StrCpy $INSTDIR $perUserInstallationFolder",
          "    ${else}",
          '      StrCpy $INSTDIR "$LOCALAPPDATA\\Programs\\${APP_FILENAME}"',
          "    ${endIf}",
          "    !insertmacro GetDParameter $R0",
          '    ${If} $R0 != ""',
          "      StrCpy $INSTDIR $R0",
          "    ${EndIf}",
          "  !macroend",
          "  Function GetInQuotes",
          "    Exch $R0",
          "    Exch $R0",
          "  FunctionEnd",
          "  !macro GetInQuotes Var Str",
          '    Push "${Str}"',
          "    Call GetInQuotes",
          '    Pop "${Var}"',
          "  !macroend",
          "  !ifdef allowToChangeInstallationDirectory",
          "    !define MUI_PAGE_CUSTOMFUNCTION_PRE instFilesPre",
          "    Function instFilesPre",
          '      ${StrContains} $0 "${APP_FILENAME}" $INSTDIR',
          '      ${If} $0 == ""',
          '        StrCpy $INSTDIR "$INSTDIR\\${APP_FILENAME}"',
          "      ${EndIf}",
          "    FunctionEnd",
          "  !endif",
          "!endif",
          `!include "${generatedInclude}"`,
          "!ifmacrodef customHeader",
          "  !insertmacro customHeader",
          "!endif",
          "!ifndef BUILD_UNINSTALLER",
          "  !insertmacro customPageAfterChangeDir",
          "!endif",
          "!ifndef ONE_CLICK",
          "  Function invokeInstallModeHook",
          "    !insertmacro customInstallMode",
          "  FunctionEnd",
          "!endif",
          'Section "Main"',
          '  StrCpy $perUserInstallationFolder ""',
          '  StrCpy $simulatedDParam ""',
          '  StrCpy $isUpdatedFlag "0"',
          '  StrCpy $hasPerMachineInstallation "0"',
          '  StrCpy $hasPerUserInstallation "0"',
          '  StrCpy $isForceCurrentInstall "0"',
          "  !ifndef BUILD_UNINSTALLER",
          "    !insertmacro customInit",
          "    !ifndef ONE_CLICK",
          "      Call invokeInstallModeHook",
          "      Call ${MUI_PAGE_CUSTOMFUNCTION_PRE}",
          "    !endif",
          "    !ifdef MINNEX_FAST_EXTRACT",
          "      GetFunctionAddress $R8 minnexExtractProgressCallback",
          '      DetailPrint "$R8"',
          "    !endif",
          "    !insertmacro customUnInstallCheck",
          "    !insertmacro customInstall",
          "  !else",
          "    !ifndef ONE_CLICK",
          "      Call invokeInstallModeHook",
          "    !endif",
          "    !insertmacro customUnInstall",
          "  !endif",
          '  DetailPrint "$perUserInstallationFolder|$simulatedDParam|$isUpdatedFlag|$hasPerMachineInstallation|$hasPerUserInstallation|$isForceCurrentInstall"',
          "SectionEnd",
        ].join("\r\n");
        writeFileSync(compileHarnessPath, compileHarness, "utf8");

        const installerCompile = spawnSync(MAKENSIS_BIN!, ["-WX", compileHarnessPath], { encoding: "utf8" });
        expect(installerCompile.status, `${installerCompile.stdout}\n${installerCompile.stderr}`).toBe(0);
        expect(existsSync(compiledInstallerExe)).toBe(true);

        const oneClickExe = path.join(tmpDir, "compile-oneclick.exe");
        const oneClickHarnessPath = path.join(tmpDir, "compile-oneclick.nsi");
        writeFileSync(
          oneClickHarnessPath,
          compileHarness.replace(`OutFile "${compiledInstallerExe}"`, `OutFile "${oneClickExe}"`),
          "utf8",
        );
        const oneClickCompile = spawnSync(
          MAKENSIS_BIN!,
          ["-WX", "-DONE_CLICK", "-DRUN_AFTER_FINISH", "-DMINNEX_FAST_EXTRACT", oneClickHarnessPath],
          { encoding: "utf8" },
        );
        expect(oneClickCompile.status, `${oneClickCompile.stdout}\n${oneClickCompile.stderr}`).toBe(0);
        expect(existsSync(oneClickExe)).toBe(true);

        const uninstallerHarnessPath = path.join(tmpDir, "compile-uninstaller.nsi");
        writeFileSync(
          uninstallerHarnessPath,
          compileHarness.replace(`OutFile "${compiledInstallerExe}"`, `OutFile "${compiledUninstallerExe}"`),
          "utf8",
        );
        const uninstallerCompile = spawnSync(MAKENSIS_BIN!, ["-WX", "-DBUILD_UNINSTALLER", uninstallerHarnessPath], {
          encoding: "utf8",
        });
        expect(uninstallerCompile.status, `${uninstallerCompile.stdout}\n${uninstallerCompile.stderr}`).toBe(0);
        expect(existsSync(compiledUninstallerExe)).toBe(true);

        const oneClickUninstallerExe = path.join(tmpDir, "compile-oneclick-uninstaller.exe");
        const oneClickUninstallerPath = path.join(tmpDir, "compile-oneclick-uninstaller.nsi");
        writeFileSync(
          oneClickUninstallerPath,
          compileHarness.replace(`OutFile "${compiledInstallerExe}"`, `OutFile "${oneClickUninstallerExe}"`),
          "utf8",
        );
        const oneClickUninstallerCompile = spawnSync(
          MAKENSIS_BIN!,
          ["-WX", "-DONE_CLICK", "-DBUILD_UNINSTALLER", "-DMINNEX_FAST_EXTRACT", oneClickUninstallerPath],
          { encoding: "utf8" },
        );
        expect(oneClickUninstallerCompile.status, `${oneClickUninstallerCompile.stdout}\n${oneClickUninstallerCompile.stderr}`).toBe(0);
        expect(existsSync(oneClickUninstallerExe)).toBe(true);

        // Verify -X!addincludedir resolves our fast-extract override ahead of later !addincludedir entries.
        const includeOrderA = path.join(tmpDir, "inc-a");
        const includeOrderB = path.join(tmpDir, "inc-b");
        mkdirSync(includeOrderA, { recursive: true });
        mkdirSync(includeOrderB, { recursive: true });
        writeFileSync(path.join(includeOrderA, "probe.nsh"), '!define MINNEX_PROBE_OWNER "override"\r\n', "utf8");
        writeFileSync(path.join(includeOrderB, "probe.nsh"), '!define MINNEX_PROBE_OWNER "default"\r\n', "utf8");
        const includeOrderHarness = path.join(tmpDir, "include-order.nsi");
        writeFileSync(
          includeOrderHarness,
          [
            "Unicode true",
            "RequestExecutionLevel user",
            `OutFile "${path.join(tmpDir, "include-order.exe")}"`,
            `!addincludedir "${includeOrderB}"`,
            '!include "probe.nsh"',
            '!if "${MINNEX_PROBE_OWNER}" != "override"',
            '  !error "Expected -X!addincludedir override directory to take precedence"',
            "!endif",
            'Section "Main"',
            '  DetailPrint "${MINNEX_PROBE_OWNER}"',
            "SectionEnd",
          ].join("\r\n"),
          "utf8",
        );
        const includeOrderCompile = spawnSync(
          MAKENSIS_BIN!,
          ["-WX", `-X!addincludedir "${includeOrderA}"`, includeOrderHarness],
          { encoding: "utf8" },
        );
        expect(includeOrderCompile.status, `${includeOrderCompile.stdout}\n${includeOrderCompile.stderr}`).toBe(0);

        // Negative makensis -WX check: omitting Call instFilesPre leaves instFilesPre unreferenced and fails -WX.
        const brokenInclude = path.join(tmpDir, "broken-installer.nsh");
        writeFileSync(
          brokenInclude,
          nsisInstallerScript({ app: "photos" }).replaceAll("Call instFilesPre", "Nop"),
          "utf8",
        );
        const brokenHarnessPath = path.join(tmpDir, "broken-harness.nsi");
        writeFileSync(
          brokenHarnessPath,
          compileHarness
            .replace(`!include "${generatedInclude}"`, `!include "${brokenInclude}"`)
            .replace(`OutFile "${compiledInstallerExe}"`, `OutFile "${path.join(tmpDir, "broken.exe")}"`),
          "utf8",
        );
        const brokenCompile = spawnSync(MAKENSIS_BIN!, ["-WX", brokenHarnessPath], { encoding: "utf8" });
        expect(brokenCompile.status).not.toBe(0);

        // Execute a pure scratch runtime harness on Windows (zero registry reads/writes, zero files outside tmpDir)
        // to observe customInit, customInstallMode, and minnexInstFilesPre across all five $INSTDIR cases.
        if (process.platform === "win32") {
          const reportPath = path.join(tmpDir, "runtime-report.txt");
          const runtimeExe = path.join(tmpDir, "runtime-harness.exe");
          const runtimeHarnessPath = path.join(tmpDir, "runtime-harness.nsi");
          const fakeLocalAppData = path.join(tmpDir, "LocalAppData");
          const missingUninstaller = path.join(tmpDir, "DeletedFolder", "Uninstall MinnexPhotos.exe");
          const existingUninstaller = path.join(tmpDir, "ExistingUninstaller.exe");
          writeFileSync(existingUninstaller, "stub", "utf8");

          // Replace ReadRegStr (so zero live HKCU keys are read or written) and map customInstallMode's page-PRE Abort
          // to Return (because SilentInstall silent runs inside a Section where NSIS Abort terminates the Section).
          const scratchRuntimeInclude = path.join(tmpDir, "runtime-installer.nsh");
          writeFileSync(
            scratchRuntimeInclude,
            nsisInstallerScript({ app: "photos" })
              .replaceAll(
                'ReadRegStr $R1 SHELL_CONTEXT "${UNINSTALL_REGISTRY_KEY}" UninstallString',
                "StrCpy $R1 $simulatedUninstallString",
              )
              .replace(
                "      !insertmacro minnexApplyDefaultInstDir\n      Abort",
                '      !insertmacro minnexApplyDefaultInstDir\n      StrCpy $modeAborted "1"\n      Return',
              )
              .replace(
                "      !insertmacro minnexApplyDefaultInstDir\r\n      Abort",
                '      !insertmacro minnexApplyDefaultInstDir\r\n      StrCpy $modeAborted "1"\r\n      Return',
              ),
            "utf8",
          );
          const installUtilText = readFileSync(path.join(nsisIncludeDir, "installUtil.nsh"), "utf8");
          const getInQuotesFn = installUtilText.slice(
            installUtilText.indexOf("Function GetInQuotes"),
            installUtilText.indexOf("!macroend", installUtilText.indexOf("!macro GetInQuotes")) + "!macroend".length,
          );

          const runtimeHarness = [
            "Unicode true",
            "SilentInstall silent",
            "RequestExecutionLevel user",
            `OutFile "${runtimeExe}"`,
            '!include "LogicLib.nsh"',
            `!addincludedir "${nsisIncludeDir}"`,
            '!include "StrContains.nsh"',
            '!define PRODUCT_NAME "Minnex Photos"',
            '!define APP_FILENAME "MinnexPhotos"',
            '!define APP_EXECUTABLE_FILENAME "MinnexPhotos.exe"',
            '!define UNINSTALL_REGISTRY_KEY "Software\\MinnexScratchUnused"',
            "!define allowToChangeInstallationDirectory",
            "Var perUserInstallationFolder",
            "Var hasPerMachineInstallation",
            "Var hasPerUserInstallation",
            "Var isForceCurrentInstall",
            "Var simulatedDParam",
            "Var simulatedUninstallString",
            "Var modeAborted",
            "Var reportHandle",
            'LangString uninstallFailed 1033 "Uninstall failed"',
            "!macro GetDParameter outVar",
            "  StrCpy ${outVar} $simulatedDParam",
            "!macroend",
            "!macro setInstallModePerUser",
            '  ${if} $perUserInstallationFolder != ""',
            "    StrCpy $INSTDIR $perUserInstallationFolder",
            "  ${else}",
            `    StrCpy $INSTDIR "${fakeLocalAppData}\\Programs\\\${APP_FILENAME}"`,
            "  ${endIf}",
            "  !insertmacro GetDParameter $R0",
            '  ${If} $R0 != ""',
            "    StrCpy $INSTDIR $R0",
            "  ${EndIf}",
            "!macroend",
            getInQuotesFn,
            "!define MUI_PAGE_CUSTOMFUNCTION_PRE instFilesPre",
            "Function instFilesPre",
            '  ${StrContains} $0 "${APP_FILENAME}" $INSTDIR',
            '  ${If} $0 == ""',
            '    StrCpy $INSTDIR "$INSTDIR\\${APP_FILENAME}"',
            "  ${EndIf}",
            "FunctionEnd",
            `!include "${scratchRuntimeInclude}"`,
            "!insertmacro customPageAfterChangeDir",
            "Function runInstallModePagePre",
            '  StrCpy $modeAborted "0"',
            "  !insertmacro customInstallMode",
            '  StrCpy $modeAborted "fell-through"',
            "FunctionEnd",
            'Section "ObservePaths"',
            '  StrCpy $isForceCurrentInstall "0"',
            `  FileOpen $reportHandle "${reportPath}" w`,
            "  ; Case 1: fresh GUI install (customInit -> customInstallMode -> minnexInstFilesPre)",
            '  StrCpy $perUserInstallationFolder ""',
            '  StrCpy $simulatedDParam ""',
            "  !insertmacro customInit",
            "  Call runInstallModePagePre",
            "  Call ${MUI_PAGE_CUSTOMFUNCTION_PRE}",
            '  FileWrite $reportHandle "fresh=$INSTDIR|aborted=$modeAborted|perMachine=$hasPerMachineInstallation|perUser=$hasPerUserInstallation|forceCurrent=$isForceCurrentInstall$\\r$\\n"',
            "  ; Case 2: trailing backslash on zero-space folder is preserved without appending \\MinnexPhotos",
            '  StrCpy $INSTDIR "$LOCALAPPDATA\\Minnex\\Programs\\Photos\\"',
            "  Call ${MUI_PAGE_CUSTOMFUNCTION_PRE}",
            '  FileWrite $reportHandle "trailing=$INSTDIR$\\r$\\n"',
            "  ; Case 3: arbitrary parent folder chosen via Browse... delegates to instFilesPre",
            `  StrCpy $INSTDIR "${path.join(tmpDir, "CustomParent")}"`,
            "  Call ${MUI_PAGE_CUSTOMFUNCTION_PRE}",
            '  FileWrite $reportHandle "custom=$INSTDIR$\\r$\\n"',
            "  ; Case 4: existing HKCU InstallLocation upgrade path is preserved",
            `  StrCpy $perUserInstallationFolder "${path.join(tmpDir, "ExistingInstall")}"`,
            '  StrCpy $simulatedDParam ""',
            "  !insertmacro customInit",
            "  Call runInstallModePagePre",
            '  FileWrite $reportHandle "upgrade=$INSTDIR$\\r$\\n"',
            "  ; Case 5: explicit /D= override path is preserved",
            '  StrCpy $perUserInstallationFolder ""',
            `  StrCpy $simulatedDParam "${path.join(tmpDir, "CliOverride")}"`,
            "  !insertmacro customInit",
            "  Call runInstallModePagePre",
            '  FileWrite $reportHandle "override=$INSTDIR$\\r$\\n"',
            "  ; Case 6: stale UninstallString whose executable was already deleted continues cleanly",
            `  StrCpy $simulatedUninstallString '"${missingUninstaller}" /currentuser'`,
            "  StrCpy $R0 2",
            "  SetErrors",
            "  !insertmacro customUnInstallCheck",
            '  FileWrite $reportHandle "staleRecovered=yes$\\r$\\n"',
            "  FileClose $reportHandle",
            "  ; Case 7 (negative): existing uninstaller returning non-zero exit code exits with error level 2",
            `  StrCpy $simulatedUninstallString '"${existingUninstaller}" /currentuser'`,
            "  ClearErrors",
            "  StrCpy $R0 5",
            "  !insertmacro customUnInstallCheck",
            `  FileOpen $reportHandle "${reportPath}" a`,
            '  FileWrite $reportHandle "shouldNotReachAfterQuit=bad$\\r$\\n"',
            "  FileClose $reportHandle",
            "SectionEnd",
          ].join("\r\n");
          writeFileSync(runtimeHarnessPath, runtimeHarness, "utf8");

          const runtimeCompile = spawnSync(MAKENSIS_BIN!, ["-WX", runtimeHarnessPath], { encoding: "utf8" });
          expect(runtimeCompile.status, `${runtimeCompile.stdout}\n${runtimeCompile.stderr}`).toBe(0);

          const runResult = spawnSync(runtimeExe, ["/S"], { encoding: "utf8", shell: false });
          expect(runResult.status).toBe(2);
          const reportLines = readFileSync(reportPath, "utf8").trim().split(/\r?\n/);
          const observed = Object.fromEntries(
            reportLines.map((line) => {
              const eq = line.indexOf("=");
              return [line.slice(0, eq), line.slice(eq + 1)];
            }),
          );

          expect(observed.fresh).toMatch(/\\Minnex\\Programs\\Photos\|aborted=1\|perMachine=0\|perUser=1\|forceCurrent=0$/);
          expect(observed.fresh).not.toContain("\\MinnexPhotos|");
          expect(observed.trailing).toMatch(/\\Minnex\\Programs\\Photos\\?$/);
          expect(observed.trailing).not.toContain("\\MinnexPhotos");
          expect(observed.custom).toBe(path.join(tmpDir, "CustomParent", "MinnexPhotos"));
          expect(observed.upgrade).toBe(path.join(tmpDir, "ExistingInstall"));
          expect(observed.override).toBe(path.join(tmpDir, "CliOverride"));
          expect(observed.staleRecovered).toBe("yes");
          expect(observed.shouldNotReachAfterQuit).toBeUndefined();
        }
      } finally {
        rmSync(tmpDir, { recursive: true, force: true });
      }
    },
    60_000,
  );

  it("derives spaced .app bundle names in electron-builder AppInfo matching productName and CFBundleDisplayName", () => {
    const req = createRequire(path.join(REPO_ROOT, "packages", "desktop", "examples", "hello", "package.json"));
    const { AppInfo } = req("electron-builder") as {
      AppInfo: new (info: Record<string, unknown>, buildVersion: unknown, platformOptions: Record<string, unknown>, normalizeNfd: boolean) => {
        productFilename: string;
        productName: string;
      };
    };

    const photosConfig = builderConfig({ app: "photos", productName: "Minnex Photos", files: ["main.mjs"] }) as Record<string, any>;
    const photosInfo = new AppInfo(
      { config: photosConfig, metadata: { name: "minnex-photos", version: "1.0.0" } },
      undefined,
      photosConfig.mac,
      true,
    );
    expect(`${photosInfo.productFilename}.app`).toBe("Minnex Photos.app");
    expect(photosInfo.productName).toBe("Minnex Photos");
    expect(photosConfig.mac.extendInfo.CFBundleDisplayName).toBe("Minnex Photos");

    const homeConfig = builderConfig({ app: "home", productName: "Minnex", files: ["main.mjs"] }) as Record<string, any>;
    const homeInfo = new AppInfo(
      { config: homeConfig, metadata: { name: "minnex-home", version: "1.0.0" } },
      undefined,
      homeConfig.mac,
      true,
    );
    expect(`${homeInfo.productFilename}.app`).toBe("Minnex.app");
    expect(homeInfo.productName).toBe("Minnex");
    expect(homeConfig.mac.extendInfo.CFBundleDisplayName).toBe("Minnex");
  });

  it("names CLI shims and executables consistently for home and non-home apps", () => {
    expect(cliShimName("home", "win32")).toBe("minnex.exe");
    expect(cliShimName("home", "linux")).toBe("minnex");
    expect(cliShimName("home", "darwin")).toBe("minnex");
    expect(cliShimName("photos", "win32")).toBe("minnex-photos.exe");
    expect(cliShimName("photos", "linux")).toBe("minnex-photos");

    expect(executableName({ app: "home", productName: "Minnex" }, "win32")).toBe("Minnex.exe");
    expect(executableName({ app: "home", productName: "Minnex" }, "darwin")).toBe("Minnex");
    expect(executableName({ app: "home", productName: "Minnex" }, "linux")).toBe("minnex");

    expect(windowsCliLauncherSource({ app: "home", executableName: "Minnex.exe", cliEntry: "cli.mjs" })).toContain('const string Program = "Minnex.exe";');
    expect(unixCliShim({ app: "home", executableName: "Minnex", cliEntry: "cli.mjs" }, "darwin")).toContain('exec "$here/../../MacOS/Minnex"');
    expect(unixCliShim({ app: "home", executableName: "minnex", cliEntry: "cli.mjs" }, "linux")).toContain('exec "$here/../../minnex"');
  });

  it("resolves zero-space packaged install directories across platforms", () => {
    const winProgram = path.win32.join("C:", "Local", "Minnex", "Programs", "Photos", "MinnexPhotos.exe");
    const winDir = path.win32.join("C:", "Local", "Minnex", "Programs", "Photos");
    expect(
      packagedInstallDirectory({
        packaged: true,
        platform: "win32",
        exePath: winProgram,
      }),
    ).toBe(winDir);
    expect(
      packagedInstallDirectory({
        packaged: true,
        platform: "darwin",
        exePath: "/Applications/Minnex Photos.app/Contents/MacOS/Minnex Photos",
      }),
    ).toBe("/Applications/Minnex Photos.app");
    expect(
      packagedInstallDirectory({
        packaged: true,
        platform: "darwin",
        exePath: "/Applications/Minnex.app/Contents/MacOS/Minnex",
      }),
    ).toBe("/Applications/Minnex.app");
    expect(
      packagedInstallDirectory({
        packaged: true,
        platform: "linux",
        exePath: "/opt/minnex/photos/minnex-photos",
      }),
    ).toBe("/opt/minnex/photos");
  });

  it("rejects spaces, traversal, and invalid identifiers in install paths and builder options", () => {
    expect(() => appFolderName({ app: "photos", installFolder: "Minnex Photos" })).toThrow(/no spaces/);
    expect(() => appFolderName({ app: "photos", installFolder: "../Photos" })).toThrow(/only ASCII letters/);
    expect(() => builderConfig({ app: "photos", productName: "Minnex Photos", installFolder: "Bad/Path", files: [] })).toThrow();
    expect(() => builderConfig({ app: "photos", productName: "Minnex Photos", linuxExecutableName: "minnex photos", files: [] })).toThrow();
    expect(() => builderConfig({ app: "photos", productName: "Minnex Photos", linuxExecutableName: "../evil", files: [] })).toThrow();
    expect(() => builderConfig({ app: "photos", productName: "Minnex Photos", arch: "ia32" as never, files: [] })).toThrow(/Unsupported architecture/);
    expect(() => builderConfig({ app: "photos", productName: "Minnex Photos", arch: [], files: [] })).toThrow(/At least one/);
    expect(() => builderConfig({ app: "photos", productName: "Minnex Photos", linuxFormats: ["snap" as never], files: [] })).toThrow(/Unsupported Linux format/);
    expect(() => builderConfig({ app: "photos", productName: "Minnex Photos", linuxFormats: [], files: [] })).toThrow(/At least one Linux format/);
  });
});

describe("six-architecture target matrix and four Linux formats", () => {
  it("validates all six targets across builder, pack, services, and fetch-electron", () => {
    expect(DESKTOP_TARGETS).toEqual(["win-x64", "win-arm64", "osx-arm64", "osx-x64", "linux-x64", "linux-arm64"]);
    expect(LINUX_FORMATS).toEqual(["AppImage", "deb", "rpm", "pacman"]);

    expect(parseDesktopTarget("win-x64")).toEqual({ target: "win-x64", platform: "win32", arch: "x64" });
    expect(parseDesktopTarget("win-arm64")).toEqual({ target: "win-arm64", platform: "win32", arch: "arm64" });
    expect(parseDesktopTarget("osx-arm64")).toEqual({ target: "osx-arm64", platform: "darwin", arch: "arm64" });
    expect(parseDesktopTarget("osx-x64")).toEqual({ target: "osx-x64", platform: "darwin", arch: "x64" });
    expect(parseDesktopTarget("linux-x64")).toEqual({ target: "linux-x64", platform: "linux", arch: "x64" });
    expect(parseDesktopTarget("linux-arm64")).toEqual({ target: "linux-arm64", platform: "linux", arch: "arm64" });

    for (const [platform, arch, expected] of [
      ["win32", "x64", "win-x64"],
      ["win32", "arm64", "win-arm64"],
      ["darwin", "arm64", "osx-arm64"],
      ["darwin", "x64", "osx-x64"],
      ["linux", "x64", "linux-x64"],
      ["linux", "arm64", "linux-arm64"],
    ] as const) {
      expect(serviceTarget(platform, arch)).toBe(expected);
      expect(resolvePackTarget({ target: expected }, platform, arch)).toEqual({ target: expected, arch });
    }

    // Apple silicon macOS building osx-x64 cross-arch target is allowed.
    expect(resolvePackTarget({ target: "osx-x64" }, "darwin", "arm64")).toEqual({ target: "osx-x64", arch: "x64" });
    expect(resolvePackTarget({ arch: "x64" }, "darwin", "arm64")).toEqual({ target: "osx-x64", arch: "x64" });

    // Negative: unsupported arches, targets, platforms, and mismatched target/host or target/arch fail loudly.
    expect(() => parseBuildArch("ia32")).toThrow(/Unsupported architecture/);
    expect(() => parseDesktopTarget("freebsd-x64")).toThrow(/Unsupported target/);
    expect(() => parseDesktopTarget("win-ia32")).toThrow(/Unsupported target/);
    expect(() => resolvePackTarget({ target: "win-x64" }, "linux", "x64")).toThrow(/requires win32/);
    expect(() => resolvePackTarget({ target: "linux-x64", arch: "arm64" }, "linux", "x64")).toThrow(/disagrees/);
    expect(() => electronExecutablePath("freebsd")).toThrow(/Unsupported Electron platform/);
  });

  it("narrows builderConfig cleanly to a single target arch when requested", () => {
    const arm64 = builderConfig({ app: "photos", productName: "Minnex Photos", files: ["main.mjs"], arch: "arm64" }) as Record<string, any>;
    expect(arm64.win.target).toEqual([{ target: "nsis", arch: ["arm64"] }]);
    expect(arm64.mac.target).toEqual([{ target: "dmg", arch: ["arm64"] }]);
    expect(arm64.linux.target).toEqual([
      { target: "AppImage", arch: ["arm64"] },
      { target: "deb", arch: ["arm64"] },
      { target: "rpm", arch: ["arm64"] },
      { target: "pacman", arch: ["arm64"] },
    ]);
    expect(arm64.pacman).toMatchObject({
      packageName: "minnex-photos",
      compression: "zstd",
      artifactName: "Minnex.Photos-${version}-linux-arm64.pkg.tar.zst",
    });
    expect(arm64.rpm).toMatchObject({
      packageName: "minnex-photos",
      artifactName: "Minnex.Photos-${version}-linux-arm64.rpm",
    });
  });

  it("matches all six targets and all four Linux formats in artifactPattern and rejects invalid names", () => {
    const pat = artifactPattern("Minnex.Photos");
    const valid = [
      "Minnex.Photos-1.2.3-windows-x64.exe",
      "Minnex.Photos-1.2.3-windows-arm64.exe",
      "Minnex.Photos-1.2.3-macos-arm64.dmg",
      "Minnex.Photos-1.2.3-macos-x64.dmg",
      "Minnex.Photos-1.2.3-linux-x64.AppImage",
      "Minnex.Photos-1.2.3-linux-arm64.AppImage",
      "Minnex.Photos-1.2.3-linux-x64.deb",
      "Minnex.Photos-1.2.3-linux-arm64.deb",
      "Minnex.Photos-1.2.3-linux-x64.rpm",
      "Minnex.Photos-1.2.3-linux-arm64.rpm",
      "Minnex.Photos-1.2.3-linux-x64.pkg.tar.zst",
      "Minnex.Photos-1.2.3-linux-arm64.pkg.tar.zst",
      "Minnex.Photos-1.2.3-rc.1-linux-arm64.pkg.tar.zst",
    ];
    for (const name of valid) expect(pat.test(name), name).toBe(true);

    const invalid = [
      "Minnex.Photos-1.2.3-linux-x86_64.AppImage",
      "Minnex.Photos-1.2.3-linux-amd64.deb",
      "Minnex.Photos-1.2.3-linux-aarch64.rpm",
      "Minnex.Photos-1.2.3-linux-ia32.deb",
      "Minnex.Photos-1.2.3-freebsd-x64.deb",
      "Minnex.Photos-1.2.3-linux-x64.tar.gz",
      "Minnex.Photos-1.2.3-linux-x64.pacman",
    ];
    for (const name of invalid) expect(pat.test(name), name).toBe(false);
    expect(() => artifactPattern("../bad")).toThrow(/artifact base/);
  });

  it("normalizes x86_64, amd64, and aarch64 across all four Linux formats and merges 6-target checksums", async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "minnex-six-targets-"));
    const inputs: Array<[string, string]> = [
      ["Minnex.Photos-1.0.0-windows-x64.exe", "win-x64"],
      ["Minnex.Photos-1.0.0-windows-arm64.exe", "win-arm64"],
      ["Minnex.Photos-1.0.0-macos-arm64.dmg", "mac-arm64"],
      ["Minnex.Photos-1.0.0-macos-x64.dmg", "mac-x64"],
      ["Minnex.Photos-1.0.0-linux-x86_64.AppImage", "lin-x64-appimage"],
      ["Minnex.Photos-1.0.0-linux-amd64.deb", "lin-x64-deb"],
      ["Minnex.Photos-1.0.0-linux-x86_64.rpm", "lin-x64-rpm"],
      ["Minnex.Photos-1.0.0-linux-x86_64.pkg.tar.zst", "lin-x64-pkg"],
      ["Minnex.Photos-1.0.0-linux-aarch64.AppImage", "lin-arm64-appimage"],
      ["Minnex.Photos-1.0.0-linux-arm64.deb", "lin-arm64-deb"],
      ["Minnex.Photos-1.0.0-linux-aarch64.rpm", "lin-arm64-rpm"],
      ["Minnex.Photos-1.0.0-linux-aarch64.pkg.tar.zst", "lin-arm64-pkg"],
    ];
    for (const [name, content] of inputs) writeFileSync(path.join(dir, name), content);

    const renamed = normalizeLinuxArtifactNames(dir, "Minnex.Photos");
    expect(renamed).toEqual([
      { from: "Minnex.Photos-1.0.0-linux-aarch64.AppImage", to: "Minnex.Photos-1.0.0-linux-arm64.AppImage" },
      { from: "Minnex.Photos-1.0.0-linux-aarch64.pkg.tar.zst", to: "Minnex.Photos-1.0.0-linux-arm64.pkg.tar.zst" },
      { from: "Minnex.Photos-1.0.0-linux-aarch64.rpm", to: "Minnex.Photos-1.0.0-linux-arm64.rpm" },
      { from: "Minnex.Photos-1.0.0-linux-amd64.deb", to: "Minnex.Photos-1.0.0-linux-x64.deb" },
      { from: "Minnex.Photos-1.0.0-linux-x86_64.AppImage", to: "Minnex.Photos-1.0.0-linux-x64.AppImage" },
      { from: "Minnex.Photos-1.0.0-linux-x86_64.pkg.tar.zst", to: "Minnex.Photos-1.0.0-linux-x64.pkg.tar.zst" },
      { from: "Minnex.Photos-1.0.0-linux-x86_64.rpm", to: "Minnex.Photos-1.0.0-linux-x64.rpm" },
    ]);

    const sums = writeChecksums(dir, "Minnex.Photos");
    expect(sums.names).toHaveLength(12);

    // Split into per-target SHA256SUMS-<os>-<arch>.txt partials and verify mergeBuilderChecksums.
    const groups: Record<string, string[]> = {
      "windows-x64": [],
      "windows-arm64": [],
      "macos-arm64": [],
      "macos-x64": [],
      "linux-x64": [],
      "linux-arm64": [],
    };
    for (const line of readFileSync(sums.outputPath, "utf8").trim().split("\n")) {
      for (const key of Object.keys(groups)) {
        if (line.includes(`-${key}.`)) groups[key]!.push(line);
      }
    }
    for (const [key, lines] of Object.entries(groups)) {
      expect(lines.length).toBeGreaterThan(0);
      writeFileSync(path.join(dir, `SHA256SUMS-${key}.txt`), `${lines.join("\n")}\n`);
    }

    const merged = await mergeBuilderChecksums(dir, "Minnex.Photos");
    expect(merged.names).toHaveLength(12);

    // Negative: traversal and collision are refused.
    expect(() => normalizeLinuxArtifactNames("../outside", "Minnex.Photos")).toThrow(/\.\./);
    writeFileSync(path.join(dir, "Minnex.Photos-1.0.0-linux-x86_64.rpm"), "dup");
    expect(() => normalizeLinuxArtifactNames(dir, "Minnex.Photos")).toThrow(/exists/);
  });

  it.runIf(process.platform !== "win32")("refuses symlinks during Linux artifact normalization", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "minnex-norm-symlink-"));
    const outside = mkdtempSync(path.join(os.tmpdir(), "minnex-outside-"));
    const target = path.join(outside, "real.rpm");
    writeFileSync(target, "outside");
    symlinkSync(target, path.join(dir, "Minnex.Photos-1.0.0-linux-x86_64.rpm"));
    expect(() => normalizeLinuxArtifactNames(dir, "Minnex.Photos")).toThrow(/symbolic links/);
  });

  it("handles arch-specific Linux update files and merges Windows x64 + arm64 update manifests", () => {
    expect(updateFileName("1.0.0", "linux", "x64")).toBe("latest-linux.yml");
    expect(updateFileName("1.0.0", "linux", "arm64")).toBe("latest-linux-arm64.yml");
    expect(updateFileName("1.0.0-rc.2", "linux", "arm64")).toBe("rc-linux-arm64.yml");
    expect(updateFileName("1.0.0", "win32", "arm64")).toBe("latest.yml");

    const dir = mkdtempSync(path.join(os.tmpdir(), "minnex-arm64-upd-"));
    const appimage = Buffer.from("arm64-appimage");
    const sha512 = createHash("sha512").update(appimage).digest("base64");
    writeFileSync(path.join(dir, "Minnex.Photos-1.0.0-linux-arm64.AppImage"), appimage);
    writeFileSync(
      path.join(dir, "latest-linux-arm64.yml"),
      `version: 1.0.0\nfiles:\n  - url: Minnex.Photos-1.0.0-linux-arm64.AppImage\n    sha512: ${sha512}\n    size: ${appimage.length}\n`,
    );
    expect(checkUpdateFiles(dir, "1.0.0", "linux", "arm64")).toEqual(["latest-linux-arm64.yml"]);

    const x64Yml = `version: 1.0.0\nfiles:\n  - url: Minnex.Photos-1.0.0-windows-x64.exe\n    sha512: AAA\n    size: 100\npath: Minnex.Photos-1.0.0-windows-x64.exe\nsha512: AAA\nreleaseDate: '2026-12-15T00:00:00.000Z'\n`;
    const arm64Yml = `version: 1.0.0\nfiles:\n  - url: Minnex.Photos-1.0.0-windows-arm64.exe\n    sha512: BBB\n    size: 200\npath: Minnex.Photos-1.0.0-windows-arm64.exe\nsha512: BBB\nreleaseDate: '2026-12-15T00:00:00.000Z'\n`;
    const merged = mergeUpdateFiles([arm64Yml, x64Yml], "1.0.0");
    expect(merged).toContain("url: Minnex.Photos-1.0.0-windows-arm64.exe");
    expect(merged).toContain("url: Minnex.Photos-1.0.0-windows-x64.exe");
    expect(merged).toContain("path: Minnex.Photos-1.0.0-windows-x64.exe");

    // Negative: mismatched version, conflicting digest, or path traversal URL.
    expect(() => mergeUpdateFiles([x64Yml, arm64Yml], "1.0.1")).toThrow(/disagree on version/);
    expect(() => mergeUpdateFiles([x64Yml, x64Yml.replace(/AAA/g, "CCC")], "1.0.0")).toThrow(/Conflicting sha512/);
    expect(() => mergeUpdateFiles([x64Yml.replace("Minnex.Photos-1.0.0-windows-x64.exe", "../escape.exe")], "1.0.0")).toThrow(/outside the release/);
  });

  it("prefers .zip over .dmg for macOS top-level path in mergeUpdateFiles and exposes atomic CLI merge-update-files", async () => {
    const macArm64Yml = [
      "version: 1.0.0",
      "files:",
      "  - url: Minnex.Study-1.0.0-macos-arm64.zip",
      "    sha512: ARM64_ZIP_SHA512",
      "    size: 91000000",
      "    blockMapSize: 96000",
      "  - url: Minnex.Study-1.0.0-macos-arm64.dmg",
      "    sha512: ARM64_DMG_SHA512",
      "    size: 95000000",
      "path: Minnex.Study-1.0.0-macos-arm64.zip",
      "sha512: ARM64_ZIP_SHA512",
      "releaseDate: '2027-01-02T00:00:00.000Z'",
      "",
    ].join("\n");
    const macX64Yml = [
      "version: 1.0.0",
      "files:",
      "  - url: Minnex.Study-1.0.0-macos-x64.zip",
      "    sha512: X64_ZIP_SHA512",
      "    size: 93000000",
      "    blockMapSize: 98000",
      "  - url: Minnex.Study-1.0.0-macos-x64.dmg",
      "    sha512: X64_DMG_SHA512",
      "    size: 97000000",
      "path: Minnex.Study-1.0.0-macos-x64.zip",
      "sha512: X64_ZIP_SHA512",
      "releaseDate: '2027-01-02T00:00:00.000Z'",
      "",
    ].join("\n");

    // Both arm64 + x64: even though .dmg sorts alphabetically before .zip, top-level path MUST be -x64.zip for Squirrel.Mac!
    const mergedMac = mergeUpdateFiles([macArm64Yml, macX64Yml], "1.0.0");
    expect(mergedMac).toContain("url: Minnex.Study-1.0.0-macos-arm64.dmg");
    expect(mergedMac).toContain("url: Minnex.Study-1.0.0-macos-arm64.zip");
    expect(mergedMac).toContain("url: Minnex.Study-1.0.0-macos-x64.dmg");
    expect(mergedMac).toContain("url: Minnex.Study-1.0.0-macos-x64.zip");
    expect(mergedMac).toContain("blockMapSize: 98000");
    expect(mergedMac).toContain("\npath: Minnex.Study-1.0.0-macos-x64.zip\nsha512: X64_ZIP_SHA512\n");

    // Single-arch arm64 macOS (.dmg + .zip): top-level path MUST still be -arm64.zip (not .dmg)!
    const mergedArmOnly = mergeUpdateFiles([macArm64Yml], "1.0.0");
    expect(mergedArmOnly).toContain("\npath: Minnex.Study-1.0.0-macos-arm64.zip\nsha512: ARM64_ZIP_SHA512\n");

    // CLI merge-update-files writes atomically and preserves existing file on error.
    const dir = mkdtempSync(path.join(os.tmpdir(), "minnex-merge-cli-"));
    const armFile = path.join(dir, "arm64-latest-mac.yml");
    const x64File = path.join(dir, "x64-latest-mac.yml");
    const outFile = path.join(dir, "out", "latest-mac.yml");
    writeFileSync(armFile, macArm64Yml);
    writeFileSync(x64File, macX64Yml);

    expect(await cliMain(["merge-update-files", "--out", outFile, "--version", "1.0.0", armFile, x64File])).toBe(0);
    expect(readFileSync(outFile, "utf8")).toBe(mergedMac);
    expect(readdirSync(path.dirname(outFile))).toEqual(["latest-mac.yml"]);

    // Failing merge leaves existing outFile untouched and leaves zero .tmp files.
    expect(await cliMain(["merge-update-files", "--out", outFile, "--version", "9.9.9", armFile, x64File])).toBe(1);
    expect(readFileSync(outFile, "utf8")).toBe(mergedMac);
    expect(readdirSync(path.dirname(outFile))).toEqual(["latest-mac.yml"]);
  });
});

describe("Linux Wayland defaults, /opt/minnex/<app> FPM rewriting, and PKGBUILD", () => {
  it("rewrites FPM args and .desktop entries to /opt/minnex/<app> with Wayland flags and exact rpm/pacman arches", () => {
    const rawDesktop = [
      "[Desktop Entry]",
      "Name=Minnex Photos",
      'Exec="/opt/Minnex Photos/minnex-photos" --ozone-platform-hint=auto %U',
      "Terminal=false",
      "Type=Application",
      "Icon=minnex-photos",
      "StartupWMClass=Minnex Photos",
      "",
    ].join("\n");

    const rpmResult = rewriteLinuxFpmOptions(
      ["--architecture", "amd64", "--package", "/tmp/Minnex.Photos-1.0.0-linux-x86_64.rpm", "/tmp/linux-unpacked/=/opt/Minnex Photos"],
      rawDesktop,
      { app: "photos" },
    );
    expect(rpmResult.args).toEqual([
      "--architecture",
      "x86_64",
      "--package",
      "/tmp/Minnex.Photos-1.0.0-linux-x86_64.rpm",
      "/tmp/linux-unpacked/=/opt/minnex/photos",
    ]);
    expect(rpmResult.desktopText).toContain(`Exec=/opt/minnex/photos/minnex-photos ${WAYLAND_OZONE_FLAG} %U`);
    expect(rpmResult.desktopText).toContain("StartupWMClass=minnex-photos");

    const pacmanArm64 = rewriteLinuxFpmOptions(
      ["--architecture", "arm64", "--package", "/tmp/Minnex.Photos-1.0.0-linux-aarch64.pkg.tar.zst", "/tmp/linux-arm64-unpacked/=/opt/Minnex Photos"],
      "[Desktop Entry]\nName=Minnex\nExec=/opt/Minnex/minnex %U\n",
      { app: "home" },
    );
    expect(pacmanArm64.args[1]).toBe("aarch64");
    expect(pacmanArm64.args[4]).toBe("/tmp/linux-arm64-unpacked/=/opt/minnex/home");
    expect(pacmanArm64.desktopText).toContain(`Exec=/opt/minnex/home/minnex ${WAYLAND_OZONE_FLAG} %U`);
    expect(pacmanArm64.desktopText).toContain("StartupWMClass=minnex-home");

    const debWithLicense = rewriteLinuxFpmOptions(
      ["--package", "/tmp/Minnex.Photos-1.0.0-linux-amd64.deb", "--license", "unknown", "/tmp/linux-unpacked/=/opt/Minnex Photos"],
      rawDesktop,
      { app: "photos", license: "AGPL-3.0-or-later" },
    );
    expect(debWithLicense.args).toEqual([
      "--package",
      "/tmp/Minnex.Photos-1.0.0-linux-amd64.deb",
      "--license",
      "AGPL-3.0-or-later",
      "/tmp/linux-unpacked/=/opt/minnex/photos",
    ]);

    const debConfig = builderConfig({
      app: "photos",
      productName: "Minnex Photos",
      linuxCategory: "Graphics",
      license: "AGPL-3.0-or-later",
      files: ["main.mjs"],
    }) as Record<string, any>;
    expect(debConfig.linux.category).toBe("Graphics");
    expect(debConfig.deb.packageCategory).toBe("graphics");
    expect(debConfig.rpm.packageCategory).toBe("Graphics");
    expect(debConfig.extraMetadata.license).toBe("AGPL-3.0-or-later");
  });

  it("emits Linux post-install, post-remove, and AppArmor scripts for /opt/minnex/<app> without FPM macro collisions", () => {
    for (const [app, execName] of [
      ["photos", "minnex-photos"],
      ["home", "minnex"],
    ] as const) {
      const postInstall = linuxAfterInstallScript({ app });
      const postRemove = linuxAfterRemoveScript({ app });
      const appArmor = linuxAppArmorProfile({ app });
      expect(postInstall).toContain(`/opt/minnex/${app}/${execName}`);
      expect(postInstall).toContain(`/usr/bin/${execName}`);
      expect(postRemove).toContain(`/opt/minnex/${app}/${execName}`);
      expect(postRemove).toContain(`/usr/bin/${execName}`);
      expect(appArmor).toContain(`profile "${execName}" "/opt/minnex/${app}/${execName}"`);
      // Ensure no ${alpha} shell braces that FpmTarget's template replacer would mistake for undefined macros.
      expect(postInstall).not.toMatch(/\$\{[a-zA-Z]+\}/);
      expect(postRemove).not.toMatch(/\$\{[a-zA-Z]+\}/);
      expect(appArmor).not.toMatch(/\$\{[a-zA-Z]+\}/);
    }
  });

  it("generates a deterministic PKGBUILD matching release .pkg.tar.zst SHA-256 digests and rejects malformed inputs", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "minnex-pkgbuild-"));
    const x64Name = "Minnex.Photos-1.2.3-rc.1-linux-x64.pkg.tar.zst";
    const arm64Name = "Minnex.Photos-1.2.3-rc.1-linux-arm64.pkg.tar.zst";
    writeFileSync(path.join(dir, x64Name), "zstd-x64-bytes");
    writeFileSync(path.join(dir, arm64Name), "zstd-arm64-bytes");
    const x64Hash = hashFileSync(path.join(dir, x64Name));
    const arm64Hash = hashFileSync(path.join(dir, arm64Name));

    const written = writePkgbuild(dir, {
      app: "photos",
      productName: "Minnex Photos",
      version: "1.2.3-rc.1",
      description: "Local-first photo library",
      homepage: "https://minnex.app/photos",
      license: "MIT",
      artifactBase: "Minnex.Photos",
      releaseUrlBase: "https://example.test/releases/download/v1.2.3-rc.1",
    });
    expect(written.arches).toEqual(["x64", "arm64"]);

    const first = readFileSync(written.outputPath, "utf8");
    const second = generatePkgbuild({
      app: "photos",
      productName: "Minnex Photos",
      version: "1.2.3-rc.1",
      description: "Local-first photo library",
      homepage: "https://minnex.app/photos",
      license: "MIT",
      artifactBase: "Minnex.Photos",
      releaseUrlBase: "https://example.test/releases/download/v1.2.3-rc.1",
      artifacts: {
        x64: { filename: x64Name, sha256: x64Hash },
        arm64: { filename: arm64Name, sha256: arm64Hash },
      },
    });
    expect(first).toBe(second);
    expect(first).toContain("pkgname=minnex-photos-bin");
    expect(first).toContain("pkgver=1.2.3_rc.1");
    expect(first).toContain("arch=('x86_64' 'aarch64')");
    expect(first).toContain(`sha256sums_x86_64=('${x64Hash}')`);
    expect(first).toContain(`sha256sums_aarch64=('${arm64Hash}')`);
    expect(first).toContain('ln -sf "/opt/minnex/photos/minnex-photos" "$pkgdir/usr/bin/minnex-photos"');

    // Negative: missing artifacts, non-https URL, invalid sha256, traversal filename, newline injection.
    const validBase = {
      app: "photos",
      productName: "Minnex Photos",
      version: "1.2.3",
      description: "Local-first photo library",
      homepage: "https://minnex.app/photos",
      artifactBase: "Minnex.Photos",
      releaseUrlBase: "https://example.test/releases/download/v1.2.3",
      artifacts: {
        x64: { filename: "Minnex.Photos-1.2.3-linux-x64.pkg.tar.zst", sha256: "a".repeat(64) },
      },
    };
    expect(() => generatePkgbuild({ ...validBase, artifacts: {} })).toThrow(/At least one/);
    expect(() => generatePkgbuild({ ...validBase, homepage: "http://example.test" })).toThrow(/https/);
    expect(() => generatePkgbuild({ ...validBase, releaseUrlBase: "file:///tmp/release" })).toThrow(/https/);
    expect(() => generatePkgbuild({ ...validBase, description: "ok\nrm -rf /" })).toThrow(/single line/);
    expect(() =>
      generatePkgbuild({
        ...validBase,
        artifacts: { x64: { filename: "Minnex.Photos-1.2.3-linux-x64.pkg.tar.zst", sha256: "not-a-hash" } },
      }),
    ).toThrow(/64-character/);
    expect(() =>
      generatePkgbuild({
        ...validBase,
        artifacts: { x64: { filename: "../Minnex.Photos-1.2.3-linux-x64.pkg.tar.zst", sha256: "a".repeat(64) } },
      }),
    ).toThrow(/Invalid x64 artifact filename/);
    expect(() =>
      generatePkgbuild({
        ...validBase,
        artifacts: { x64: { filename: "Minnex.Photos-1.2.3-linux-arm64.pkg.tar.zst", sha256: "a".repeat(64) } },
      }),
    ).toThrow(/linux-x64 \.pkg\.tar\.zst/);
  });
});

describe("CI runner profiles and multi-distro workflow checks", () => {
  it("resolves github, avrea, and blacksmith runner profiles across all five slots and six targets", () => {
    expect(RUNNER_PROFILES).toEqual(["github", "avrea", "blacksmith"]);

    const gh = resolveRunnerProfile("github");
    expect(gh.slots).toEqual({
      "linux-x64": "ubuntu-24.04",
      "linux-arm64": "ubuntu-24.04-arm",
      "win-x64": "windows-2025",
      "win-arm64": "windows-11-arm",
      "macos-arm64": "macos-15",
    });
    expect(gh.buildMatrix.include.map((e) => e.target)).toEqual(["linux-x64", "linux-arm64", "win-x64", "win-arm64", "osx-arm64", "osx-x64"]);
    expect(gh.buildMatrix.include.find((e) => e.id === "macos-x64")?.["runs-on"]).toBe("macos-15");

    const avrea = resolveRunnerProfile("avrea");
    expect(avrea.slots).toEqual({
      "linux-x64": "avrea-ubuntu-24.04-x64",
      "linux-arm64": "avrea-ubuntu-24.04-arm64",
      "win-x64": "avrea-windows-2025-x64",
      "win-arm64": "avrea-windows-11-arm64",
      "macos-arm64": "avrea-macos-15-arm64",
    });
    expect(avrea.smokeMatrix.include.find((e) => e.id === "linux-x64")?.["runs-on"]).toBe("ubuntu-24.04");

    const blacksmith = resolveRunnerProfile("blacksmith");
    expect(blacksmith.slots).toEqual({
      "linux-x64": "blacksmith-4vcpu-ubuntu-2404",
      "linux-arm64": "blacksmith-4vcpu-ubuntu-2404-arm",
      "win-x64": "blacksmith-4vcpu-windows-2025",
      "win-arm64": "windows-11-arm",
      "macos-arm64": "blacksmith-6vcpu-macos-15-arm64",
    });
    expect(blacksmith.buildMatrix.include.find((e) => e.id === "windows-arm64")?.["runs-on"]).toBe("windows-11-arm");

    // Self-hosted release Mac applies only to pushed release tags.
    expect(resolveRunnerProfile("github", { macosRunner: "self-hosted", isReleaseTag: false }).slots["macos-arm64"]).toBe("macos-15");
    expect(resolveRunnerProfile("github", { macosRunner: "self-hosted", isReleaseTag: true }).slots["macos-arm64"]).toEqual([
      "self-hosted",
      "macOS",
      "ARM64",
      "minnex-release",
    ]);

    // Negative: unsupported runner profile or macos-runner fails loudly.
    expect(() => resolveRunnerProfile("unknown-pool")).toThrow(/Unsupported runner profile/);
    expect(() => resolveRunnerProfile("github", { macosRunner: "custom" })).toThrow(/Unsupported macos-runner/);
  });

  it("launches macOS x64 smoke binaries under /usr/bin/arch -x86_64 on Apple silicon", () => {
    expect(smokeLaunchCommand("/Applications/MinnexHello.app/Contents/MacOS/MinnexHello", ["--flag"], { arch: "x64", platform: "darwin", hostArch: "arm64" })).toEqual({
      command: "/usr/bin/arch",
      args: ["-x86_64", "/Applications/MinnexHello.app/Contents/MacOS/MinnexHello", "--flag"],
    });
    expect(smokeLaunchCommand("/Applications/MinnexHello.app/Contents/MacOS/MinnexHello", ["--flag"], { arch: "arm64", platform: "darwin", hostArch: "arm64" })).toEqual({
      command: "/Applications/MinnexHello.app/Contents/MacOS/MinnexHello",
      args: ["--flag"],
    });
    expect(() => smokeLaunchCommand("/bin/app", [], { arch: "ia32", platform: "linux", hostArch: "x64" })).toThrow(/Unsupported architecture/);
  });

  it("wires RUNNER_PROFILE, six targets, and Fedora/Arch container smoke checks in desktop-release.yml", () => {
    const workflow = readFileSync(path.join(REPO_ROOT, ".github", "workflows", "desktop-release.yml"), "utf8");
    expect(workflow).toContain("vars.RUNNER_PROFILE");
    expect(workflow).toContain("github)");
    expect(workflow).toContain("avrea)");
    expect(workflow).toContain("blacksmith)");
    expect(workflow).toContain('win_arm64=\'"windows-11-arm"\'');
    expect(workflow).toContain("fedora:latest");
    expect(workflow).toContain("dnf install");
    expect(workflow).toContain("archlinux:latest");
    expect(workflow).toContain("pacman -U");
    expect(workflow).toContain("--ozone-platform-hint=auto");
    expect(workflow).toContain("StartupWMClass=minnex-");
    expect(workflow).toContain("/opt/minnex/");
    expect(workflow).toContain("PKGBUILD");
    expect(workflow).toContain("SHA256SUMS.txt");
  });
});

function parseBooleanPlistDict(xml: string): Record<string, boolean> {
  const withoutComments = xml.replace(/<!--[\s\S]*?-->/g, "").trim();
  expect(withoutComments).toMatch(/^<\?xml version="1\.0" encoding="UTF-8"\?>/);
  expect(withoutComments).toContain('<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"');
  const dictMatch = /^[\s\S]*<plist version="1\.0">\s*<dict>([\s\S]*)<\/dict>\s*<\/plist>$/.exec(withoutComments);
  if (!dictMatch) throw new Error("Malformed plist XML container.");
  const body = dictMatch[1]!;
  const entries: Record<string, boolean> = {};
  const pairPattern = /<key>([^<]+)<\/key>\s*<(true|false)\/>/g;
  let consumed = "";
  for (const match of body.matchAll(pairPattern)) {
    const key = match[1]!;
    if (Object.prototype.hasOwnProperty.call(entries, key)) {
      throw new Error(`Duplicate plist key: ${key}`);
    }
    entries[key] = match[2] === "true";
    consumed += match[0];
  }
  if (body.replace(pairPattern, "").trim() !== "") {
    throw new Error(`Unexpected plist content outside key/boolean pairs: ${body} (parsed ${consumed})`);
  }
  return entries;
}

describe("macOS Intel V8 entitlements and Linux OpenSSL 3 / ICU dependencies", () => {
  it("grants allow-jit and allow-unsigned-executable-memory in both macOS plists while omitting dyld environment variables", () => {
    const adhocConfig = builderConfig({ app: "photos", productName: "Minnex Photos", files: ["main.mjs"] }) as Record<string, any>;
    const signedConfig = builderConfig({
      app: "photos",
      productName: "Minnex Photos",
      files: ["main.mjs"],
      macIdentity: "Developer ID Application: Example Team (TEAMID1234)",
    }) as Record<string, any>;

    expect(adhocConfig.mac.entitlements).toBe(macEntitlements(undefined));
    expect(adhocConfig.mac.entitlements).toBe(macEntitlements("-"));
    expect(adhocConfig.mac.entitlementsInherit).toBe(adhocConfig.mac.entitlements);
    expect(signedConfig.mac.entitlements).toBe(macEntitlements("Developer ID Application: Example Team (TEAMID1234)"));
    expect(signedConfig.mac.entitlementsInherit).toBe(signedConfig.mac.entitlements);

    const adhocXml = readFileSync(adhocConfig.mac.entitlements, "utf8");
    const signedXml = readFileSync(signedConfig.mac.entitlements, "utf8");

    expect(parseBooleanPlistDict(adhocXml)).toEqual({
      "com.apple.security.cs.allow-jit": true,
      "com.apple.security.cs.allow-unsigned-executable-memory": true,
      "com.apple.security.cs.disable-library-validation": true,
    });
    expect(parseBooleanPlistDict(signedXml)).toEqual({
      "com.apple.security.cs.allow-jit": true,
      "com.apple.security.cs.allow-unsigned-executable-memory": true,
    });

    for (const xml of [adhocXml, signedXml]) {
      expect(xml).not.toContain("com.apple.security.cs.allow-dyld-environment-variables");
      expect(xml).not.toContain("allow-dyld-environment-variables");
      expect(xml).not.toContain("com.apple.security.cs.disable-executable-page-protection");
    }
  });

  it("includes OpenSSL 3 and ICU in default RPM/pacman dependencies and merges optional linuxDepends without dropping defaults", () => {
    expect(LINUX_RPM_DEPENDS).toContain("(openssl3-libs or openssl-libs < 1:4)");
    expect(LINUX_RPM_DEPENDS).toContain("libicu");
    expect(LINUX_PACMAN_DEPENDS).toContain("libssl.so=3-64");
    expect(LINUX_PACMAN_DEPENDS).not.toContain("openssl-3");
    expect(LINUX_PACMAN_DEPENDS).toContain("icu");
    expect(PACMAN_DEPEND_PATTERN.test("libssl.so=3-64")).toBe(true);

    // Negative case: omitting linuxDepends (or passing an empty object) preserves all existing defaults + OpenSSL 3 / ICU.
    const defaultConfig = builderConfig({ app: "photos", productName: "Minnex Photos", files: ["main.mjs"] }) as Record<string, any>;
    expect(defaultConfig.deb.depends).toEqual([...LINUX_DEB_DEPENDS]);
    expect(defaultConfig.rpm.depends).toEqual([...LINUX_RPM_DEPENDS]);
    expect(defaultConfig.pacman.depends).toEqual([...LINUX_PACMAN_DEPENDS]);
    expect(defaultConfig.rpm.depends).toEqual([
      "gtk3",
      "libnotify",
      "nss",
      "libXScrnSaver",
      "(libXtst or libXtst6)",
      "xdg-utils",
      "at-spi2-core",
      "(libuuid or libuuid1)",
      "libsecret",
      "(openssl3-libs or openssl-libs < 1:4)",
      "libicu",
    ]);
    expect(defaultConfig.pacman.depends).toEqual([
      "gtk3",
      "nss",
      "libxss",
      "libnotify",
      "xdg-utils",
      "at-spi2-core",
      "libsecret",
      "libssl.so=3-64",
      "icu",
    ]);

    const emptyOverrideConfig = builderConfig({
      app: "photos",
      productName: "Minnex Photos",
      files: ["main.mjs"],
      linuxDepends: {},
    }) as Record<string, any>;
    expect(emptyOverrideConfig.deb.depends).toEqual([...LINUX_DEB_DEPENDS]);
    expect(emptyOverrideConfig.rpm.depends).toEqual([...LINUX_RPM_DEPENDS]);
    expect(emptyOverrideConfig.pacman.depends).toEqual([...LINUX_PACMAN_DEPENDS]);

    // Mutating returned arrays never mutates subsequent configs or exported constants.
    defaultConfig.rpm.depends.push("mutated-only-locally");
    expect(LINUX_RPM_DEPENDS).not.toContain("mutated-only-locally");

    // Positive merge + deduplication across deb, rpm, and pacman.
    const mergedConfig = builderConfig({
      app: "photos",
      productName: "Minnex Photos",
      files: ["main.mjs"],
      linuxDepends: {
        deb: ["ffmpeg", "libsecret-1-0", "libimage-exiftool-perl", "libssl3t64 | libssl3", "ffmpeg"],
        rpm: ["(ffmpeg-free or ffmpeg)", "libicu", "perl-Image-ExifTool", "(ffmpeg-free or ffmpeg)"],
        pacman: ["ffmpeg", "libssl.so=3-64", "icu", "perl-image-exiftool", "ffmpeg"],
      },
    }) as Record<string, any>;

    expect(mergedConfig.deb.depends).toEqual([
      ...LINUX_DEB_DEPENDS,
      "ffmpeg",
      "libimage-exiftool-perl",
      "libssl3t64 | libssl3",
    ]);
    expect(mergedConfig.rpm.depends).toEqual([
      ...LINUX_RPM_DEPENDS,
      "(ffmpeg-free or ffmpeg)",
      "perl-Image-ExifTool",
    ]);
    expect(mergedConfig.pacman.depends).toEqual([
      ...LINUX_PACMAN_DEPENDS,
      "ffmpeg",
      "perl-image-exiftool",
    ]);

    // Partial override: specifying only one distro leaves the other distros at their defaults.
    const rpmOnlyConfig = builderConfig({
      app: "photos",
      productName: "Minnex Photos",
      files: ["main.mjs"],
      linuxDepends: { rpm: ["ImageMagick"] },
    }) as Record<string, any>;
    expect(rpmOnlyConfig.deb.depends).toEqual([...LINUX_DEB_DEPENDS]);
    expect(rpmOnlyConfig.rpm.depends).toEqual([...LINUX_RPM_DEPENDS, "ImageMagick"]);
    expect(rpmOnlyConfig.pacman.depends).toEqual([...LINUX_PACMAN_DEPENDS]);

    // Production-path PKGBUILD oracle: default and merged pacman dependencies flow cleanly into PKGBUILD output.
    const defaultPkgbuild = generatePkgbuild({
      app: "photos",
      productName: "Minnex Photos",
      version: "1.0.0",
      description: "Local-first photo library",
      homepage: "https://minnex.app/photos",
      artifactBase: "Minnex.Photos",
      releaseUrlBase: "https://example.test/releases/download/v1.0.0",
      artifacts: {
        x64: { filename: "Minnex.Photos-1.0.0-linux-x64.pkg.tar.zst", sha256: "b".repeat(64) },
      },
    });
    expect(defaultPkgbuild).toContain("'libssl.so=3-64' 'icu'");
    expect(defaultPkgbuild).not.toContain("'openssl-3'");

    const mergedPkgbuild = generatePkgbuild({
      app: "photos",
      productName: "Minnex Photos",
      version: "1.0.0",
      description: "Local-first photo library",
      homepage: "https://minnex.app/photos",
      artifactBase: "Minnex.Photos",
      releaseUrlBase: "https://example.test/releases/download/v1.0.0",
      depends: mergedConfig.pacman.depends,
      artifacts: {
        x64: { filename: "Minnex.Photos-1.0.0-linux-x64.pkg.tar.zst", sha256: "b".repeat(64) },
      },
    });
    expect(mergedPkgbuild).toContain("'libssl.so=3-64' 'icu' 'ffmpeg' 'perl-image-exiftool'");
    expect(mergedPkgbuild).not.toContain("'openssl-3'");
  });

  it("rejects empty, flag-prefixed, multiline, malformed-version, and shell-metacharacter entries in linuxDepends", () => {
    for (const bad of ["", "   ", "--after-install=/tmp/evil", "-d", "ffmpeg\nMaintainer: evil@example.org", "ffmpeg\u0000", "ffmpeg; id", "$(id)"]) {
      expect(() =>
        builderConfig({ app: "photos", productName: "Minnex Photos", files: ["main.mjs"], linuxDepends: { deb: [bad] } }),
      ).toThrow(/Invalid deb dependency/);
      expect(() =>
        builderConfig({ app: "photos", productName: "Minnex Photos", files: ["main.mjs"], linuxDepends: { rpm: [bad] } }),
      ).toThrow(/Invalid rpm dependency/);
      expect(() =>
        builderConfig({ app: "photos", productName: "Minnex Photos", files: ["main.mjs"], linuxDepends: { pacman: [bad] } }),
      ).toThrow(/Invalid pacman dependency/);
    }
    for (const badPacman of ["libssl.so=", "=3-64", "libssl.so==3-64", "--overwrite=*", "libssl.so=3-64; id"]) {
      expect(() =>
        builderConfig({ app: "photos", productName: "Minnex Photos", files: ["main.mjs"], linuxDepends: { pacman: [badPacman] } }),
      ).toThrow(/Invalid pacman dependency/);
      expect(() =>
        generatePkgbuild({
          app: "photos",
          productName: "Minnex Photos",
          version: "1.0.0",
          description: "Local-first photo library",
          homepage: "https://minnex.app/photos",
          artifactBase: "Minnex.Photos",
          releaseUrlBase: "https://example.test/releases/download/v1.0.0",
          depends: [badPacman],
          artifacts: {
            x64: { filename: "Minnex.Photos-1.0.0-linux-x64.pkg.tar.zst", sha256: "c".repeat(64) },
          },
        }),
      ).toThrow(/Invalid Arch dependency name/);
    }
    expect(() =>
      generatePkgbuild({
        app: "photos",
        productName: "Minnex Photos",
        version: "1.0.0",
        description: "Local-first photo library",
        homepage: "https://minnex.app/photos",
        artifactBase: "Minnex.Photos",
        releaseUrlBase: "https://example.test/releases/download/v1.0.0",
        depends: ["-evil"],
        artifacts: {
          x64: { filename: "Minnex.Photos-1.0.0-linux-x64.pkg.tar.zst", sha256: "c".repeat(64) },
        },
      }),
    ).toThrow(/Invalid Arch dependency name/);
  });

  it("keeps workspace and shipped dist/build.js exports and asset paths aligned", async () => {
    const pkgPath = path.join(REPO_ROOT, "packages", "desktop", "package.json");
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8")) as {
      files: string[];
      exports: Record<string, { import: string; types: string }>;
    };
    expect(pkg.files).toContain("assets");
    expect(pkg.files).toContain("dist");
    expect(pkg.exports["./build"]).toEqual({
      types: "./dist/build.d.ts",
      import: "./dist/build.js",
    });

    const distBuildPath = path.join(REPO_ROOT, "packages", "desktop", "dist", "build.js");
    expect(existsSync(distBuildPath)).toBe(true);
    const shippedBuild = (await import(pathToFileURL(distBuildPath).href)) as typeof import("../src/build.js");
    expect(shippedBuild.LINUX_DEB_DEPENDS).toEqual(LINUX_DEB_DEPENDS);
    expect(shippedBuild.LINUX_RPM_DEPENDS).toEqual(LINUX_RPM_DEPENDS);
    expect(shippedBuild.LINUX_PACMAN_DEPENDS).toEqual(LINUX_PACMAN_DEPENDS);
    expect(shippedBuild.nsisInstallerScript({ app: "photos" })).toBe(nsisInstallerScript({ app: "photos" }));
    expect(existsSync(shippedBuild.macEntitlements("-"))).toBe(true);
    expect(existsSync(shippedBuild.macEntitlements("Developer ID Application: Example"))).toBe(true);
    expect(readFileSync(shippedBuild.macEntitlements("-"), "utf8")).toContain(
      "<key>com.apple.security.cs.allow-unsigned-executable-memory</key>",
    );
    expect(readFileSync(shippedBuild.macEntitlements("Developer ID Application: Example"), "utf8")).toContain(
      "<key>com.apple.security.cs.allow-unsigned-executable-memory</key>",
    );
  });
});
