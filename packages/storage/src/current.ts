import os from "node:os";
import { readLocationsSync } from "./locations.js";
import { dataSource, locationsFilePath, minnexPaths, nonEmpty, packsSource, type AppId, type DataSource, type MinnexPathsInput, type MinnexPaths, type PacksSource } from "./paths.js";

function currentInput(app: AppId, flag: string | undefined): MinnexPathsInput {
  const context = { platform: process.platform, env: process.env, home: os.homedir() };
  const locations = nonEmpty(process.env.MINNEX_HOME) === undefined ? readLocationsSync(locationsFilePath(context)) : undefined;
  return { app, ...context, flag, locations };
}

/** minnexPaths() for the running process. Reads locations.json unless MINNEX_HOME is set. */
export function currentMinnexPaths(app: AppId, options: { flag?: string } = {}): MinnexPaths {
  return minnexPaths(currentInput(app, options.flag));
}

/** dataSource() for the running process, with the same inputs as currentMinnexPaths(). */
export function currentDataSource(app: AppId, options: { flag?: string } = {}): DataSource {
  return dataSource(currentInput(app, options.flag));
}

/** packsSource() for the running process, with the same inputs as currentMinnexPaths(). */
export function currentPacksSource(app: AppId = "node"): PacksSource {
  return packsSource(currentInput(app, undefined));
}
