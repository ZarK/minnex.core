import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// Point every Minnex folder at a scratch folder before any test runs, so that the defaults of the storage library
// (~/Minnex, %LOCALAPPDATA%\Minnex, the XDG folders) are never the user's own.
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "minnex-packs-test-"));
for (const [name, value] of Object.entries({
  MINNEX_HOME: path.join(scratch, "Minnex"),
  MINNEX_ARCHIVE_HOME: path.join(scratch, "Minnex", "Archive"),
  MINNEX_APPS_DIR: path.join(scratch, "Apps"),
  MINNEX_PACKS_DIR: path.join(scratch, "Packs"),
  MINNEX_NODE_HOME: path.join(scratch, "Minnex", "Node"),
  MINNEX_SERVICES_DIR: path.join(scratch, "Services"),
  LOCALAPPDATA: path.join(scratch, "Local"),
  XDG_CONFIG_HOME: path.join(scratch, "config"),
  XDG_DATA_HOME: path.join(scratch, "data"),
  XDG_STATE_HOME: path.join(scratch, "state"),
  XDG_CACHE_HOME: path.join(scratch, "cache"),
})) {
  process.env[name] = value;
}
