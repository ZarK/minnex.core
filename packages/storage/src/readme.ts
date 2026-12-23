import fs from "node:fs/promises";
import path from "node:path";
import { writeFileWhole } from "./write.js";

/** The version of the README text below. Raise it when the text changes, so apps write it again. */
export const MINNEX_README_VERSION = 1;

const MARKER = /minnex-readme (\d+)/;

export const MINNEX_README_TEXT = [
  "This is your Minnex folder.",
  "Each Minnex app keeps your data in its own folder here: Photos, Study, Finance, Health, and the others.\nThis is everything you would lose: databases, settings, corrections, and the files you made.",
  "Back up this folder with your own tool. Minnex does not make, schedule, or check backups.\nClose the Minnex apps before you copy this folder, so that no database is copied in the middle of a write.",
  "Caches, logs, and downloaded models live in your system's cache and app folders,\nand the apps can make or download them again.",
  "Keep this folder out of OneDrive, Dropbox, iCloud Drive, and other sync clients: a sync client can copy\na database while an app writes to it. The archive folder is the exception; it is made to be synchronized.",
  "Your photos, documents, and other source files stay where they are.",
  `minnex-readme ${MINNEX_README_VERSION}\n`,
].join("\n\n");

/**
 * Writes README.txt in the Minnex root (minnexRoot()) when it is missing or has a minnex-readme line older than
 * MINNEX_README_VERSION. A README.txt without that line is the user's own file and stays as it is. Makes the root.
 * Returns whether it wrote the file.
 */
export async function writeMinnexReadme(root: string, options: { platform?: string } = {}): Promise<boolean> {
  const file = path.join(root, "README.txt");
  try {
    const match = MARKER.exec(await fs.readFile(file, "utf8"));
    if (match === null || Number(match[1]) >= MINNEX_README_VERSION) return false;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const text = (options.platform ?? process.platform) === "win32" ? MINNEX_README_TEXT.replace(/\n/g, "\r\n") : MINNEX_README_TEXT;
  await writeFileWhole(file, text);
  return true;
}
