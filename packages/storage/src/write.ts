import { randomBytes } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

export interface DurableFsOps {
  mkdir(dir: string, options?: { recursive?: boolean }): Promise<string | undefined>;
  open(filePath: string, flags: string | number, mode?: number): Promise<fs.FileHandle>;
  rename(oldPath: string, newPath: string): Promise<void>;
  rm(targetPath: string, options?: { recursive?: boolean; force?: boolean }): Promise<void>;
  fsyncDirectory?(dir: string): Promise<void>;
}

const IGNORED_DIR_FSYNC_CODES = new Set([
  "EINVAL",
  "EPERM",
  "EISDIR",
  "EBADF",
  "ENOTSUP",
  "EOPNOTSUPP",
  "EROFS",
  "EACCES",
]);

/**
 * Syncs a directory entry to stable storage so renames and unlinks survive power loss.
 * Retries EINTR and safely ignores OS/filesystem-unsupported directory fsync errors
 * (for example Windows NTFS or FAT/ExFAT) while always surfacing EIO and ENOSPC.
 */
export async function fsyncDirectory(dir: string): Promise<void> {
  let handle: fs.FileHandle | undefined;
  try {
    handle = await fs.open(dir, "r");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code !== undefined && IGNORED_DIR_FSYNC_CODES.has(code)) return;
    throw error;
  }
  try {
    for (let attempt = 0; ; attempt++) {
      try {
        await handle.sync();
        return;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "EINTR" && attempt < 3) continue;
        if (code !== undefined && IGNORED_DIR_FSYNC_CODES.has(code)) return;
        throw error;
      }
    }
  } finally {
    await handle.close();
  }
}

/**
 * Writes a file durably and atomically:
 * temp file (wx) -> write -> fsync(fd) -> close -> atomic rename -> fsync(parentDir).
 * On failure, cleans up the temporary file so the destination is never torn.
 */
export async function writeFileDurable(
  file: string,
  content: string | Uint8Array,
  options: { mode?: number; fsOps?: Partial<DurableFsOps> } = {},
): Promise<void> {
  const mkdir = options.fsOps?.mkdir ?? fs.mkdir;
  const open = options.fsOps?.open ?? fs.open;
  const rename = options.fsOps?.rename ?? fs.rename;
  const rm = options.fsOps?.rm ?? fs.rm;
  const syncDir = options.fsOps?.fsyncDirectory ?? fsyncDirectory;

  const parent = path.dirname(file);
  await mkdir(parent, { recursive: true });
  const temp = `${file}.${process.pid}-${randomBytes(6).toString("hex")}.tmp`;
  let renamed = false;
  try {
    const handle = await open(temp, "wx", options.mode);
    try {
      await handle.writeFile(content);
      await handle.sync();
    } finally {
      await handle.close();
    }
    for (let attempt = 0; ; attempt++) {
      try {
        await rename(temp, file);
        renamed = true;
        break;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (attempt >= 4 || (code !== "EPERM" && code !== "EBUSY" && code !== "EACCES")) throw error;
        await new Promise((resolve) => setTimeout(resolve, 25 * (attempt + 1)));
      }
    }
    await syncDir(parent);
  } finally {
    if (!renamed) {
      await rm(temp, { force: true }).catch(() => undefined);
    }
  }
}

/**
 * Writes formatted JSON durably and atomically (temp -> fsync -> rename -> fsync parent).
 */
export async function writeJsonAtomic(
  file: string,
  value: unknown,
  options: { mode?: number; fsOps?: Partial<DurableFsOps> } = {},
): Promise<void> {
  await writeFileDurable(file, JSON.stringify(value, null, 2) + "\n", options);
}

/**
 * Writes a file whole: to a .partial file next to it, then renamed over it, so a reader never sees half a file.
 * Makes the parent folder.
 */
export async function writeFileWhole(file: string, text: string): Promise<void> {
  await fs.mkdir(path.dirname(file), { recursive: true });
  const partial = `${file}.${process.pid}-${randomBytes(4).toString("hex")}.partial`;
  try {
    await fs.writeFile(partial, text, { flag: "wx" });
    for (let attempt = 0; ; attempt++) {
      try {
        await fs.rename(partial, file);
        return;
      } catch (error) {
        // Windows refuses the rename while another process has the file open for a moment.
        const code = (error as NodeJS.ErrnoException).code;
        if (attempt >= 4 || (code !== "EPERM" && code !== "EBUSY" && code !== "EACCES")) throw error;
        await new Promise((resolve) => setTimeout(resolve, 25 * (attempt + 1)));
      }
    }
  } finally {
    await fs.rm(partial, { force: true });
  }
}
