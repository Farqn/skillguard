import {
  cp,
  lstat,
  mkdir,
  readdir,
  readlink,
  rm,
  symlink,
  unlink,
} from "node:fs/promises";
import type { Stats } from "node:fs";
import path from "node:path";

export type LinkMethod = "junction" | "symlink" | "copy";
export type SyncAction = "linked" | "copied" | "updated" | "skipped";

export interface LinkOrCopyResult {
  action: SyncAction;
  method: LinkMethod;
  fallbackUsed: boolean;
}

const SYMLINK_FALLBACK_CODES = new Set([
  "EPERM",
  "EACCES",
  "ENOTSUP",
  "ENOSYS",
  "UNKNOWN",
]);

export async function lstatSafe(targetPath: string): Promise<Stats | null> {
  try {
    return await lstat(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return null;
    }
    throw err;
  }
}

export async function pathExists(targetPath: string): Promise<boolean> {
  return (await lstatSafe(targetPath)) !== null;
}

export async function ensureDir(dirPath: string): Promise<void> {
  await mkdir(dirPath, { recursive: true });
}

export async function removeEntry(targetPath: string): Promise<void> {
  const stats = await lstatSafe(targetPath);
  if (!stats) {
    return;
  }

  if (stats.isSymbolicLink()) {
    await unlink(targetPath);
  } else {
    await rm(targetPath, { recursive: true, force: true });
  }
}

export function normalizePathForCompare(filePath: string): string {
  const resolved = path.resolve(filePath).replace(/^\\\\\?\\/, "");
  const trimmed = resolved.replace(/[\\/]+$/, "");
  return process.platform === "win32" ? trimmed.toLowerCase() : trimmed;
}

async function resolveSymlinkTarget(linkPath: string): Promise<string | null> {
  try {
    const rawTarget = await readlink(linkPath);
    return path.resolve(path.dirname(linkPath), rawTarget);
  } catch {
    return null;
  }
}

/**
 * Syncs a skill directory from `srcDir` into `destDir` using symlinks
 * (directory junctions on Windows, relative symlinks on POSIX) with automatic
 * copy fallback if symlink permissions are unavailable.
 */
export async function linkOrCopyDir(
  srcDir: string,
  destDir: string,
  options: { copy?: boolean; dryRun?: boolean } = {}
): Promise<LinkOrCopyResult> {
  const absSrc = path.resolve(srcDir);
  const absDest = path.resolve(destDir);
  const isWin = process.platform === "win32";
  const preferredMethod: LinkMethod = options.copy
    ? "copy"
    : isWin
      ? "junction"
      : "symlink";

  const existing = await lstatSafe(absDest);

  // If symlink mode and destination is already linked to the exact same source, skip
  if (!options.copy && existing?.isSymbolicLink()) {
    const currentTarget = await resolveSymlinkTarget(absDest);
    if (
      currentTarget &&
      normalizePathForCompare(currentTarget) === normalizePathForCompare(absSrc)
    ) {
      return {
        action: "skipped",
        method: preferredMethod,
        fallbackUsed: false,
      };
    }
  }

  const existedBefore = existing !== null;

  if (options.dryRun) {
    return {
      action: existedBefore ? "updated" : options.copy ? "copied" : "linked",
      method: preferredMethod,
      fallbackUsed: false,
    };
  }

  await ensureDir(path.dirname(absDest));

  if (existedBefore) {
    await removeEntry(absDest);
  }

  if (options.copy) {
    await cp(absSrc, absDest, { recursive: true, force: true });
    return {
      action: existedBefore ? "updated" : "copied",
      method: "copy",
      fallbackUsed: false,
    };
  }

  try {
    if (isWin) {
      // Directory junctions on Windows work without admin/Developer Mode
      await symlink(absSrc, absDest, "junction");
      return {
        action: existedBefore ? "updated" : "linked",
        method: "junction",
        fallbackUsed: false,
      };
    }

    const relativeTarget = path.relative(path.dirname(absDest), absSrc);
    await symlink(relativeTarget, absDest, "dir");
    return {
      action: existedBefore ? "updated" : "linked",
      method: "symlink",
      fallbackUsed: false,
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? "";
    if (!SYMLINK_FALLBACK_CODES.has(code)) {
      throw err;
    }

    // Graceful fallback to directory copy when symlink permissions fail
    await cp(absSrc, absDest, { recursive: true, force: true });
    return {
      action: existedBefore ? "updated" : "copied",
      method: "copy",
      fallbackUsed: true,
    };
  }
}

/**
 * Removes stale symlinks/junctions inside `targetDir` whose link target points
 * inside `sourceRoot` and whose skill name no longer exists in `activeSkills`.
 */
export async function cleanStaleLinks(
  targetDir: string,
  sourceRoot: string,
  activeSkills: ReadonlySet<string>,
  options: { dryRun?: boolean } = {}
): Promise<string[]> {
  const absTargetDir = path.resolve(targetDir);
  const normSourceRoot = normalizePathForCompare(sourceRoot);
  const dirStats = await lstatSafe(absTargetDir);

  if (!dirStats || !dirStats.isDirectory()) {
    return [];
  }

  const entries = await readdir(absTargetDir, { withFileTypes: true });
  const cleaned: string[] = [];

  for (const entry of entries) {
    if (activeSkills.has(entry.name)) {
      continue;
    }

    const entryPath = path.join(absTargetDir, entry.name);
    const entryStats = await lstatSafe(entryPath);
    if (!entryStats?.isSymbolicLink()) {
      continue;
    }

    const resolvedTarget = await resolveSymlinkTarget(entryPath);
    if (!resolvedTarget) {
      continue;
    }

    const normTarget = normalizePathForCompare(resolvedTarget);
    const relFromSource = path.relative(normSourceRoot, normTarget);
    const isInsideSource =
      relFromSource.length > 0 &&
      !relFromSource.startsWith("..") &&
      !path.isAbsolute(relFromSource);

    if (isInsideSource) {
      if (!options.dryRun) {
        await unlink(entryPath);
      }
      cleaned.push(entry.name);
    }
  }

  cleaned.sort((a, b) => a.localeCompare(b));
  return cleaned;
}
