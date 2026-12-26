import { randomBytes } from "node:crypto";
import {
  copyFile,
  cp,
  lstat,
  mkdir,
  readdir,
  readlink,
  realpath,
  rename,
  rm,
  stat,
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

export async function resolveSymlinkTarget(
  linkPath: string
): Promise<string | null> {
  try {
    const rawTarget = await readlink(linkPath);
    const cleaned = rawTarget.replace(/^\\\\\?\\/, "");
    return path.resolve(path.dirname(linkPath), cleaned);
  } catch {
    return null;
  }
}

/**
 * Copies a directory tree safely without hitting Windows `EPERM` on symlinks/junctions.
 * Rejects any symlink that resolves outside `srcDir`, and recreates safe internal
 * symlinks cleanly (using `"junction"` for directories on Windows, with copy fallback
 * when unprivileged file symlinks are unavailable).
 */
export async function copyDirectorySafe(
  srcDir: string,
  destDir: string,
  options: { skipNames?: ReadonlySet<string> } = {}
): Promise<void> {
  const absSrc = path.resolve(srcDir);
  const absDest = path.resolve(destDir);
  const realSrcRoot = (await realpath(absSrc).catch(() => absSrc)).replace(
    /^\\\\\?\\/,
    ""
  );
  const normSrcRoot = normalizePathForCompare(realSrcRoot);
  const skipNames = options.skipNames;

  interface PendingSymlink {
    destEntry: string;
    realTarget: string;
    targetIsDir: boolean;
  }

  const pendingSymlinks: PendingSymlink[] = [];

  async function walkCopy(
    currentSrc: string,
    currentDest: string
  ): Promise<void> {
    await mkdir(currentDest, { recursive: true });
    const entries = await readdir(currentSrc, { withFileTypes: true });

    for (const entry of entries) {
      if (skipNames?.has(entry.name)) {
        continue;
      }

      const srcEntry = path.join(currentSrc, entry.name);
      const destEntry = path.join(currentDest, entry.name);
      const stats = await lstat(srcEntry);

      if (stats.isSymbolicLink()) {
        let realTarget: string;
        try {
          realTarget = (await realpath(srcEntry)).replace(/^\\\\\?\\/, "");
        } catch {
          const relEntry = path.relative(absSrc, srcEntry).replace(/\\/g, "/");
          throw new Error(
            `Security violation: dangling symlink "${relEntry}" inside skill "${path.basename(absSrc)}" is not permitted.`
          );
        }

        const normTarget = normalizePathForCompare(realTarget);
        const relFromRoot = path.relative(normSrcRoot, normTarget);
        const isInside =
          normSrcRoot === normTarget ||
          (relFromRoot.length > 0 &&
            !relFromRoot.startsWith("..") &&
            !path.isAbsolute(relFromRoot));

        if (!isInside) {
          const relEntry = path.relative(absSrc, srcEntry).replace(/\\/g, "/");
          throw new Error(
            `Security violation: symlink "${relEntry}" inside skill "${path.basename(absSrc)}" resolves outside the skill directory.`
          );
        }

        const targetStats = await stat(realTarget);
        pendingSymlinks.push({
          destEntry,
          realTarget,
          targetIsDir: targetStats.isDirectory(),
        });
        continue;
      }

      if (stats.isDirectory()) {
        await walkCopy(srcEntry, destEntry);
      } else if (stats.isFile()) {
        await copyFile(srcEntry, destEntry);
      }
    }
  }

  await walkCopy(absSrc, absDest);

  const isWin = process.platform === "win32";
  for (const item of pendingSymlinks) {
    const relTargetFromRoot = path.relative(realSrcRoot, item.realTarget);
    const stagedTarget = path.resolve(absDest, relTargetFromRoot);

    if (isWin) {
      if (item.targetIsDir) {
        try {
          await symlink(stagedTarget, item.destEntry, "junction");
        } catch (err) {
          const code = (err as NodeJS.ErrnoException).code ?? "";
          if (!SYMLINK_FALLBACK_CODES.has(code)) {
            throw err;
          }
          const normStagedTarget = normalizePathForCompare(stagedTarget);
          const normDestEntry = normalizePathForCompare(item.destEntry);
          const relCheck = path.relative(normStagedTarget, normDestEntry);
          const isSelfOrAncestor =
            normStagedTarget === normDestEntry ||
            (relCheck.length > 0 &&
              !relCheck.startsWith("..") &&
              !path.isAbsolute(relCheck));
          if (!isSelfOrAncestor) {
            await cp(stagedTarget, item.destEntry, {
              recursive: true,
              force: true,
              dereference: true,
            });
          }
        }
      } else {
        try {
          await symlink(stagedTarget, item.destEntry, "file");
        } catch (err) {
          const code = (err as NodeJS.ErrnoException).code ?? "";
          if (!SYMLINK_FALLBACK_CODES.has(code)) {
            throw err;
          }
          await copyFile(stagedTarget, item.destEntry);
        }
      }
    } else {
      const relLink = path.relative(path.dirname(item.destEntry), stagedTarget);
      await symlink(relLink, item.destEntry, item.targetIsDir ? "dir" : "file");
    }
  }
}

/**
 * Atomically replaces `destDir` with the contents of `srcDir` by staging a copy
 * on the same filesystem as `destDir` and swapping directories via `rename`.
 * Restores the previous directory if the swap fails.
 */
export async function replaceDirectoryAtomically(
  srcDir: string,
  destDir: string
): Promise<void> {
  const absSrc = path.resolve(srcDir);
  const absDest = path.resolve(destDir);
  const parentDir = path.dirname(absDest);
  const baseName = path.basename(absDest);
  const nonce = `${Date.now()}-${randomBytes(4).toString("hex")}`;
  const stagingPath = path.join(parentDir, `.skillguard-tmp-${baseName}-${nonce}`);
  const backupPath = path.join(parentDir, `.skillguard-bak-${baseName}-${nonce}`);

  await ensureDir(parentDir);

  let movedOldToBackup = false;
  let movedNewToDest = false;

  try {
    await copyDirectorySafe(absSrc, stagingPath);

    const existing = await lstatSafe(absDest);
    if (existing) {
      await rename(absDest, backupPath);
      movedOldToBackup = true;
    }

    await rename(stagingPath, absDest);
    movedNewToDest = true;
  } catch (err) {
    if (movedOldToBackup && !movedNewToDest) {
      await rename(backupPath, absDest).catch(() => {});
    }
    await removeEntry(stagingPath).catch(() => {});
    throw err;
  }

  if (movedOldToBackup) {
    await removeEntry(backupPath).catch(() => {});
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
