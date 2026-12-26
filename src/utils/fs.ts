import { createHash, randomBytes } from "node:crypto";
import {
  copyFile,
  cp,
  lstat,
  mkdir,
  readdir,
  readFile,
  readlink,
  realpath,
  rename,
  rm,
  stat,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import type { Stats } from "node:fs";
import path from "node:path";

export type LinkMethod = "junction" | "symlink" | "copy";
export type SyncAction = "linked" | "copied" | "updated" | "skipped" | "conflict";

export const SYNC_MANIFEST_FILENAME = ".skillguard-sync.json";
export const SYNC_BACKUP_DIRNAME = ".skillguard-backups";
export const INSTALL_SKIPPED_DIRS: ReadonlySet<string> = new Set([
  ".git",
  "node_modules",
]);

export interface LinkOrCopyResult {
  action: SyncAction;
  method: LinkMethod;
  fallbackUsed: boolean;
  reason?: string;
  backupPath?: string;
}

interface SyncManifestEntry {
  sourceDir: string;
  integrity: string;
  syncedAt: string;
}

interface SyncManifest {
  version: 1;
  managed: Record<string, SyncManifestEntry>;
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
  options: {
    skipNames?: ReadonlySet<string>;
    onSkipped?: (name: string, relPath: string) => void;
  } = {}
): Promise<void> {
  const absSrc = path.resolve(srcDir);
  const absDest = path.resolve(destDir);
  const realSrcRoot = (await realpath(absSrc).catch(() => absSrc)).replace(
    /^\\\\\?\\/,
    ""
  );
  const normSrcRoot = normalizePathForCompare(realSrcRoot);
  const skipNames = options.skipNames;
  const onSkipped = options.onSkipped;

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
      const srcEntry = path.join(currentSrc, entry.name);
      if (skipNames?.has(entry.name)) {
        if (onSkipped) {
          const rel = path.relative(absSrc, srcEntry).replace(/\\/g, "/");
          onSkipped(entry.name, rel);
        }
        continue;
      }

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
 * Recursively finds directories whose basename matches `targetNames`,
 * returning their POSIX paths relative to `rootDir`.
 */
export async function findDirectoriesNamed(
  rootDir: string,
  targetNames: ReadonlySet<string>
): Promise<string[]> {
  const absRoot = path.resolve(rootDir);
  const matches: string[] = [];

  async function walk(currentDir: string): Promise<void> {
    let entries;
    try {
      entries = await readdir(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      const fullPath = path.join(currentDir, entry.name);
      if (targetNames.has(entry.name)) {
        matches.push(path.relative(absRoot, fullPath).replace(/\\/g, "/"));
        continue;
      }
      if (entry.isDirectory() && !INSTALL_SKIPPED_DIRS.has(entry.name)) {
        await walk(fullPath);
      }
    }
  }

  await walk(absRoot);
  matches.sort(compareCodeUnit);
  return matches;
}

/**
 * Atomically replaces `destDir` with the contents of `srcDir` by staging a copy
 * on the same filesystem as `destDir` and swapping directories via `rename`.
 * Restores the previous directory if the swap fails.
 */
export async function replaceDirectoryAtomically(
  srcDir: string,
  destDir: string,
  options: { skipNames?: ReadonlySet<string> } = {}
): Promise<void> {
  const absSrc = path.resolve(srcDir);
  const absDest = path.resolve(destDir);
  const parentDir = path.dirname(absDest);
  const baseName = path.basename(absDest);
  const nonce = `${Date.now()}-${randomBytes(4).toString("hex")}`;
  const stagingPath = path.join(parentDir, `.skillguard-tmp-${baseName}-${nonce}`);
  const backupPath = path.join(parentDir, `.skillguard-bak-${baseName}-${nonce}`);
  const skipNames = options.skipNames ?? INSTALL_SKIPPED_DIRS;

  await ensureDir(parentDir);

  let movedOldToBackup = false;
  let movedNewToDest = false;

  try {
    await copyDirectorySafe(absSrc, stagingPath, { skipNames });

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

const DIGEST_SKIPPED_DIRS = new Set([".git", "node_modules"]);
const DIGEST_SKIPPED_FILES_LOWER = new Set([".ds_store", "thumbs.db"]);

function compareCodeUnit(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

async function computeDirectoryDigest(dirPath: string): Promise<string> {
  const relFiles: string[] = [];

  async function walk(currentDir: string, prefix: string): Promise<void> {
    const entries = await readdir(currentDir, { withFileTypes: true });
    entries.sort((a, b) => compareCodeUnit(a.name, b.name));

    for (const entry of entries) {
      if (entry.isSymbolicLink()) {
        continue;
      }
      if (entry.isDirectory()) {
        if (DIGEST_SKIPPED_DIRS.has(entry.name)) {
          continue;
        }
        const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
        await walk(path.join(currentDir, entry.name), nextPrefix);
      } else if (entry.isFile()) {
        if (DIGEST_SKIPPED_FILES_LOWER.has(entry.name.toLowerCase())) {
          continue;
        }
        relFiles.push(prefix ? `${prefix}/${entry.name}` : entry.name);
      }
    }
  }

  await walk(dirPath, "");
  relFiles.sort(compareCodeUnit);

  const hash = createHash("sha256");
  for (let i = 0; i < relFiles.length; i++) {
    const relPath = relFiles[i]!;
    const fullPath = path.join(dirPath, ...relPath.split("/"));
    const content = await readFile(fullPath);
    const fileHash = createHash("sha256").update(content).digest("hex");
    if (i > 0) {
      hash.update("\n");
    }
    hash.update(`${relPath}\0${fileHash}`);
  }
  return hash.digest("hex");
}

async function readSyncManifest(targetParentDir: string): Promise<SyncManifest> {
  const manifestPath = path.join(targetParentDir, SYNC_MANIFEST_FILENAME);
  try {
    const raw = await readFile(manifestPath, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    if (
      parsed &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      (parsed as Record<string, unknown>)["version"] === 1 &&
      typeof (parsed as Record<string, unknown>)["managed"] === "object" &&
      (parsed as Record<string, unknown>)["managed"] !== null &&
      !Array.isArray((parsed as Record<string, unknown>)["managed"])
    ) {
      return parsed as SyncManifest;
    }
  } catch {
    // Missing or unreadable manifest -> treat as empty (conservative)
  }
  return { version: 1, managed: {} };
}

async function writeSyncManifest(
  targetParentDir: string,
  manifest: SyncManifest
): Promise<void> {
  const manifestPath = path.join(targetParentDir, SYNC_MANIFEST_FILENAME);
  const sortedNames = Object.keys(manifest.managed).sort(compareCodeUnit);
  if (sortedNames.length === 0) {
    await unlink(manifestPath).catch(() => {});
    return;
  }
  const sortedManaged: Record<string, SyncManifestEntry> = {};
  for (const name of sortedNames) {
    sortedManaged[name] = manifest.managed[name]!;
  }
  const canonical: SyncManifest = {
    version: 1,
    managed: sortedManaged,
  };
  await ensureDir(targetParentDir);
  await writeFile(manifestPath, `${JSON.stringify(canonical, null, 2)}\n`, "utf8");
}

async function recordManagedCopy(
  destDir: string,
  srcDir: string,
  integrity: string
): Promise<void> {
  const parentDir = path.dirname(destDir);
  const skillName = path.basename(destDir);
  const manifest = await readSyncManifest(parentDir);
  manifest.managed[skillName] = {
    sourceDir: normalizePathForCompare(srcDir),
    integrity,
    syncedAt: new Date().toISOString(),
  };
  await writeSyncManifest(parentDir, manifest);
}

export async function clearManagedCopyRecord(destDir: string): Promise<void> {
  const parentDir = path.dirname(destDir);
  const skillName = path.basename(destDir);
  const manifest = await readSyncManifest(parentDir);
  if (Object.prototype.hasOwnProperty.call(manifest.managed, skillName)) {
    delete manifest.managed[skillName];
    await writeSyncManifest(parentDir, manifest);
  }
}

async function allocateBackupPath(destDir: string): Promise<string> {
  const parentDir = path.dirname(destDir);
  const baseName = path.basename(destDir);
  const backupRoot = path.join(parentDir, SYNC_BACKUP_DIRNAME);

  let candidate = path.join(backupRoot, `${baseName}.bak`);
  let counter = 1;
  while (await pathExists(candidate)) {
    candidate = path.join(backupRoot, `${baseName}.bak.${counter}`);
    counter++;
  }
  return candidate;
}

async function backupExistingEntry(destDir: string): Promise<string> {
  const backupPath = await allocateBackupPath(destDir);
  await ensureDir(path.dirname(backupPath));
  await rename(destDir, backupPath);
  return backupPath;
}

/**
 * Syncs a skill directory from `srcDir` into `destDir` using symlinks
 * (directory junctions on Windows, relative symlinks on POSIX) with automatic
 * copy fallback if symlink permissions are unavailable.
 *
 * Refuses to overwrite unmanaged or locally modified destinations unless
 * `options.overwrite` is explicitly set (in which case a backup is created first).
 */
export async function linkOrCopyDir(
  srcDir: string,
  destDir: string,
  options: { copy?: boolean; dryRun?: boolean; overwrite?: boolean } = {}
): Promise<LinkOrCopyResult> {
  const absSrc = path.resolve(srcDir);
  const absDest = path.resolve(destDir);
  const normSrc = normalizePathForCompare(absSrc);
  const isWin = process.platform === "win32";
  const preferredMethod: LinkMethod = options.copy
    ? "copy"
    : isWin
      ? "junction"
      : "symlink";

  const existing = await lstatSafe(absDest);
  const existedBefore = existing !== null;
  let needsBackup = false;

  if (existing) {
    if (existing.isSymbolicLink()) {
      const currentTarget = await resolveSymlinkTarget(absDest);
      const pointsToSameSource =
        currentTarget !== null &&
        normalizePathForCompare(currentTarget) === normSrc;

      if (pointsToSameSource && !options.copy) {
        return {
          action: "skipped",
          method: preferredMethod,
          fallbackUsed: false,
        };
      }

      if (!pointsToSameSource) {
        if (!options.overwrite) {
          return {
            action: "conflict",
            method: preferredMethod,
            fallbackUsed: false,
            reason:
              "Destination is an existing symlink pointing to a different target. Pass --overwrite to back up and replace it.",
          };
        }
        needsBackup = true;
      }
    } else if (existing.isDirectory()) {
      const [srcDigest, destDigest] = await Promise.all([
        computeDirectoryDigest(absSrc),
        computeDirectoryDigest(absDest),
      ]);

      if (destDigest === srcDigest) {
        if (options.copy) {
          if (!options.dryRun) {
            const manifest = await readSyncManifest(path.dirname(absDest));
            const existingRecord = manifest.managed[path.basename(absDest)];
            if (existingRecord && existingRecord.integrity !== destDigest) {
              await recordManagedCopy(absDest, absSrc, destDigest);
            }
          }
          return {
            action: "skipped",
            method: "copy",
            fallbackUsed: false,
          };
        }
        // In symlink mode, an identical copy loses no data when replaced by a link
      } else {
        const manifest = await readSyncManifest(path.dirname(absDest));
        const record = manifest.managed[path.basename(absDest)];
        const isUnmodifiedManagedCopy =
          record !== undefined &&
          record.sourceDir === normSrc &&
          record.integrity === destDigest;

        if (!isUnmodifiedManagedCopy) {
          if (!options.overwrite) {
            return {
              action: "conflict",
              method: preferredMethod,
              fallbackUsed: false,
              reason: record
                ? "Destination copy was modified locally since last sync. Pass --overwrite to back up and replace it."
                : "Destination exists as an unmanaged directory with different content. Pass --overwrite to back up and replace it.",
            };
          }
          needsBackup = true;
        }
      }
    } else {
      // Regular file or other non-directory entry at destination
      if (!options.overwrite) {
        return {
          action: "conflict",
          method: preferredMethod,
          fallbackUsed: false,
          reason:
            "Destination exists as an unmanaged file. Pass --overwrite to back up and replace it.",
        };
      }
      needsBackup = true;
    }
  }

  if (options.dryRun) {
    const prospectiveBackup = needsBackup
      ? await allocateBackupPath(absDest)
      : undefined;
    return {
      action: existedBefore ? "updated" : options.copy ? "copied" : "linked",
      method: preferredMethod,
      fallbackUsed: false,
      ...(prospectiveBackup ? { backupPath: prospectiveBackup } : {}),
    };
  }

  await ensureDir(path.dirname(absDest));

  let backupPath: string | undefined;
  if (existedBefore) {
    if (needsBackup) {
      backupPath = await backupExistingEntry(absDest);
    } else {
      await removeEntry(absDest);
    }
  }

  if (options.copy) {
    await copyDirectorySafe(absSrc, absDest, {
      skipNames: DIGEST_SKIPPED_DIRS,
    });
    const copiedDigest = await computeDirectoryDigest(absDest);
    await recordManagedCopy(absDest, absSrc, copiedDigest);
    return {
      action: existedBefore ? "updated" : "copied",
      method: "copy",
      fallbackUsed: false,
      ...(backupPath ? { backupPath } : {}),
    };
  }

  try {
    if (isWin) {
      // Directory junctions on Windows work without admin/Developer Mode
      await symlink(absSrc, absDest, "junction");
      await clearManagedCopyRecord(absDest);
      return {
        action: existedBefore ? "updated" : "linked",
        method: "junction",
        fallbackUsed: false,
        ...(backupPath ? { backupPath } : {}),
      };
    }

    const relativeTarget = path.relative(path.dirname(absDest), absSrc);
    await symlink(relativeTarget, absDest, "dir");
    await clearManagedCopyRecord(absDest);
    return {
      action: existedBefore ? "updated" : "linked",
      method: "symlink",
      fallbackUsed: false,
      ...(backupPath ? { backupPath } : {}),
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? "";
    if (!SYMLINK_FALLBACK_CODES.has(code)) {
      throw err;
    }

    // Graceful fallback to directory copy when symlink permissions fail
    await copyDirectorySafe(absSrc, absDest, {
      skipNames: DIGEST_SKIPPED_DIRS,
    });
    const copiedDigest = await computeDirectoryDigest(absDest);
    await recordManagedCopy(absDest, absSrc, copiedDigest);
    return {
      action: existedBefore ? "updated" : "copied",
      method: "copy",
      fallbackUsed: true,
      ...(backupPath ? { backupPath } : {}),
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
