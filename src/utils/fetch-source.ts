import { execFile } from "node:child_process";
import {
  lstat,
  mkdtemp,
  readdir,
  readlink,
  realpath,
  rm,
  stat,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import {
  copyDirectorySafe,
  INSTALL_SKIPPED_DIRS,
  normalizePathForCompare,
} from "./fs.js";

const execFileAsync = promisify(execFile);

export type ParsedSource =
  | {
      kind: "local";
      localPath: string;
      displayLabel: string;
    }
  | {
      kind: "git";
      repoUrl: string;
      branch?: string;
      subpath?: string;
      displayLabel: string;
    };

export interface StagedSource {
  tempRoot: string;
  stagedTargetDir: string;
  parsed: ParsedSource;
  resolvedRef?: string;
  skippedNodeModulesPaths?: string[];
  cleanup: () => Promise<void>;
}

const GITHUB_SLUG_REGEX = /^[A-Za-z0-9._-]+$/;

function isExplicitLocalPath(raw: string): boolean {
  return (
    raw.startsWith("./") ||
    raw.startsWith("../") ||
    raw.startsWith(".\\") ||
    raw.startsWith("..\\") ||
    raw.startsWith("/") ||
    raw.startsWith("\\") ||
    raw === "." ||
    raw === ".." ||
    /^[A-Za-z]:[\\/]/.test(raw)
  );
}

async function isExistingDirectory(dirPath: string): Promise<boolean> {
  try {
    const info = await stat(dirPath);
    return info.isDirectory();
  } catch {
    return false;
  }
}

function validateSubpathSegments(subpath: string): string {
  const cleaned = subpath.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (!cleaned) {
    return "";
  }
  const segments = cleaned.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || seg.includes("\0")) {
      throw new Error(
        `Invalid source subpath "${subpath}": path traversal segments are not allowed.`
      );
    }
  }
  return segments.join("/");
}

/**
 * Parses a skill source specifier into either a local directory or a Git repository source.
 * Supports:
 * - Local paths: `./path/to/skill`, `/abs/path`, `examples`
 * - GitHub shorthand: `owner/repo`, `owner/repo#branch`, `owner/repo/path/to/skill`, `owner/repo/path/to/skill#branch`
 * - Full GitHub URLs: `https://github.com/owner/repo`, `https://github.com/owner/repo/tree/<branch>/<subpath>`
 * - Generic Git URLs: `https://...`, `ssh://...`, `git@...`
 */
export async function parseSkillSource(
  rawSource: string,
  cwd: string = process.cwd()
): Promise<ParsedSource> {
  const source = rawSource.trim();
  if (!source || source.includes("\0")) {
    throw new Error("Invalid source: expected a GitHub repo, Git URL, or local directory path.");
  }

  // 1. Explicit local paths
  if (isExplicitLocalPath(source)) {
    const absPath = path.resolve(cwd, source);
    if (!(await isExistingDirectory(absPath))) {
      throw new Error(`Local source directory not found: "${source}"`);
    }
    return {
      kind: "local",
      localPath: absPath,
      displayLabel: source,
    };
  }

  // 2. Full GitHub URLs (with optional /tree/<branch>/<subpath>)
  if (/^https?:\/\/github\.com\//i.test(source)) {
    let urlObj: URL;
    try {
      urlObj = new URL(source);
    } catch {
      throw new Error(`Invalid GitHub URL: "${source}"`);
    }

    const parts = urlObj.pathname.replace(/^\/+|\/+$/g, "").split("/");
    const owner = parts[0];
    let repo = parts[1];

    if (
      !owner ||
      !repo ||
      !GITHUB_SLUG_REGEX.test(owner) ||
      !GITHUB_SLUG_REGEX.test(repo)
    ) {
      throw new Error(`Invalid GitHub repository URL: "${source}"`);
    }

    repo = repo.replace(/\.git$/i, "");
    let branch: string | undefined;
    let subpath: string | undefined;

    if (parts[2] === "tree" && parts[3]) {
      branch = decodeURIComponent(parts[3]);
      if (parts.length > 4) {
        subpath = validateSubpathSegments(
          parts
            .slice(4)
            .map((p) => decodeURIComponent(p))
            .join("/")
        );
      }
    } else if (parts.length > 2) {
      throw new Error(
        `Unsupported GitHub URL path "${source}". Use https://github.com/owner/repo or https://github.com/owner/repo/tree/<branch>/<subpath>.`
      );
    }

    if (!branch && urlObj.hash && urlObj.hash.length > 1) {
      branch = decodeURIComponent(urlObj.hash.slice(1));
    }

    return {
      kind: "git",
      repoUrl: `https://github.com/${owner}/${repo}.git`,
      ...(branch ? { branch } : {}),
      ...(subpath ? { subpath } : {}),
      displayLabel: source,
    };
  }

  // 3. Generic Git URLs (https://, http://, ssh://, file://, git@)
  if (/^(?:https?:\/\/|ssh:\/\/|file:\/\/|git@)/i.test(source)) {
    const hashIdx = source.indexOf("#");
    const repoUrl = hashIdx !== -1 ? source.slice(0, hashIdx) : source;
    const branch =
      hashIdx !== -1 && hashIdx < source.length - 1
        ? source.slice(hashIdx + 1)
        : undefined;
    return {
      kind: "git",
      repoUrl,
      ...(branch ? { branch } : {}),
      displayLabel: source,
    };
  }

  // 4. Relative local directory on disk (e.g. `examples` or `my-skills`)
  const maybeLocal = path.resolve(cwd, source);
  if (await isExistingDirectory(maybeLocal)) {
    return {
      kind: "local",
      localPath: maybeLocal,
      displayLabel: source,
    };
  }

  // 5. GitHub shorthand: owner/repo[/subpath][#branch]
  const hashIdx = source.indexOf("#");
  const basePart = hashIdx !== -1 ? source.slice(0, hashIdx) : source;
  const branch =
    hashIdx !== -1 && hashIdx < source.length - 1
      ? source.slice(hashIdx + 1).trim()
      : undefined;

  const segments = basePart.split("/");
  const owner = segments[0];
  const repoRaw = segments[1];

  if (
    segments.length >= 2 &&
    owner &&
    repoRaw &&
    GITHUB_SLUG_REGEX.test(owner) &&
    GITHUB_SLUG_REGEX.test(repoRaw) &&
    owner !== "." &&
    owner !== ".." &&
    repoRaw !== "." &&
    repoRaw !== ".."
  ) {
    const repo = repoRaw.replace(/\.git$/i, "");
    const subpath =
      segments.length > 2
        ? validateSubpathSegments(segments.slice(2).join("/"))
        : undefined;

    return {
      kind: "git",
      repoUrl: `https://github.com/${owner}/${repo}.git`,
      ...(branch ? { branch } : {}),
      ...(subpath ? { subpath } : {}),
      displayLabel: source,
    };
  }

  throw new Error(
    `Could not resolve source "${source}" as a local directory, Git URL, or GitHub repository (owner/repo).`
  );
}

/**
 * Extracts the repository name from a Git URL (HTTPS, SSH, SCP-style, or file://),
 * stripping any trailing slashes or `.git` suffix.
 */
export function extractRepoNameFromUrl(repoUrl: string): string | null {
  const cleaned = repoUrl.trim().replace(/[\\/]+$/, "").replace(/\.git$/i, "");
  if (!cleaned) {
    return null;
  }
  const segments = cleaned.split(/[/:\\]/).filter((seg) => seg.length > 0);
  const last = segments[segments.length - 1];
  if (!last || last === "." || last === "..") {
    return null;
  }
  return last;
}

/**
 * Validates that a skill folder name is safe and contains no path traversal or separators.
 */
export function validateSkillNameSafe(skillName: string): void {
  if (
    !skillName ||
    skillName === "." ||
    skillName === ".." ||
    skillName.includes("..") ||
    skillName.includes("/") ||
    skillName.includes("\\") ||
    skillName.includes("\0")
  ) {
    throw new Error(
      `Security violation: invalid skill name "${skillName}" (path traversal or separator characters are forbidden).`
    );
  }
}

function isPathInsideRoot(rootDir: string, candidatePath: string): boolean {
  const normRoot = normalizePathForCompare(rootDir);
  const normCandidate = normalizePathForCompare(candidatePath);
  if (normRoot === normCandidate) {
    return true;
  }
  const rel = path.relative(normRoot, normCandidate);
  return rel.length > 0 && !rel.startsWith("..") && !path.isAbsolute(rel);
}

/**
 * Walks a staged skill directory and rejects any symlink that points outside
 * the skill directory boundary (or cannot be safely resolved inside it).
 */
export async function validateNoEscapingSymlinks(
  skillDir: string
): Promise<void> {
  const absRoot = path.resolve(skillDir);
  const realRoot = (await realpath(absRoot).catch(() => absRoot)).replace(
    /^\\\\\?\\/,
    ""
  );

  async function walk(currentDir: string): Promise<void> {
    const entries = await readdir(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === ".git" || entry.name === "node_modules") {
        continue;
      }
      const entryPath = path.join(currentDir, entry.name);
      const stats = await lstat(entryPath);

      if (stats.isSymbolicLink()) {
        const rawTarget = (await readlink(entryPath)).replace(/^\\\\\?\\/, "");
        const resolvedTarget = path.resolve(path.dirname(entryPath), rawTarget);

        if (
          !isPathInsideRoot(absRoot, resolvedTarget) &&
          !isPathInsideRoot(realRoot, resolvedTarget)
        ) {
          const relEntry = path.relative(absRoot, entryPath).replace(/\\/g, "/");
          throw new Error(
            `Security violation: symlink "${relEntry}" inside skill "${path.basename(absRoot)}" points outside the skill directory.`
          );
        }

        // Also check realpath if the target exists, to catch chained symlinks escaping
        let realTarget: string;
        try {
          realTarget = (await realpath(entryPath)).replace(/^\\\\\?\\/, "");
        } catch {
          // Dangling symlink pointing within the directory is still unsafe
          const relEntry = path.relative(absRoot, entryPath).replace(/\\/g, "/");
          throw new Error(
            `Security violation: dangling symlink "${relEntry}" inside skill "${path.basename(absRoot)}" is not permitted.`
          );
        }

        if (!isPathInsideRoot(realRoot, realTarget)) {
          const relEntry = path.relative(absRoot, entryPath).replace(/\\/g, "/");
          throw new Error(
            `Security violation: symlink "${relEntry}" inside skill "${path.basename(absRoot)}" resolves outside the skill directory.`
          );
        }
        continue;
      }

      if (stats.isDirectory()) {
        await walk(entryPath);
      }
    }
  }

  await walk(absRoot);
}

/**
 * Stages a local directory or remote Git repository into an isolated temporary directory.
 * Caller MUST invoke `cleanup()` in a `finally` block.
 */
export async function stageSourceToTemp(
  parsed: ParsedSource
): Promise<StagedSource> {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), "skillguard-add-"));
  const cleanup = async (): Promise<void> => {
    await rm(tempRoot, { recursive: true, force: true });
  };

  try {
    if (parsed.kind === "local") {
      // Validate escaping/dangling symlinks BEFORE staging so we never attempt
      // to recreate malicious symlinks (which also avoids EPERM on non-elevated Windows).
      await validateNoEscapingSymlinks(parsed.localPath);

      const folderName = path.basename(parsed.localPath) || "source";
      const stagedDir = path.join(tempRoot, folderName);
      const skippedNodeModulesPaths: string[] = [];

      await copyDirectorySafe(parsed.localPath, stagedDir, {
        skipNames: INSTALL_SKIPPED_DIRS,
        onSkipped: (name, relPath) => {
          if (name === "node_modules") {
            skippedNodeModulesPaths.push(relPath);
          }
        },
      });

      return {
        tempRoot,
        stagedTargetDir: stagedDir,
        parsed,
        ...(skippedNodeModulesPaths.length > 0
          ? { skippedNodeModulesPaths }
          : {}),
        cleanup,
      };
    }

    // Remote Git source: shallow clone using execFile (no shell interpolation)
    const cloneDir = path.join(tempRoot, "repo");
    const gitArgs = ["clone", "--depth", "1"];
    if (parsed.branch) {
      gitArgs.push("--branch", parsed.branch);
    }
    gitArgs.push(parsed.repoUrl, cloneDir);

    try {
      await execFileAsync("git", gitArgs, {
        timeout: 60_000,
        windowsHide: true,
      });
    } catch (err) {
      const stderr =
        err && typeof err === "object" && "stderr" in err
          ? String((err as { stderr?: unknown }).stderr ?? "").trim()
          : "";
      const message = stderr || (err instanceof Error ? err.message : String(err));
      throw new Error(`Failed to clone "${parsed.repoUrl}": ${message}`);
    }

    let resolvedRef: string | undefined = parsed.branch;
    try {
      const { stdout } = await execFileAsync("git", ["rev-parse", "HEAD"], {
        cwd: cloneDir,
        timeout: 10_000,
        windowsHide: true,
      });
      const sha = stdout.trim();
      if (sha.length > 0) {
        resolvedRef = sha;
      }
    } catch {
      // Keep parsed.branch fallback if rev-parse fails
    }

    let stagedTargetDir = cloneDir;
    if (parsed.subpath) {
      const resolvedSubpath = path.resolve(cloneDir, parsed.subpath);
      if (!isPathInsideRoot(cloneDir, resolvedSubpath)) {
        throw new Error(
          `Security violation: subpath "${parsed.subpath}" escapes repository root.`
        );
      }
      if (!(await isExistingDirectory(resolvedSubpath))) {
        throw new Error(
          `Subpath "${parsed.subpath}" not found in "${parsed.repoUrl}".`
        );
      }
      stagedTargetDir = resolvedSubpath;
    }

    return {
      tempRoot,
      stagedTargetDir,
      parsed,
      ...(resolvedRef ? { resolvedRef } : {}),
      cleanup,
    };
  } catch (err) {
    await cleanup();
    throw err;
  }
}
