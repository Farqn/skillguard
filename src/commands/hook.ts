import { execFile } from "node:child_process";
import { chmod, readFile, stat, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import pc from "picocolors";
import { loadConfig, normalizeRelativeDir } from "../registry.js";
import { ensureDir, lstatSafe, pathExists } from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";

const execFileAsync = promisify(execFile);

const POSIX_SHELL_NAMES = new Set(["sh", "bash", "dash", "ash", "ksh", "zsh"]);

export const HOOK_START_MARKER = "# >>> skillguard-hook-start";
export const HOOK_END_MARKER = "# <<< skillguard-hook-end";

export interface GitHookLocation {
  repoRoot: string;
  gitDir: string;
  hooksDir: string;
  preCommitPath: string;
}

export interface HookInstallOptions {
  cwd?: string;
  force?: boolean;
  skipLint?: boolean;
  noIgnore?: boolean;
  silent?: boolean;
}

export interface HookInstallResult {
  action: "installed" | "appended" | "updated" | "already-installed";
  hookPath: string;
  skillsDir: string;
  skipLint: boolean;
  noIgnore?: boolean;
  backupPath?: string;
}

export interface HookUninstallOptions {
  cwd?: string;
  silent?: boolean;
}

export interface HookUninstallResult {
  action: "removed" | "cleaned" | "not-installed";
  hookPath: string;
  deletedFile: boolean;
}

export interface HookStatusOptions {
  cwd?: string;
  json?: boolean;
  silent?: boolean;
}

export interface HookStatusResult {
  isGitRepo: boolean;
  repoRoot: string | null;
  hookPath: string | null;
  hookFileExists: boolean;
  installed: boolean;
  executable: boolean;
  active: boolean;
  skipLint: boolean;
}

function escapePosixSingleQuoted(value: string): string {
  return value.replace(/'/g, `'\\''`);
}

/**
 * Resolves the repository's `.git` directory and effective `hooks/pre-commit`
 * path. Prefers `git rev-parse --git-path hooks` so `core.hooksPath` (e.g.
 * Husky) and Git worktrees resolve to the exact directory Git executes, with
 * an upward `.git` filesystem walk fallback when `git` metadata is minimal.
 */
export async function locateGitHooks(
  startDir: string = process.cwd()
): Promise<GitHookLocation | null> {
  const resolvedStart = path.resolve(startDir);

  try {
    const { stdout } = await execFileAsync(
      "git",
      ["rev-parse", "--show-toplevel", "--git-dir", "--git-path", "hooks"],
      {
        cwd: resolvedStart,
        timeout: 10_000,
        windowsHide: true,
      }
    );
    const lines = stdout
      .replace(/\r\n/g, "\n")
      .trim()
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    if (lines.length >= 3) {
      const repoRoot = path.resolve(resolvedStart, lines[0]!);
      const gitDir = path.resolve(resolvedStart, lines[1]!);
      const hooksDir = path.resolve(resolvedStart, lines[2]!);
      return {
        repoRoot,
        gitDir,
        hooksDir,
        preCommitPath: path.join(hooksDir, "pre-commit"),
      };
    }
  } catch {
    // Fall back to upward .git walk (e.g. git unavailable or synthetic fixture dirs)
  }

  let current = resolvedStart;

  while (true) {
    const dotGitPath = path.join(current, ".git");
    const entry = await lstatSafe(dotGitPath);

    if (entry) {
      let gitDir: string | null = null;
      if (entry.isDirectory()) {
        gitDir = dotGitPath;
      } else if (entry.isFile()) {
        try {
          const content = await readFile(dotGitPath, "utf8");
          const match = /^gitdir:\s*(.+)$/im.exec(content.trim());
          if (match?.[1]) {
            gitDir = path.resolve(current, match[1].trim());
          }
        } catch {
          gitDir = null;
        }
      }

      if (gitDir) {
        let commonDir = gitDir;
        try {
          const commondirContent = (
            await readFile(path.join(gitDir, "commondir"), "utf8")
          ).trim();
          if (commondirContent.length > 0) {
            commonDir = path.resolve(gitDir, commondirContent);
          }
        } catch {
          // No commondir file; gitDir itself holds hooks
        }

        const hooksDir = path.join(commonDir, "hooks");
        return {
          repoRoot: current,
          gitDir,
          hooksDir,
          preCommitPath: path.join(hooksDir, "pre-commit"),
        };
      }
    }

    const parent = path.dirname(current);
    if (parent === current) {
      return null;
    }
    current = parent;
  }
}

/**
 * Generates the POSIX-compatible managed pre-commit script block bounded by
 * `# >>> skillguard-hook-start` and `# <<< skillguard-hook-end`.
 */
export function buildManagedHookBlock(options: {
  skillsDir: string;
  skipLint?: boolean;
  noIgnore?: boolean;
}): string {
  const normalizedDir = normalizeRelativeDir(options.skillsDir) || ".skills";
  const escapedDir = escapePosixSingleQuoted(normalizedDir);

  const scanCommand = options.noIgnore
    ? '    _sg_run scan --no-ignore "$_sg_target" || _sg_status=1'
    : '    _sg_run scan "$_sg_target" || _sg_status=1';
  const auditCommands = [scanCommand];
  if (!options.skipLint) {
    auditCommands.push('    _sg_run lint "$_sg_target" || _sg_status=1');
  }

  return [
    HOOK_START_MARKER,
    "# Managed by skillguard — remove with: skillguard hook uninstall",
    "skillguard_pre_commit() {",
    `  _sg_dir='${escapedDir}'`,
    "  _sg_staged=$(git diff --cached --name-only --diff-filter=ACMRD 2>/dev/null || true)",
    '  [ -z "$_sg_staged" ] && return 0',
    "",
    "  _sg_indexed_skills=$(git ls-files --cached -- '*/SKILL.md' 'SKILL.md' 2>/dev/null || true)",
    '  [ -z "$_sg_indexed_skills" ] && return 0',
    "",
    '  _sg_skill_dirs=""',
    "  _sg_old_ifs=$IFS",
    "  IFS='",
    "'",
    "  for _sg_skill_md in $_sg_indexed_skills; do",
    '    if [ "$_sg_skill_md" = "SKILL.md" ]; then',
    '      _sg_sdir="."',
    "    else",
    '      _sg_sdir=${_sg_skill_md%/SKILL.md}',
    "    fi",
    "    _sg_dir_hit=0",
    "    for _sg_file in $_sg_staged; do",
    '      if [ "$_sg_sdir" = "." ]; then',
    "        _sg_dir_hit=1",
    "        break",
    "      fi",
    '      case "$_sg_file" in',
    '        "$_sg_sdir"/*)',
    "          _sg_dir_hit=1",
    "          break",
    "          ;;",
    "      esac",
    "    done",
    '    if [ "$_sg_dir_hit" -eq 1 ]; then',
    '      if [ -z "$_sg_skill_dirs" ]; then',
    '        _sg_skill_dirs="$_sg_sdir"',
    "      else",
    '        _sg_skill_dirs="${_sg_skill_dirs}',
    '$_sg_sdir"',
    "      fi",
    "    fi",
    "  done",
    "  IFS=$_sg_old_ifs",
    "",
    '  [ -z "$_sg_skill_dirs" ] && return 0',
    "",
    "  if command -v npx >/dev/null 2>&1 && npx --no-install skillguard --version >/dev/null 2>&1; then",
    '    _sg_run() { npx --no-install skillguard "$@"; }',
    "  elif command -v skillguard >/dev/null 2>&1; then",
    '    _sg_run() { skillguard "$@"; }',
    "  else",
    '    echo "[skillguard] skillguard CLI not found locally or on PATH; skipping pre-commit audit." >&2',
    '    echo "[skillguard] Install with: npm install -D @farqn/skillguard (or npm install -g @farqn/skillguard)" >&2',
    "    return 0",
    "  fi",
    "",
    '  _sg_tmpdir=${TMPDIR:-/tmp}',
    '  _sg_tmp=$(mktemp -d "${_sg_tmpdir%/}/skillguard-hook-XXXXXX") || return 1',
    "  _sg_status=0",
    '  echo "[skillguard] Auditing staged skill changes..."',
    "",
    "  _sg_old_ifs=$IFS",
    "  IFS='",
    "'",
    "  for _sg_sdir in $_sg_skill_dirs; do",
    '    if [ "$_sg_sdir" = "." ]; then',
    '      _sg_root_name=$(basename "$(pwd)")',
    '      mkdir -p "$_sg_tmp/$_sg_root_name" || { _sg_status=1; break; }',
    '      git ls-files --cached -z | git checkout-index -f --prefix="$_sg_tmp/$_sg_root_name/" --stdin -z || { _sg_status=1; break; }',
    '      _sg_target="$_sg_tmp/$_sg_root_name"',
    "    else",
    '      git ls-files --cached -z -- "$_sg_sdir" | git checkout-index -f --prefix="$_sg_tmp/" --stdin -z || { _sg_status=1; break; }',
    '      _sg_target="$_sg_tmp/$_sg_sdir"',
    "    fi",
    ...auditCommands,
    "  done",
    "  IFS=$_sg_old_ifs",
    "",
    '  [ -n "$_sg_tmp" ] && rm -rf "$_sg_tmp"',
    "  return $_sg_status",
    "}",
    "skillguard_pre_commit || exit $?",
    HOOK_END_MARKER,
  ].join("\n");
}

function findManagedBlockRange(
  content: string
): { start: number; end: number } | null {
  const start = content.indexOf(HOOK_START_MARKER);
  if (start === -1) {
    return null;
  }
  const endMarkerIdx = content.indexOf(HOOK_END_MARKER, start);
  if (endMarkerIdx === -1) {
    return null;
  }
  return {
    start,
    end: endMarkerIdx + HOOK_END_MARKER.length,
  };
}

function removeManagedBlock(content: string): string | null {
  const normalized = content
    .replace(/^\uFEFF/, "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n");
  const range = findManagedBlockRange(normalized);
  if (!range) {
    return null;
  }

  const before = normalized.slice(0, range.start).replace(/[ \t]*\n*$/, "");
  const after = normalized.slice(range.end).replace(/^\n*/, "");

  if (before.length === 0 && after.length === 0) {
    return "";
  }
  if (before.length === 0) {
    return after;
  }
  if (after.length === 0) {
    return before;
  }
  return `${before}\n\n${after}`;
}

function isEffectivelyEmptyHook(content: string): boolean {
  const lines = content
    .replace(/^\uFEFF/, "")
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  if (lines.length === 0) {
    return true;
  }
  if (lines.length === 1 && lines[0]?.startsWith("#!")) {
    return true;
  }
  return false;
}

async function ensureExecutable(filePath: string): Promise<void> {
  if (process.platform !== "win32") {
    await chmod(filePath, 0o755);
  }
}

function inspectHookShebang(content: string): {
  isShell: boolean;
  interpreter: string | null;
} {
  const firstLine = content.split("\n", 1)[0]?.trim() ?? "";
  if (!firstLine.startsWith("#!")) {
    return { isShell: true, interpreter: null };
  }

  const tokens = firstLine
    .slice(2)
    .trim()
    .split(/\s+/)
    .filter((t) => t.length > 0);
  if (tokens.length === 0) {
    return { isShell: true, interpreter: null };
  }

  const baseName = (raw: string): string =>
    path.posix
      .basename(raw.replace(/\\/g, "/"))
      .replace(/\.exe$/i, "")
      .toLowerCase();

  let interpreter = baseName(tokens[0]!);
  if (interpreter === "env") {
    interpreter = "";
    for (let i = 1; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (tok.startsWith("-") || tok.includes("=")) {
        continue;
      }
      interpreter = baseName(tok);
      break;
    }
  }

  if (!interpreter) {
    return { isShell: false, interpreter: firstLine };
  }

  return {
    isShell: POSIX_SHELL_NAMES.has(interpreter),
    interpreter,
  };
}

function insertManagedBlockAfterShebang(
  normalized: string,
  block: string
): string {
  if (normalized.startsWith("#!")) {
    const nlIdx = normalized.indexOf("\n");
    if (nlIdx === -1) {
      return `${normalized}\n\n${block}\n`;
    }
    const shebangLine = normalized.slice(0, nlIdx);
    const rest = normalized
      .slice(nlIdx + 1)
      .replace(/^\n+/, "")
      .replace(/\n+$/, "");
    return rest.length > 0
      ? `${shebangLine}\n\n${block}\n\n${rest}\n`
      : `${shebangLine}\n\n${block}\n`;
  }

  const trimmed = normalized.replace(/^\n+/, "").replace(/\n+$/, "");
  return trimmed.length > 0
    ? `#!/bin/sh\n\n${block}\n\n${trimmed}\n`
    : `#!/bin/sh\n\n${block}\n`;
}

async function allocateHookBackupPath(hookPath: string): Promise<string> {
  let candidate = `${hookPath}.bak`;
  let counter = 1;
  while (await pathExists(candidate)) {
    candidate = `${hookPath}.bak.${counter}`;
    counter++;
  }
  return candidate;
}

export async function installHook(
  options: HookInstallOptions = {}
): Promise<HookInstallResult> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const git = await locateGitHooks(cwd);

  if (!git) {
    throw new Error(
      `Not a Git repository (no .git directory found from "${cwd}"). Initialize one with "git init" first.`
    );
  }

  const { config } = await loadConfig(cwd);
  const skillsDir = normalizeRelativeDir(config.sourceDir) || ".skills";
  const skipLint = Boolean(options.skipLint);
  const noIgnore = Boolean(options.noIgnore);
  const force = Boolean(options.force);
  const block = buildManagedHookBlock({ skillsDir, skipLint, noIgnore });

  await ensureDir(git.hooksDir);

  let existingContent: string | null = null;
  try {
    existingContent = await readFile(git.preCommitPath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  let action: HookInstallResult["action"];
  let backupPath: string | undefined;

  if (existingContent === null) {
    await writeFile(git.preCommitPath, `#!/bin/sh\n\n${block}\n`, "utf8");
    await ensureExecutable(git.preCommitPath);
    action = "installed";
  } else {
    const normalized = existingContent
      .replace(/^\uFEFF/, "")
      .replace(/\r\n/g, "\n")
      .replace(/\r/g, "\n");
    const range = findManagedBlockRange(normalized);

    if (range) {
      if (!force) {
        await ensureExecutable(git.preCommitPath);
        action = "already-installed";
      } else {
        const updated =
          normalized.slice(0, range.start) +
          block +
          normalized.slice(range.end);
        const finalContent = updated.endsWith("\n") ? updated : `${updated}\n`;
        await writeFile(git.preCommitPath, finalContent, "utf8");
        await ensureExecutable(git.preCommitPath);
        action = "updated";
      }
    } else if (force) {
      if (!isEffectivelyEmptyHook(normalized)) {
        backupPath = await allocateHookBackupPath(git.preCommitPath);
        await writeFile(backupPath, existingContent, "utf8");
      }
      await writeFile(git.preCommitPath, `#!/bin/sh\n\n${block}\n`, "utf8");
      await ensureExecutable(git.preCommitPath);
      action = "installed";
    } else {
      const shebang = inspectHookShebang(normalized);
      if (!shebang.isShell) {
        throw new Error(
          `Existing pre-commit hook uses a non-shell interpreter (${shebang.interpreter ?? "unknown"}). Refusing to inject POSIX sh code into it. Invoke "skillguard scan" manually from that hook, or pass --force to back it up and replace it with a managed shell hook.`
        );
      }
      const combined = insertManagedBlockAfterShebang(normalized, block);
      await writeFile(git.preCommitPath, combined, "utf8");
      await ensureExecutable(git.preCommitPath);
      action = "appended";
    }
  }

  const result: HookInstallResult = {
    action,
    hookPath: git.preCommitPath,
    skillsDir,
    skipLint,
    ...(noIgnore ? { noIgnore: true } : {}),
    ...(backupPath ? { backupPath } : {}),
  };

  if (!options.silent) {
    const relHook = path.relative(cwd, git.preCommitPath).replace(/\\/g, "/");
    const modeLabel = skipLint ? "scan only (--skip-lint)" : "scan + lint";
    console.log();
    if (backupPath) {
      const relBackup = path.relative(cwd, backupPath).replace(/\\/g, "/");
      console.log(
        `${ICONS.note} Backed up existing pre-commit hook to ${pc.cyan(relBackup)}.`
      );
    }
    if (action === "already-installed") {
      console.log(
        `${ICONS.note} skillguard pre-commit hook is already installed at ${pc.cyan(relHook)}.`
      );
      console.log(
        `${ICONS.note} ${pc.dim("Pass --force to refresh the managed hook block.")}`
      );
    } else if (action === "appended") {
      console.log(
        `${ICONS.success} Appended skillguard pre-commit hook to existing ${pc.cyan(relHook)} ${pc.dim(`(${modeLabel})`)}`
      );
    } else if (action === "updated") {
      console.log(
        `${ICONS.success} Updated skillguard pre-commit hook at ${pc.cyan(relHook)} ${pc.dim(`(${modeLabel})`)}`
      );
    } else {
      console.log(
        `${ICONS.success} Installed skillguard pre-commit hook at ${pc.cyan(relHook)} ${pc.dim(`(${modeLabel})`)}`
      );
    }
    console.log();
  }

  return result;
}

export async function uninstallHook(
  options: HookUninstallOptions = {}
): Promise<HookUninstallResult> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const git = await locateGitHooks(cwd);

  if (!git) {
    throw new Error(
      `Not a Git repository (no .git directory found from "${cwd}").`
    );
  }

  let existingContent: string | null = null;
  try {
    existingContent = await readFile(git.preCommitPath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  let result: HookUninstallResult;

  if (existingContent === null) {
    result = {
      action: "not-installed",
      hookPath: git.preCommitPath,
      deletedFile: false,
    };
  } else {
    const remaining = removeManagedBlock(existingContent);
    if (remaining === null) {
      result = {
        action: "not-installed",
        hookPath: git.preCommitPath,
        deletedFile: false,
      };
    } else if (isEffectivelyEmptyHook(remaining)) {
      await unlink(git.preCommitPath);
      result = {
        action: "removed",
        hookPath: git.preCommitPath,
        deletedFile: true,
      };
    } else {
      const cleaned = `${remaining.replace(/\n+$/, "")}\n`;
      await writeFile(git.preCommitPath, cleaned, "utf8");
      result = {
        action: "cleaned",
        hookPath: git.preCommitPath,
        deletedFile: false,
      };
    }
  }

  if (!options.silent) {
    const relHook = path.relative(cwd, git.preCommitPath).replace(/\\/g, "/");
    console.log();
    if (result.action === "not-installed") {
      console.log(
        `${ICONS.note} No skillguard pre-commit hook found at ${pc.cyan(relHook)}.`
      );
    } else if (result.action === "removed") {
      console.log(
        `${ICONS.success} Removed skillguard pre-commit hook and deleted ${pc.cyan(relHook)}.`
      );
    } else {
      console.log(
        `${ICONS.success} Removed skillguard block from ${pc.cyan(relHook)} ${pc.dim("(preserved existing hook content)")}.`
      );
    }
    console.log();
  }

  return result;
}

export async function getHookStatus(
  options: HookStatusOptions = {}
): Promise<HookStatusResult> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const git = await locateGitHooks(cwd);

  if (!git) {
    const status: HookStatusResult = {
      isGitRepo: false,
      repoRoot: null,
      hookPath: null,
      hookFileExists: false,
      installed: false,
      executable: false,
      active: false,
      skipLint: false,
    };

    if (!options.silent) {
      if (options.json) {
        console.log(JSON.stringify(status, null, 2));
      } else {
        console.log();
        console.log(
          `${ICONS.warning} Not a Git repository ${pc.dim(`(no .git directory found from ${cwd})`)}.`
        );
        console.log(
          `${ICONS.note} Pre-commit hook: ${pc.dim("not available")}`
        );
        console.log();
      }
    }

    return status;
  }

  let hookFileExists = false;
  let installed = false;
  let executable = false;
  let skipLint = false;

  try {
    const info = await stat(git.preCommitPath);
    hookFileExists = info.isFile();
    executable =
      process.platform === "win32" ? true : (info.mode & 0o111) !== 0;

    if (hookFileExists) {
      const content = await readFile(git.preCommitPath, "utf8");
      const range = findManagedBlockRange(content);
      if (range) {
        installed = true;
        const managedBlock = content.slice(range.start, range.end);
        skipLint = !managedBlock.includes("_sg_run lint");
      }
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  const active = installed && executable;
  const status: HookStatusResult = {
    isGitRepo: true,
    repoRoot: git.repoRoot,
    hookPath: git.preCommitPath,
    hookFileExists,
    installed,
    executable,
    active,
    skipLint,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(status, null, 2));
    } else {
      const relHook = path
        .relative(cwd, git.preCommitPath)
        .replace(/\\/g, "/");
      console.log();
      console.log(
        `${pc.bold("skillguard hook")} ${pc.dim("·")} pre-commit status`
      );
      console.log();
      console.log(
        `  ${ICONS.success} Git repository: ${pc.cyan(git.repoRoot)}`
      );
      if (active) {
        const modeLabel = skipLint ? "scan only (--skip-lint)" : "scan + lint";
        console.log(
          `  ${ICONS.success} Pre-commit hook: ${pc.green(pc.bold("ACTIVE"))} ${pc.dim(`(${relHook} · ${modeLabel})`)}`
        );
      } else if (installed && !executable) {
        console.log(
          `  ${ICONS.warning} Pre-commit hook: ${pc.yellow(pc.bold("INACTIVE"))} ${pc.dim(`(${relHook} is not executable — run "skillguard hook install --force")`)}`
        );
      } else {
        console.log(
          `  ${ICONS.note} Pre-commit hook: ${pc.dim("NOT INSTALLED")} ${pc.dim(`(run "skillguard hook install" to enable)`)}`
        );
      }
      console.log();
    }
  }

  return status;
}
