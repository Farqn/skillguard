import { watch as fsWatch, type FSWatcher } from "node:fs";
import { readdir, stat } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import {
  ALL_AGENT_IDS,
  loadConfig,
  resolveTargetDirectories,
  type AgentId,
} from "../registry.js";
import { SEVERITY_RANK } from "../security/rules.js";
import {
  lstatSafe,
  normalizePathForCompare,
  resolveSymlinkTarget,
} from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";
import { lintDirectory, type LintSummary } from "./lint.js";
import { scanDirectory, type ScanSummary } from "./scan.js";
import { parseAgentList, syncSkills, type SyncSummary } from "./sync.js";

export const DEFAULT_DEBOUNCE_MS = 250;

export interface WatchOptions {
  cwd?: string;
  source?: string;
  failOn?: string;
  ignoreInlineDirectives?: boolean;
  sync?: boolean;
  agents?: string[];
  all?: boolean;
  includeOptional?: boolean;
  copy?: boolean;
  clean?: boolean;
  debounceMs?: number;
  silent?: boolean;
  /** Optional callback invoked after each debounced cycle completes (useful for testing). */
  onCycle?: (result: WatchCycleResult) => void;
}

export interface WatchCycleErrors {
  scan?: string;
  lint?: string;
  sync?: string;
}

export interface WatchBlockedSkill {
  skill: string;
  reason: string;
  alreadySynced: boolean;
  syncedViaSymlink: boolean;
  syncedTargets: string[];
}

export interface WatchCycleResult {
  timestamp: string;
  triggerFile?: string;
  scan?: ScanSummary;
  lint?: LintSummary;
  sync?: SyncSummary;
  blockedSkills?: WatchBlockedSkill[];
  syncSkippedReason?: string;
  errors: WatchCycleErrors;
}

export interface WatchHandle {
  dir: string;
  absDir: string;
  recursiveFallback: boolean;
  close: () => Promise<void>;
  runCycle: (triggerFile?: string) => Promise<WatchCycleResult>;
}

function formatTimestamp(date: Date): string {
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  const ss = String(date.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

function shouldIgnoreEventPath(relPath?: string | null): boolean {
  if (!relPath) {
    return false;
  }
  const normalized = relPath.replace(/\\/g, "/");
  const segments = normalized.split("/");
  return segments.some((seg) => {
    const lower = seg.toLowerCase();
    return (
      seg === ".git" ||
      seg === "node_modules" ||
      lower === ".ds_store" ||
      lower === "thumbs.db"
    );
  });
}

async function collectSubdirectories(rootDir: string): Promise<string[]> {
  const dirs: string[] = [rootDir];
  const queue: string[] = [rootDir];

  while (queue.length > 0) {
    const current = queue.shift()!;
    let entries;
    try {
      entries = await readdir(current, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (entry.name === ".git" || entry.name === "node_modules") {
        continue;
      }
      if (entry.isDirectory()) {
        const subDir = path.join(current, entry.name);
        dirs.push(subDir);
        queue.push(subDir);
      }
    }
  }

  return dirs;
}

/**
 * Starts watching the configured skills directory and runs scan + lint +
 * optional sync on debounced filesystem changes without crashing on errors.
 */
export async function startWatch(
  dirArg?: string,
  options: WatchOptions = {}
): Promise<WatchHandle> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);
  const targetDirRel = options.source ?? dirArg ?? config.sourceDir;
  const targetDirAbs = path.resolve(cwd, targetDirRel);

  let dirStat;
  try {
    dirStat = await stat(targetDirAbs);
  } catch {
    throw new Error(
      `Skills directory "${targetDirRel}" does not exist. Create one with "skillguard init <skill-name>" or specify --source <dir>.`
    );
  }
  if (!dirStat.isDirectory()) {
    throw new Error(`Watch target "${targetDirRel}" is not a directory.`);
  }

  const syncEnabled = options.sync !== false;
  const debounceMs =
    options.debounceMs !== undefined &&
    Number.isFinite(options.debounceMs) &&
    options.debounceMs >= 0
      ? options.debounceMs
      : DEFAULT_DEBOUNCE_MS;
  const silent = Boolean(options.silent);

  const watchers = new Map<string, FSWatcher>();
  let recursiveFallback = false;
  let closed = false;
  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  let activeCycle: Promise<void> | null = null;
  let pendingRerun = false;
  let pendingTrigger: string | undefined;

  const inspectSyncedTargetsForSkill = async (
    skillName: string,
    skillDirAbs: string
  ): Promise<{
    alreadySynced: boolean;
    syncedViaSymlink: boolean;
    syncedTargets: string[];
  }> => {
    let selectedAgents: AgentId[];
    let includeOptional: boolean;
    try {
      const { config: currentConfig } = await loadConfig(cwd);
      if (options.all) {
        selectedAgents = [...ALL_AGENT_IDS];
      } else if (options.agents && options.agents.length > 0) {
        selectedAgents = parseAgentList(options.agents);
      } else {
        selectedAgents = currentConfig.agents;
      }
      includeOptional =
        options.includeOptional ?? Boolean(currentConfig.includeOptionalDirs);
    } catch {
      return { alreadySynced: false, syncedViaSymlink: false, syncedTargets: [] };
    }

    const normSourceDir = normalizePathForCompare(targetDirAbs);
    const normSkillDir = normalizePathForCompare(skillDirAbs);
    const targetDirs = resolveTargetDirectories(selectedAgents, {
      includeOptional,
    });

    const syncedTargets: string[] = [];
    let syncedViaSymlink = false;

    for (const target of targetDirs) {
      const absTargetDir = path.resolve(cwd, target.dir);
      if (normalizePathForCompare(absTargetDir) === normSourceDir) {
        continue;
      }
      const destPath = path.join(absTargetDir, skillName);
      const destStats = await lstatSafe(destPath);
      if (!destStats) {
        continue;
      }

      if (destStats.isSymbolicLink()) {
        const resolved = await resolveSymlinkTarget(destPath);
        if (resolved && normalizePathForCompare(resolved) === normSkillDir) {
          syncedTargets.push(target.dir);
          syncedViaSymlink = true;
        }
      } else if (destStats.isDirectory()) {
        syncedTargets.push(target.dir);
      }
    }

    return {
      alreadySynced: syncedTargets.length > 0,
      syncedViaSymlink,
      syncedTargets,
    };
  };

  const runCycle = async (triggerFile?: string): Promise<WatchCycleResult> => {
    const timestamp = formatTimestamp(new Date());
    const errors: WatchCycleErrors = {};
    let scanResult: ScanSummary | undefined;
    let lintResult: LintSummary | undefined;
    let syncResult: SyncSummary | undefined;
    let blockedSkills: WatchBlockedSkill[] | undefined;
    let syncSkippedReason: string | undefined;

    if (!silent) {
      const triggerLabel = triggerFile ? ` (${triggerFile})` : "";
      console.log(
        pc.dim(`─── [${timestamp}] change detected${triggerLabel} ───`)
      );
    }

    try {
      scanResult = await scanDirectory(targetDirRel, {
        cwd,
        failOn: options.failOn,
        ignoreInlineDirectives: Boolean(options.ignoreInlineDirectives),
        silent,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      errors.scan = msg;
      if (!silent) {
        console.error(`${ICONS.error} ${pc.red("scan error:")} ${msg}`);
      }
    }

    try {
      lintResult = await lintDirectory(targetDirRel, {
        cwd,
        silent,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      errors.lint = msg;
      if (!silent) {
        console.error(`${ICONS.error} ${pc.red("lint error:")} ${msg}`);
      }
    }

    if (syncEnabled) {
      if (errors.scan || !scanResult) {
        syncSkippedReason = `Sync skipped because security scan failed: ${errors.scan ?? "unknown scan error"}`;
        if (!silent) {
          console.error(
            `${ICONS.warning} ${pc.yellow(syncSkippedReason)}`
          );
        }
      } else {
        const thresholdRank = SEVERITY_RANK[scanResult.failOn];
        const failingResults = scanResult.results.filter((res) =>
          res.findings.some((f) => SEVERITY_RANK[f.severity] >= thresholdRank)
        );
        const failingSkillNames = new Set(failingResults.map((r) => r.skill));

        if (failingResults.length > 0) {
          blockedSkills = [];
          for (const failing of failingResults) {
            const skillDirAbs = path.resolve(cwd, failing.skillDir);
            const syncState = await inspectSyncedTargetsForSkill(
              failing.skill,
              skillDirAbs
            );
            const reason = `Security findings met or exceeded --fail-on ${scanResult.failOn.toLowerCase()} (${failing.verdict}).`;
            const entry: WatchBlockedSkill = {
              skill: failing.skill,
              reason,
              alreadySynced: syncState.alreadySynced,
              syncedViaSymlink: syncState.syncedViaSymlink,
              syncedTargets: syncState.syncedTargets,
            };
            blockedSkills.push(entry);

            if (!silent) {
              console.error(
                `${ICONS.warning} ${pc.red(pc.bold(`Blocked sync for "${failing.skill}":`))} ${reason}`
              );
              if (syncState.alreadySynced) {
                const targetList = syncState.syncedTargets.join(", ");
                if (syncState.syncedViaSymlink) {
                  console.error(
                    `  ${ICONS.error} ${pc.red(`WARNING: "${failing.skill}" is already symlinked/junctioned into ${targetList}. In symlink mode, changes in ${targetDirRel} are immediately visible to the agent even though watch blocked re-syncing!`)}`
                  );
                } else {
                  console.error(
                    `  ${ICONS.warning} ${pc.yellow(`WARNING: "${failing.skill}" was previously synced into ${targetList} and has now become unsafe. Existing agent copies were not updated.`)}`
                  );
                }
              }
            }
          }
        }

        const safeSkillCount =
          scanResult.results.length - failingSkillNames.size;

        if (safeSkillCount > 0) {
          try {
            syncResult = await syncSkills({
              cwd,
              source: targetDirRel,
              agents: options.agents,
              all: options.all,
              includeOptional: options.includeOptional,
              copy: options.copy,
              clean: options.clean,
              ...(failingSkillNames.size > 0
                ? { excludeSkills: failingSkillNames }
                : {}),
              silent,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            errors.sync = msg;
            if (!silent) {
              console.error(`${ICONS.error} ${pc.red("sync error:")} ${msg}`);
            }
          }
        } else {
          syncSkippedReason = `All discovered skills failed --fail-on ${scanResult.failOn.toLowerCase()}; sync skipped.`;
          if (!silent) {
            console.error(`${ICONS.warning} ${pc.yellow(syncSkippedReason)}`);
          }
        }
      }
    }

    const cycleResult: WatchCycleResult = {
      timestamp,
      ...(triggerFile ? { triggerFile } : {}),
      ...(scanResult ? { scan: scanResult } : {}),
      ...(lintResult ? { lint: lintResult } : {}),
      ...(syncResult ? { sync: syncResult } : {}),
      ...(blockedSkills && blockedSkills.length > 0 ? { blockedSkills } : {}),
      ...(syncSkippedReason ? { syncSkippedReason } : {}),
      errors,
    };

    options.onCycle?.(cycleResult);
    return cycleResult;
  };

  const syncFallbackSubdirWatchers = async (): Promise<void> => {
    if (!recursiveFallback || closed) {
      return;
    }
    const currentDirs = new Set(await collectSubdirectories(targetDirAbs));
    for (const [watchedDir, watcher] of watchers.entries()) {
      if (!currentDirs.has(watchedDir)) {
        try {
          watcher.close();
        } catch {
          // Ignore close errors for removed directories
        }
        watchers.delete(watchedDir);
      }
    }
    for (const dir of currentDirs) {
      if (!watchers.has(dir) && !closed) {
        attachNonRecursiveWatcher(dir);
      }
    }
  };

  const flushDebouncedCycle = (): void => {
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (closed) {
      return;
    }

    if (activeCycle) {
      pendingRerun = true;
      return;
    }

    const trigger = pendingTrigger;
    pendingTrigger = undefined;

    const execute = async (): Promise<void> => {
      try {
        await syncFallbackSubdirWatchers();
        if (!closed) {
          await runCycle(trigger);
        }
      } catch (err) {
        if (!silent && !closed) {
          const msg = err instanceof Error ? err.message : String(err);
          console.error(`${ICONS.error} ${pc.red("watch cycle error:")} ${msg}`);
        }
      } finally {
        activeCycle = null;
        if (pendingRerun && !closed) {
          pendingRerun = false;
          // If a newer event already armed debounceTimer, let it coalesce instead of running twice
          if (debounceTimer === null) {
            flushDebouncedCycle();
          }
        }
      }
    };

    activeCycle = execute();
  };

  const scheduleCycle = (relFile?: string): void => {
    if (closed) {
      return;
    }
    if (shouldIgnoreEventPath(relFile)) {
      return;
    }
    if (relFile) {
      pendingTrigger = relFile.replace(/\\/g, "/");
    }
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
    }
    debounceTimer = setTimeout(flushDebouncedCycle, debounceMs);
  };

  const attachNonRecursiveWatcher = (dirPath: string): void => {
    if (closed || watchers.has(dirPath)) {
      return;
    }
    try {
      const watcher = fsWatch(dirPath, (_eventType, filename) => {
        const nameStr = typeof filename === "string" ? filename : undefined;
        const fullChanged = nameStr ? path.join(dirPath, nameStr) : dirPath;
        const relChanged = path
          .relative(targetDirAbs, fullChanged)
          .replace(/\\/g, "/");
        scheduleCycle(relChanged || undefined);
      });
      watcher.on("error", () => {
        try {
          watcher.close();
        } catch {
          // Ignore close errors
        }
        watchers.delete(dirPath);
      });
      watchers.set(dirPath, watcher);
    } catch {
      // Directory may have been removed before watcher attached
    }
  };

  // Prefer native recursive fs.watch; gracefully fall back to per-directory watchers
  try {
    const rootWatcher = fsWatch(
      targetDirAbs,
      { recursive: true },
      (_eventType, filename) => {
        const nameStr = typeof filename === "string" ? filename : undefined;
        scheduleCycle(nameStr);
      }
    );
    rootWatcher.on("error", (err) => {
      if (!silent && !closed) {
        console.error(
          `${ICONS.warning} ${pc.yellow("watch error:")} ${err.message}`
        );
      }
    });
    watchers.set(targetDirAbs, rootWatcher);
  } catch {
    recursiveFallback = true;
    const dirs = await collectSubdirectories(targetDirAbs);
    for (const dir of dirs) {
      attachNonRecursiveWatcher(dir);
    }
  }

  if (!silent) {
    const pipeline = syncEnabled ? "scan · lint · sync" : "scan · lint";
    console.log();
    console.log(
      `${pc.bold("skillguard watch")} ${pc.dim("·")} watching ${pc.cyan(targetDirRel)} ${pc.dim(`(${pipeline})`)}`
    );
    console.log(
      `${ICONS.note} ${pc.dim("Listening for file changes. Press Ctrl+C to stop.")}`
    );
    console.log();
  }

  const close = async (): Promise<void> => {
    if (closed) {
      if (activeCycle) {
        await activeCycle;
      }
      return;
    }
    closed = true;
    pendingRerun = false;

    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }

    for (const watcher of watchers.values()) {
      try {
        watcher.close();
      } catch {
        // Ignore close errors
      }
    }
    watchers.clear();

    if (activeCycle) {
      await activeCycle;
    }
  };

  return {
    dir: targetDirRel,
    absDir: targetDirAbs,
    recursiveFallback,
    close,
    runCycle,
  };
}

/**
 * CLI entry point for `skillguard watch`: starts watching and waits cleanly
 * until SIGINT or SIGTERM is received.
 */
export async function watchSkills(
  dirArg?: string,
  options: WatchOptions = {}
): Promise<void> {
  const handle = await startWatch(dirArg, options);

  await new Promise<void>((resolve) => {
    let shuttingDown = false;

    const shutdown = (): void => {
      if (shuttingDown) {
        return;
      }
      shuttingDown = true;
      process.off("SIGINT", shutdown);
      process.off("SIGTERM", shutdown);

      void handle
        .close()
        .catch(() => {})
        .finally(() => {
          if (!options.silent) {
            console.log();
            console.log(
              `${ICONS.note} Stopped watching ${pc.cyan(handle.dir)}.`
            );
          }
          resolve();
        });
    };

    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
  });
}
