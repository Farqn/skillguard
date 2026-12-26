import path from "node:path";
import pc from "picocolors";
import { discoverSkills } from "../parser.js";
import {
  ALL_AGENT_IDS,
  loadConfig,
  normalizeAgentId,
  resolveTargetDirectories,
  type AgentId,
  type TargetDirectory,
} from "../registry.js";
import {
  cleanStaleLinks,
  linkOrCopyDir,
  normalizePathForCompare,
  type LinkMethod,
  type SyncAction,
} from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";

export interface SyncOptions {
  cwd?: string;
  source?: string;
  agents?: string[];
  all?: boolean;
  includeOptional?: boolean;
  copy?: boolean;
  overwrite?: boolean;
  dryRun?: boolean;
  clean?: boolean;
  excludeSkills?: ReadonlySet<string>;
  silent?: boolean;
}

export interface SyncedSkillEntry {
  skill: string;
  action: SyncAction;
  method: LinkMethod;
  fallbackUsed: boolean;
  reason?: string;
  backupPath?: string;
}

export interface TargetSyncResult {
  target: TargetDirectory;
  entries: SyncedSkillEntry[];
  cleaned: string[];
  skippedTarget?: boolean;
}

export interface SyncSummary {
  sourceDir: string;
  mode: "symlink" | "copy";
  dryRun: boolean;
  skillsCount: number;
  targets: TargetSyncResult[];
  totals: {
    synced: number;
    skipped: number;
    conflicts: number;
    cleaned: number;
    fallbacks: number;
  };
}

export function parseAgentList(rawAgents: string[]): AgentId[] {
  const tokens = rawAgents
    .flatMap((entry) => entry.split(","))
    .map((item) => item.trim().toLowerCase())
    .filter((item) => item.length > 0);

  const normalized: AgentId[] = [];
  const invalid: string[] = [];
  for (const token of tokens) {
    const id = normalizeAgentId(token);
    if (id) {
      normalized.push(id);
    } else {
      invalid.push(token);
    }
  }

  if (invalid.length > 0) {
    throw new Error(
      `Unknown agent(s): ${invalid.join(", ")}. Supported agents: ${ALL_AGENT_IDS.join(", ")}.`
    );
  }

  return Array.from(new Set(normalized));
}

export async function syncSkills(
  options: SyncOptions = {}
): Promise<SyncSummary> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);

  const sourceDirRel = options.source ?? config.sourceDir;
  const sourceDirAbs = path.resolve(cwd, sourceDirRel);

  let selectedAgents: AgentId[];
  if (options.all) {
    selectedAgents = [...ALL_AGENT_IDS];
  } else if (options.agents && options.agents.length > 0) {
    selectedAgents = parseAgentList(options.agents);
  } else {
    selectedAgents = config.agents;
  }

  if (selectedAgents.length === 0) {
    throw new Error(
      `No target agents selected. Pass --agents <list>, --all, or configure "agents" in skillguard.json.`
    );
  }

  const includeOptional =
    options.includeOptional ?? Boolean(config.includeOptionalDirs);
  const useCopy = options.copy ?? config.mode === "copy";
  const overwrite = Boolean(options.overwrite);
  const dryRun = Boolean(options.dryRun);
  const clean = Boolean(options.clean);

  const skills = await discoverSkills(sourceDirAbs);
  if (skills.length === 0) {
    throw new Error(
      `No skills found in "${sourceDirRel}". Create one with "skillguard init <skill-name>" or specify --source <dir>.`
    );
  }

  const activeSkillNames = new Set(skills.map((s) => s.name));
  const skillsToSync = options.excludeSkills
    ? skills.filter((s) => !options.excludeSkills!.has(s.name))
    : skills;
  const targetDirs = resolveTargetDirectories(selectedAgents, {
    includeOptional,
  });

  const targets: TargetSyncResult[] = [];
  let synced = 0;
  let skipped = 0;
  let conflicts = 0;
  let cleanedCount = 0;
  let fallbacks = 0;

  const normSource = normalizePathForCompare(sourceDirAbs);

  for (const target of targetDirs) {
    const absTargetDir = path.resolve(cwd, target.dir);

    // Prevent syncing the source directory onto itself
    if (normalizePathForCompare(absTargetDir) === normSource) {
      targets.push({
        target,
        entries: [],
        cleaned: [],
        skippedTarget: true,
      });
      continue;
    }

    const entries: SyncedSkillEntry[] = [];

    for (const skill of skillsToSync) {
      const destDir = path.join(absTargetDir, skill.name);
      const res = await linkOrCopyDir(skill.skillDir, destDir, {
        copy: useCopy,
        dryRun,
        overwrite,
      });

      entries.push({
        skill: skill.name,
        action: res.action,
        method: res.method,
        fallbackUsed: res.fallbackUsed,
        ...(res.reason ? { reason: res.reason } : {}),
        ...(res.backupPath ? { backupPath: res.backupPath } : {}),
      });

      if (res.action === "skipped") {
        skipped++;
      } else if (res.action === "conflict") {
        conflicts++;
      } else {
        synced++;
      }
      if (res.fallbackUsed) {
        fallbacks++;
      }
    }

    let cleaned: string[] = [];
    if (clean) {
      cleaned = await cleanStaleLinks(
        absTargetDir,
        sourceDirAbs,
        activeSkillNames,
        { dryRun }
      );
      cleanedCount += cleaned.length;
    }

    targets.push({
      target,
      entries,
      cleaned,
    });
  }

  const summary: SyncSummary = {
    sourceDir: sourceDirRel,
    mode: useCopy ? "copy" : "symlink",
    dryRun,
    skillsCount: skillsToSync.length,
    targets,
    totals: {
      synced,
      skipped,
      conflicts,
      cleaned: cleanedCount,
      fallbacks,
    },
  };

  if (!options.silent) {
    printSyncSummary(summary, cwd);
  }

  return summary;
}

function printSyncSummary(summary: SyncSummary, cwd: string): void {
  const modeLabel =
    summary.mode === "copy"
      ? "copy"
      : process.platform === "win32"
        ? "junction"
        : "symlink";
  const dryRunBadge = summary.dryRun
    ? ` ${pc.bgYellow(pc.black(" DRY RUN "))}`
    : "";

  console.log();
  console.log(
    `${pc.bold("skillguard")} ${pc.dim("·")} syncing ${pc.cyan(String(summary.skillsCount))} skill${summary.skillsCount === 1 ? "" : "s"} from ${pc.cyan(summary.sourceDir)} ${pc.dim(`(${modeLabel})`)}${dryRunBadge}`
  );
  console.log();

  for (const result of summary.targets) {
    const agentList = result.target.agents.join(", ");
    console.log(
      `  ${pc.bold(result.target.dir)} ${pc.dim(`(${agentList})`)}`
    );

    if (result.skippedTarget) {
      console.log(
        `    ${ICONS.warning} ${pc.dim("Skipped (same path as source directory)")}`
      );
      continue;
    }

    for (const entry of result.entries) {
      const fallbackTag = entry.fallbackUsed
        ? ` ${pc.yellow("(copied — symlink fallback)")}`
        : "";
      const backupTag = entry.backupPath
        ? ` ${pc.dim(`(backed up to ${path.relative(cwd, entry.backupPath).replace(/\\/g, "/")})`)}`
        : "";

      switch (entry.action) {
        case "linked": {
          const verb = summary.dryRun ? "would link" : "linked";
          console.log(
            `    ${pc.green("+")} ${entry.skill} ${pc.dim(`${verb} (${entry.method})`)}${fallbackTag}`
          );
          break;
        }
        case "copied": {
          const verb = summary.dryRun ? "would copy" : "copied";
          console.log(
            `    ${pc.green("+")} ${entry.skill} ${pc.dim(verb)}${fallbackTag}`
          );
          break;
        }
        case "updated": {
          const verb = summary.dryRun ? "would update" : "updated";
          console.log(
            `    ${pc.cyan("~")} ${entry.skill} ${pc.dim(`${verb} (${entry.method})`)}${fallbackTag}${backupTag}`
          );
          break;
        }
        case "skipped":
          console.log(
            `    ${pc.dim("=")} ${pc.dim(entry.skill)} ${pc.dim("up to date")}`
          );
          break;
        case "conflict":
          console.log(
            `    ${ICONS.warning} ${pc.yellow(entry.skill)} ${pc.yellow("conflict — preserved")}`
          );
          if (entry.reason) {
            console.log(`      ${pc.dim(entry.reason)}`);
          }
          break;
      }
    }

    for (const removed of result.cleaned) {
      const label = summary.dryRun ? "would clean stale link" : "cleaned stale link";
      console.log(`    ${pc.red("-")} ${removed} ${pc.dim(label)}`);
    }
  }

  console.log();
  const parts = [
    pc.green(`${summary.totals.synced} synced`),
    pc.dim(`${summary.totals.skipped} skipped`),
  ];
  if (summary.totals.conflicts > 0) {
    parts.push(
      pc.yellow(
        `${summary.totals.conflicts} conflict${summary.totals.conflicts === 1 ? "" : "s"}`
      )
    );
  }
  if (summary.totals.cleaned > 0) {
    parts.push(pc.red(`${summary.totals.cleaned} cleaned`));
  }
  if (summary.totals.fallbacks > 0) {
    parts.push(pc.yellow(`${summary.totals.fallbacks} copy fallback`));
  }

  const footerIcon =
    summary.totals.conflicts > 0
      ? ICONS.warning
      : summary.dryRun
        ? ICONS.info
        : ICONS.success;
  const footerNote = summary.dryRun
    ? pc.dim(" (no files modified)")
    : "";
  console.log(`${footerIcon} ${parts.join(pc.dim(" · "))}${footerNote}`);
  if (summary.totals.conflicts > 0) {
    console.log(
      `${ICONS.note} ${pc.dim("Conflicting target directories were left untouched. Review them or pass --overwrite to back up and replace.")}`
    );
  }
  console.log();
}
