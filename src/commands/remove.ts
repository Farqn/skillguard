import path from "node:path";
import pc from "picocolors";
import { SKILL_FILENAME } from "../parser.js";
import {
  ALL_AGENT_IDS,
  loadConfig,
  resolveTargetDirectories,
} from "../registry.js";
import {
  computeSkillIntegrity,
  LOCKFILE_FILENAME,
  LOCKFILE_VERSION,
  readLockfile,
  writeLockfile,
  type SkillGuardLockfile,
  type SkillLockEntry,
} from "../security/lockfile.js";
import { validateSkillNameSafe } from "../utils/fetch-source.js";
import {
  clearManagedCopyRecord,
  lstatSafe,
  normalizePathForCompare,
  pathExists,
  removeEntry,
  resolveSymlinkTarget,
} from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";

export interface RemoveOptions {
  cwd?: string;
  dest?: string;
  lockfile?: string;
  dryRun?: boolean;
  keepLock?: boolean;
  json?: boolean;
  silent?: boolean;
}

export type AgentCleanupAction = "removed" | "would-remove" | "skipped";
export type AgentEntryKind = "symlink" | "copy" | "directory" | "file";

export interface AgentCleanupEntry {
  targetDir: string;
  entryPath: string;
  action: AgentCleanupAction;
  kind: AgentEntryKind;
  reason?: string;
}

export type LockfileRemoveStatus =
  | "removed"
  | "would-remove"
  | "kept"
  | "not-present"
  | "no-lockfile";

export interface RemoveSummary {
  skill: string;
  destination: string;
  skillPath: string;
  dryRun: boolean;
  keepLock: boolean;
  removedSource: boolean;
  agentCleanups: AgentCleanupEntry[];
  lockfilePath: string;
  lockfileStatus: LockfileRemoveStatus;
}

export async function removeSkill(
  skillName: string,
  options: RemoveOptions = {}
): Promise<RemoveSummary> {
  validateSkillNameSafe(skillName);

  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);
  const destRel = options.dest ?? config.sourceDir;
  const destAbs = path.resolve(cwd, destRel);
  const lockfileRel = options.lockfile ?? LOCKFILE_FILENAME;
  const lockfileAbs = path.resolve(cwd, lockfileRel);
  const dryRun = Boolean(options.dryRun);
  const keepLock = Boolean(options.keepLock);

  const targetSkillDir = path.resolve(destAbs, skillName);
  const relCheck = path.relative(destAbs, targetSkillDir);
  if (!relCheck || relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
    throw new Error(
      `Security violation: skill path for "${skillName}" escapes "${destRel}".`
    );
  }

  const canonicalStats = await lstatSafe(targetSkillDir);
  if (!canonicalStats) {
    throw new Error(
      `Skill "${skillName}" not found in "${destRel}".`
    );
  }

  // Compute canonical integrity hash BEFORE removing the source directory so
  // we can safely verify exact synced copies in agent directories.
  const canonicalIntegrity = canonicalStats.isDirectory()
    ? await computeSkillIntegrity(targetSkillDir)
    : null;

  const normSourceDir = normalizePathForCompare(destAbs);
  const normCanonicalSkill = normalizePathForCompare(targetSkillDir);

  const targetDirs = resolveTargetDirectories(ALL_AGENT_IDS, {
    includeOptional: true,
  });

  const agentCleanups: AgentCleanupEntry[] = [];

  for (const target of targetDirs) {
    const absTargetDir = path.resolve(cwd, target.dir);
    if (normalizePathForCompare(absTargetDir) === normSourceDir) {
      continue;
    }

    const entryAbs = path.join(absTargetDir, skillName);
    const entryStats = await lstatSafe(entryAbs);
    if (!entryStats) {
      continue;
    }

    const entryRel = path.relative(cwd, entryAbs).replace(/\\/g, "/");

    if (entryStats.isSymbolicLink()) {
      const resolvedTarget = await resolveSymlinkTarget(entryAbs);
      if (
        resolvedTarget &&
        normalizePathForCompare(resolvedTarget) === normCanonicalSkill
      ) {
        if (!dryRun) {
          await removeEntry(entryAbs);
        }
        agentCleanups.push({
          targetDir: target.dir,
          entryPath: entryRel,
          action: dryRun ? "would-remove" : "removed",
          kind: "symlink",
        });
      } else {
        agentCleanups.push({
          targetDir: target.dir,
          entryPath: entryRel,
          action: "skipped",
          kind: "symlink",
          reason: "Symlink points to a different target; preserved.",
        });
      }
      continue;
    }

    if (entryStats.isDirectory()) {
      const hasSkillFile = await pathExists(path.join(entryAbs, SKILL_FILENAME));
      let isExactCopy = false;

      if (hasSkillFile && canonicalIntegrity) {
        const copyIntegrity = await computeSkillIntegrity(entryAbs);
        isExactCopy = copyIntegrity.integrity === canonicalIntegrity.integrity;
      }

      if (isExactCopy) {
        if (!dryRun) {
          await removeEntry(entryAbs);
          await clearManagedCopyRecord(entryAbs);
        }
        agentCleanups.push({
          targetDir: target.dir,
          entryPath: entryRel,
          action: dryRun ? "would-remove" : "removed",
          kind: "copy",
        });
      } else {
        agentCleanups.push({
          targetDir: target.dir,
          entryPath: entryRel,
          action: "skipped",
          kind: "directory",
          reason:
            "Directory contents differ from canonical skill (or missing SKILL.md); preserved.",
        });
      }
      continue;
    }

    agentCleanups.push({
      targetDir: target.dir,
      entryPath: entryRel,
      action: "skipped",
      kind: "file",
      reason: "Unrelated file preserved.",
    });
  }

  // Delete canonical skill directory
  if (!dryRun) {
    await removeEntry(targetSkillDir);
  }

  // Prune entry from skillguard.lock.json unless --keep-lock
  let lockfileStatus: LockfileRemoveStatus;
  if (keepLock) {
    lockfileStatus = "kept";
  } else {
    const existingLockfile = await readLockfile(lockfileAbs);
    if (!existingLockfile) {
      lockfileStatus = "no-lockfile";
    } else if (
      Object.prototype.hasOwnProperty.call(existingLockfile.skills, skillName)
    ) {
      if (dryRun) {
        lockfileStatus = "would-remove";
      } else {
        const nextSkills: Record<string, SkillLockEntry> = {};
        for (const [key, value] of Object.entries(existingLockfile.skills)) {
          if (key !== skillName) {
            nextSkills[key] = value;
          }
        }
        const nextLockfile: SkillGuardLockfile = {
          version: LOCKFILE_VERSION,
          skills: nextSkills,
        };
        await writeLockfile(lockfileAbs, nextLockfile);
        lockfileStatus = "removed";
      }
    } else {
      lockfileStatus = "not-present";
    }
  }

  const skillPathRel = path.relative(cwd, targetSkillDir).replace(/\\/g, "/");
  const summary: RemoveSummary = {
    skill: skillName,
    destination: destRel,
    skillPath: skillPathRel,
    dryRun,
    keepLock,
    removedSource: !dryRun,
    agentCleanups,
    lockfilePath: lockfileRel,
    lockfileStatus,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      printRemoveSummary(summary);
    }
  }

  return summary;
}

function printRemoveSummary(summary: RemoveSummary): void {
  const dryRunBadge = summary.dryRun
    ? ` ${pc.bgYellow(pc.black(" DRY RUN "))}`
    : "";

  console.log();
  console.log(
    `${pc.bold("skillguard remove")} ${pc.dim("·")} removing ${pc.cyan(summary.skill)} from ${pc.cyan(summary.destination)}${dryRunBadge}`
  );
  console.log();

  const sourceVerb = summary.dryRun ? "would delete" : "deleted";
  console.log(
    `  ${pc.red("-")} ${pc.bold(summary.skillPath)} ${pc.dim(`(${sourceVerb} canonical skill)`)}`
  );

  for (const item of summary.agentCleanups) {
    if (item.action === "removed" || item.action === "would-remove") {
      const verb =
        item.action === "would-remove" ? "would remove" : "removed";
      const kindLabel =
        item.kind === "symlink"
          ? process.platform === "win32"
            ? "junction/symlink"
            : "symlink"
          : "synced copy";
      console.log(
        `  ${pc.red("-")} ${item.entryPath} ${pc.dim(`(${verb} ${kindLabel})`)}`
      );
    } else {
      console.log(
        `  ${ICONS.warning} ${item.entryPath} ${pc.dim(`(skipped — ${item.reason ?? "preserved"})`)}`
      );
    }
  }

  if (summary.lockfileStatus === "removed") {
    console.log(
      `  ${pc.red("-")} ${pc.cyan(summary.lockfilePath)} ${pc.dim(`(pruned "${summary.skill}" entry)`)}`
    );
  } else if (summary.lockfileStatus === "would-remove") {
    console.log(
      `  ${pc.red("-")} ${pc.cyan(summary.lockfilePath)} ${pc.dim(`(would prune "${summary.skill}" entry)`)}`
    );
  } else if (summary.lockfileStatus === "kept") {
    console.log(
      `  ${ICONS.note} ${pc.cyan(summary.lockfilePath)} ${pc.dim("(preserved due to --keep-lock)")}`
    );
  }

  console.log();

  const removedAgents = summary.agentCleanups.filter(
    (c) => c.action === "removed" || c.action === "would-remove"
  ).length;
  const skippedAgents = summary.agentCleanups.filter(
    (c) => c.action === "skipped"
  ).length;

  const parts: string[] = [
    summary.dryRun
      ? pc.cyan(`would remove "${summary.skill}"`)
      : pc.green(`removed "${summary.skill}"`),
  ];
  if (removedAgents > 0) {
    const label = summary.dryRun
      ? `${removedAgents} agent link/copy target${removedAgents === 1 ? "" : "s"} to clean`
      : `${removedAgents} agent target${removedAgents === 1 ? "" : "s"} cleaned`;
    parts.push(pc.dim(label));
  }
  if (skippedAgents > 0) {
    parts.push(
      pc.yellow(
        `${skippedAgents} unrelated target${skippedAgents === 1 ? "" : "s"} preserved`
      )
    );
  }

  const footerIcon = summary.dryRun ? ICONS.note : ICONS.success;
  const dryRunNote = summary.dryRun ? pc.dim(" (no files modified)") : "";
  console.log(`${footerIcon} ${parts.join(pc.dim(" · "))}${dryRunNote}`);
  console.log();
}
