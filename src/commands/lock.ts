import path from "node:path";
import pc from "picocolors";
import { discoverSkills } from "../parser.js";
import { loadConfig } from "../registry.js";
import {
  buildLockfileFromSkills,
  LOCKFILE_FILENAME,
  readLockfile,
  verifySkillsAgainstLockfile,
  writeLockfile,
  type SkillGuardLockfile,
  type SkillLockChange,
  type SkillLockChangeStatus,
  type SkillVerifyEntry,
  type SkillVerifyStatus,
} from "../security/lockfile.js";
import { ICONS } from "../utils/icons.js";

export interface LockOptions {
  cwd?: string;
  lockfile?: string;
  check?: boolean;
  json?: boolean;
  silent?: boolean;
}

export interface VerifyOptions {
  cwd?: string;
  lockfile?: string;
  json?: boolean;
  silent?: boolean;
}

export interface LockSummary {
  mode: "lock";
  directory: string;
  lockfilePath: string;
  totalSkills: number;
  shouldFail: boolean;
  counts: {
    LOCKED: number;
    UPDATED: number;
    UNCHANGED: number;
    REMOVED: number;
  };
  changes: SkillLockChange[];
  lockfile: SkillGuardLockfile;
}

export interface VerifySummary {
  mode: "verify";
  directory: string;
  lockfilePath: string;
  ok: boolean;
  shouldFail: boolean;
  totalSkills: number;
  counts: {
    OK: number;
    MODIFIED: number;
    UNTRACKED: number;
    MISSING: number;
  };
  skills: SkillVerifyEntry[];
}

export type LockOrVerifySummary = LockSummary | VerifySummary;

function formatLockStatusBadge(status: SkillLockChangeStatus): string {
  switch (status) {
    case "LOCKED":
      return pc.bgGreen(pc.black(" LOCKED "));
    case "UPDATED":
      return pc.bgYellow(pc.black(" UPDATED "));
    case "UNCHANGED":
      return pc.dim("UNCHANGED");
    case "REMOVED":
      return pc.bgRed(pc.white(" REMOVED "));
  }
}

function formatVerifyStatusBadge(status: SkillVerifyStatus): string {
  switch (status) {
    case "OK":
      return pc.bgGreen(pc.black(" OK "));
    case "MODIFIED":
      return pc.bgRed(pc.white(" MODIFIED "));
    case "UNTRACKED":
      return pc.bgYellow(pc.black(" UNTRACKED "));
    case "MISSING":
      return pc.bgRed(pc.white(" MISSING "));
  }
}

function shortDigest(digest?: string): string {
  if (!digest) {
    return "";
  }
  return digest.slice(0, 12);
}

/**
 * Verifies the current skills directory against `skillguard.lock.json`
 * (or `--lockfile <path>`).
 */
export async function verifySkills(
  dirArg?: string,
  options: VerifyOptions = {}
): Promise<VerifySummary> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);
  const targetDirRel = dirArg ?? config.sourceDir;
  const targetDirAbs = path.resolve(cwd, targetDirRel);
  const lockfileRel = options.lockfile ?? LOCKFILE_FILENAME;
  const lockfileAbs = path.resolve(cwd, lockfileRel);

  const lockfile = await readLockfile(lockfileAbs);
  if (!lockfile) {
    const lockCmd =
      options.lockfile !== undefined
        ? `skillguard lock --lockfile ${lockfileRel}`
        : "skillguard lock";
    throw new Error(
      `Lockfile "${lockfileRel}" not found. Run "${lockCmd}" to generate an integrity lockfile.`
    );
  }

  const discovered = await discoverSkills(targetDirAbs);
  const result = await verifySkillsAgainstLockfile(discovered, lockfile);

  const summary: VerifySummary = {
    mode: "verify",
    directory: targetDirRel,
    lockfilePath: lockfileRel,
    ok: result.ok,
    shouldFail: !result.ok,
    totalSkills: result.skills.length,
    counts: result.counts,
    skills: result.skills,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      printVerifySummary(summary);
    }
  }

  return summary;
}

/**
 * Generates or updates `skillguard.lock.json` (or verifies without writing
 * when `--check` is passed).
 */
export async function lockSkills(
  dirArg?: string,
  options: LockOptions = {}
): Promise<LockOrVerifySummary> {
  if (options.check) {
    return verifySkills(dirArg, {
      cwd: options.cwd,
      lockfile: options.lockfile,
      json: options.json,
      silent: options.silent,
    });
  }

  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);
  const targetDirRel = dirArg ?? config.sourceDir;
  const targetDirAbs = path.resolve(cwd, targetDirRel);
  const lockfileRel = options.lockfile ?? LOCKFILE_FILENAME;
  const lockfileAbs = path.resolve(cwd, lockfileRel);

  const existing = await readLockfile(lockfileAbs);
  const discovered = await discoverSkills(targetDirAbs);

  if (
    discovered.length === 0 &&
    (!existing || Object.keys(existing.skills).length === 0)
  ) {
    throw new Error(
      `No skills found in "${targetDirRel}". Make sure each skill directory contains a SKILL.md file.`
    );
  }

  const { lockfile, changes } = await buildLockfileFromSkills(
    discovered,
    existing
  );

  await writeLockfile(lockfileAbs, lockfile);

  const counts = {
    LOCKED: 0,
    UPDATED: 0,
    UNCHANGED: 0,
    REMOVED: 0,
  };
  for (const change of changes) {
    counts[change.status]++;
  }

  const summary: LockSummary = {
    mode: "lock",
    directory: targetDirRel,
    lockfilePath: lockfileRel,
    totalSkills: discovered.length,
    shouldFail: false,
    counts,
    changes,
    lockfile,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      printLockSummary(summary);
    }
  }

  return summary;
}

function printLockSummary(summary: LockSummary): void {
  console.log();
  console.log(
    `${pc.bold("skillguard lock")} ${pc.dim("·")} hashing ${pc.cyan(summary.directory)} ${pc.dim("->")} ${pc.cyan(summary.lockfilePath)}`
  );
  console.log();

  for (const item of summary.changes) {
    const badge = formatLockStatusBadge(item.status);
    const digestPart = item.integrity
      ? ` ${pc.dim(`sha256:${shortDigest(item.integrity)}`)}`
      : "";
    const fileLabel = `${item.fileCount} file${item.fileCount === 1 ? "" : "s"}`;
    console.log(
      `  ${badge} ${pc.bold(item.skill)} ${pc.dim(`(${fileLabel})`)}${digestPart}`
    );
  }

  console.log();

  const parts = [
    summary.counts.LOCKED > 0
      ? pc.green(`${summary.counts.LOCKED} locked`)
      : pc.dim("0 locked"),
    summary.counts.UPDATED > 0
      ? pc.yellow(`${summary.counts.UPDATED} updated`)
      : pc.dim("0 updated"),
    pc.dim(`${summary.counts.UNCHANGED} unchanged`),
    summary.counts.REMOVED > 0
      ? pc.red(`${summary.counts.REMOVED} removed`)
      : pc.dim("0 removed"),
  ];

  console.log(
    `${ICONS.success} Wrote ${pc.cyan(summary.lockfilePath)} ${pc.dim("·")} ${parts.join(pc.dim(" · "))}`
  );
  console.log();
}

function printVerifySummary(summary: VerifySummary): void {
  console.log();
  console.log(
    `${pc.bold("skillguard verify")} ${pc.dim("·")} checking ${pc.cyan(summary.directory)} against ${pc.cyan(summary.lockfilePath)}`
  );
  console.log();

  for (const item of summary.skills) {
    const badge = formatVerifyStatusBadge(item.status);
    const digestInfo =
      item.status === "OK" && item.actualIntegrity
        ? ` ${pc.dim(`sha256:${shortDigest(item.actualIntegrity)}`)}`
        : "";
    console.log(`  ${badge} ${pc.bold(item.skill)}${digestInfo}`);

    if (item.status === "MODIFIED") {
      for (const file of item.addedFiles) {
        console.log(`           ${ICONS.warning} ${pc.yellow("added:")} ${file}`);
      }
      for (const file of item.changedFiles) {
        console.log(`           ${ICONS.error} ${pc.red("changed:")} ${file}`);
      }
      for (const file of item.deletedFiles) {
        console.log(`           ${ICONS.error} ${pc.red("deleted:")} ${file}`);
      }
    } else if (item.status === "UNTRACKED") {
      console.log(
        `           ${ICONS.warning} ${pc.dim("Present on disk but missing from lockfile.")}`
      );
    } else if (item.status === "MISSING") {
      console.log(
        `           ${ICONS.error} ${pc.dim("Recorded in lockfile but deleted from disk.")}`
      );
    }
  }

  console.log();

  const parts = [
    summary.counts.OK > 0
      ? pc.green(`${summary.counts.OK} ok`)
      : pc.dim("0 ok"),
    summary.counts.MODIFIED > 0
      ? pc.red(`${summary.counts.MODIFIED} modified`)
      : pc.dim("0 modified"),
    summary.counts.UNTRACKED > 0
      ? pc.yellow(`${summary.counts.UNTRACKED} untracked`)
      : pc.dim("0 untracked"),
    summary.counts.MISSING > 0
      ? pc.red(`${summary.counts.MISSING} missing`)
      : pc.dim("0 missing"),
  ];

  if (summary.ok) {
    console.log(
      `${ICONS.success} Integrity verified ${pc.dim("·")} ${parts.join(pc.dim(" · "))}`
    );
  } else {
    console.log(
      `${ICONS.error} Integrity drift detected ${pc.dim("·")} ${parts.join(pc.dim(" · "))}`
    );
    console.log(
      `${ICONS.note} ${pc.dim('Review the changes above, then run "skillguard lock" if the updates are expected.')}`
    );
  }
  console.log();
}
