import path from "node:path";
import pc from "picocolors";
import { discoverSkills, parseSkillFile } from "../parser.js";
import { loadConfig } from "../registry.js";
import {
  compareCodeUnit,
  computeSkillIntegrity,
  LOCKFILE_FILENAME,
  LOCKFILE_VERSION,
  readLockfile,
  writeLockfile,
  type SkillGuardLockfile,
  type SkillLockEntry,
  type SkillLockSource,
} from "../security/lockfile.js";
import {
  parseSeverityThreshold,
  SEVERITY_RANK,
  type SecuritySeverity,
} from "../security/rules.js";
import {
  parseSkillSource,
  stageSourceToTemp,
  validateNoEscapingSymlinks,
  validateSkillNameSafe,
} from "../utils/fetch-source.js";
import {
  findDirectoriesNamed,
  INSTALL_SKIPPED_DIRS,
  normalizePathForCompare,
  pathExists,
  replaceDirectoryAtomically,
} from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";
import { estimateSkillBudget, type SkillBudgetReport } from "../utils/tokens.js";
import { discoverStagedSkillsRecursive } from "./add.js";
import { lintSkill, type SkillLintResult } from "./lint.js";
import { scanSkill, type SkillScanResult } from "./scan.js";
import { syncSkills } from "./sync.js";

export interface UpdateOptions {
  cwd?: string;
  dest?: string;
  lockfile?: string;
  failOn?: string;
  force?: boolean;
  overwriteLocal?: boolean;
  dryRun?: boolean;
  sync?: boolean;
  json?: boolean;
  silent?: boolean;
  /** Internal hook for deterministic cleanup tests */
  onTempDirCreated?: (tempDir: string) => void;
}

export type UpdateSkillStatus =
  | "UP TO DATE"
  | "UPDATED"
  | "WOULD UPDATE"
  | "BLOCKED"
  | "FAILED"
  | "SKIPPED";

export interface SkillFileDiff {
  added: string[];
  modified: string[];
  removed: string[];
}

export interface SkillUpdateResult {
  skill: string;
  status: UpdateSkillStatus;
  sourceSpec?: string;
  previousIntegrity?: string;
  newIntegrity?: string;
  previousRef?: string;
  newRef?: string;
  diff?: SkillFileDiff;
  scan?: SkillScanResult;
  lint?: SkillLintResult;
  budget?: SkillBudgetReport;
  forced?: boolean;
  localModified?: boolean;
  warnings?: string[];
  reason?: string;
}

export interface UpdateSummary {
  destination: string;
  lockfilePath: string;
  failOn: SecuritySeverity;
  dryRun: boolean;
  force: boolean;
  shouldFail: boolean;
  lockfileUpdated: boolean;
  counts: {
    updated: number;
    wouldUpdate: number;
    upToDate: number;
    blocked: number;
    skipped: number;
    failed?: number;
  };
  results: SkillUpdateResult[];
}

function diffFileMaps(
  installedFiles: Readonly<Record<string, string>>,
  stagedFiles: Readonly<Record<string, string>>
): SkillFileDiff {
  const added: string[] = [];
  const modified: string[] = [];
  const removed: string[] = [];

  const allPaths = Array.from(
    new Set([...Object.keys(installedFiles), ...Object.keys(stagedFiles)])
  ).sort(compareCodeUnit);

  for (const relPath of allPaths) {
    const prevHash = installedFiles[relPath];
    const nextHash = stagedFiles[relPath];

    if (prevHash === undefined && nextHash !== undefined) {
      added.push(relPath);
    } else if (prevHash !== undefined && nextHash === undefined) {
      removed.push(relPath);
    } else if (prevHash !== nextHash) {
      modified.push(relPath);
    }
  }

  return { added, modified, removed };
}

export async function updateSkills(
  skillArg?: string,
  options: UpdateOptions = {}
): Promise<UpdateSummary> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);
  const destRel = options.dest ?? config.sourceDir;
  const destAbs = path.resolve(cwd, destRel);
  const lockfileRel = options.lockfile ?? LOCKFILE_FILENAME;
  const lockfileAbs = path.resolve(cwd, lockfileRel);
  const failOn = parseSeverityThreshold(
    options.failOn ?? config.scan?.failOn ?? "high"
  );
  const dryRun = Boolean(options.dryRun);
  const force = Boolean(options.force);
  const overwriteLocal = Boolean(options.overwriteLocal);
  const thresholdRank = SEVERITY_RANK[failOn];

  if (skillArg !== undefined) {
    validateSkillNameSafe(skillArg);
  }

  const lockfile = await readLockfile(lockfileAbs);
  if (!lockfile) {
    throw new Error(
      `Lockfile "${lockfileRel}" not found. Install skills with "skillguard add <source> --lock" or run "skillguard lock" first.`
    );
  }

  interface Candidate {
    name: string;
    entry: SkillLockEntry;
    source: SkillLockSource;
  }

  const candidates: Candidate[] = [];
  const results: SkillUpdateResult[] = [];

  if (skillArg !== undefined) {
    const entry = lockfile.skills[skillArg];
    if (!entry) {
      throw new Error(
        `Skill "${skillArg}" was not found in "${lockfileRel}".`
      );
    }
    if (!entry.source?.spec) {
      throw new Error(
        `Skill "${skillArg}" has no recorded upstream source provenance in "${lockfileRel}" and cannot be updated.`
      );
    }
    candidates.push({
      name: skillArg,
      entry,
      source: entry.source,
    });
  } else {
    const discoveredOnDisk = await discoverSkills(destAbs);
    const allNames = Array.from(
      new Set([
        ...Object.keys(lockfile.skills),
        ...discoveredOnDisk.map((s) => s.name),
      ])
    ).sort(compareCodeUnit);

    for (const name of allNames) {
      const entry = lockfile.skills[name];
      if (!entry) {
        results.push({
          skill: name,
          status: "SKIPPED",
          reason: "Untracked local skill (not recorded in lockfile)",
        });
        continue;
      }
      if (!entry.source?.spec) {
        results.push({
          skill: name,
          status: "SKIPPED",
          reason: "No upstream source provenance in lockfile",
        });
        continue;
      }
      candidates.push({
        name,
        entry,
        source: entry.source,
      });
    }
  }

  const nextLockfileSkills: Record<string, SkillLockEntry> = {
    ...lockfile.skills,
  };
  let lockfileDirty = false;
  let shouldFail = false;

  for (const candidate of candidates) {
    const { name, entry, source } = candidate;
    validateSkillNameSafe(name);

    const installedDir = path.resolve(destAbs, name);
    const relCheck = path.relative(destAbs, installedDir);
    if (!relCheck || relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
      throw new Error(
        `Security violation: destination path for "${name}" escapes "${destRel}".`
      );
    }

    const installedExists = await pathExists(installedDir);
    const installedIntegrity = installedExists
      ? await computeSkillIntegrity(installedDir)
      : { integrity: "", files: {} };

    if (
      installedExists &&
      installedIntegrity.integrity !== entry.integrity &&
      !overwriteLocal
    ) {
      results.push({
        skill: name,
        status: "SKIPPED",
        sourceSpec: source.spec,
        previousIntegrity: installedIntegrity.integrity,
        ...(source.ref ? { previousRef: source.ref } : {}),
        localModified: true,
        reason:
          "Local modifications detected (installed files differ from lockfile). Pass --overwrite-local to replace local changes.",
      });
      continue;
    }

    let staged: Awaited<ReturnType<typeof stageSourceToTemp>> | null = null;
    try {
      const parsedSource = await parseSkillSource(source.spec, cwd);
      staged = await stageSourceToTemp(parsedSource);

      if (options.onTempDirCreated) {
        options.onTempDirCreated(staged.tempRoot);
      }

      const discovered = await discoverStagedSkillsRecursive(
        staged.stagedTargetDir
      );

      let match = discovered.find((s) => s.name === name);
      if (
        !match &&
        discovered.length === 1 &&
        normalizePathForCompare(discovered[0]!.skillDir) ===
          normalizePathForCompare(staged.stagedTargetDir)
      ) {
        match = {
          ...discovered[0]!,
          name,
        };
      }

      if (!match) {
        throw new Error(
          `Skill "${name}" not found in upstream source "${source.spec}".`
        );
      }

      validateSkillNameSafe(match.name);
      await validateNoEscapingSymlinks(match.skillDir);

      const candidateWarnings: string[] = [];
      const relMatch = path
        .relative(staged.stagedTargetDir, match.skillDir)
        .replace(/\\/g, "/");
      const fromLocalStaging = (staged.skippedNodeModulesPaths ?? []).filter(
        (p) =>
          relMatch === "" ||
          relMatch === "." ||
          p === `${relMatch}/node_modules` ||
          p.startsWith(`${relMatch}/`)
      );
      const fromStagedTree = await findDirectoriesNamed(
        match.skillDir,
        new Set(["node_modules"])
      );
      if (fromLocalStaging.length > 0 || fromStagedTree.length > 0) {
        candidateWarnings.push(
          `Upstream source for skill "${name}" contains node_modules/ which is excluded from scanning and installation.`
        );
      }

      const stagedIntegrity = await computeSkillIntegrity(match.skillDir);

      const diff = diffFileMaps(installedIntegrity.files, stagedIntegrity.files);
      const newRef =
        parsedSource.kind === "git"
          ? (staged.resolvedRef ?? parsedSource.branch)
          : undefined;

      const isIdentical =
        installedExists &&
        stagedIntegrity.integrity === installedIntegrity.integrity &&
        diff.added.length === 0 &&
        diff.modified.length === 0 &&
        diff.removed.length === 0;

      if (isIdentical) {
        results.push({
          skill: name,
          status: "UP TO DATE",
          sourceSpec: source.spec,
          previousIntegrity: installedIntegrity.integrity,
          newIntegrity: stagedIntegrity.integrity,
          ...(source.ref ? { previousRef: source.ref } : {}),
          ...(newRef ? { newRef } : {}),
          ...(candidateWarnings.length > 0 ? { warnings: candidateWarnings } : {}),
        });
        continue;
      }

      // Run scan, lint, and budget on staged update BEFORE touching .skills/
      const scan = await scanSkill(match, {
        cwd: staged.tempRoot,
        policy: config.scan,
        ignoreInlineDirectives: true,
        flagInlineIgnoreDirectives: true,
      });
      const parsedSkill = await parseSkillFile(match.skillFile);
      const effectiveParsed =
        parsedSkill.folderName === match.name
          ? parsedSkill
          : { ...parsedSkill, folderName: match.name };
      const lint = await lintSkill(effectiveParsed, staged.tempRoot);
      const budget = estimateSkillBudget(effectiveParsed);

      const blockedByScan = scan.findings.some(
        (f) => SEVERITY_RANK[f.severity] >= thresholdRank
      );

      if (blockedByScan && !force) {
        shouldFail = true;
        results.push({
          skill: name,
          status: "BLOCKED",
          sourceSpec: source.spec,
          previousIntegrity: installedExists
            ? installedIntegrity.integrity
            : entry.integrity,
          newIntegrity: stagedIntegrity.integrity,
          ...(source.ref ? { previousRef: source.ref } : {}),
          ...(newRef ? { newRef } : {}),
          diff,
          scan,
          lint,
          budget,
          forced: false,
          ...(candidateWarnings.length > 0 ? { warnings: candidateWarnings } : {}),
          reason: `Upstream update contains security findings at or above --fail-on ${failOn.toLowerCase()}.`,
        });
        continue;
      }

      if (dryRun) {
        results.push({
          skill: name,
          status: "WOULD UPDATE",
          sourceSpec: source.spec,
          previousIntegrity: installedExists
            ? installedIntegrity.integrity
            : entry.integrity,
          newIntegrity: stagedIntegrity.integrity,
          ...(source.ref ? { previousRef: source.ref } : {}),
          ...(newRef ? { newRef } : {}),
          diff,
          scan,
          lint,
          budget,
          forced: blockedByScan && force,
          ...(candidateWarnings.length > 0 ? { warnings: candidateWarnings } : {}),
        });
        continue;
      }

      await replaceDirectoryAtomically(match.skillDir, installedDir, {
        skipNames: INSTALL_SKIPPED_DIRS,
      });

      const now = new Date().toISOString();
      const nextSource: SkillLockSource = {
        spec: source.spec,
        ...(newRef ? { ref: newRef } : {}),
        installedAt: now,
      };

      nextLockfileSkills[name] = {
        integrity: stagedIntegrity.integrity,
        files: stagedIntegrity.files,
        source: nextSource,
        updatedAt: now,
      };
      lockfileDirty = true;

      results.push({
        skill: name,
        status: "UPDATED",
        sourceSpec: source.spec,
        previousIntegrity: installedExists
          ? installedIntegrity.integrity
          : entry.integrity,
        newIntegrity: stagedIntegrity.integrity,
        ...(source.ref ? { previousRef: source.ref } : {}),
        ...(newRef ? { newRef } : {}),
        diff,
        scan,
        lint,
        budget,
        forced: blockedByScan && force,
        ...(candidateWarnings.length > 0 ? { warnings: candidateWarnings } : {}),
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      if (skillArg !== undefined && /Security violation/i.test(message)) {
        throw err;
      }
      shouldFail = true;
      results.push({
        skill: name,
        status: "FAILED",
        sourceSpec: source.spec,
        previousIntegrity: installedExists
          ? installedIntegrity.integrity
          : entry.integrity,
        ...(source.ref ? { previousRef: source.ref } : {}),
        reason: message,
      });
    } finally {
      if (staged) {
        await staged.cleanup();
      }
    }
  }

  let lockfileUpdated = false;
  if (lockfileDirty && !dryRun) {
    const nextLockfile: SkillGuardLockfile = {
      version: LOCKFILE_VERSION,
      skills: nextLockfileSkills,
    };
    await writeLockfile(lockfileAbs, nextLockfile);
    lockfileUpdated = true;
  }

  results.sort((a, b) => compareCodeUnit(a.skill, b.skill));

  let failedCount = 0;
  const counts: UpdateSummary["counts"] = {
    updated: 0,
    wouldUpdate: 0,
    upToDate: 0,
    blocked: 0,
    skipped: 0,
  };
  for (const r of results) {
    switch (r.status) {
      case "UPDATED":
        counts.updated++;
        break;
      case "WOULD UPDATE":
        counts.wouldUpdate++;
        break;
      case "UP TO DATE":
        counts.upToDate++;
        break;
      case "BLOCKED":
        counts.blocked++;
        break;
      case "FAILED":
        failedCount++;
        break;
      case "SKIPPED":
        counts.skipped++;
        break;
    }
  }
  if (failedCount > 0) {
    counts.failed = failedCount;
  }

  const summary: UpdateSummary = {
    destination: destRel,
    lockfilePath: lockfileRel,
    failOn,
    dryRun,
    force,
    shouldFail,
    lockfileUpdated,
    counts,
    results,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      printUpdateSummary(summary);
    }
  }

  if (options.sync && !dryRun && counts.updated > 0) {
    await syncSkills({
      cwd,
      source: destRel,
      silent: Boolean(options.silent || options.json),
    });
  }

  return summary;
}

function formatUpdateStatusBadge(status: UpdateSkillStatus): string {
  switch (status) {
    case "UPDATED":
      return pc.bgGreen(pc.black(" UPDATED "));
    case "WOULD UPDATE":
      return pc.bgCyan(pc.black(" WOULD UPDATE "));
    case "UP TO DATE":
      return pc.bgGreen(pc.black(" UP TO DATE "));
    case "BLOCKED":
      return pc.bgRed(pc.white(" BLOCKED "));
    case "FAILED":
      return pc.bgRed(pc.white(" FAILED "));
    case "SKIPPED":
      return pc.dim("SKIPPED");
  }
}

function formatLintBadge(status: SkillLintResult["status"]): string {
  switch (status) {
    case "pass":
      return pc.green("lint:pass");
    case "warn":
      return pc.yellow("lint:warn");
    case "fail":
      return pc.red("lint:fail");
  }
}

function printUpdateSummary(summary: UpdateSummary): void {
  const dryRunBadge = summary.dryRun
    ? ` ${pc.bgYellow(pc.black(" DRY RUN "))}`
    : "";

  console.log();
  console.log(
    `${pc.bold("skillguard update")} ${pc.dim("·")} checking upstream updates via ${pc.cyan(summary.lockfilePath)}${dryRunBadge}`
  );
  console.log();

  if (summary.results.length === 0) {
    console.log(
      `${ICONS.note} No skills with upstream source provenance found in ${pc.cyan(summary.lockfilePath)}.`
    );
    console.log();
    return;
  }

  for (const item of summary.results) {
    const badge = formatUpdateStatusBadge(item.status);
    const sourceText = item.sourceSpec ? ` ${pc.dim(`(${item.sourceSpec})`)}` : "";
    const metaParts: string[] = [];
    if (item.lint) {
      metaParts.push(formatLintBadge(item.lint.status));
    }
    if (item.budget) {
      metaParts.push(
        pc.dim(
          `${item.budget.totalTokens} tok (${item.budget.metadataTokens} meta)`
        )
      );
    }
    const metaSuffix =
      metaParts.length > 0 ? ` ${pc.dim("·")} ${metaParts.join(pc.dim(" · "))}` : "";

    console.log(`  ${badge} ${pc.bold(item.skill)}${sourceText}${metaSuffix}`);

    if (item.status === "SKIPPED" && item.reason) {
      console.log(`           ${ICONS.note} ${pc.dim(item.reason)}`);
      continue;
    }

    if (item.status === "FAILED" && item.reason) {
      console.log(`           ${ICONS.error} ${pc.red(item.reason)}`);
      continue;
    }

    if (item.diff) {
      for (const file of item.diff.added) {
        console.log(`           ${pc.green("+")} ${file} ${pc.dim("(added)")}`);
      }
      for (const file of item.diff.modified) {
        console.log(`           ${pc.yellow("~")} ${file} ${pc.dim("(modified)")}`);
      }
      for (const file of item.diff.removed) {
        console.log(`           ${pc.red("-")} ${file} ${pc.dim("(removed)")}`);
      }
    }

    if (item.scan && item.scan.findings.length > 0) {
      for (const finding of item.scan.findings) {
        const sev =
          finding.severity === "CRITICAL"
            ? `${ICONS.error} ${pc.bgRed(pc.white(" CRITICAL "))}`
            : finding.severity === "HIGH"
              ? `${ICONS.error} ${pc.red(pc.bold("HIGH"))}`
              : finding.severity === "MEDIUM"
                ? `${ICONS.warning} ${pc.yellow(pc.bold("MEDIUM"))}`
                : `${ICONS.note} ${pc.cyan(pc.bold("LOW"))}`;
        console.log(
          `           ${sev} ${pc.cyan(`${finding.file}:${finding.line}`)} ${pc.dim(`[${finding.ruleId}]`)}`
        );
        console.log(`             ${finding.message}`);
      }
    }

    if (item.lint && item.lint.diagnostics.length > 0) {
      for (const diag of item.lint.diagnostics) {
        const icon = diag.severity === "error" ? ICONS.error : ICONS.warning;
        console.log(
          `           ${icon} ${pc.dim(`[lint:${diag.rule}]`)} ${diag.message}`
        );
      }
    }

    if (item.warnings && item.warnings.length > 0) {
      for (const warning of item.warnings) {
        console.log(`           ${ICONS.warning} ${pc.yellow(warning)}`);
      }
    }

    if (item.forced) {
      console.log(
        `           ${ICONS.error} ${pc.bgRed(pc.white(" WARNING "))} ${pc.red(pc.bold(`Security gate bypassed with --force for "${item.skill}"!`))} ${pc.red(`Findings met or exceeded --fail-on ${summary.failOn.toLowerCase()}.`)}`
      );
    }

    if (item.status === "BLOCKED") {
      console.log(
        `           ${ICONS.error} ${pc.red(pc.bold("Update aborted:"))} ${pc.cyan(summary.destination)} and ${pc.cyan(summary.lockfilePath)} were left untouched.`
      );
    }
  }

  console.log();

  const parts: string[] = [];
  if (summary.dryRun) {
    parts.push(
      summary.counts.wouldUpdate > 0
        ? pc.cyan(`${summary.counts.wouldUpdate} would update`)
        : pc.dim("0 would update")
    );
  } else {
    parts.push(
      summary.counts.updated > 0
        ? pc.green(`${summary.counts.updated} updated`)
        : pc.dim("0 updated")
    );
  }
  parts.push(
    summary.counts.upToDate > 0
      ? pc.green(`${summary.counts.upToDate} up to date`)
      : pc.dim("0 up to date")
  );
  if (summary.counts.blocked > 0) {
    parts.push(pc.red(`${summary.counts.blocked} blocked`));
  }
  if ((summary.counts.failed ?? 0) > 0) {
    parts.push(pc.red(`${summary.counts.failed} failed`));
  }
  if (summary.counts.skipped > 0) {
    parts.push(pc.dim(`${summary.counts.skipped} skipped`));
  }

  const footerIcon =
    summary.counts.blocked > 0 || (summary.counts.failed ?? 0) > 0
      ? ICONS.error
      : summary.dryRun
        ? ICONS.note
        : ICONS.success;
  const dryRunNote = summary.dryRun ? pc.dim(" (no files modified)") : "";

  console.log(`${footerIcon} ${parts.join(pc.dim(" · "))}${dryRunNote}`);

  const totalSuppressed = summary.results.reduce(
    (sum, item) => sum + (item.scan?.suppressedCount ?? 0),
    0
  );
  const totalInlineDirectives = summary.results.reduce(
    (sum, item) => sum + (item.scan?.inlineIgnoreDirectiveCount ?? 0),
    0
  );
  if (totalSuppressed > 0) {
    console.log(
      `${ICONS.note} ${pc.dim(`${totalSuppressed} finding${totalSuppressed === 1 ? "" : "s"} suppressed via ignore rules`)}`
    );
  }
  if (totalInlineDirectives > 0) {
    console.log(
      `${ICONS.warning} ${pc.yellow(`${totalInlineDirectives} inline skillguard-ignore directive${totalInlineDirectives === 1 ? "" : "s"} detected in upstream source and ignored`)}`
    );
  }

  if (summary.lockfileUpdated) {
    console.log(
      `${ICONS.success} Updated ${pc.cyan(summary.lockfilePath)} with new integrity hashes.`
    );
  }
  if (summary.counts.blocked > 0) {
    console.log(
      `${ICONS.note} ${pc.dim("Review the blocked upstream findings above. Only pass --force if you have audited and trust the changes.")}`
    );
  }
  console.log();
}
