import { readdir, stat } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import {
  discoverSkills,
  isValidKebabCase,
  parseSkillFile,
  SKILL_FILENAME,
  type DiscoveredSkill,
} from "../parser.js";
import { loadConfig } from "../registry.js";
import {
  buildLockfileFromSkills,
  LOCKFILE_FILENAME,
  readLockfile,
  upsertSkillsInLockfile,
  writeLockfile,
  type SkillLockSource,
} from "../security/lockfile.js";
import {
  parseSeverityThreshold,
  SEVERITY_RANK,
  type SecuritySeverity,
} from "../security/rules.js";
import {
  copyDirectorySafe,
  ensureDir,
  findDirectoriesNamed,
  INSTALL_SKIPPED_DIRS,
  normalizePathForCompare,
  pathExists,
  removeEntry,
} from "../utils/fs.js";
import {
  extractRepoNameFromUrl,
  parseSkillSource,
  stageSourceToTemp,
  validateNoEscapingSymlinks,
  validateSkillNameSafe,
} from "../utils/fetch-source.js";
import { ICONS } from "../utils/icons.js";
import { estimateSkillBudget, type SkillBudgetReport } from "../utils/tokens.js";
import { lintSkill, type SkillLintResult } from "./lint.js";
import { scanSkill, type SkillScanResult } from "./scan.js";
import { syncSkills } from "./sync.js";

export interface AddOptions {
  cwd?: string;
  skill?: string;
  all?: boolean;
  dest?: string;
  failOn?: string;
  force?: boolean;
  overwrite?: boolean;
  dryRun?: boolean;
  sync?: boolean;
  lock?: boolean;
  json?: boolean;
  silent?: boolean;
  /** Internal hook for deterministic cleanup tests */
  onTempDirCreated?: (tempDir: string) => void;
}

export interface StagedSkillAudit {
  skill: string;
  scan: SkillScanResult;
  lint: SkillLintResult;
  budget: SkillBudgetReport;
  blockedByScan: boolean;
}

export interface AddSummary {
  source: string;
  destination: string;
  failOn: SecuritySeverity;
  dryRun: boolean;
  forced: boolean;
  blocked: boolean;
  shouldFail: boolean;
  lockfileUpdated: boolean;
  installed: string[];
  warnings?: string[];
  audits: StagedSkillAudit[];
}

export async function discoverStagedSkillsRecursive(
  rootDir: string,
  maxDepth = 3
): Promise<DiscoveredSkill[]> {
  // Prefer direct discovery first (single skill or immediate child skill folders)
  const direct = await discoverSkills(rootDir);
  if (direct.length > 0) {
    return direct;
  }

  const found: DiscoveredSkill[] = [];

  async function walk(currentDir: string, depth: number): Promise<void> {
    if (depth > maxDepth) {
      return;
    }
    let entries;
    try {
      entries = await readdir(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.name === ".git" || entry.name === "node_modules") {
        continue;
      }
      if (!entry.isDirectory()) {
        continue;
      }
      const childDir = path.join(currentDir, entry.name);
      const skillFile = path.join(childDir, SKILL_FILENAME);
      try {
        const fileStat = await stat(skillFile);
        if (fileStat.isFile()) {
          found.push({
            name: entry.name,
            skillDir: childDir,
            skillFile,
          });
          continue;
        }
      } catch {
        // Not a skill folder, keep descending
      }
      await walk(childDir, depth + 1);
    }
  }

  await walk(rootDir, 1);
  found.sort((a, b) => a.name.localeCompare(b.name));
  return found;
}

export async function addSkills(
  source: string,
  options: AddOptions = {}
): Promise<AddSummary> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);
  const destRel = options.dest ?? config.sourceDir;
  const destAbs = path.resolve(cwd, destRel);
  const failOn = parseSeverityThreshold(
    options.failOn ?? config.scan?.failOn ?? "high"
  );
  const dryRun = Boolean(options.dryRun);
  const force = Boolean(options.force);
  const overwrite = Boolean(options.overwrite);

  if (options.skill !== undefined) {
    validateSkillNameSafe(options.skill);
  }

  const parsedSource = await parseSkillSource(source, cwd);
  const staged = await stageSourceToTemp(parsedSource);

  if (options.onTempDirCreated) {
    options.onTempDirCreated(staged.tempRoot);
  }

  try {
    const discovered = await discoverStagedSkillsRecursive(
      staged.stagedTargetDir
    );

    if (discovered.length === 0) {
      throw new Error(
        `No skills (folders containing ${SKILL_FILENAME}) found in "${source}".`
      );
    }

    // For root-level skills in a cloned Git repo (where stageSourceToTemp clones into "repo"),
    // resolve the skill name from valid frontmatter `name`, falling back to the repository name.
    if (
      parsedSource.kind === "git" &&
      !parsedSource.subpath &&
      discovered.length === 1 &&
      normalizePathForCompare(discovered[0]!.skillDir) ===
        normalizePathForCompare(staged.stagedTargetDir)
    ) {
      const rootSkill = discovered[0]!;
      const parsedRoot = await parseSkillFile(rootSkill.skillFile);
      const rawFmName =
        typeof parsedRoot.frontmatter?.["name"] === "string"
          ? parsedRoot.frontmatter["name"].trim()
          : "";
      const resolvedName =
        rawFmName.length > 0 && isValidKebabCase(rawFmName)
          ? rawFmName
          : (extractRepoNameFromUrl(parsedSource.repoUrl) ?? rootSkill.name);

      validateSkillNameSafe(resolvedName);
      discovered[0] = {
        ...rootSkill,
        name: resolvedName,
      };
    }

    let selected: DiscoveredSkill[];
    if (options.skill) {
      const match = discovered.find((s) => s.name === options.skill);
      if (!match) {
        const available = discovered.map((s) => s.name).join(", ");
        throw new Error(
          `Skill "${options.skill}" not found in "${source}". Available skills: ${available}`
        );
      }
      selected = [match];
    } else {
      selected = discovered;
    }

    // Path traversal and escaping symlink guard on every candidate
    const warnings: string[] = [];
    const nodeModulesSet = new Set(["node_modules"]);
    for (const candidate of selected) {
      validateSkillNameSafe(candidate.name);
      await validateNoEscapingSymlinks(candidate.skillDir);

      const relSkill = path
        .relative(staged.stagedTargetDir, candidate.skillDir)
        .replace(/\\/g, "/");
      const fromLocalStaging = (staged.skippedNodeModulesPaths ?? []).filter(
        (p) =>
          relSkill === "" ||
          relSkill === "." ||
          p === `${relSkill}/node_modules` ||
          p.startsWith(`${relSkill}/`)
      );
      const fromStagedTree = await findDirectoriesNamed(
        candidate.skillDir,
        nodeModulesSet
      );
      if (fromLocalStaging.length > 0 || fromStagedTree.length > 0) {
        warnings.push(
          `Source for skill "${candidate.name}" contains node_modules/ which is excluded from scanning and installation.`
        );
      }
    }

    // Audit staged skills with scan, lint, and budget engines
    const thresholdRank = SEVERITY_RANK[failOn];
    const audits: StagedSkillAudit[] = [];

    for (const candidate of selected) {
      const scan = await scanSkill(candidate, {
        cwd: staged.tempRoot,
        policy: config.scan,
        ignoreInlineDirectives: true,
        flagInlineIgnoreDirectives: true,
      });
      const parsedSkill = await parseSkillFile(candidate.skillFile);
      const effectiveParsed =
        parsedSkill.folderName === candidate.name
          ? parsedSkill
          : { ...parsedSkill, folderName: candidate.name };
      const lint = await lintSkill(effectiveParsed, staged.tempRoot);
      const budget = estimateSkillBudget(effectiveParsed);

      const blockedByScan = scan.findings.some(
        (f) => SEVERITY_RANK[f.severity] >= thresholdRank
      );

      audits.push({
        skill: candidate.name,
        scan,
        lint,
        budget,
        blockedByScan,
      });
    }

    const hasBlockingFindings = audits.some((a) => a.blockedByScan);
    const blocked = hasBlockingFindings && !force;

    if (blocked) {
      const summary: AddSummary = {
        source: parsedSource.displayLabel,
        destination: destRel,
        failOn,
        dryRun,
        forced: false,
        blocked: true,
        shouldFail: true,
        lockfileUpdated: false,
        installed: [],
        ...(warnings.length > 0 ? { warnings } : {}),
        audits,
      };

      if (!options.silent) {
        if (options.json) {
          console.log(JSON.stringify(summary, null, 2));
        } else {
          printAddSummary(summary);
        }
      }

      return summary;
    }

    // Verify destination conflicts before writing anything (unless --dry-run)
    if (!dryRun) {
      for (const candidate of selected) {
        const targetSkillDir = path.resolve(destAbs, candidate.name);
        const relCheck = path.relative(destAbs, targetSkillDir);
        if (
          !relCheck ||
          relCheck.startsWith("..") ||
          path.isAbsolute(relCheck)
        ) {
          throw new Error(
            `Security violation: destination path for "${candidate.name}" escapes "${destRel}".`
          );
        }

        if ((await pathExists(targetSkillDir)) && !overwrite) {
          throw new Error(
            `Skill "${candidate.name}" already exists in "${destRel}". Pass --overwrite to replace it.`
          );
        }
      }
    }

    const installed: string[] = [];
    const installedDiscovered: DiscoveredSkill[] = [];

    if (!dryRun) {
      await ensureDir(destAbs);
      for (const candidate of selected) {
        const targetSkillDir = path.join(destAbs, candidate.name);
        if (await pathExists(targetSkillDir)) {
          await removeEntry(targetSkillDir);
        }
        await copyDirectorySafe(candidate.skillDir, targetSkillDir, {
          skipNames: INSTALL_SKIPPED_DIRS,
        });
        installed.push(candidate.name);
        installedDiscovered.push({
          name: candidate.name,
          skillDir: targetSkillDir,
          skillFile: path.join(targetSkillDir, SKILL_FILENAME),
        });
      }
    }

    let lockfileUpdated = false;
    if (!dryRun && installedDiscovered.length > 0) {
      const lockfileAbs = path.join(cwd, LOCKFILE_FILENAME);
      const lockfileExists = await pathExists(lockfileAbs);

      if (lockfileExists || options.lock) {
        const now = new Date().toISOString();
        const provenanceRef =
          parsedSource.kind === "git"
            ? (staged.resolvedRef ?? parsedSource.branch)
            : undefined;
        const sourceProvenance: SkillLockSource = {
          spec: parsedSource.displayLabel,
          ...(provenanceRef ? { ref: provenanceRef } : {}),
          installedAt: now,
        };

        const sourceOverrides: Record<string, SkillLockSource> = {};
        for (const item of installedDiscovered) {
          sourceOverrides[item.name] = sourceProvenance;
        }

        const existingLockfile = lockfileExists
          ? await readLockfile(lockfileAbs)
          : null;

        if (existingLockfile) {
          const updatedLockfile = await upsertSkillsInLockfile(
            existingLockfile,
            installedDiscovered,
            sourceOverrides,
            now
          );
          await writeLockfile(lockfileAbs, updatedLockfile);
        } else {
          const allDestSkills = await discoverSkills(destAbs);
          const { lockfile: createdLockfile } = await buildLockfileFromSkills(
            allDestSkills.length > 0 ? allDestSkills : installedDiscovered,
            null,
            { now, sourceOverrides }
          );
          await writeLockfile(lockfileAbs, createdLockfile);
        }

        lockfileUpdated = true;
      }
    }

    const summary: AddSummary = {
      source: parsedSource.displayLabel,
      destination: destRel,
      failOn,
      dryRun,
      forced: hasBlockingFindings && force,
      blocked: false,
      shouldFail: false,
      lockfileUpdated,
      installed,
      ...(warnings.length > 0 ? { warnings } : {}),
      audits,
    };

    if (!options.silent) {
      if (options.json) {
        console.log(JSON.stringify(summary, null, 2));
      } else {
        printAddSummary(summary);
      }
    }

    if (options.sync && !dryRun && installed.length > 0) {
      await syncSkills({
        cwd,
        source: destRel,
        silent: Boolean(options.silent || options.json),
      });
    }

    return summary;
  } finally {
    await staged.cleanup();
  }
}

function formatScanBadge(verdict: SkillScanResult["verdict"]): string {
  switch (verdict) {
    case "SAFE":
      return pc.bgGreen(pc.black(" SAFE "));
    case "WARN":
      return pc.bgYellow(pc.black(" WARN "));
    case "DANGER":
      return pc.bgRed(pc.white(" DANGER "));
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

function printAddSummary(summary: AddSummary): void {
  const dryRunBadge = summary.dryRun
    ? ` ${pc.bgYellow(pc.black(" DRY RUN "))}`
    : "";

  console.log();
  console.log(
    `${pc.bold("skillguard add")} ${pc.dim("·")} staging ${pc.cyan(summary.source)} ${pc.dim(`(${summary.audits.length} skill${summary.audits.length === 1 ? "" : "s"})`)}${dryRunBadge}`
  );
  console.log();

  for (const audit of summary.audits) {
    const scanBadge = formatScanBadge(audit.scan.verdict);
    const lintBadge = formatLintBadge(audit.lint.status);
    const budgetText = pc.dim(
      `${audit.budget.totalTokens} tok (${audit.budget.metadataTokens} meta)`
    );

    console.log(
      `  ${scanBadge} ${pc.bold(audit.skill)} ${pc.dim("·")} ${lintBadge} ${pc.dim("·")} ${budgetText}`
    );

    for (const finding of audit.scan.findings) {
      const sev =
        finding.severity === "CRITICAL"
          ? `${ICONS.error} ${pc.bgRed(pc.white(" CRITICAL "))}`
          : finding.severity === "HIGH"
            ? `${ICONS.error} ${pc.red(pc.bold("HIGH"))}`
            : finding.severity === "MEDIUM"
              ? `${ICONS.warning} ${pc.yellow(pc.bold("MEDIUM"))}`
              : `${ICONS.note} ${pc.cyan(pc.bold("LOW"))}`;
      console.log(
        `         ${sev} ${pc.cyan(`${finding.file}:${finding.line}`)} ${pc.dim(`[${finding.ruleId}]`)}`
      );
      console.log(`           ${finding.message}`);
    }

    for (const diag of audit.lint.diagnostics) {
      const icon = diag.severity === "error" ? ICONS.error : ICONS.warning;
      console.log(
        `         ${icon} ${pc.dim(`[lint:${diag.rule}]`)} ${diag.message}`
      );
    }
  }

  console.log();

  const totalSuppressed = summary.audits.reduce(
    (sum, audit) => sum + audit.scan.suppressedCount,
    0
  );
  const totalInlineDirectives = summary.audits.reduce(
    (sum, audit) => sum + (audit.scan.inlineIgnoreDirectiveCount ?? 0),
    0
  );
  if (totalSuppressed > 0) {
    console.log(
      `${ICONS.note} ${pc.dim(`${totalSuppressed} finding${totalSuppressed === 1 ? "" : "s"} suppressed via ignore rules`)}`
    );
  }
  if (totalInlineDirectives > 0) {
    console.log(
      `${ICONS.warning} ${pc.yellow(`${totalInlineDirectives} inline skillguard-ignore directive${totalInlineDirectives === 1 ? "" : "s"} detected in staged source and ignored`)}`
    );
  }
  if (summary.warnings && summary.warnings.length > 0) {
    for (const warning of summary.warnings) {
      console.log(`${ICONS.warning} ${pc.yellow(warning)}`);
    }
  }

  if (summary.blocked) {
    console.log(
      `${ICONS.error} ${pc.red(pc.bold("Installation blocked:"))} security findings met or exceeded --fail-on ${summary.failOn.toLowerCase()}. Nothing was written to ${pc.cyan(summary.destination)}.`
    );
    console.log(
      `${ICONS.note} ${pc.dim("Review the findings above. Only pass --force if you have audited and trust this source.")}`
    );
    console.log();
    return;
  }

  if (summary.forced) {
    console.log(
      `${ICONS.error} ${pc.bgRed(pc.white(" WARNING "))} ${pc.red(pc.bold("Security gate bypassed with --force! Proceeding despite findings at or above --fail-on " + summary.failOn.toLowerCase() + "."))}`
    );
  }

  if (summary.dryRun) {
    console.log(
      `${ICONS.note} Dry run complete — ${summary.audits.length} skill${summary.audits.length === 1 ? "" : "s"} passed security gate. No files were written to ${pc.cyan(summary.destination)}.`
    );
  } else {
    console.log(
      `${ICONS.success} Installed ${pc.bold(String(summary.installed.length))} skill${summary.installed.length === 1 ? "" : "s"} into ${pc.cyan(summary.destination)}: ${summary.installed.map((s) => pc.cyan(s)).join(", ")}`
    );
    if (summary.lockfileUpdated) {
      console.log(
        `${ICONS.success} Updated ${pc.cyan(LOCKFILE_FILENAME)} with integrity hashes and provenance.`
      );
    }
    console.log(
      `${ICONS.note} ${pc.dim('Run "skillguard sync" to link installed skills across your coding agents.')}`
    );
  }
  console.log();
}
