import path from "node:path";
import pc from "picocolors";
import { discoverSkills, parseSkillFile, type ParsedSkill } from "../parser.js";
import {
  CONFIG_FILENAME,
  DEFAULT_CONFIG,
  loadConfig,
  type SkillGuardConfig,
} from "../registry.js";
import {
  LOCKFILE_FILENAME,
  readLockfile,
  verifySkillsAgainstLockfile,
} from "../security/lockfile.js";
import { ICONS } from "../utils/icons.js";
import {
  BUDGET_THRESHOLDS,
  classifyBudgetStatus,
  estimateSkillBudget,
  type SkillBudgetReport,
} from "../utils/tokens.js";
import type { BudgetViolation } from "./budget.js";
import { getHookStatus } from "./hook.js";
import { lintSkill, type SkillLintResult } from "./lint.js";
import { scanSkill, type SeverityCounts, type SkillScanResult } from "./scan.js";
import { checkStatus } from "./status.js";

export type DoctorCheckId =
  | "config"
  | "scan"
  | "lint"
  | "budget"
  | "lockfile"
  | "sync"
  | "hook";

export type DoctorCheckStatus = "pass" | "warn" | "fail" | "info";

export interface DoctorCheckItem {
  id: DoctorCheckId;
  label: string;
  status: DoctorCheckStatus;
  summary: string;
  details?: Record<string, unknown>;
}

export interface DoctorOptions {
  cwd?: string;
  strict?: boolean;
  lockfile?: string;
  noFail?: boolean;
  json?: boolean;
  silent?: boolean;
}

export interface DoctorSummary {
  directory: string;
  lockfilePath: string;
  strict: boolean;
  noFail: boolean;
  healthy: boolean;
  shouldFail: boolean;
  counts: {
    pass: number;
    warn: number;
    fail: number;
    info: number;
  };
  checks: DoctorCheckItem[];
}

function formatNumber(n: number): string {
  return n.toLocaleString("en-US");
}

function plural(count: number, singular: string, pluralForm?: string): string {
  return `${count} ${count === 1 ? singular : (pluralForm ?? `${singular}s`)}`;
}

export async function runDoctor(
  dirArg?: string,
  options: DoctorOptions = {}
): Promise<DoctorSummary> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const strict = Boolean(options.strict);
  const noFail = Boolean(options.noFail);
  const lockfileRel = options.lockfile ?? LOCKFILE_FILENAME;
  const lockfileAbs = path.resolve(cwd, lockfileRel);

  const checks: DoctorCheckItem[] = [];

  // 1. Config check
  let configValid = true;
  let config: SkillGuardConfig = {
    ...DEFAULT_CONFIG,
    agents: [...DEFAULT_CONFIG.agents],
  };
  try {
    const loaded = await loadConfig(cwd);
    config = loaded.config;
    if (loaded.exists) {
      checks.push({
        id: "config",
        label: "Config",
        status: "pass",
        summary: `${CONFIG_FILENAME} valid (${plural(config.agents.length, "agent")}, sourceDir: ${config.sourceDir})`,
        details: {
          exists: true,
          configPath: CONFIG_FILENAME,
          sourceDir: config.sourceDir,
          agents: config.agents,
          mode: config.mode,
        },
      });
    } else {
      checks.push({
        id: "config",
        label: "Config",
        status: "info",
        summary: `Using defaults (no ${CONFIG_FILENAME} found)`,
        details: {
          exists: false,
          sourceDir: config.sourceDir,
          agents: config.agents,
          mode: config.mode,
        },
      });
    }
  } catch (err) {
    configValid = false;
    const message = err instanceof Error ? err.message : String(err);
    checks.push({
      id: "config",
      label: "Config",
      status: "fail",
      summary: message,
      details: {
        exists: true,
        error: message,
      },
    });
  }

  const targetDirRel = dirArg ?? config.sourceDir;
  const targetDirAbs = path.resolve(cwd, targetDirRel);
  const discovered = await discoverSkills(targetDirAbs);

  // Parse all SKILL.md files once so lint and budget share the same pass
  const parsedSkills: ParsedSkill[] = [];
  for (const item of discovered) {
    parsedSkills.push(await parseSkillFile(item.skillFile));
  }

  // 2. Security Scan check
  if (discovered.length === 0) {
    checks.push({
      id: "scan",
      label: "Security Scan",
      status: "warn",
      summary: `No skills found in "${targetDirRel}"`,
      details: { totalSkills: 0 },
    });
  } else {
    const scanResults: SkillScanResult[] = [];
    const counts: SeverityCounts = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
    };
    let suppressedCount = 0;

    for (const item of discovered) {
      const res = await scanSkill(item, { cwd, policy: config.scan });
      scanResults.push(res);
      counts.CRITICAL += res.counts.CRITICAL;
      counts.HIGH += res.counts.HIGH;
      counts.MEDIUM += res.counts.MEDIUM;
      counts.LOW += res.counts.LOW;
      suppressedCount += res.suppressedCount;
    }

    const totalFindings =
      counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW;
    const verdict =
      counts.CRITICAL > 0 || counts.HIGH > 0
        ? "DANGER"
        : counts.MEDIUM > 0 || counts.LOW > 0
          ? "WARN"
          : "SAFE";

    const status: DoctorCheckStatus =
      counts.CRITICAL > 0 || counts.HIGH > 0
        ? "fail"
        : totalFindings > 0
          ? "warn"
          : "pass";

    const suppressedPart =
      suppressedCount > 0 ? ` · ${suppressedCount} suppressed` : "";
    const detailPart =
      totalFindings === 0
        ? `0 findings across ${plural(discovered.length, "skill")}`
        : `${counts.CRITICAL} critical, ${counts.HIGH} high, ${counts.MEDIUM} medium, ${counts.LOW} low across ${plural(discovered.length, "skill")}`;

    checks.push({
      id: "scan",
      label: "Security Scan",
      status,
      summary: `${verdict} · ${detailPart}${suppressedPart}`,
      details: {
        verdict,
        totalSkills: discovered.length,
        counts,
        suppressedCount,
      },
    });
  }

  // 3. Spec Lint check
  if (parsedSkills.length === 0) {
    checks.push({
      id: "lint",
      label: "Spec Lint",
      status: "warn",
      summary: `No skills found in "${targetDirRel}"`,
      details: { totalSkills: 0 },
    });
  } else {
    const lintResults: SkillLintResult[] = [];
    for (const parsed of parsedSkills) {
      lintResults.push(await lintSkill(parsed, cwd));
    }

    const errorCount = lintResults.reduce((sum, r) => sum + r.errors, 0);
    const warningCount = lintResults.reduce((sum, r) => sum + r.warnings, 0);
    const validSkills = lintResults.filter((r) => r.errors === 0).length;

    const status: DoctorCheckStatus =
      errorCount > 0 ? "fail" : warningCount > 0 ? "warn" : "pass";

    checks.push({
      id: "lint",
      label: "Spec Lint",
      status,
      summary: `${validSkills}/${lintResults.length} valid · ${plural(errorCount, "error")}, ${plural(warningCount, "warning")}`,
      details: {
        totalSkills: lintResults.length,
        validSkills,
        errorCount,
        warningCount,
      },
    });
  }

  // 4. Token Budget check
  if (parsedSkills.length === 0) {
    checks.push({
      id: "budget",
      label: "Token Budget",
      status: "warn",
      summary: `No skills found in "${targetDirRel}"`,
      details: { totalSkills: 0 },
    });
  } else {
    const reports: SkillBudgetReport[] = parsedSkills.map((p) =>
      estimateSkillBudget(p)
    );
    const totals = {
      metadataTokens: reports.reduce((sum, s) => sum + s.metadataTokens, 0),
      bodyTokens: reports.reduce((sum, s) => sum + s.bodyTokens, 0),
      totalTokens: reports.reduce((sum, s) => sum + s.totalTokens, 0),
      lines: reports.reduce((sum, s) => sum + s.lines, 0),
    };

    const policy = config.budget;
    const violations: BudgetViolation[] = [];

    if (
      policy?.maxMetadataTokens !== undefined &&
      totals.metadataTokens > policy.maxMetadataTokens
    ) {
      violations.push({
        type: "maxMetadataTokens",
        actual: totals.metadataTokens,
        limit: policy.maxMetadataTokens,
        message: `Total metadata (${formatNumber(totals.metadataTokens)} tok) exceeds budget.maxMetadataTokens (${formatNumber(policy.maxMetadataTokens)}).`,
      });
    }

    if (policy?.maxSkillTokens !== undefined) {
      for (const skill of reports) {
        if (skill.totalTokens > policy.maxSkillTokens) {
          violations.push({
            type: "maxSkillTokens",
            skill: skill.folderName,
            actual: skill.totalTokens,
            limit: policy.maxSkillTokens,
            message: `Skill "${skill.folderName}" (${formatNumber(skill.totalTokens)} tok) exceeds budget.maxSkillTokens (${formatNumber(policy.maxSkillTokens)}).`,
          });
        }
      }
    }

    const overallBudgetStatus = classifyBudgetStatus(
      totals.metadataTokens,
      totals.totalTokens
    );

    const status: DoctorCheckStatus =
      strict && violations.length > 0
        ? "fail"
        : violations.length > 0 || overallBudgetStatus !== "OK"
          ? "warn"
          : "pass";

    const thresholdNote =
      policy?.maxMetadataTokens !== undefined
        ? `limit: ${formatNumber(policy.maxMetadataTokens)} meta`
        : `OK <= ${formatNumber(BUDGET_THRESHOLDS.metadataHeavy)} meta`;

    const violationNote =
      violations.length > 0
        ? ` · ${plural(violations.length, "threshold violation")}`
        : "";

    checks.push({
      id: "budget",
      label: "Token Budget",
      status,
      summary: `~${formatNumber(totals.metadataTokens)} metadata tok (~${formatNumber(totals.totalTokens)} total) · ${overallBudgetStatus} (${thresholdNote})${violationNote}`,
      details: {
        totalSkills: reports.length,
        totals,
        overallStatus: overallBudgetStatus,
        ...(policy ? { policy } : {}),
        violations,
        strict,
      },
    });
  }

  // 5. Integrity Lockfile check
  try {
    const lockfile = await readLockfile(lockfileAbs);
    if (!lockfile) {
      checks.push({
        id: "lockfile",
        label: "Integrity Lockfile",
        status: "info",
        summary: `Not initialized (${lockfileRel} not found — run "skillguard lock")`,
        details: {
          exists: false,
          lockfilePath: lockfileRel,
        },
      });
    } else {
      const verify = await verifySkillsAgainstLockfile(discovered, lockfile);
      if (verify.ok) {
        checks.push({
          id: "lockfile",
          label: "Integrity Lockfile",
          status: "pass",
          summary: `Verified (${verify.counts.OK}/${verify.skills.length} ok)`,
          details: {
            exists: true,
            lockfilePath: lockfileRel,
            ok: true,
            counts: verify.counts,
          },
        });
      } else {
        const driftParts: string[] = [];
        if (verify.counts.MODIFIED > 0) {
          driftParts.push(`${verify.counts.MODIFIED} modified`);
        }
        if (verify.counts.UNTRACKED > 0) {
          driftParts.push(`${verify.counts.UNTRACKED} untracked`);
        }
        if (verify.counts.MISSING > 0) {
          driftParts.push(`${verify.counts.MISSING} missing`);
        }
        checks.push({
          id: "lockfile",
          label: "Integrity Lockfile",
          status: "fail",
          summary: `Drift detected (${driftParts.join(", ")})`,
          details: {
            exists: true,
            lockfilePath: lockfileRel,
            ok: false,
            counts: verify.counts,
          },
        });
      }
    }
  } catch (err) {
    configValid = false;
    const message = err instanceof Error ? err.message : String(err);
    checks.push({
      id: "lockfile",
      label: "Integrity Lockfile",
      status: "fail",
      summary: message,
      details: {
        exists: true,
        lockfilePath: lockfileRel,
        error: message,
      },
    });
  }

  // 6. Agent Sync Status check
  if (!configValid) {
    checks.push({
      id: "sync",
      label: "Agent Sync Status",
      status: "info",
      summary: `Skipped (${CONFIG_FILENAME} could not be loaded)`,
      details: { totalTargets: 0, syncedTargets: 0 },
    });
  } else if (discovered.length === 0) {
    checks.push({
      id: "sync",
      label: "Agent Sync Status",
      status: "info",
      summary: `Skipped (no skills in "${targetDirRel}")`,
      details: { totalTargets: 0, syncedTargets: 0 },
    });
  } else if (config.agents.length === 0) {
    checks.push({
      id: "sync",
      label: "Agent Sync Status",
      status: "info",
      summary: "No target agents configured",
      details: { totalTargets: 0, syncedTargets: 0 },
    });
  } else {
    const syncStatus = await checkStatus({
      cwd,
      source: targetDirRel,
      silent: true,
    });
    const syncedTargets = syncStatus.targets.filter(
      (t) => t.status === "SYNCED"
    ).length;
    const totalTargets = syncStatus.targets.length;
    const needsClean = syncStatus.targets.some((t) => t.staleOrBroken > 0);
    const fixCmd = needsClean ? "skillguard sync --clean" : "skillguard sync";

    if (syncStatus.overallStatus === "SYNCED") {
      checks.push({
        id: "sync",
        label: "Agent Sync Status",
        status: "pass",
        summary: `${syncedTargets}/${totalTargets} targets in sync`,
        details: {
          overallStatus: syncStatus.overallStatus,
          syncedTargets,
          totalTargets,
        },
      });
    } else {
      checks.push({
        id: "sync",
        label: "Agent Sync Status",
        status: "warn",
        summary: `${syncedTargets}/${totalTargets} targets in sync (${syncStatus.overallStatus.toLowerCase()} — run "${fixCmd}")`,
        details: {
          overallStatus: syncStatus.overallStatus,
          syncedTargets,
          totalTargets,
        },
      });
    }
  }

  // 7. Git Pre-commit Hook check
  const hookStatus = await getHookStatus({ cwd, silent: true });
  if (hookStatus.active) {
    const modeLabel = hookStatus.skipLint
      ? "scan only"
      : "scan + lint";
    checks.push({
      id: "hook",
      label: "Git Pre-commit Hook",
      status: "pass",
      summary: `Installed and active (${modeLabel})`,
      details: { ...hookStatus },
    });
  } else if (hookStatus.installed && !hookStatus.executable) {
    checks.push({
      id: "hook",
      label: "Git Pre-commit Hook",
      status: "warn",
      summary: 'Installed but not executable (run "skillguard hook install --force")',
      details: { ...hookStatus },
    });
  } else if (!hookStatus.isGitRepo) {
    checks.push({
      id: "hook",
      label: "Git Pre-commit Hook",
      status: "info",
      summary: "Not a Git repository",
      details: { ...hookStatus },
    });
  } else {
    checks.push({
      id: "hook",
      label: "Git Pre-commit Hook",
      status: "info",
      summary: 'Not installed (run "skillguard hook install" to enable)',
      details: { ...hookStatus },
    });
  }

  const counts = {
    pass: 0,
    warn: 0,
    fail: 0,
    info: 0,
  };
  for (const check of checks) {
    counts[check.status]++;
  }

  const healthy = counts.fail === 0;
  const shouldFail = !noFail && !healthy;

  const summary: DoctorSummary = {
    directory: targetDirRel,
    lockfilePath: lockfileRel,
    strict,
    noFail,
    healthy,
    shouldFail,
    counts,
    checks,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      printDoctorSummary(summary);
    }
  }

  return summary;
}

function formatCheckIcon(status: DoctorCheckStatus): string {
  switch (status) {
    case "pass":
      return ICONS.success;
    case "warn":
      return ICONS.warning;
    case "fail":
      return ICONS.error;
    case "info":
      return ICONS.note;
  }
}

function formatCheckSummaryText(
  status: DoctorCheckStatus,
  text: string
): string {
  switch (status) {
    case "pass":
      return text;
    case "warn":
      return pc.yellow(text);
    case "fail":
      return pc.red(text);
    case "info":
      return pc.dim(text);
  }
}

function printDoctorSummary(summary: DoctorSummary): void {
  const strictBadge = summary.strict
    ? ` ${pc.dim("(strict)")}`
    : "";

  console.log();
  console.log(
    `${pc.bold("skillguard doctor")} ${pc.dim("·")} workspace health check for ${pc.cyan(summary.directory)}${strictBadge}`
  );
  console.log();

  const labelWidth = Math.max(...summary.checks.map((c) => c.label.length));

  for (const check of summary.checks) {
    const icon = formatCheckIcon(check.status);
    const paddedLabel = check.label.padEnd(labelWidth);
    const styledSummary = formatCheckSummaryText(check.status, check.summary);
    console.log(`  ${icon} ${pc.bold(paddedLabel)}  ${styledSummary}`);
  }

  console.log();

  const countParts = [
    summary.counts.pass > 0
      ? pc.green(`${summary.counts.pass} passed`)
      : pc.dim("0 passed"),
    summary.counts.warn > 0
      ? pc.yellow(plural(summary.counts.warn, "warning"))
      : pc.dim("0 warnings"),
    summary.counts.fail > 0
      ? pc.red(`${summary.counts.fail} failed`)
      : pc.dim("0 failed"),
    pc.dim(`${summary.counts.info} info`),
  ];

  if (summary.healthy) {
    console.log(
      `${ICONS.success} ${pc.green(pc.bold("Workspace healthy"))} ${pc.dim("·")} ${countParts.join(pc.dim(" · "))}`
    );
  } else {
    const noFailNote = summary.noFail ? pc.dim(" (--no-fail)") : "";
    console.log(
      `${ICONS.error} ${pc.red(pc.bold("Issues detected"))} ${pc.dim("·")} ${countParts.join(pc.dim(" · "))}${noFailNote}`
    );
  }
  console.log();
}
