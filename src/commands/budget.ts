import path from "node:path";
import pc from "picocolors";
import { discoverSkills, parseSkillFile } from "../parser.js";
import { loadConfig, type BudgetPolicyConfig } from "../registry.js";
import { ICONS } from "../utils/icons.js";
import {
  BUDGET_THRESHOLDS,
  classifyBudgetStatus,
  estimateSkillBudget,
  type BudgetStatus,
  type SkillBudgetReport,
} from "../utils/tokens.js";

export interface BudgetOptions {
  cwd?: string;
  json?: boolean;
  strict?: boolean;
  silent?: boolean;
}

export interface BudgetViolation {
  type: "maxMetadataTokens" | "maxSkillTokens";
  skill?: string;
  actual: number;
  limit: number;
  message: string;
}

export interface BudgetSummary {
  directory: string;
  totalSkills: number;
  totals: {
    metadataTokens: number;
    bodyTokens: number;
    totalTokens: number;
    lines: number;
  };
  policy?: BudgetPolicyConfig;
  violations: BudgetViolation[];
  exceeded: boolean;
  shouldFail: boolean;
  skills: SkillBudgetReport[];
}

// Strips ANSI escape sequences so column widths align accurately
// eslint-disable-next-line no-control-regex
const ANSI_REGEX = /\u001B\[[0-9;]*m/g;

function visibleLength(value: string): number {
  return value.replace(ANSI_REGEX, "").length;
}

function padRight(value: string, width: number): string {
  const pad = Math.max(0, width - visibleLength(value));
  return value + " ".repeat(pad);
}

function padLeft(value: string, width: number): string {
  const pad = Math.max(0, width - visibleLength(value));
  return " ".repeat(pad) + value;
}

function formatNumber(n: number): string {
  return n.toLocaleString("en-US");
}

function formatStatusBadge(status: BudgetStatus): string {
  switch (status) {
    case "OK":
      return pc.green(pc.bold("OK"));
    case "HEAVY":
      return pc.yellow(pc.bold("HEAVY"));
    case "BLOATED":
      return pc.red(pc.bold("BLOATED"));
  }
}

export function renderBudgetTable(summary: BudgetSummary): string {
  const headers = [
    "Skill",
    "Metadata (tok)",
    "Full Body (tok)",
    "Total (tok)",
    "Lines",
    "Status",
  ] as const;

  type Align = "left" | "right";
  const aligns: Align[] = ["left", "right", "right", "right", "right", "left"];

  const rows: string[][] = summary.skills.map((item) => [
    pc.cyan(item.folderName),
    formatNumber(item.metadataTokens),
    formatNumber(item.bodyTokens),
    pc.bold(formatNumber(item.totalTokens)),
    formatNumber(item.lines),
    formatStatusBadge(item.status),
  ]);

  const totalLabel = pc.bold(
    `TOTAL (${summary.totalSkills} skill${summary.totalSkills === 1 ? "" : "s"})`
  );
  const overallStatus = classifyBudgetStatus(
    summary.totals.metadataTokens,
    summary.totals.totalTokens
  );
  const totalRow: string[] = [
    totalLabel,
    pc.bold(formatNumber(summary.totals.metadataTokens)),
    pc.bold(formatNumber(summary.totals.bodyTokens)),
    pc.bold(formatNumber(summary.totals.totalTokens)),
    pc.bold(formatNumber(summary.totals.lines)),
    formatStatusBadge(overallStatus),
  ];

  // Compute column widths across header, body rows, and total row
  const widths = headers.map((header, idx) => {
    let maxW = visibleLength(header);
    for (const row of rows) {
      maxW = Math.max(maxW, visibleLength(row[idx] ?? ""));
    }
    maxW = Math.max(maxW, visibleLength(totalRow[idx] ?? ""));
    return maxW;
  });

  const makeRule = (left: string, mid: string, right: string): string =>
    pc.dim(
      left + widths.map((w) => "─".repeat(w + 2)).join(mid) + right
    );

  const makeRow = (cells: readonly string[]): string =>
    pc.dim("│") +
    cells
      .map((cell, idx) => {
        const w = widths[idx] ?? 0;
        const align = aligns[idx] ?? "left";
        const padded =
          align === "right" ? padLeft(cell, w) : padRight(cell, w);
        return ` ${padded} `;
      })
      .join(pc.dim("│")) +
    pc.dim("│");

  const lines: string[] = [
    makeRule("┌", "┬", "┐"),
    makeRow(headers.map((h) => pc.bold(h))),
    makeRule("├", "┼", "┤"),
    ...rows.map((r) => makeRow(r)),
    makeRule("├", "┼", "┤"),
    makeRow(totalRow),
    makeRule("└", "┴", "┘"),
  ];

  return lines.join("\n");
}

export async function budgetDirectory(
  dirArg?: string,
  options: BudgetOptions = {}
): Promise<BudgetSummary> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);
  const targetDirRel = dirArg ?? config.sourceDir;
  const targetDirAbs = path.resolve(cwd, targetDirRel);

  const discovered = await discoverSkills(targetDirAbs);
  if (discovered.length === 0) {
    throw new Error(
      `No skills found in "${targetDirRel}". Make sure each skill directory contains a SKILL.md file.`
    );
  }

  const skills: SkillBudgetReport[] = [];
  for (const item of discovered) {
    const parsed = await parseSkillFile(item.skillFile);
    skills.push(estimateSkillBudget(parsed));
  }

  const totals = {
    metadataTokens: skills.reduce((sum, s) => sum + s.metadataTokens, 0),
    bodyTokens: skills.reduce((sum, s) => sum + s.bodyTokens, 0),
    totalTokens: skills.reduce((sum, s) => sum + s.totalTokens, 0),
    lines: skills.reduce((sum, s) => sum + s.lines, 0),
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
      message: `Total metadata overhead (${formatNumber(totals.metadataTokens)} tokens) exceeds configured budget.maxMetadataTokens (${formatNumber(policy.maxMetadataTokens)}).`,
    });
  }

  if (policy?.maxSkillTokens !== undefined) {
    for (const skill of skills) {
      if (skill.totalTokens > policy.maxSkillTokens) {
        violations.push({
          type: "maxSkillTokens",
          skill: skill.folderName,
          actual: skill.totalTokens,
          limit: policy.maxSkillTokens,
          message: `Skill "${skill.folderName}" (${formatNumber(skill.totalTokens)} tokens) exceeds configured budget.maxSkillTokens (${formatNumber(policy.maxSkillTokens)}).`,
        });
      }
    }
  }

  const exceeded = violations.length > 0;
  const shouldFail = Boolean(options.strict && exceeded);

  const summary: BudgetSummary = {
    directory: targetDirRel,
    totalSkills: skills.length,
    totals,
    ...(policy ? { policy } : {}),
    violations,
    exceeded,
    shouldFail,
    skills,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      console.log();
      console.log(
        `${pc.bold("skillguard budget")} ${pc.dim("·")} token audit for ${pc.cyan(summary.directory)}`
      );
      console.log();
      console.log(renderBudgetTable(summary));
      console.log();
      console.log(
        pc.dim(
          `Always-loaded metadata overhead: ~${formatNumber(totals.metadataTokens)} tokens across ${summary.totalSkills} skill${summary.totalSkills === 1 ? "" : "s"}.`
        )
      );
      console.log(
        pc.dim(
          `Thresholds: OK (<= ${formatNumber(BUDGET_THRESHOLDS.totalHeavy)} tot / <= ${BUDGET_THRESHOLDS.metadataHeavy} meta) · HEAVY (> ${formatNumber(BUDGET_THRESHOLDS.totalHeavy)} tot or > ${BUDGET_THRESHOLDS.metadataHeavy} meta) · BLOATED (> ${formatNumber(BUDGET_THRESHOLDS.totalBloated)} tot or > ${BUDGET_THRESHOLDS.metadataBloated} meta)`
        )
      );
      if (violations.length > 0) {
        console.log();
        for (const v of violations) {
          const icon = options.strict ? ICONS.error : ICONS.warning;
          const text = options.strict ? pc.red(v.message) : pc.yellow(v.message);
          console.log(`${icon} ${text}`);
        }
      }
      console.log();
    }
  }

  return summary;
}
