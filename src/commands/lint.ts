import path from "node:path";
import pc from "picocolors";
import {
  discoverSkills,
  extractMarkdownLinks,
  isValidKebabCase,
  parseSkillFile,
  STANDARD_FRONTMATTER_KEYS,
  type ParsedSkill,
} from "../parser.js";
import { loadConfig } from "../registry.js";
import { pathExists } from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";

export type LintSeverity = "error" | "warning";

export interface LintDiagnostic {
  rule: string;
  severity: LintSeverity;
  message: string;
  line?: number;
}

export interface SkillLintResult {
  skill: string;
  filePath: string;
  relativePath: string;
  status: "pass" | "warn" | "fail";
  errors: number;
  warnings: number;
  diagnostics: LintDiagnostic[];
}

export interface LintSummary {
  directory: string;
  totalSkills: number;
  passed: number;
  failed: number;
  errorCount: number;
  warningCount: number;
  results: SkillLintResult[];
}

export interface LintOptions {
  cwd?: string;
  json?: boolean;
  silent?: boolean;
}

const MIN_DESCRIPTION_LENGTH = 20;
const MAX_DESCRIPTION_LENGTH = 1024;
const MAX_SKILL_LINES = 500;

function isExternalUrl(target: string): boolean {
  return /^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(target);
}

function isResourceRelativeLink(target: string): boolean {
  if (isExternalUrl(target) || path.isAbsolute(target)) {
    return false;
  }
  const normalized = target.replace(/\\/g, "/").replace(/^\.\//, "");
  return (
    normalized === "scripts" ||
    normalized.startsWith("scripts/") ||
    normalized === "references" ||
    normalized.startsWith("references/")
  );
}

export async function lintSkill(
  skill: ParsedSkill,
  cwd: string = process.cwd()
): Promise<SkillLintResult> {
  const diagnostics: LintDiagnostic[] = [];

  // 1. Validate frontmatter block & YAML syntax
  if (!skill.hasFrontmatter) {
    diagnostics.push({
      rule: "frontmatter-missing",
      severity: "error",
      message:
        skill.frontmatterError ??
        "Missing YAML frontmatter block delimited by '---' at top of SKILL.md.",
      line: 1,
    });
  } else if (skill.frontmatterError || skill.frontmatter === null) {
    diagnostics.push({
      rule: "frontmatter-invalid",
      severity: "error",
      message: `Invalid YAML frontmatter: ${skill.frontmatterError ?? "unknown error"}`,
      line: 1,
    });
  } else {
    const fm = skill.frontmatter;

    // 2. Required field: name
    const rawName = fm["name"];
    if (typeof rawName !== "string" || rawName.trim().length === 0) {
      diagnostics.push({
        rule: "required-name",
        severity: "error",
        message: 'Required frontmatter field "name" is missing or empty.',
      });
    } else {
      const name = rawName.trim();

      // 3a. Strict kebab-case (1-64 chars)
      if (!isValidKebabCase(name)) {
        diagnostics.push({
          rule: "name-format",
          severity: "error",
          message: `Skill name "${name}" must be strict kebab-case (lowercase letters, digits, single hyphens, 1-64 characters).`,
        });
      }

      // 3b. Must match parent folder name
      if (name !== skill.folderName) {
        diagnostics.push({
          rule: "name-folder-match",
          severity: "error",
          message: `Skill name "${name}" does not match parent directory "${skill.folderName}".`,
        });
      }
    }

    // 2b. Required field: description
    const rawDesc = fm["description"];
    if (typeof rawDesc !== "string" || rawDesc.trim().length === 0) {
      diagnostics.push({
        rule: "required-description",
        severity: "error",
        message:
          'Required frontmatter field "description" is missing or empty.',
      });
    } else {
      const desc = rawDesc.trim();
      // 4. Concise & actionable description length checks
      if (desc.length < MIN_DESCRIPTION_LENGTH) {
        diagnostics.push({
          rule: "description-too-short",
          severity: "warning",
          message: `Description is only ${desc.length} characters (recommended minimum: ${MIN_DESCRIPTION_LENGTH}). Make it specific and actionable so agents know when to trigger it.`,
        });
      } else if (desc.length > MAX_DESCRIPTION_LENGTH) {
        diagnostics.push({
          rule: "description-too-long",
          severity: "warning",
          message: `Description is ${desc.length} characters (maximum recommended: ${MAX_DESCRIPTION_LENGTH}). Concise descriptions reduce always-loaded context overhead.`,
        });
      }
    }

    // 5. Warn on non-standard frontmatter keys
    for (const key of Object.keys(fm)) {
      if (!STANDARD_FRONTMATTER_KEYS.has(key)) {
        diagnostics.push({
          rule: "non-standard-key",
          severity: "warning",
          message: `Non-standard frontmatter key "${key}" is outside the open Agent Skills spec and may reduce cross-agent portability.`,
        });
      }
    }
  }

  // 6. Warn if SKILL.md exceeds 500 lines
  if (skill.lineCount > MAX_SKILL_LINES) {
    diagnostics.push({
      rule: "max-lines",
      severity: "warning",
      message: `SKILL.md has ${skill.lineCount} lines (recommended maximum: ${MAX_SKILL_LINES}). Consider moving detailed documentation to references/.`,
    });
  }

  // 7. Verify relative markdown links to scripts/ or references/ exist on disk
  const links = extractMarkdownLinks(skill.body, skill.bodyStartLine);
  for (const link of links) {
    if (!isResourceRelativeLink(link.target)) {
      continue;
    }
    const resolved = path.resolve(skill.skillDir, link.target);
    const exists = await pathExists(resolved);
    if (!exists) {
      diagnostics.push({
        rule: "broken-link",
        severity: "error",
        message: `Referenced file "${link.target}" does not exist on disk.`,
        line: link.line,
      });
    }
  }

  const errors = diagnostics.filter((d) => d.severity === "error").length;
  const warnings = diagnostics.filter((d) => d.severity === "warning").length;
  const status: SkillLintResult["status"] =
    errors > 0 ? "fail" : warnings > 0 ? "warn" : "pass";

  return {
    skill: skill.folderName,
    filePath: skill.filePath,
    relativePath: path.relative(cwd, skill.filePath).replace(/\\/g, "/"),
    status,
    errors,
    warnings,
    diagnostics,
  };
}

export async function lintDirectory(
  dirArg?: string,
  options: LintOptions = {}
): Promise<LintSummary> {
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

  const results: SkillLintResult[] = [];
  for (const item of discovered) {
    const parsed = await parseSkillFile(item.skillFile);
    const result = await lintSkill(parsed, cwd);
    results.push(result);
  }

  const errorCount = results.reduce((acc, r) => acc + r.errors, 0);
  const warningCount = results.reduce((acc, r) => acc + r.warnings, 0);
  const failed = results.filter((r) => r.errors > 0).length;
  const passed = results.length - failed;

  const summary: LintSummary = {
    directory: targetDirRel,
    totalSkills: results.length,
    passed,
    failed,
    errorCount,
    warningCount,
    results,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      printLintSummary(summary);
    }
  }

  return summary;
}

function printLintSummary(summary: LintSummary): void {
  console.log();
  console.log(
    `${pc.bold("skillguard lint")} ${pc.dim("·")} scanning ${pc.cyan(summary.directory)} ${pc.dim(`(${summary.totalSkills} skill${summary.totalSkills === 1 ? "" : "s"})`)}`
  );
  console.log();

  for (const result of summary.results) {
    const badge =
      result.status === "pass"
        ? pc.bgGreen(pc.black(" PASS "))
        : result.status === "warn"
          ? pc.bgYellow(pc.black(" WARN "))
          : pc.bgRed(pc.white(" FAIL "));

    console.log(
      `  ${badge} ${pc.bold(result.skill)} ${pc.dim(result.relativePath)}`
    );

    for (const diag of result.diagnostics) {
      const icon =
        diag.severity === "error" ? ICONS.error : ICONS.warning;
      const loc = diag.line !== undefined ? pc.dim(`L${diag.line} `) : "";
      const ruleTag = pc.dim(`[${diag.rule}]`);
      console.log(`         ${icon} ${loc}${diag.message} ${ruleTag}`);
    }
  }

  console.log();
  const errorStr =
    summary.errorCount > 0
      ? pc.red(`${summary.errorCount} error${summary.errorCount === 1 ? "" : "s"}`)
      : pc.green("0 errors");
  const warnStr =
    summary.warningCount > 0
      ? pc.yellow(`${summary.warningCount} warning${summary.warningCount === 1 ? "" : "s"}`)
      : pc.dim("0 warnings");

  const icon = summary.errorCount > 0 ? ICONS.error : ICONS.success;
  console.log(
    `${icon} ${summary.totalSkills} skill${summary.totalSkills === 1 ? "" : "s"} checked ${pc.dim("·")} ${errorStr} ${pc.dim("·")} ${warnStr}`
  );
  console.log();
}
