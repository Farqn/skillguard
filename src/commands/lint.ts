import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import { isMap, parseDocument } from "yaml";
import {
  discoverSkills,
  extractMarkdownLinks,
  isValidKebabCase,
  parseSkillContent,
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
  fixes?: string[];
}

export interface LintSummary {
  directory: string;
  totalSkills: number;
  passed: number;
  failed: number;
  errorCount: number;
  warningCount: number;
  fixedCount?: number;
  dryRun?: boolean;
  results: SkillLintResult[];
}

export interface LintOptions {
  cwd?: string;
  json?: boolean;
  fix?: boolean;
  dryRun?: boolean;
  silent?: boolean;
}

export interface AutoFixResult {
  content: string;
  fixes: string[];
  changed: boolean;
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

function serializeYamlDocument(doc: ReturnType<typeof parseDocument>): string {
  return doc
    .toString({ indent: 2, lineWidth: 0 })
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => line.replace(/[ \t]+$/, ""))
    .join("\n")
    .replace(/\n+$/, "");
}

/**
 * Applies safe, non-destructive automatic fixes to a SKILL.md file:
 * - Normalizes line endings to LF (and removes leading UTF-8 BOM)
 * - Normalizes invalid/mismatched `name` frontmatter field to strict kebab-case
 *   matching the parent folder name (only when the folder name itself is valid kebab-case)
 * - Normalizes inconsistent YAML frontmatter formatting and delimiters
 * - Trims trailing whitespace across frontmatter and markdown body
 */
export function autoFixSkillContent(
  rawContent: string,
  folderName: string
): AutoFixResult {
  const fixes: string[] = [];

  const hasBom = rawContent.startsWith("\uFEFF");
  const withoutBom = hasBom ? rawContent.slice(1) : rawContent;
  const hasCr = /\r/.test(withoutBom);
  const normalized = withoutBom.replace(/\r\n/g, "\n").replace(/\r/g, "\n");

  if (hasBom && hasCr) {
    fixes.push("UTF-8 BOM and line endings (normalized to LF)");
  } else if (hasBom) {
    fixes.push("leading UTF-8 BOM");
  } else if (hasCr) {
    fixes.push("line endings (normalized to LF)");
  }

  const hadTrailingNewline = normalized.endsWith("\n");
  const rawLines = normalized.split("\n");
  if (hadTrailingNewline) {
    rawLines.pop();
  }

  let outputLines: string[];

  // Check for a delimited YAML frontmatter block
  let closingIndex = -1;
  if (rawLines.length > 0 && rawLines[0]?.trim() === "---") {
    for (let i = 1; i < rawLines.length; i++) {
      const trimmed = rawLines[i]?.trim();
      if (trimmed === "---" || trimmed === "...") {
        closingIndex = i;
        break;
      }
    }
  }

  if (closingIndex !== -1) {
    const openingDelimiter = rawLines[0] ?? "---";
    const closingDelimiter = rawLines[closingIndex] ?? "---";
    const fmLines = rawLines.slice(1, closingIndex);
    const bodyLines = rawLines.slice(closingIndex + 1);
    const rawFm = fmLines.join("\n");

    let nextFm = rawFm;
    const doc = parseDocument(rawFm);
    const delimitersDirty =
      openingDelimiter !== "---" || closingDelimiter !== "---";

    if (doc.errors.length === 0 && isMap(doc.contents)) {
      const formattedBeforeName = serializeYamlDocument(doc);
      const yamlFormattingChanged =
        formattedBeforeName !== rawFm || delimitersDirty;

      if (isValidKebabCase(folderName)) {
        const rawName = doc.get("name");
        if (typeof rawName !== "string" || rawName.trim().length === 0) {
          doc.set("name", folderName);
          fixes.push(
            `missing frontmatter "name" -> "${folderName}" to match parent directory`
          );
        } else {
          const trimmedName = rawName.trim();
          if (!isValidKebabCase(trimmedName) || trimmedName !== folderName) {
            doc.set("name", folderName);
            fixes.push(
              `frontmatter "name" ("${trimmedName}" -> "${folderName}") to match parent directory`
            );
          }
        }
      }

      if (yamlFormattingChanged) {
        fixes.push("YAML frontmatter formatting");
      }

      nextFm = serializeYamlDocument(doc);
    } else {
      // Non-destructive fallback when YAML has syntax errors: trim trailing whitespace only
      const trimmedFmLines = fmLines.map((line) => line.replace(/[ \t]+$/, ""));
      if (trimmedFmLines.some((line, idx) => line !== fmLines[idx])) {
        nextFm = trimmedFmLines.join("\n");
        fixes.push("trailing whitespace");
      }
      if (delimitersDirty) {
        fixes.push("YAML frontmatter formatting");
      }
    }

    let bodyTrailingTrimmed = false;
    const cleanedBodyLines = bodyLines.map((line) => {
      const cleaned = line.replace(/[ \t]+$/, "");
      if (cleaned !== line) {
        bodyTrailingTrimmed = true;
      }
      return cleaned;
    });

    if (bodyTrailingTrimmed && !fixes.includes("trailing whitespace")) {
      fixes.push("trailing whitespace");
    }

    const nextFmLines = nextFm.length > 0 ? nextFm.split("\n") : [];
    outputLines = ["---", ...nextFmLines, "---", ...cleanedBodyLines];
  } else {
    let anyTrimmed = false;
    outputLines = rawLines.map((line) => {
      const cleaned = line.replace(/[ \t]+$/, "");
      if (cleaned !== line) {
        anyTrimmed = true;
      }
      return cleaned;
    });
    if (anyTrimmed) {
      fixes.push("trailing whitespace");
    }
  }

  const rebuilt =
    outputLines.join("\n") + (hadTrailingNewline ? "\n" : "");
  const changed = rebuilt !== rawContent;

  return {
    content: rebuilt,
    fixes: changed ? fixes : [],
    changed,
  };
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
  const useFix = Boolean(options.fix);
  const dryRun = Boolean(options.dryRun);

  const discovered = await discoverSkills(targetDirAbs);
  if (discovered.length === 0) {
    throw new Error(
      `No skills found in "${targetDirRel}". Make sure each skill directory contains a SKILL.md file.`
    );
  }

  const results: SkillLintResult[] = [];
  let fixedCount = 0;

  for (const item of discovered) {
    const rawContent = await readFile(item.skillFile, "utf8");
    let effectiveContent = rawContent;
    let appliedFixes: string[] | undefined;

    if (useFix) {
      const folderName = path.basename(item.skillDir);
      const fixResult = autoFixSkillContent(rawContent, folderName);
      appliedFixes = fixResult.fixes;
      if (fixResult.changed) {
        effectiveContent = fixResult.content;
        fixedCount += fixResult.fixes.length;
        if (!dryRun) {
          await writeFile(item.skillFile, fixResult.content, "utf8");
        }
      }
    }

    const parsed = parseSkillContent(effectiveContent, item.skillFile);
    const result = await lintSkill(parsed, cwd);
    if (useFix) {
      result.fixes = appliedFixes ?? [];
    }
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
    ...(useFix ? { fixedCount, dryRun } : {}),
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
  const dryRunBadge = summary.dryRun
    ? ` ${pc.bgYellow(pc.black(" DRY RUN "))}`
    : "";

  console.log();
  console.log(
    `${pc.bold("skillguard lint")} ${pc.dim("·")} scanning ${pc.cyan(summary.directory)} ${pc.dim(`(${summary.totalSkills} skill${summary.totalSkills === 1 ? "" : "s"})`)}${dryRunBadge}`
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

    if (result.fixes && result.fixes.length > 0) {
      for (const fix of result.fixes) {
        const prefix = summary.dryRun
          ? `${ICONS.note} ${pc.cyan("Would fix")}`
          : `${ICONS.success} ${pc.green("Fixed")}`;
        console.log(`         ${prefix} ${fix}.`);
      }
    }

    for (const diag of result.diagnostics) {
      const icon = diag.severity === "error" ? ICONS.error : ICONS.warning;
      const loc = diag.line !== undefined ? pc.dim(`L${diag.line} `) : "";
      const ruleTag = pc.dim(`[${diag.rule}]`);
      console.log(`         ${icon} ${loc}${diag.message} ${ruleTag}`);
    }
  }

  console.log();
  const errorStr =
    summary.errorCount > 0
      ? pc.red(
          `${summary.errorCount} error${summary.errorCount === 1 ? "" : "s"}`
        )
      : pc.green("0 errors");
  const warnStr =
    summary.warningCount > 0
      ? pc.yellow(
          `${summary.warningCount} warning${summary.warningCount === 1 ? "" : "s"}`
        )
      : pc.dim("0 warnings");

  const summaryParts = [
    `${summary.totalSkills} skill${summary.totalSkills === 1 ? "" : "s"} checked`,
  ];

  if (summary.fixedCount !== undefined) {
    const fixVerb = summary.dryRun ? "would auto-fix" : "auto-fixed";
    const fixStr =
      summary.fixedCount > 0
        ? pc.green(`${summary.fixedCount} ${fixVerb}`)
        : pc.dim(`0 ${fixVerb}`);
    summaryParts.push(fixStr);
  }

  summaryParts.push(errorStr, warnStr);

  const icon = summary.errorCount > 0 ? ICONS.error : ICONS.success;
  const dryRunNote = summary.dryRun ? pc.dim(" (no files modified)") : "";
  console.log(
    `${icon} ${summaryParts.join(pc.dim(" · "))}${dryRunNote}`
  );
  console.log();
}
