import { readdir, readFile, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import { discoverSkills, type DiscoveredSkill } from "../parser.js";
import { loadConfig, normalizeRelativeDir, type ScanPolicyConfig } from "../registry.js";
import {
  classifySkillFileType,
  compileCustomRules,
  parseSeverityThreshold,
  scanFileContentWithMeta,
  SEVERITY_RANK,
  type SecurityFinding,
  type SecuritySeverity,
} from "../security/rules.js";
import { generateSarifReport } from "../security/sarif.js";
import { ensureDir } from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";

export type ScanOutputFormat = "text" | "json" | "sarif" | "markdown";

export type ScanVerdict = "SAFE" | "WARN" | "DANGER";

export interface SeverityCounts {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
}

export interface SkillScanResult {
  skill: string;
  skillDir: string;
  filesScanned: number;
  verdict: ScanVerdict;
  counts: SeverityCounts;
  suppressedCount: number;
  findings: SecurityFinding[];
}

export interface ScanSummary {
  directory: string;
  totalSkills: number;
  totalFilesScanned: number;
  verdict: ScanVerdict;
  failOn: SecuritySeverity;
  shouldFail: boolean;
  suppressedCount: number;
  counts: SeverityCounts;
  results: SkillScanResult[];
}

export interface ScanSkillOptions {
  cwd?: string;
  policy?: ScanPolicyConfig;
}

export interface ScanOptions {
  cwd?: string;
  format?: string;
  output?: string;
  json?: boolean;
  failOn?: string;
  silent?: boolean;
}

export function parseScanFormat(
  format?: string,
  jsonFlag?: boolean
): ScanOutputFormat {
  if (format !== undefined) {
    const normalized = format.trim().toLowerCase();
    if (
      normalized === "text" ||
      normalized === "json" ||
      normalized === "sarif" ||
      normalized === "markdown"
    ) {
      return normalized;
    }
    if (normalized === "md") {
      return "markdown";
    }
    throw new Error(
      `Invalid --format value "${format}". Expected one of: text, json, sarif, markdown.`
    );
  }
  return jsonFlag ? "json" : "text";
}

const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".bmp",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".tgz",
  ".7z",
  ".wasm",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".bin",
  ".mp3",
  ".mp4",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
]);

function createEmptyCounts(): SeverityCounts {
  return {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
}

function classifyVerdict(counts: SeverityCounts): ScanVerdict {
  if (counts.CRITICAL > 0 || counts.HIGH > 0) {
    return "DANGER";
  }
  if (counts.MEDIUM > 0 || counts.LOW > 0) {
    return "WARN";
  }
  return "SAFE";
}

function isLikelyBinaryBuffer(buf: Buffer): boolean {
  const sampleLength = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLength; i++) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

async function collectFilesRecursive(dirPath: string): Promise<string[]> {
  let dirStat;
  try {
    dirStat = await stat(dirPath);
  } catch {
    return [];
  }
  if (!dirStat.isDirectory()) {
    return [];
  }

  const entries = await readdir(dirPath, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));

  const files: string[] = [];
  for (const entry of entries) {
    if (
      entry.name === ".git" ||
      entry.name === "node_modules" ||
      entry.name.toLowerCase() === ".ds_store" ||
      entry.name.toLowerCase() === "thumbs.db"
    ) {
      continue;
    }

    const fullPath = path.join(dirPath, entry.name);
    if (entry.isSymbolicLink()) {
      continue;
    }
    if (entry.isDirectory()) {
      const nested = await collectFilesRecursive(fullPath);
      files.push(...nested);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (!BINARY_EXTENSIONS.has(ext)) {
        files.push(fullPath);
      }
    }
  }

  return files;
}

async function collectSkillFiles(skill: DiscoveredSkill): Promise<string[]> {
  const allFiles = await collectFilesRecursive(skill.skillDir);
  const normSkillFile = path.resolve(skill.skillFile);
  const others = allFiles.filter((filePath) => path.resolve(filePath) !== normSkillFile);
  return [skill.skillFile, ...others];
}

function isPathIgnored(
  relativeFileFromCwd: string,
  skillRelativeFile: string,
  ignorePaths: readonly string[]
): boolean {
  if (ignorePaths.length === 0) {
    return false;
  }
  const normCwd = normalizeRelativeDir(relativeFileFromCwd);
  const normSkill = normalizeRelativeDir(skillRelativeFile);

  for (const rawPattern of ignorePaths) {
    const pattern = normalizeRelativeDir(rawPattern);
    if (!pattern) {
      continue;
    }
    if (
      normSkill === pattern ||
      normCwd === pattern ||
      normSkill.startsWith(`${pattern}/`) ||
      normCwd.startsWith(`${pattern}/`)
    ) {
      return true;
    }
  }
  return false;
}

export async function scanSkill(
  skill: DiscoveredSkill,
  cwdOrOptions: string | ScanSkillOptions = process.cwd()
): Promise<SkillScanResult> {
  const cwd =
    typeof cwdOrOptions === "string"
      ? cwdOrOptions
      : (cwdOrOptions.cwd ?? process.cwd());
  const policy =
    typeof cwdOrOptions === "string" ? undefined : cwdOrOptions.policy;
  const ignoreRules = policy?.ignoreRules ?? [];
  const ignorePaths = policy?.ignorePaths ?? [];
  const compiledCustomRules = policy?.customRules
    ? compileCustomRules(policy.customRules)
    : [];

  const files = await collectSkillFiles(skill);
  const findings: SecurityFinding[] = [];
  const counts = createEmptyCounts();
  let filesScanned = 0;
  let suppressedCount = 0;

  for (const filePath of files) {
    let buf: Buffer;
    try {
      buf = await readFile(filePath);
    } catch {
      continue;
    }

    if (isLikelyBinaryBuffer(buf)) {
      continue;
    }

    filesScanned++;
    const content = buf.toString("utf8");
    const relativeFile = path.relative(cwd, filePath).replace(/\\/g, "/");
    const relInsideSkill = path
      .relative(skill.skillDir, filePath)
      .replace(/\\/g, "/");
    const skillRelativeFile = `${skill.name}/${relInsideSkill}`;
    const fileType = classifySkillFileType(relInsideSkill);
    const suppressAll = isPathIgnored(
      relativeFile,
      skillRelativeFile,
      ignorePaths
    );

    const { findings: fileFindings, suppressedCount: fileSuppressed } =
      scanFileContentWithMeta(content, relativeFile, {
        ignoreRules,
        suppressAll,
        customRules: compiledCustomRules,
        fileType,
      });

    suppressedCount += fileSuppressed;
    for (const finding of fileFindings) {
      findings.push(finding);
      counts[finding.severity]++;
    }
  }

  findings.sort((a, b) => {
    const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (rankDiff !== 0) {
      return rankDiff;
    }
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) {
      return fileDiff;
    }
    return a.line - b.line;
  });

  return {
    skill: skill.name,
    skillDir: path.relative(cwd, skill.skillDir).replace(/\\/g, "/"),
    filesScanned,
    verdict: classifyVerdict(counts),
    counts,
    suppressedCount,
    findings,
  };
}

export async function scanDirectory(
  dirArg?: string,
  options: ScanOptions = {}
): Promise<ScanSummary> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const format = parseScanFormat(options.format, options.json);
  const { config } = await loadConfig(cwd);
  const failOn = parseSeverityThreshold(
    options.failOn ?? config.scan?.failOn ?? "high"
  );

  const targetDirRel = dirArg ?? config.sourceDir;
  const targetDirAbs = path.resolve(cwd, targetDirRel);

  const discovered = await discoverSkills(targetDirAbs);
  if (discovered.length === 0) {
    throw new Error(
      `No skills found in "${targetDirRel}". Make sure each skill directory contains a SKILL.md file.`
    );
  }

  const results: SkillScanResult[] = [];
  const totals = createEmptyCounts();
  let totalFilesScanned = 0;
  let totalSuppressed = 0;

  for (const item of discovered) {
    const result = await scanSkill(item, { cwd, policy: config.scan });
    results.push(result);
    totalFilesScanned += result.filesScanned;
    totalSuppressed += result.suppressedCount;
    totals.CRITICAL += result.counts.CRITICAL;
    totals.HIGH += result.counts.HIGH;
    totals.MEDIUM += result.counts.MEDIUM;
    totals.LOW += result.counts.LOW;
  }

  const thresholdRank = SEVERITY_RANK[failOn];
  const shouldFail = results.some((result) =>
    result.findings.some((f) => SEVERITY_RANK[f.severity] >= thresholdRank)
  );

  const summary: ScanSummary = {
    directory: targetDirRel,
    totalSkills: results.length,
    totalFilesScanned,
    verdict: classifyVerdict(totals),
    failOn,
    shouldFail,
    suppressedCount: totalSuppressed,
    counts: totals,
    results,
  };

  let serializedReport: string | undefined;
  if (format === "json") {
    serializedReport = JSON.stringify(summary, null, 2);
  } else if (format === "sarif") {
    serializedReport = JSON.stringify(
      generateSarifReport(summary, config.scan?.customRules),
      null,
      2
    );
  } else if (format === "markdown") {
    serializedReport = formatMarkdownScanReport(summary);
  }

  if (options.output) {
    const outputAbs = path.resolve(cwd, options.output);
    await ensureDir(path.dirname(outputAbs));
    const fileContent =
      serializedReport !== undefined
        ? `${serializedReport}\n`
        : `${formatPlainScanSummary(summary)}\n`;
    await writeFile(outputAbs, fileContent, "utf8");

    if (!options.silent) {
      const label =
        format === "sarif"
          ? "SARIF 2.1.0"
          : format === "json"
            ? "JSON"
            : format === "markdown"
              ? "Markdown"
              : "text";
      const totalFindings =
        summary.counts.CRITICAL +
        summary.counts.HIGH +
        summary.counts.MEDIUM +
        summary.counts.LOW;
      console.log(
        `${ICONS.success} Wrote ${label} scan report to ${pc.cyan(options.output)} ${pc.dim(`(${totalFindings} finding${totalFindings === 1 ? "" : "s"})`)}`
      );
    }
  } else if (!options.silent) {
    if (serializedReport !== undefined) {
      console.log(serializedReport);
    } else {
      printScanSummary(summary);
    }
  }

  return summary;
}

function escapeMarkdownTableCell(value: string): string {
  return value
    .replace(/\r\n/g, " ")
    .replace(/[\r\n]/g, " ")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`");
}

function formatMarkdownCodeCell(value: string): string {
  const singleLine = value
    .replace(/\r\n/g, " ")
    .replace(/[\r\n]/g, " ")
    .replace(/\|/g, "\\|");
  const backtickRuns = singleLine.match(/`+/g);
  const longestRun = backtickRuns
    ? Math.max(...backtickRuns.map((run) => run.length))
    : 0;
  const fence = "`".repeat(longestRun + 1);
  const needsPadding =
    singleLine.startsWith("`") || singleLine.endsWith("`");
  return needsPadding
    ? `${fence} ${singleLine} ${fence}`
    : `${fence}${singleLine}${fence}`;
}

export function formatMarkdownScanReport(summary: ScanSummary): string {
  const totalFindings =
    summary.counts.CRITICAL +
    summary.counts.HIGH +
    summary.counts.MEDIUM +
    summary.counts.LOW;

  const statusText = summary.shouldFail
    ? `Failed (findings meet or exceed \`${summary.failOn.toLowerCase()}\`)`
    : "Passed";

  const lines: string[] = [
    `## skillguard Security Scan — \`${summary.verdict}\``,
    "",
    `**Target:** ${formatMarkdownCodeCell(summary.directory)} · **Skills:** ${summary.totalSkills} · **Files:** ${summary.totalFilesScanned} · **Status:** ${statusText}`,
    "",
    "| Critical | High | Medium | Low | Total |",
    "| ---: | ---: | ---: | ---: | ---: |",
    `| ${summary.counts.CRITICAL} | ${summary.counts.HIGH} | ${summary.counts.MEDIUM} | ${summary.counts.LOW} | ${totalFindings} |`,
  ];

  if (summary.suppressedCount > 0) {
    lines.push(
      "",
      `_${summary.suppressedCount} finding${summary.suppressedCount === 1 ? "" : "s"} suppressed via ignore rules._`
    );
  }

  if (totalFindings === 0) {
    lines.push(
      "",
      `> **SAFE** — No security findings detected across ${summary.totalSkills} skill${summary.totalSkills === 1 ? "" : "s"} (${summary.totalFilesScanned} file${summary.totalFilesScanned === 1 ? "" : "s"} scanned).`
    );
    return lines.join("\n");
  }

  const allFindings = summary.results.flatMap((result) => result.findings);
  allFindings.sort((a, b) => {
    const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (rankDiff !== 0) {
      return rankDiff;
    }
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) {
      return fileDiff;
    }
    return a.line - b.line;
  });

  lines.push(
    "",
    "### Findings",
    "",
    "| Severity | Rule | File:Line | Message |",
    "| :--- | :--- | :--- | :--- |"
  );

  for (const finding of allFindings) {
    const sevCell = `**${finding.severity}**`;
    const ruleCell = formatMarkdownCodeCell(finding.ruleId);
    const locationCell = formatMarkdownCodeCell(
      `${finding.file.replace(/\\/g, "/")}:${finding.line}`
    );
    const messageCell = escapeMarkdownTableCell(finding.message);
    lines.push(`| ${sevCell} | ${ruleCell} | ${locationCell} | ${messageCell} |`);
  }

  return lines.join("\n");
}

function formatPlainScanSummary(summary: ScanSummary): string {
  const lines: string[] = [
    `skillguard scan · auditing ${summary.directory} (${summary.totalSkills} skill${summary.totalSkills === 1 ? "" : "s"} · ${summary.totalFilesScanned} file${summary.totalFilesScanned === 1 ? "" : "s"})`,
    "",
  ];

  for (const result of summary.results) {
    const findingCount = result.findings.length;
    lines.push(
      `  ${result.verdict} ${result.skill} (${result.filesScanned} file${result.filesScanned === 1 ? "" : "s"}, ${findingCount} finding${findingCount === 1 ? "" : "s"})`
    );
    for (const finding of result.findings) {
      lines.push(
        `    ${finding.severity} ${finding.file}:${finding.line} [${finding.ruleId}]`
      );
      lines.push(`      ${finding.message}`);
      lines.push(`      > ${finding.snippet}`);
    }
  }

  lines.push("");
  const failNote = summary.shouldFail
    ? ` (exceeds --fail-on ${summary.failOn.toLowerCase()})`
    : "";
  lines.push(
    `Verdict: ${summary.verdict} · ${summary.counts.CRITICAL} critical · ${summary.counts.HIGH} high · ${summary.counts.MEDIUM} medium · ${summary.counts.LOW} low${failNote}`
  );
  if (summary.suppressedCount > 0) {
    lines.push(
      `${summary.suppressedCount} finding${summary.suppressedCount === 1 ? "" : "s"} suppressed via ignore rules`
    );
  }
  return lines.join("\n");
}

function formatVerdictBadge(verdict: ScanVerdict): string {
  switch (verdict) {
    case "SAFE":
      return pc.bgGreen(pc.black(" SAFE "));
    case "WARN":
      return pc.bgYellow(pc.black(" WARN "));
    case "DANGER":
      return pc.bgRed(pc.white(" DANGER "));
  }
}

function formatSeverityLabel(severity: SecuritySeverity): string {
  switch (severity) {
    case "CRITICAL":
      return `${ICONS.error} ${pc.bgRed(pc.white(" CRITICAL "))}`;
    case "HIGH":
      return `${ICONS.error} ${pc.red(pc.bold("HIGH"))}`;
    case "MEDIUM":
      return `${ICONS.warning} ${pc.yellow(pc.bold("MEDIUM"))}`;
    case "LOW":
      return `${ICONS.note} ${pc.cyan(pc.bold("LOW"))}`;
  }
}

function printScanSummary(summary: ScanSummary): void {
  console.log();
  console.log(
    `${pc.bold("skillguard scan")} ${pc.dim("·")} auditing ${pc.cyan(summary.directory)} ${pc.dim(`(${summary.totalSkills} skill${summary.totalSkills === 1 ? "" : "s"} · ${summary.totalFilesScanned} file${summary.totalFilesScanned === 1 ? "" : "s"})`)}`
  );
  console.log();

  for (const result of summary.results) {
    const badge = formatVerdictBadge(result.verdict);
    const findingCount = result.findings.length;
    const meta = pc.dim(
      `(${result.filesScanned} file${result.filesScanned === 1 ? "" : "s"}, ${findingCount} finding${findingCount === 1 ? "" : "s"})`
    );

    console.log(`  ${badge} ${pc.bold(result.skill)} ${meta}`);

    for (const finding of result.findings) {
      const sevLabel = formatSeverityLabel(finding.severity);
      const location = pc.cyan(`${finding.file}:${finding.line}`);
      const ruleTag = pc.dim(`[${finding.ruleId}]`);

      console.log(`         ${sevLabel} ${location} ${ruleTag}`);
      console.log(`           ${finding.message}`);
      console.log(`           ${pc.dim(">")} ${pc.dim(finding.snippet)}`);
    }
  }

  console.log();

  const countParts = [
    summary.counts.CRITICAL > 0
      ? pc.red(pc.bold(`${summary.counts.CRITICAL} critical`))
      : pc.dim("0 critical"),
    summary.counts.HIGH > 0
      ? pc.red(`${summary.counts.HIGH} high`)
      : pc.dim("0 high"),
    summary.counts.MEDIUM > 0
      ? pc.yellow(`${summary.counts.MEDIUM} medium`)
      : pc.dim("0 medium"),
    summary.counts.LOW > 0
      ? pc.cyan(`${summary.counts.LOW} low`)
      : pc.dim("0 low"),
  ];

  const footerIcon =
    summary.verdict === "DANGER"
      ? ICONS.error
      : summary.verdict === "WARN"
        ? ICONS.warning
        : ICONS.success;

  const failNote = summary.shouldFail
    ? pc.red(` (exceeds --fail-on ${summary.failOn.toLowerCase()})`)
    : "";

  console.log(
    `${footerIcon} Verdict: ${formatVerdictBadge(summary.verdict)} ${pc.dim("·")} ${countParts.join(pc.dim(" · "))}${failNote}`
  );
  if (summary.suppressedCount > 0) {
    console.log(
      `${ICONS.note} ${pc.dim(`${summary.suppressedCount} finding${summary.suppressedCount === 1 ? "" : "s"} suppressed via ignore rules`)}`
    );
  }
  console.log();
}
