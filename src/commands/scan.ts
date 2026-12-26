import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import { discoverSkills, type DiscoveredSkill } from "../parser.js";
import { loadConfig, normalizeRelativeDir, type ScanPolicyConfig } from "../registry.js";
import {
  parseSeverityThreshold,
  scanFileContentWithMeta,
  SEVERITY_RANK,
  type SecurityFinding,
  type SecuritySeverity,
} from "../security/rules.js";
import { ICONS } from "../utils/icons.js";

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
  json?: boolean;
  failOn?: string;
  silent?: boolean;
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
    if (entry.name === ".git" || entry.name === "node_modules") {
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
  const files: string[] = [skill.skillFile];
  const scriptsFiles = await collectFilesRecursive(
    path.join(skill.skillDir, "scripts")
  );
  const referenceFiles = await collectFilesRecursive(
    path.join(skill.skillDir, "references")
  );
  files.push(...scriptsFiles, ...referenceFiles);
  return files;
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
    const suppressAll = isPathIgnored(
      relativeFile,
      skillRelativeFile,
      ignorePaths
    );

    const { findings: fileFindings, suppressedCount: fileSuppressed } =
      scanFileContentWithMeta(content, relativeFile, {
        ignoreRules,
        suppressAll,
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

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      printScanSummary(summary);
    }
  }

  return summary;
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
