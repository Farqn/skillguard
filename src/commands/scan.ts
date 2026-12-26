import { readdir, readFile, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import { discoverSkills, type DiscoveredSkill } from "../parser.js";
import { loadConfig, normalizeRelativeDir, type ScanPolicyConfig } from "../registry.js";
import {
  BINARY_EXECUTABLE_RULE,
  BINARY_OPAQUE_RULE,
  classifySkillFileType,
  compileCustomRules,
  MEDIA_EXTENSION_MISMATCH_RULE,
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
  inlineIgnoreDirectiveCount?: number;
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
  inlineIgnoreDirectiveCount?: number;
  ignoreInlineDirectives?: boolean;
  counts: SeverityCounts;
  results: SkillScanResult[];
}

export interface ScanSkillOptions {
  cwd?: string;
  policy?: ScanPolicyConfig;
  ignoreInlineDirectives?: boolean;
  flagInlineIgnoreDirectives?: boolean;
}

export interface ScanOptions {
  cwd?: string;
  format?: string;
  output?: string;
  json?: boolean;
  failOn?: string;
  ignoreInlineDirectives?: boolean;
  flagInlineIgnoreDirectives?: boolean;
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

const ALLOWED_MEDIA_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".mp3",
  ".mp4",
]);

const EXECUTABLE_BINARY_EXTENSIONS = new Set([
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".wasm",
  ".jar",
  ".pyc",
  ".pyo",
  ".class",
  ".msi",
  ".app",
  ".dmg",
  ".deb",
  ".rpm",
  ".apk",
]);

const OPAQUE_BINARY_EXTENSIONS = new Set([".bin"]);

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

function detectExecutableMagic(buf: Buffer): string | null {
  if (buf.length >= 4) {
    const b0 = buf[0]!;
    const b1 = buf[1]!;
    const b2 = buf[2]!;
    const b3 = buf[3]!;

    // ELF: 7F 45 4C 46
    if (b0 === 0x7f && b1 === 0x45 && b2 === 0x4c && b3 === 0x46) {
      return "ELF executable/library";
    }
    // WebAssembly: 00 61 73 6D
    if (b0 === 0x00 && b1 === 0x61 && b2 === 0x73 && b3 === 0x6d) {
      return "WebAssembly binary";
    }
    // Mach-O 32/64-bit (big & little endian)
    if (
      (b0 === 0xfe && b1 === 0xed && b2 === 0xfa && (b3 === 0xce || b3 === 0xcf)) ||
      ((b0 === 0xce || b0 === 0xcf) && b1 === 0xfa && b2 === 0xed && b3 === 0xfe)
    ) {
      return "Mach-O binary";
    }
    // Mach-O Universal / Java .class bytecode
    if (
      (b0 === 0xca && b1 === 0xfe && b2 === 0xba && b3 === 0xbe) ||
      (b0 === 0xbe && b1 === 0xba && b2 === 0xfe && b3 === 0xca)
    ) {
      return "Mach-O universal binary / Java bytecode";
    }
  }

  // PE/MZ Windows executable/DLL (guard against plain text starting with ASCII "MZ")
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    const hasBinaryThirdByte =
      buf.length >= 3 &&
      (buf[2]! === 0x90 ||
        buf[2]! < 0x09 ||
        (buf[2]! > 0x0d && buf[2]! < 0x20));
    if (isLikelyBinaryBuffer(buf) || hasBinaryThirdByte) {
      return "PE/MZ Windows executable";
    }
  }

  return null;
}

function detectOpaqueBinaryMagic(buf: Buffer): string | null {
  if (buf.length >= 4) {
    const b0 = buf[0]!;
    const b1 = buf[1]!;
    const b2 = buf[2]!;
    const b3 = buf[3]!;

    // ZIP archive (PK\x03\x04 / PK\x05\x06 / PK\x07\x08)
    if (
      b0 === 0x50 &&
      b1 === 0x4b &&
      ((b2 === 0x03 && b3 === 0x04) ||
        (b2 === 0x05 && b3 === 0x06) ||
        (b2 === 0x07 && b3 === 0x08))
    ) {
      return "ZIP archive";
    }
    // PDF header (%PDF-)
    if (
      buf.length >= 5 &&
      b0 === 0x25 &&
      b1 === 0x50 &&
      b2 === 0x44 &&
      b3 === 0x46 &&
      buf[4] === 0x2d
    ) {
      return "PDF binary";
    }
    // 7-Zip
    if (
      buf.length >= 6 &&
      b0 === 0x37 &&
      b1 === 0x7a &&
      b2 === 0xbc &&
      b3 === 0xaf &&
      buf[4] === 0x27 &&
      buf[5] === 0x1c
    ) {
      return "7z archive";
    }
    // XZ archive
    if (
      buf.length >= 6 &&
      b0 === 0xfd &&
      b1 === 0x37 &&
      b2 === 0x7a &&
      b3 === 0x58 &&
      buf[4] === 0x5a &&
      buf[5] === 0x00
    ) {
      return "XZ archive";
    }
  }

  // GZIP
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    return "GZIP archive";
  }

  return null;
}

function matchesAllowedMediaMagic(ext: string, buf: Buffer): boolean {
  switch (ext) {
    case ".png":
      return (
        buf.length >= 8 &&
        buf[0] === 0x89 &&
        buf[1] === 0x50 &&
        buf[2] === 0x4e &&
        buf[3] === 0x47 &&
        buf[4] === 0x0d &&
        buf[5] === 0x0a &&
        buf[6] === 0x1a &&
        buf[7] === 0x0a
      );
    case ".jpg":
    case ".jpeg":
      return (
        buf.length >= 3 &&
        buf[0] === 0xff &&
        buf[1] === 0xd8 &&
        buf[2] === 0xff
      );
    case ".gif":
      return (
        buf.length >= 6 &&
        buf[0] === 0x47 &&
        buf[1] === 0x49 &&
        buf[2] === 0x46 &&
        buf[3] === 0x38 &&
        (buf[4] === 0x37 || buf[4] === 0x39) &&
        buf[5] === 0x61
      );
    case ".webp":
      return (
        buf.length >= 12 &&
        buf[0] === 0x52 &&
        buf[1] === 0x49 &&
        buf[2] === 0x46 &&
        buf[3] === 0x46 &&
        buf[8] === 0x57 &&
        buf[9] === 0x45 &&
        buf[10] === 0x42 &&
        buf[11] === 0x50
      );
    case ".ico":
      return (
        buf.length >= 4 &&
        buf[0] === 0x00 &&
        buf[1] === 0x00 &&
        (buf[2] === 0x01 || buf[2] === 0x02) &&
        buf[3] === 0x00
      );
    case ".woff":
      return (
        buf.length >= 4 &&
        buf[0] === 0x77 &&
        buf[1] === 0x4f &&
        buf[2] === 0x46 &&
        buf[3] === 0x46
      );
    case ".woff2":
      return (
        buf.length >= 4 &&
        buf[0] === 0x77 &&
        buf[1] === 0x4f &&
        buf[2] === 0x46 &&
        buf[3] === 0x32
      );
    case ".ttf":
      return (
        buf.length >= 4 &&
        ((buf[0] === 0x00 && buf[1] === 0x01 && buf[2] === 0x00 && buf[3] === 0x00) ||
          (buf[0] === 0x74 && buf[1] === 0x72 && buf[2] === 0x75 && buf[3] === 0x65) ||
          (buf[0] === 0x74 && buf[1] === 0x79 && buf[2] === 0x70 && buf[3] === 0x31))
      );
    case ".otf":
      return (
        buf.length >= 4 &&
        buf[0] === 0x4f &&
        buf[1] === 0x54 &&
        buf[2] === 0x54 &&
        buf[3] === 0x4f
      );
    case ".mp3":
      return (
        (buf.length >= 3 &&
          buf[0] === 0x49 &&
          buf[1] === 0x44 &&
          buf[2] === 0x33) ||
        (buf.length >= 2 && buf[0] === 0xff && (buf[1]! & 0xe0) === 0xe0)
      );
    case ".mp4":
      return (
        buf.length >= 8 &&
        buf[4] === 0x66 &&
        buf[5] === 0x74 &&
        buf[6] === 0x79 &&
        buf[7] === 0x70
      );
    default:
      return false;
  }
}

type BinaryInspectionResult =
  | { kind: "text" }
  | { kind: "allowed-media" }
  | { kind: "mismatched-media-text"; ext: string }
  | { kind: "executable"; reason: string }
  | { kind: "opaque"; reason: string };

function inspectBinaryFile(
  filePath: string,
  buf: Buffer
): BinaryInspectionResult {
  const basename = path.basename(filePath);
  const ext = path.extname(basename).toLowerCase();

  // Always check executable magic bytes first (even if disguised with a media extension)
  const execMagic = detectExecutableMagic(buf);
  if (execMagic) {
    return { kind: "executable", reason: execMagic };
  }

  if (ALLOWED_MEDIA_EXTENSIONS.has(ext)) {
    if (matchesAllowedMediaMagic(ext, buf)) {
      return { kind: "allowed-media" };
    }
    const opaqueMagic = detectOpaqueBinaryMagic(buf);
    if (opaqueMagic) {
      return {
        kind: "opaque",
        reason: `${opaqueMagic} disguised with media extension (${ext})`,
      };
    }
    if (isLikelyBinaryBuffer(buf)) {
      return {
        kind: "opaque",
        reason: `file header does not match media extension (${ext})`,
      };
    }
    return { kind: "mismatched-media-text", ext };
  }

  if (
    EXECUTABLE_BINARY_EXTENSIONS.has(ext) ||
    /\.so(?:\.\d+)+$/i.test(basename)
  ) {
    return {
      kind: "executable",
      reason: `executable/library file extension (${ext || ".so"})`,
    };
  }

  if (OPAQUE_BINARY_EXTENSIONS.has(ext)) {
    return {
      kind: "opaque",
      reason: `opaque binary extension (${ext})`,
    };
  }

  const opaqueMagic = detectOpaqueBinaryMagic(buf);
  if (opaqueMagic) {
    return { kind: "opaque", reason: opaqueMagic };
  }

  if (isLikelyBinaryBuffer(buf)) {
    return { kind: "opaque", reason: "NUL bytes detected" };
  }

  return { kind: "text" };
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
      files.push(fullPath);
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
  const ignoreInlineDirectives =
    typeof cwdOrOptions === "string"
      ? false
      : Boolean(cwdOrOptions.ignoreInlineDirectives);
  const flagInlineIgnoreDirectives =
    typeof cwdOrOptions === "string"
      ? false
      : Boolean(cwdOrOptions.flagInlineIgnoreDirectives);
  const ignoreRules = policy?.ignoreRules ?? [];
  const ignoreRulesSet = new Set(
    ignoreRules.map((r) => r.trim().toUpperCase()).filter((r) => r.length > 0)
  );
  const ignorePaths = policy?.ignorePaths ?? [];
  const compiledCustomRules = policy?.customRules
    ? compileCustomRules(policy.customRules)
    : [];

  const files = await collectSkillFiles(skill);
  const findings: SecurityFinding[] = [];
  const counts = createEmptyCounts();
  let filesScanned = 0;
  let suppressedCount = 0;
  let inlineIgnoreDirectiveCount = 0;

  for (const filePath of files) {
    let buf: Buffer;
    try {
      buf = await readFile(filePath);
    } catch {
      continue;
    }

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

    const binaryCheck = inspectBinaryFile(filePath, buf);
    if (binaryCheck.kind === "allowed-media") {
      continue;
    }

    if (binaryCheck.kind === "executable" || binaryCheck.kind === "opaque") {
      filesScanned++;
      const ruleInfo =
        binaryCheck.kind === "executable"
          ? BINARY_EXECUTABLE_RULE
          : BINARY_OPAQUE_RULE;
      const isSuppressed =
        suppressAll ||
        ignoreRulesSet.has(ruleInfo.id.toUpperCase()) ||
        ignoreRulesSet.has("*");
      if (isSuppressed) {
        suppressedCount++;
      } else {
        const sizeLabel = `${buf.length} byte${buf.length === 1 ? "" : "s"}`;
        const finding: SecurityFinding = {
          ruleId: ruleInfo.id,
          category: ruleInfo.category,
          severity: ruleInfo.severity,
          message:
            binaryCheck.kind === "executable"
              ? `Executable or compiled binary detected (${binaryCheck.reason}); opaque binaries cannot be statically audited.`
              : `Unexpected opaque binary file detected (${binaryCheck.reason}); opaque binaries cannot be statically audited.`,
          file: relativeFile,
          line: 1,
          snippet: `${path.basename(filePath)} (${binaryCheck.reason}, ${sizeLabel})`,
        };
        findings.push(finding);
        counts[finding.severity]++;
      }
      continue;
    }

    filesScanned++;
    if (binaryCheck.kind === "mismatched-media-text") {
      const isSuppressed =
        suppressAll ||
        ignoreRulesSet.has(MEDIA_EXTENSION_MISMATCH_RULE.id.toUpperCase()) ||
        ignoreRulesSet.has("*");
      if (isSuppressed) {
        suppressedCount++;
      } else {
        const finding: SecurityFinding = {
          ruleId: MEDIA_EXTENSION_MISMATCH_RULE.id,
          category: MEDIA_EXTENSION_MISMATCH_RULE.category,
          severity: MEDIA_EXTENSION_MISMATCH_RULE.severity,
          message: `File "${path.basename(filePath)}" has media extension (${binaryCheck.ext}) whose header bytes do not match; scanning contents as text.`,
          file: relativeFile,
          line: 1,
          snippet: `${path.basename(filePath)} (mismatched ${binaryCheck.ext} header)`,
        };
        findings.push(finding);
        counts[finding.severity]++;
      }
    }

    const content = buf.toString("utf8");
    const fileType =
      binaryCheck.kind === "mismatched-media-text"
        ? "script"
        : classifySkillFileType(relInsideSkill);

    const {
      findings: fileFindings,
      suppressedCount: fileSuppressed,
      inlineIgnoreDirectiveCount: fileInlineDirectives,
    } = scanFileContentWithMeta(content, relativeFile, {
      ignoreRules,
      suppressAll,
      ignoreInlineDirectives,
      flagInlineIgnoreDirectives,
      customRules: compiledCustomRules,
      fileType,
    });

    suppressedCount += fileSuppressed;
    inlineIgnoreDirectiveCount += fileInlineDirectives;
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
    inlineIgnoreDirectiveCount,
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

  const ignoreInlineDirectives = Boolean(options.ignoreInlineDirectives);
  const flagInlineIgnoreDirectives = Boolean(
    options.flagInlineIgnoreDirectives
  );

  const results: SkillScanResult[] = [];
  const totals = createEmptyCounts();
  let totalFilesScanned = 0;
  let totalSuppressed = 0;
  let totalInlineDirectives = 0;

  for (const item of discovered) {
    const result = await scanSkill(item, {
      cwd,
      policy: config.scan,
      ignoreInlineDirectives,
      flagInlineIgnoreDirectives,
    });
    results.push(result);
    totalFilesScanned += result.filesScanned;
    totalSuppressed += result.suppressedCount;
    totalInlineDirectives += result.inlineIgnoreDirectiveCount ?? 0;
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
    inlineIgnoreDirectiveCount: totalInlineDirectives,
    ...(ignoreInlineDirectives ? { ignoreInlineDirectives: true } : {}),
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
  const inlineCount = summary.inlineIgnoreDirectiveCount ?? 0;
  if (inlineCount > 0) {
    if (summary.ignoreInlineDirectives) {
      lines.push(
        "",
        `_${inlineCount} inline \`skillguard-ignore\` directive${inlineCount === 1 ? "" : "s"} detected and ignored (\`--no-ignore\`)._`
      );
    } else if (summary.suppressedCount === 0) {
      lines.push(
        "",
        `_${inlineCount} inline \`skillguard-ignore\` directive${inlineCount === 1 ? "" : "s"} detected (0 findings suppressed)._`
      );
    }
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
  const inlineCount = summary.inlineIgnoreDirectiveCount ?? 0;
  if (inlineCount > 0) {
    if (summary.ignoreInlineDirectives) {
      lines.push(
        `${inlineCount} inline skillguard-ignore directive${inlineCount === 1 ? "" : "s"} detected and ignored (--no-ignore)`
      );
    } else if (summary.suppressedCount === 0) {
      lines.push(
        `${inlineCount} inline skillguard-ignore directive${inlineCount === 1 ? "" : "s"} detected (0 findings suppressed)`
      );
    }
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
  const inlineCount = summary.inlineIgnoreDirectiveCount ?? 0;
  if (inlineCount > 0) {
    if (summary.ignoreInlineDirectives) {
      console.log(
        `${ICONS.warning} ${pc.yellow(`${inlineCount} inline skillguard-ignore directive${inlineCount === 1 ? "" : "s"} detected and ignored (--no-ignore)`)}`
      );
    } else if (summary.suppressedCount === 0) {
      console.log(
        `${ICONS.note} ${pc.dim(`${inlineCount} inline skillguard-ignore directive${inlineCount === 1 ? "" : "s"} detected (0 findings suppressed)`)}`
      );
    }
  }
  console.log();
}
