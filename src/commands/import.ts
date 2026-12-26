import { createHash } from "node:crypto";
import { cp, readdir, readFile, readlink, stat } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import { SKILL_FILENAME } from "../parser.js";
import {
  ALL_AGENT_IDS,
  loadConfig,
  resolveTargetDirectories,
} from "../registry.js";
import {
  ensureDir,
  lstatSafe,
  normalizePathForCompare,
  pathExists,
  removeEntry,
} from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";
import { syncSkills } from "./sync.js";

export type ImportAction =
  | "IMPORTED"
  | "SKIPPED (EXISTS)"
  | "CONFLICT"
  | "WOULD IMPORT";

export interface ImportOptions {
  cwd?: string;
  dest?: string;
  dryRun?: boolean;
  overwrite?: boolean;
  sync?: boolean;
  json?: boolean;
  silent?: boolean;
}

export interface ImportSkillRow {
  skill: string;
  foundIn: string[];
  action: ImportAction;
  reason?: string;
}

export interface ImportSummary {
  destination: string;
  dryRun: boolean;
  overwrite: boolean;
  scannedDirs: string[];
  rows: ImportSkillRow[];
  counts: {
    imported: number;
    wouldImport: number;
    skippedExists: number;
    conflicts: number;
  };
}

interface DiscoveredCandidate {
  skill: string;
  agentDirRel: string;
  skillDirAbs: string;
  contentHash: string;
}

// eslint-disable-next-line no-control-regex
const ANSI_REGEX = /\u001B\[[0-9;]*m/g;

function visibleLength(value: string): number {
  return value.replace(ANSI_REGEX, "").length;
}

function padRight(value: string, width: number): string {
  const pad = Math.max(0, width - visibleLength(value));
  return value + " ".repeat(pad);
}

async function resolveSymlinkTarget(linkPath: string): Promise<string | null> {
  try {
    const rawTarget = await readlink(linkPath);
    return path.resolve(path.dirname(linkPath), rawTarget);
  } catch {
    return null;
  }
}

function isInsideDir(rootDir: string, candidatePath: string): boolean {
  const normRoot = normalizePathForCompare(rootDir);
  const normCandidate = normalizePathForCompare(candidatePath);
  const rel = path.relative(normRoot, normCandidate);
  return rel.length > 0 && !rel.startsWith("..") && !path.isAbsolute(rel);
}

async function collectRelativeFiles(
  rootDir: string,
  relPrefix = ""
): Promise<string[]> {
  const currentDir = relPrefix ? path.join(rootDir, relPrefix) : rootDir;
  const entries = await readdir(currentDir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));

  const files: string[] = [];
  for (const entry of entries) {
    if (entry.name === ".git" || entry.name === "node_modules") {
      continue;
    }
    const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      const nested = await collectRelativeFiles(rootDir, relPath);
      files.push(...nested);
    } else if (entry.isFile()) {
      files.push(relPath);
    }
  }
  return files;
}

/**
 * Computes a deterministic SHA-256 content hash over all files in a skill directory.
 */
async function hashDirectoryContents(dirPath: string): Promise<string> {
  const files = await collectRelativeFiles(dirPath);
  const hash = createHash("sha256");

  for (const rel of files) {
    hash.update(`FILE:${rel}\0`);
    const buf = await readFile(path.join(dirPath, rel));
    hash.update(buf);
    hash.update("\0");
  }

  return hash.digest("hex");
}

function formatActionBadge(action: ImportAction): string {
  switch (action) {
    case "IMPORTED":
      return pc.green(pc.bold("IMPORTED"));
    case "WOULD IMPORT":
      return pc.cyan(pc.bold("WOULD IMPORT"));
    case "SKIPPED (EXISTS)":
      return pc.yellow(pc.bold("SKIPPED (EXISTS)"));
    case "CONFLICT":
      return pc.red(pc.bold("CONFLICT"));
  }
}

export function renderImportTable(summary: ImportSummary): string {
  const headers = ["Skill", "Found In", "Action"] as const;

  const rows: string[][] = summary.rows.map((row) => [
    pc.cyan(row.skill),
    row.foundIn.join(", "),
    formatActionBadge(row.action),
  ]);

  const widths = headers.map((header, idx) => {
    let maxW = visibleLength(header);
    for (const row of rows) {
      maxW = Math.max(maxW, visibleLength(row[idx] ?? ""));
    }
    return maxW;
  });

  const makeRule = (left: string, mid: string, right: string): string =>
    pc.dim(left + widths.map((w) => "─".repeat(w + 2)).join(mid) + right);

  const makeRow = (cells: readonly string[]): string =>
    pc.dim("│") +
    cells
      .map((cell, idx) => {
        const w = widths[idx] ?? 0;
        return ` ${padRight(cell, w)} `;
      })
      .join(pc.dim("│")) +
    pc.dim("│");

  const lines: string[] = [
    makeRule("┌", "┬", "┐"),
    makeRow(headers.map((h) => pc.bold(h))),
    makeRule("├", "┼", "┤"),
    ...rows.map((r) => makeRow(r)),
    makeRule("└", "┴", "┘"),
  ];

  return lines.join("\n");
}

export async function importSkills(
  options: ImportOptions = {}
): Promise<ImportSummary> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);
  const destRel = options.dest ?? config.sourceDir;
  const destAbs = path.resolve(cwd, destRel);
  const dryRun = Boolean(options.dryRun);
  const overwrite = Boolean(options.overwrite);

  const targetDirs = resolveTargetDirectories(ALL_AGENT_IDS, {
    includeOptional: true,
  });

  const normDest = normalizePathForCompare(destAbs);
  const scannedDirs: string[] = [];
  const candidatesBySkill = new Map<string, DiscoveredCandidate[]>();

  for (const target of targetDirs) {
    const absTargetDir = path.resolve(cwd, target.dir);
    if (normalizePathForCompare(absTargetDir) === normDest) {
      continue;
    }

    const dirStats = await lstatSafe(absTargetDir);
    if (!dirStats || !dirStats.isDirectory()) {
      continue;
    }

    scannedDirs.push(target.dir);
    const entries = await readdir(absTargetDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (entry.name.startsWith(".") || entry.name === "node_modules") {
        continue;
      }

      const entryPath = path.join(absTargetDir, entry.name);
      const entryStats = await lstatSafe(entryPath);
      if (!entryStats) {
        continue;
      }

      // Skip symlinks/junctions that already point into the canonical .skills/ directory
      if (entryStats.isSymbolicLink()) {
        const resolvedTarget = await resolveSymlinkTarget(entryPath);
        if (resolvedTarget && isInsideDir(destAbs, resolvedTarget)) {
          continue;
        }
        // Skip symlinks in general — import only real skill directories
        continue;
      }

      if (!entryStats.isDirectory()) {
        continue;
      }

      const skillFilePath = path.join(entryPath, SKILL_FILENAME);
      let hasSkillFile = false;
      try {
        const sfStat = await stat(skillFilePath);
        hasSkillFile = sfStat.isFile();
      } catch {
        hasSkillFile = false;
      }

      if (!hasSkillFile) {
        continue;
      }

      const contentHash = await hashDirectoryContents(entryPath);
      const list = candidatesBySkill.get(entry.name) ?? [];
      list.push({
        skill: entry.name,
        agentDirRel: target.dir,
        skillDirAbs: entryPath,
        contentHash,
      });
      candidatesBySkill.set(entry.name, list);
    }
  }

  const skillNames = Array.from(candidatesBySkill.keys()).sort((a, b) =>
    a.localeCompare(b)
  );

  const rows: ImportSkillRow[] = [];
  const counts = {
    imported: 0,
    wouldImport: 0,
    skippedExists: 0,
    conflicts: 0,
  };

  for (const skillName of skillNames) {
    const candidates = candidatesBySkill.get(skillName) ?? [];
    const foundIn = candidates.map((c) => c.agentDirRel);
    const uniqueHashes = new Set(candidates.map((c) => c.contentHash));
    const hasMultiDirConflict = uniqueHashes.size > 1;
    const destSkillDir = path.join(destAbs, skillName);
    const existsInDest = await pathExists(destSkillDir);

    if (hasMultiDirConflict && !overwrite) {
      counts.conflicts++;
      rows.push({
        skill: skillName,
        foundIn,
        action: "CONFLICT",
        reason: `Differing contents found across ${foundIn.join(", ")}. Pass --overwrite to force import from ${foundIn[0]}.`,
      });
      continue;
    }

    if (existsInDest && !overwrite) {
      counts.skippedExists++;
      rows.push({
        skill: skillName,
        foundIn,
        action: "SKIPPED (EXISTS)",
        reason: `Already exists in ${destRel}. Pass --overwrite to replace.`,
      });
      continue;
    }

    const chosen = candidates[0]!;

    if (dryRun) {
      counts.wouldImport++;
      rows.push({
        skill: skillName,
        foundIn,
        action: "WOULD IMPORT",
      });
      continue;
    }

    await ensureDir(destAbs);
    if (existsInDest) {
      await removeEntry(destSkillDir);
    }
    await cp(chosen.skillDirAbs, destSkillDir, {
      recursive: true,
      force: true,
    });
    counts.imported++;
    rows.push({
      skill: skillName,
      foundIn,
      action: "IMPORTED",
    });
  }

  const summary: ImportSummary = {
    destination: destRel,
    dryRun,
    overwrite,
    scannedDirs,
    rows,
    counts,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      printImportSummary(summary);
    }
  }

  if (options.sync && !dryRun && counts.imported > 0) {
    await syncSkills({
      cwd,
      source: destRel,
      silent: Boolean(options.silent || options.json),
    });
  }

  return summary;
}

function printImportSummary(summary: ImportSummary): void {
  const dryRunBadge = summary.dryRun
    ? ` ${pc.bgYellow(pc.black(" DRY RUN "))}`
    : "";

  console.log();
  console.log(
    `${pc.bold("skillguard import")} ${pc.dim("·")} migrating agent skills into ${pc.cyan(summary.destination)}${dryRunBadge}`
  );
  console.log();

  if (summary.rows.length === 0) {
    console.log(
      `${ICONS.note} No unlinked skills found in supported agent directories.`
    );
    console.log();
    return;
  }

  console.log(renderImportTable(summary));
  console.log();

  for (const row of summary.rows) {
    if (row.action === "CONFLICT" && row.reason) {
      console.log(`${ICONS.error} ${pc.red(row.skill)}: ${row.reason}`);
    }
  }

  const parts: string[] = [];
  if (summary.dryRun) {
    parts.push(pc.cyan(`${summary.counts.wouldImport} would import`));
  } else {
    parts.push(pc.green(`${summary.counts.imported} imported`));
  }
  if (summary.counts.skippedExists > 0) {
    parts.push(pc.yellow(`${summary.counts.skippedExists} skipped`));
  }
  if (summary.counts.conflicts > 0) {
    parts.push(pc.red(`${summary.counts.conflicts} conflict${summary.counts.conflicts === 1 ? "" : "s"}`));
  }

  const footerIcon =
    summary.counts.conflicts > 0
      ? ICONS.warning
      : summary.dryRun
        ? ICONS.note
        : ICONS.success;
  const dryRunNote = summary.dryRun ? pc.dim(" (no files modified)") : "";

  console.log(`${footerIcon} ${parts.join(pc.dim(" · "))}${dryRunNote}`);
  if (!summary.dryRun && summary.counts.imported > 0) {
    console.log(
      `${ICONS.note} ${pc.dim('Run "skillguard sync" to link canonical skills back to all configured agents.')}`
    );
  }
  console.log();
}
