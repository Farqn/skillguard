import { readdir, readFile, readlink, stat } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import { discoverSkills, type DiscoveredSkill } from "../parser.js";
import {
  AGENT_REGISTRY,
  ALL_AGENT_IDS,
  loadConfig,
  normalizeRelativeDir,
  type AgentId,
} from "../registry.js";
import { lstatSafe, normalizePathForCompare } from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";
import { parseAgentList } from "./sync.js";

export type TargetSyncHealth = "SYNCED" | "OUTDATED" | "NOT SYNCED" | "BROKEN";

export interface AgentStatusRow {
  agentId: AgentId;
  agentName: string;
  targetPath: string;
  totalSource: number;
  synced: number;
  missing: number;
  stale: number;
  broken: number;
  staleOrBroken: number;
  status: TargetSyncHealth;
  syncedSkills: string[];
  missingSkills: string[];
  staleSkills: string[];
  brokenSkills: string[];
}

export interface StatusSummary {
  sourceDir: string;
  sourceSkillsCount: number;
  sourceSkills: string[];
  overallStatus: TargetSyncHealth;
  targets: AgentStatusRow[];
}

export interface StatusOptions {
  cwd?: string;
  source?: string;
  agents?: string[];
  all?: boolean;
  includeOptional?: boolean;
  json?: boolean;
  silent?: boolean;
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

async function resolveSymlinkTarget(linkPath: string): Promise<string | null> {
  try {
    const rawTarget = await readlink(linkPath);
    return path.resolve(path.dirname(linkPath), rawTarget);
  } catch {
    return null;
  }
}

async function targetExistsFollowingLinks(targetPath: string): Promise<boolean> {
  try {
    await stat(targetPath);
    return true;
  } catch {
    return false;
  }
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

async function directoriesMatch(
  srcDir: string,
  destDir: string
): Promise<boolean> {
  try {
    const [srcFiles, destFiles] = await Promise.all([
      collectRelativeFiles(srcDir),
      collectRelativeFiles(destDir),
    ]);

    if (srcFiles.length !== destFiles.length) {
      return false;
    }

    for (let i = 0; i < srcFiles.length; i++) {
      if (srcFiles[i] !== destFiles[i]) {
        return false;
      }
      const rel = srcFiles[i]!;
      const [srcBuf, destBuf] = await Promise.all([
        readFile(path.join(srcDir, rel)),
        readFile(path.join(destDir, rel)),
      ]);
      if (Buffer.compare(srcBuf, destBuf) !== 0) {
        return false;
      }
    }

    return true;
  } catch {
    return false;
  }
}

async function inspectTarget(
  agentId: AgentId,
  targetDirRel: string,
  cwd: string,
  sourceDirAbs: string,
  skills: readonly DiscoveredSkill[]
): Promise<AgentStatusRow> {
  const def = AGENT_REGISTRY[agentId];
  const absTargetDir = path.resolve(cwd, targetDirRel);
  const normSourceDir = normalizePathForCompare(sourceDirAbs);
  const totalSource = skills.length;

  // Target directory IS the source directory itself
  if (normalizePathForCompare(absTargetDir) === normSourceDir) {
    const allNames = skills.map((s) => s.name);
    return {
      agentId,
      agentName: def.name,
      targetPath: targetDirRel,
      totalSource,
      synced: totalSource,
      missing: 0,
      stale: 0,
      broken: 0,
      staleOrBroken: 0,
      status: "SYNCED",
      syncedSkills: allNames,
      missingSkills: [],
      staleSkills: [],
      brokenSkills: [],
    };
  }

  const targetDirStats = await lstatSafe(absTargetDir);
  if (!targetDirStats) {
    const missingSkills = skills.map((s) => s.name);
    return {
      agentId,
      agentName: def.name,
      targetPath: targetDirRel,
      totalSource,
      synced: 0,
      missing: totalSource,
      stale: 0,
      broken: 0,
      staleOrBroken: 0,
      status: totalSource === 0 ? "SYNCED" : "NOT SYNCED",
      syncedSkills: [],
      missingSkills,
      staleSkills: [],
      brokenSkills: [],
    };
  }

  if (!targetDirStats.isDirectory() && !targetDirStats.isSymbolicLink()) {
    return {
      agentId,
      agentName: def.name,
      targetPath: targetDirRel,
      totalSource,
      synced: 0,
      missing: totalSource,
      stale: 0,
      broken: 1,
      staleOrBroken: 1,
      status: "BROKEN",
      syncedSkills: [],
      missingSkills: skills.map((s) => s.name),
      staleSkills: [],
      brokenSkills: [targetDirRel],
    };
  }

  const syncedSkills: string[] = [];
  const missingSkills: string[] = [];
  const staleSkills: string[] = [];
  const brokenSkills: string[] = [];

  const activeSkillNames = new Set(skills.map((s) => s.name));

  for (const skill of skills) {
    const destPath = path.join(absTargetDir, skill.name);
    const destStats = await lstatSafe(destPath);

    if (!destStats) {
      missingSkills.push(skill.name);
      continue;
    }

    if (destStats.isSymbolicLink()) {
      const targetAlive = await targetExistsFollowingLinks(destPath);
      if (!targetAlive) {
        brokenSkills.push(skill.name);
        continue;
      }

      const resolvedTarget = await resolveSymlinkTarget(destPath);
      if (
        resolvedTarget &&
        normalizePathForCompare(resolvedTarget) ===
          normalizePathForCompare(skill.skillDir)
      ) {
        syncedSkills.push(skill.name);
      } else {
        brokenSkills.push(skill.name);
      }
      continue;
    }

    if (destStats.isDirectory()) {
      const copiedSkillFile = await lstatSafe(path.join(destPath, "SKILL.md"));
      if (!copiedSkillFile) {
        brokenSkills.push(skill.name);
        continue;
      }
      const matches = await directoriesMatch(skill.skillDir, destPath);
      if (matches) {
        syncedSkills.push(skill.name);
      } else {
        staleSkills.push(skill.name);
      }
      continue;
    }

    brokenSkills.push(skill.name);
  }

  // Inspect extra entries in target directory for dangling or stale synced links
  try {
    const dirEntries = await readdir(absTargetDir, { withFileTypes: true });
    for (const entry of dirEntries) {
      if (activeSkillNames.has(entry.name)) {
        continue;
      }

      const entryPath = path.join(absTargetDir, entry.name);
      const entryStats = await lstatSafe(entryPath);
      if (!entryStats?.isSymbolicLink()) {
        continue;
      }

      const alive = await targetExistsFollowingLinks(entryPath);
      if (!alive) {
        brokenSkills.push(entry.name);
        continue;
      }

      const resolvedTarget = await resolveSymlinkTarget(entryPath);
      if (!resolvedTarget) {
        brokenSkills.push(entry.name);
        continue;
      }

      const normTarget = normalizePathForCompare(resolvedTarget);
      const relFromSource = path.relative(normSourceDir, normTarget);
      const isInsideSource =
        relFromSource.length > 0 &&
        !relFromSource.startsWith("..") &&
        !path.isAbsolute(relFromSource);

      if (isInsideSource) {
        staleSkills.push(entry.name);
      }
    }
  } catch {
    // If targetDir cannot be read as a directory (e.g. broken symlinked root), mark broken
    brokenSkills.push(targetDirRel);
  }

  const synced = syncedSkills.length;
  const missing = missingSkills.length;
  const stale = staleSkills.length;
  const broken = brokenSkills.length;
  const staleOrBroken = stale + broken;

  let status: TargetSyncHealth;
  if (broken > 0) {
    status = "BROKEN";
  } else if (synced === 0 && stale === 0 && missing > 0) {
    status = "NOT SYNCED";
  } else if (missing > 0 || stale > 0) {
    status = "OUTDATED";
  } else {
    status = "SYNCED";
  }

  return {
    agentId,
    agentName: def.name,
    targetPath: targetDirRel,
    totalSource,
    synced,
    missing,
    stale,
    broken,
    staleOrBroken,
    status,
    syncedSkills,
    missingSkills,
    staleSkills,
    brokenSkills,
  };
}

function classifyOverallStatus(rows: readonly AgentStatusRow[]): TargetSyncHealth {
  if (rows.some((r) => r.status === "BROKEN")) {
    return "BROKEN";
  }
  if (rows.length > 0 && rows.every((r) => r.status === "NOT SYNCED")) {
    return "NOT SYNCED";
  }
  if (rows.some((r) => r.status === "OUTDATED" || r.status === "NOT SYNCED")) {
    return "OUTDATED";
  }
  return "SYNCED";
}

function formatHealthBadge(status: TargetSyncHealth): string {
  switch (status) {
    case "SYNCED":
      return pc.green(pc.bold("SYNCED"));
    case "OUTDATED":
      return pc.yellow(pc.bold("OUTDATED"));
    case "NOT SYNCED":
      return pc.dim(pc.bold("NOT SYNCED"));
    case "BROKEN":
      return pc.red(pc.bold("BROKEN"));
  }
}

export function renderStatusTable(summary: StatusSummary): string {
  const headers = [
    "Agent",
    "Target Path",
    "Synced",
    "Missing",
    "Stale/Broken",
    "Status",
  ] as const;

  type Align = "left" | "right";
  const aligns: Align[] = ["left", "left", "right", "right", "right", "left"];

  const rows: string[][] = summary.targets.map((item) => {
    const syncedText = `${item.synced}/${item.totalSource}`;
    const syncedFormatted =
      item.synced === item.totalSource && item.totalSource > 0
        ? pc.green(syncedText)
        : item.synced > 0
          ? pc.yellow(syncedText)
          : pc.dim(syncedText);

    const missingFormatted =
      item.missing > 0 ? pc.yellow(String(item.missing)) : pc.dim("0");

    const staleBrokenFormatted =
      item.broken > 0
        ? pc.red(String(item.staleOrBroken))
        : item.stale > 0
          ? pc.yellow(String(item.staleOrBroken))
          : pc.dim("0");

    return [
      pc.bold(item.agentName),
      pc.cyan(item.targetPath),
      syncedFormatted,
      missingFormatted,
      staleBrokenFormatted,
      formatHealthBadge(item.status),
    ];
  });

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
    makeRule("└", "┴", "┘"),
  ];

  return lines.join("\n");
}

export async function checkStatus(
  options: StatusOptions = {}
): Promise<StatusSummary> {
  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);

  const sourceDirRel = options.source ?? config.sourceDir;
  const sourceDirAbs = path.resolve(cwd, sourceDirRel);

  let selectedAgents: AgentId[];
  if (options.all) {
    selectedAgents = [...ALL_AGENT_IDS];
  } else if (options.agents && options.agents.length > 0) {
    selectedAgents = parseAgentList(options.agents);
  } else {
    selectedAgents = config.agents;
  }

  if (selectedAgents.length === 0) {
    throw new Error(
      `No target agents selected. Pass --agents <list>, --all, or configure "agents" in skillguard.json.`
    );
  }

  const includeOptional =
    options.includeOptional ?? Boolean(config.includeOptionalDirs);

  const skills = await discoverSkills(sourceDirAbs);
  if (skills.length === 0) {
    throw new Error(
      `No skills found in "${sourceDirRel}". Create one with "skillguard init <skill-name>" or specify --source <dir>.`
    );
  }

  const targets: AgentStatusRow[] = [];

  for (const agentId of selectedAgents) {
    const def = AGENT_REGISTRY[agentId];
    const dirs = [def.dir];
    if (includeOptional && def.optionalDirs) {
      dirs.push(...def.optionalDirs);
    }

    for (const rawDir of dirs) {
      const normalizedDir = normalizeRelativeDir(rawDir);
      const row = await inspectTarget(
        agentId,
        normalizedDir,
        cwd,
        sourceDirAbs,
        skills
      );
      targets.push(row);
    }
  }

  const summary: StatusSummary = {
    sourceDir: sourceDirRel,
    sourceSkillsCount: skills.length,
    sourceSkills: skills.map((s) => s.name),
    overallStatus: classifyOverallStatus(targets),
    targets,
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(summary, null, 2));
    } else {
      printStatusSummary(summary);
    }
  }

  return summary;
}

function printStatusSummary(summary: StatusSummary): void {
  console.log();
  console.log(
    `${pc.bold("skillguard status")} ${pc.dim("·")} sync health for ${pc.cyan(summary.sourceDir)} ${pc.dim(`(${summary.sourceSkillsCount} skill${summary.sourceSkillsCount === 1 ? "" : "s"})`)}`
  );
  console.log();
  console.log(renderStatusTable(summary));
  console.log();

  const syncedTargets = summary.targets.filter((t) => t.status === "SYNCED").length;
  const totalTargets = summary.targets.length;

  const icon =
    summary.overallStatus === "SYNCED"
      ? ICONS.success
      : summary.overallStatus === "BROKEN"
        ? ICONS.error
        : summary.overallStatus === "OUTDATED"
          ? ICONS.warning
          : ICONS.note;

  console.log(
    `${icon} ${syncedTargets}/${totalTargets} agent target${totalTargets === 1 ? "" : "s"} in sync ${pc.dim("·")} Overall: ${formatHealthBadge(summary.overallStatus)}`
  );

  if (summary.overallStatus !== "SYNCED") {
    const needsClean = summary.targets.some((t) => t.staleOrBroken > 0);
    const cmd = needsClean ? "skillguard sync --clean" : "skillguard sync";
    console.log(
      `${ICONS.note} ${pc.dim(`Run "${cmd}" to synchronize all target directories.`)}`
    );
  }
  console.log();
}
