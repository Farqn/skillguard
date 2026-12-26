import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";

export type AgentId =
  | "antigravity"
  | "claude"
  | "cursor"
  | "codex"
  | "windsurf"
  | "copilot";

export type SyncMode = "symlink" | "copy";

export interface AgentDefinition {
  id: AgentId;
  name: string;
  dir: string;
  optionalDirs?: string[];
  description: string;
}

export interface TargetDirectory {
  dir: string;
  agents: AgentId[];
}

export interface SkillGuardConfig {
  sourceDir: string;
  agents: AgentId[];
  mode: SyncMode;
  includeOptionalDirs?: boolean;
}

export const DEFAULT_SOURCE_DIR = ".skills";
export const CONFIG_FILENAME = "skillguard.json";

export const AGENT_REGISTRY: Record<AgentId, AgentDefinition> = {
  antigravity: {
    id: "antigravity",
    name: "Antigravity",
    dir: ".agent/skills",
    optionalDirs: [".agents/skills"],
    description: "Google Antigravity agent skills directory",
  },
  claude: {
    id: "claude",
    name: "Claude Code",
    dir: ".claude/skills",
    description: "Anthropic Claude Code skills directory",
  },
  cursor: {
    id: "cursor",
    name: "Cursor",
    dir: ".cursor/skills",
    description: "Cursor IDE agent skills directory",
  },
  codex: {
    id: "codex",
    name: "OpenAI Codex",
    dir: ".agents/skills",
    description: "OpenAI Codex CLI skills directory",
  },
  windsurf: {
    id: "windsurf",
    name: "Windsurf",
    dir: ".windsurf/skills",
    description: "Windsurf Cascade skills directory",
  },
  copilot: {
    id: "copilot",
    name: "GitHub Copilot",
    dir: ".github/skills",
    description: "GitHub Copilot coding agent skills directory",
  },
};

export const ALL_AGENT_IDS: readonly AgentId[] = Object.keys(
  AGENT_REGISTRY
) as AgentId[];

export const DEFAULT_CONFIG: SkillGuardConfig = {
  sourceDir: DEFAULT_SOURCE_DIR,
  agents: ["antigravity", "claude", "cursor", "codex"],
  mode: "symlink",
  includeOptionalDirs: false,
};

export function isValidAgentId(value: string): value is AgentId {
  return Object.prototype.hasOwnProperty.call(AGENT_REGISTRY, value);
}

export function normalizeRelativeDir(dir: string): string {
  return dir.replace(/\\/g, "/").replace(/\/+$/, "").replace(/^\.\//, "");
}

export function resolveTargetDirectories(
  agentIds: readonly AgentId[],
  options: { includeOptional?: boolean } = {}
): TargetDirectory[] {
  const map = new Map<string, Set<AgentId>>();

  for (const agentId of agentIds) {
    const def = AGENT_REGISTRY[agentId];
    const dirs = [def.dir];

    if (options.includeOptional && def.optionalDirs) {
      dirs.push(...def.optionalDirs);
    }

    for (const rawDir of dirs) {
      const normalized = normalizeRelativeDir(rawDir);
      let entry = map.get(normalized);
      if (!entry) {
        entry = new Set<AgentId>();
        map.set(normalized, entry);
      }
      entry.add(agentId);
    }
  }

  return Array.from(map.entries()).map(([dir, agents]) => ({
    dir,
    agents: Array.from(agents),
  }));
}

export interface LoadedConfig {
  config: SkillGuardConfig;
  configPath: string;
  exists: boolean;
}

export async function loadConfig(cwd: string): Promise<LoadedConfig> {
  const configPath = path.join(cwd, CONFIG_FILENAME);

  try {
    const raw = await readFile(configPath, "utf8");
    const parsed = JSON.parse(raw) as Partial<SkillGuardConfig>;

    const agents: AgentId[] = Array.isArray(parsed.agents)
      ? parsed.agents.filter(
          (item): item is AgentId =>
            typeof item === "string" && isValidAgentId(item)
        )
      : [...DEFAULT_CONFIG.agents];

    const mode: SyncMode =
      parsed.mode === "copy" || parsed.mode === "symlink"
        ? parsed.mode
        : DEFAULT_CONFIG.mode;

    const sourceDir =
      typeof parsed.sourceDir === "string" && parsed.sourceDir.trim().length > 0
        ? parsed.sourceDir.trim()
        : DEFAULT_CONFIG.sourceDir;

    const includeOptionalDirs =
      typeof parsed.includeOptionalDirs === "boolean"
        ? parsed.includeOptionalDirs
        : DEFAULT_CONFIG.includeOptionalDirs;

    return {
      config: {
        sourceDir,
        agents,
        mode,
        includeOptionalDirs,
      },
      configPath,
      exists: true,
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return {
        config: {
          ...DEFAULT_CONFIG,
          agents: [...DEFAULT_CONFIG.agents],
        },
        configPath,
        exists: false,
      };
    }
    throw new Error(
      `Failed to read ${CONFIG_FILENAME}: ${(err as Error).message}`
    );
  }
}

export async function writeDefaultConfig(
  cwd: string,
  overrides: Partial<SkillGuardConfig> = {}
): Promise<{ configPath: string; created: boolean }> {
  const configPath = path.join(cwd, CONFIG_FILENAME);

  try {
    await readFile(configPath, "utf8");
    return { configPath, created: false };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  const config: SkillGuardConfig = {
    sourceDir: overrides.sourceDir ?? DEFAULT_CONFIG.sourceDir,
    agents: overrides.agents ?? [...DEFAULT_CONFIG.agents],
    mode: overrides.mode ?? DEFAULT_CONFIG.mode,
    includeOptionalDirs:
      overrides.includeOptionalDirs ?? DEFAULT_CONFIG.includeOptionalDirs,
  };

  await writeFile(configPath, `${JSON.stringify(config, null, 2)}\n`, "utf8");
  return { configPath, created: true };
}
