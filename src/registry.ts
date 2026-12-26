import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  parseCustomRuleConfigs,
  type CustomSecurityRuleConfig,
} from "./security/rules.js";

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

export interface ScanPolicyConfig {
  failOn?: "critical" | "high" | "medium" | "low";
  ignoreRules?: string[];
  ignorePaths?: string[];
  customRules?: CustomSecurityRuleConfig[];
}

export interface BudgetPolicyConfig {
  maxMetadataTokens?: number;
  maxSkillTokens?: number;
}

export interface SkillGuardConfig {
  sourceDir: string;
  agents: AgentId[];
  mode: SyncMode;
  includeOptionalDirs?: boolean;
  scan?: ScanPolicyConfig;
  budget?: BudgetPolicyConfig;
}

export const DEFAULT_SOURCE_DIR = ".skills";
export const CONFIG_FILENAME = "skillguard.json";
export const CONFIG_SCHEMA_URL =
  "https://raw.githubusercontent.com/Farqn/skillguard/main/schemas/skillguard.schema.json";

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
  return dir.replace(/\\/g, "/").replace(/\/+$/, "").replace(/^(?:\.\/)+/, "");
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

const AGENT_ALIASES: Record<string, AgentId> = {
  "claude-code": "claude",
};

export function normalizeAgentId(value: string): AgentId | null {
  const lower = value.trim().toLowerCase();
  if (isValidAgentId(lower)) {
    return lower;
  }
  const alias = AGENT_ALIASES[lower];
  return alias ?? null;
}

function parseScanPolicy(raw: unknown): ScanPolicyConfig | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  const policy: ScanPolicyConfig = {};

  if (typeof obj["failOn"] === "string") {
    const normalized = obj["failOn"].trim().toLowerCase();
    if (
      normalized === "critical" ||
      normalized === "high" ||
      normalized === "medium" ||
      normalized === "low"
    ) {
      policy.failOn = normalized;
    }
  }

  if (Array.isArray(obj["ignoreRules"])) {
    policy.ignoreRules = obj["ignoreRules"]
      .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
      .map((item) => item.trim().toUpperCase());
  }

  if (Array.isArray(obj["ignorePaths"])) {
    policy.ignorePaths = obj["ignorePaths"]
      .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
      .map((item) => normalizeRelativeDir(item.trim()));
  }

  if (obj["customRules"] !== undefined) {
    policy.customRules = parseCustomRuleConfigs(obj["customRules"]);
  }

  return Object.keys(policy).length > 0 ? policy : undefined;
}

function parseBudgetPolicy(raw: unknown): BudgetPolicyConfig | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  const policy: BudgetPolicyConfig = {};

  if (
    typeof obj["maxMetadataTokens"] === "number" &&
    Number.isFinite(obj["maxMetadataTokens"]) &&
    obj["maxMetadataTokens"] >= 0
  ) {
    policy.maxMetadataTokens = obj["maxMetadataTokens"];
  }

  if (
    typeof obj["maxSkillTokens"] === "number" &&
    Number.isFinite(obj["maxSkillTokens"]) &&
    obj["maxSkillTokens"] >= 0
  ) {
    policy.maxSkillTokens = obj["maxSkillTokens"];
  }

  return Object.keys(policy).length > 0 ? policy : undefined;
}

export async function loadConfig(cwd: string): Promise<LoadedConfig> {
  const configPath = path.join(cwd, CONFIG_FILENAME);

  try {
    const raw = await readFile(configPath, "utf8");
    const parsedRaw: unknown = JSON.parse(raw);
    if (
      !parsedRaw ||
      typeof parsedRaw !== "object" ||
      Array.isArray(parsedRaw)
    ) {
      throw new Error("Expected a JSON object.");
    }
    const parsed = parsedRaw as Partial<SkillGuardConfig> & {
      source?: unknown;
    };

    const agents: AgentId[] = Array.isArray(parsed.agents)
      ? Array.from(
          new Set(
            (parsed.agents as unknown[])
              .filter((item): item is string => typeof item === "string")
              .map((item) => normalizeAgentId(item))
              .filter((item): item is AgentId => item !== null)
          )
        )
      : [...DEFAULT_CONFIG.agents];

    const mode: SyncMode =
      parsed.mode === "copy" || parsed.mode === "symlink"
        ? parsed.mode
        : DEFAULT_CONFIG.mode;

    const rawSourceDir =
      typeof parsed.sourceDir === "string" && parsed.sourceDir.trim().length > 0
        ? parsed.sourceDir.trim()
        : typeof parsed.source === "string" && parsed.source.trim().length > 0
          ? parsed.source.trim()
          : DEFAULT_CONFIG.sourceDir;

    const includeOptionalDirs =
      typeof parsed.includeOptionalDirs === "boolean"
        ? parsed.includeOptionalDirs
        : DEFAULT_CONFIG.includeOptionalDirs;

    const scan = parseScanPolicy(parsed.scan);
    const budget = parseBudgetPolicy(parsed.budget);

    return {
      config: {
        sourceDir: rawSourceDir,
        agents,
        mode,
        includeOptionalDirs,
        ...(scan ? { scan } : {}),
        ...(budget ? { budget } : {}),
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

  const config: { $schema: string } & SkillGuardConfig = {
    $schema: CONFIG_SCHEMA_URL,
    sourceDir: overrides.sourceDir ?? DEFAULT_CONFIG.sourceDir,
    agents: overrides.agents ?? [...DEFAULT_CONFIG.agents],
    mode: overrides.mode ?? DEFAULT_CONFIG.mode,
    includeOptionalDirs:
      overrides.includeOptionalDirs ?? DEFAULT_CONFIG.includeOptionalDirs,
  };

  await writeFile(configPath, `${JSON.stringify(config, null, 2)}\n`, "utf8");
  return { configPath, created: true };
}
