import type { ParsedSkill } from "../parser.js";

export type BudgetStatus = "OK" | "HEAVY" | "BLOATED";

export const BUDGET_THRESHOLDS = {
  metadataHeavy: 200,
  metadataBloated: 400,
  totalHeavy: 1500,
  totalBloated: 3500,
} as const;

export interface SkillBudgetReport {
  name: string;
  folderName: string;
  filePath: string;
  metadataTokens: number;
  bodyTokens: number;
  totalTokens: number;
  lines: number;
  status: BudgetStatus;
}

const TOKEN_CHUNK_REGEX = /[A-Za-z]+(?:'[A-Za-z]+)?|\d+|[^\sA-Za-z\d]+|\n+/g;

/**
 * Fast, offline heuristic token estimator calibrated against BPE tokenizers
 * (cl100k_base / o200k_base) for English prose, YAML, Markdown, and code.
 */
export function estimateTokens(text: string): number {
  const trimmed = text.trim();
  if (trimmed.length === 0) {
    return 0;
  }

  let tokens = 0;
  let match: RegExpExecArray | null;
  TOKEN_CHUNK_REGEX.lastIndex = 0;

  while ((match = TOKEN_CHUNK_REGEX.exec(trimmed)) !== null) {
    const chunk = match[0];
    const first = chunk.charCodeAt(0);

    // Alphabetic words (including contractions like don't)
    if ((first >= 65 && first <= 90) || (first >= 97 && first <= 122)) {
      tokens += chunk.length <= 5 ? 1 : Math.ceil(chunk.length / 4.2);
      continue;
    }

    // Numeric sequences (BPE typically groups 2-3 digits per token)
    if (first >= 48 && first <= 57) {
      tokens += Math.ceil(chunk.length / 3);
      continue;
    }

    // Newline runs
    if (first === 10) {
      tokens += chunk.length <= 2 ? 1 : Math.ceil(chunk.length / 2);
      continue;
    }

    // Punctuation, symbols, and markdown/code operators
    tokens += chunk.length <= 2 ? 1 : Math.ceil(chunk.length / 2);
  }

  return tokens;
}

export function classifyBudgetStatus(
  metadataTokens: number,
  totalTokens: number
): BudgetStatus {
  if (
    metadataTokens > BUDGET_THRESHOLDS.metadataBloated ||
    totalTokens > BUDGET_THRESHOLDS.totalBloated
  ) {
    return "BLOATED";
  }
  if (
    metadataTokens > BUDGET_THRESHOLDS.metadataHeavy ||
    totalTokens > BUDGET_THRESHOLDS.totalHeavy
  ) {
    return "HEAVY";
  }
  return "OK";
}

export function estimateSkillBudget(skill: ParsedSkill): SkillBudgetReport {
  // Include YAML delimiters in metadata cost since frontmatter is serialized into context
  const metadataSource = skill.hasFrontmatter
    ? `---\n${skill.rawFrontmatter}\n---`
    : "";

  const metadataTokens = estimateTokens(metadataSource);
  const bodyTokens = estimateTokens(skill.body);
  const totalTokens = metadataTokens + bodyTokens;
  const status = classifyBudgetStatus(metadataTokens, totalTokens);

  const skillName =
    skill.frontmatter &&
    typeof skill.frontmatter["name"] === "string" &&
    skill.frontmatter["name"].trim().length > 0
      ? skill.frontmatter["name"].trim()
      : skill.folderName;

  return {
    name: skillName,
    folderName: skill.folderName,
    filePath: skill.filePath,
    metadataTokens,
    bodyTokens,
    totalTokens,
    lines: skill.lineCount,
    status,
  };
}
