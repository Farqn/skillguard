import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";
import YAML from "yaml";

export const SKILL_FILENAME = "SKILL.md";

export const KEBAB_CASE_REGEX = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export const STANDARD_FRONTMATTER_KEYS: ReadonlySet<string> = new Set([
  "name",
  "description",
  "license",
  "compatibility",
  "metadata",
  "allowed-tools",
]);

export interface MarkdownLink {
  target: string;
  rawTarget: string;
  line: number;
  isImage: boolean;
}

export interface ParsedSkill {
  filePath: string;
  skillDir: string;
  folderName: string;
  rawContent: string;
  hasFrontmatter: boolean;
  rawFrontmatter: string;
  frontmatter: Record<string, unknown> | null;
  frontmatterError?: string;
  body: string;
  lineCount: number;
  frontmatterLineCount: number;
  bodyStartLine: number;
  bodyLineCount: number;
}

export function isValidKebabCase(value: string): boolean {
  return (
    value.length >= 1 && value.length <= 64 && KEBAB_CASE_REGEX.test(value)
  );
}

export function parseSkillContent(
  rawContent: string,
  filePath: string
): ParsedSkill {
  const skillDir = path.dirname(filePath);
  const folderName = path.basename(skillDir);

  // Strip optional UTF-8 BOM and normalize line endings for consistent parsing
  const cleaned = rawContent.replace(/^\uFEFF/, "");
  const normalized = cleaned.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.length === 0 ? [] : normalized.split("\n");

  // Drop single trailing empty element produced by a final newline when counting lines
  const lineCount =
    lines.length > 0 && lines[lines.length - 1] === ""
      ? lines.length - 1
      : lines.length;

  let hasFrontmatter = false;
  let rawFrontmatter = "";
  let frontmatter: Record<string, unknown> | null = null;
  let frontmatterError: string | undefined;
  let body = normalized;
  let frontmatterLineCount = 0;
  let bodyStartLine = 1;

  if (lines.length > 0 && lines[0]?.trim() === "---") {
    let closingIndex = -1;
    for (let i = 1; i < lines.length; i++) {
      const trimmed = lines[i]?.trim();
      if (trimmed === "---" || trimmed === "...") {
        closingIndex = i;
        break;
      }
    }

    if (closingIndex !== -1) {
      hasFrontmatter = true;
      const fmLines = lines.slice(1, closingIndex);
      rawFrontmatter = fmLines.join("\n");
      frontmatterLineCount = closingIndex + 1;
      bodyStartLine = closingIndex + 2;
      body = lines.slice(closingIndex + 1).join("\n");

      try {
        const parsed: unknown = YAML.parse(rawFrontmatter);
        if (parsed === null || parsed === undefined) {
          frontmatter = {};
        } else if (typeof parsed === "object" && !Array.isArray(parsed)) {
          frontmatter = parsed as Record<string, unknown>;
        } else {
          frontmatter = null;
          frontmatterError =
            "YAML frontmatter must be a key-value mapping (object)";
        }
      } catch (err) {
        frontmatter = null;
        frontmatterError = (err as Error).message.split("\n")[0] ?? "Invalid YAML";
      }
    } else {
      frontmatterError = "Unterminated YAML frontmatter block (missing closing '---')";
    }
  }

  const bodyLines = body.length === 0 ? [] : body.split("\n");
  const bodyLineCount =
    bodyLines.length > 0 && bodyLines[bodyLines.length - 1] === ""
      ? bodyLines.length - 1
      : bodyLines.length;

  return {
    filePath,
    skillDir,
    folderName,
    rawContent: cleaned,
    hasFrontmatter,
    rawFrontmatter,
    frontmatter,
    frontmatterError,
    body,
    lineCount,
    frontmatterLineCount,
    bodyStartLine,
    bodyLineCount,
  };
}

export async function parseSkillFile(filePath: string): Promise<ParsedSkill> {
  const rawContent = await readFile(filePath, "utf8");
  return parseSkillContent(rawContent, filePath);
}

/**
 * Extracts inline markdown links from a markdown body while ignoring
 * fenced code blocks and inline code spans.
 */
export function extractMarkdownLinks(
  markdown: string,
  startLine = 1
): MarkdownLink[] {
  const links: MarkdownLink[] = [];
  const lines = markdown.replace(/\r\n/g, "\n").split("\n");

  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;

  const linkRegex = /(!?)\[[^\]]*\]\(([^)]+)\)/g;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const trimmed = line.trimStart();

    // Track fenced code blocks (``` or ~~~)
    const fenceMatch = /^(`{3,}|~{3,})/.exec(trimmed);
    if (fenceMatch && fenceMatch[1]) {
      const marker = fenceMatch[1];
      if (!inFence) {
        inFence = true;
        fenceChar = marker[0] ?? "`";
        fenceLen = marker.length;
      } else if (marker[0] === fenceChar && marker.length >= fenceLen) {
        inFence = false;
      }
      continue;
    }

    if (inFence) {
      continue;
    }

    // Mask inline code spans so links inside `...` are ignored
    const withoutInlineCode = line.replace(/`+[^`]*`+/g, (match) =>
      " ".repeat(match.length)
    );

    linkRegex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = linkRegex.exec(withoutInlineCode)) !== null) {
      const isImage = match[1] === "!";
      const rawTarget = (match[2] ?? "").trim();
      const target = cleanLinkTarget(rawTarget);
      if (target.length > 0) {
        links.push({
          target,
          rawTarget,
          line: startLine + i,
          isImage,
        });
      }
    }
  }

  return links;
}

function cleanLinkTarget(raw: string): string {
  let target = raw.trim();

  // Strip optional angle brackets: <path/to/file.md>
  if (target.startsWith("<")) {
    const endBracket = target.indexOf(">");
    if (endBracket !== -1) {
      target = target.slice(1, endBracket).trim();
    }
  } else {
    // Strip optional title attribute after whitespace: path/to/file.md "title"
    const spaceIdx = target.search(/\s+/);
    if (spaceIdx !== -1) {
      target = target.slice(0, spaceIdx);
    }
  }

  // Strip anchor and query string
  const hashIdx = target.indexOf("#");
  if (hashIdx !== -1) {
    target = target.slice(0, hashIdx);
  }
  const queryIdx = target.indexOf("?");
  if (queryIdx !== -1) {
    target = target.slice(0, queryIdx);
  }

  try {
    target = decodeURIComponent(target);
  } catch {
    // Keep raw target if percent-encoding is malformed
  }

  return target.trim();
}

export interface DiscoveredSkill {
  name: string;
  skillDir: string;
  skillFile: string;
}

async function isFile(filePath: string): Promise<boolean> {
  try {
    const info = await stat(filePath);
    return info.isFile();
  } catch {
    return false;
  }
}

async function isDirectory(dirPath: string): Promise<boolean> {
  try {
    const info = await stat(dirPath);
    return info.isDirectory();
  } catch {
    return false;
  }
}

/**
 * Discovers skills inside a root directory (e.g. `.skills/` or `examples/`),
 * or returns a single-element list if `rootDir` itself is a skill directory.
 */
export async function discoverSkills(
  rootDir: string
): Promise<DiscoveredSkill[]> {
  const absRoot = path.resolve(rootDir);

  if (!(await isDirectory(absRoot))) {
    return [];
  }

  // Support pointing directly at a single skill folder
  const directSkillFile = path.join(absRoot, SKILL_FILENAME);
  if (await isFile(directSkillFile)) {
    return [
      {
        name: path.basename(absRoot),
        skillDir: absRoot,
        skillFile: directSkillFile,
      },
    ];
  }

  const entries = await readdir(absRoot, { withFileTypes: true });
  const skills: DiscoveredSkill[] = [];

  for (const entry of entries) {
    if (entry.name.startsWith(".") || entry.name === "node_modules") {
      continue;
    }

    const candidateDir = path.join(absRoot, entry.name);
    if (!entry.isDirectory() && !entry.isSymbolicLink()) {
      continue;
    }
    if (!(await isDirectory(candidateDir))) {
      continue;
    }

    const candidateSkillFile = path.join(candidateDir, SKILL_FILENAME);
    if (await isFile(candidateSkillFile)) {
      skills.push({
        name: entry.name,
        skillDir: candidateDir,
        skillFile: candidateSkillFile,
      });
    }
  }

  skills.sort((a, b) => a.name.localeCompare(b.name));
  return skills;
}
