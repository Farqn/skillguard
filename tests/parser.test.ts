import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  discoverSkills,
  extractMarkdownLinks,
  isValidKebabCase,
  parseSkillContent,
} from "../src/parser.js";

const tempDirs: string[] = [];

async function createTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "skillguard-parser-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("isValidKebabCase", () => {
  it("accepts valid strict kebab-case names", () => {
    expect(isValidKebabCase("a")).toBe(true);
    expect(isValidKebabCase("pr-code-review")).toBe(true);
    expect(isValidKebabCase("api-v2-linter")).toBe(true);
    expect(isValidKebabCase("a".repeat(64))).toBe(true);
  });

  it("rejects invalid names", () => {
    expect(isValidKebabCase("")).toBe(false);
    expect(isValidKebabCase("BadSkill")).toBe(false);
    expect(isValidKebabCase("bad_skill")).toBe(false);
    expect(isValidKebabCase("-leading")).toBe(false);
    expect(isValidKebabCase("trailing-")).toBe(false);
    expect(isValidKebabCase("double--hyphen")).toBe(false);
    expect(isValidKebabCase("has space")).toBe(false);
    expect(isValidKebabCase("a".repeat(65))).toBe(false);
  });
});

describe("parseSkillContent", () => {
  it("parses valid YAML frontmatter and markdown body (LF and CRLF)", () => {
    const content = [
      "---",
      "name: my-skill",
      "description: Helpful skill for testing frontmatter parsing.",
      "license: MIT",
      "---",
      "",
      "# My Skill",
      "Follow these steps.",
      "",
    ].join("\r\n");

    const parsed = parseSkillContent(content, "/repo/.skills/my-skill/SKILL.md");

    expect(parsed.hasFrontmatter).toBe(true);
    expect(parsed.frontmatterError).toBeUndefined();
    expect(parsed.frontmatter).toEqual({
      name: "my-skill",
      description: "Helpful skill for testing frontmatter parsing.",
      license: "MIT",
    });
    expect(parsed.folderName).toBe("my-skill");
    expect(parsed.body).toContain("# My Skill");
    expect(parsed.lineCount).toBe(8);
    expect(parsed.bodyStartLine).toBe(6);
  });

  it("strips UTF-8 BOM before parsing frontmatter", () => {
    const content = "\uFEFF---\nname: bom-skill\ndescription: Works cleanly with UTF-8 BOM prefix.\n---\nBody\n";
    const parsed = parseSkillContent(content, "/repo/.skills/bom-skill/SKILL.md");

    expect(parsed.hasFrontmatter).toBe(true);
    expect(parsed.frontmatter?.["name"]).toBe("bom-skill");
  });

  it("detects missing and unterminated frontmatter", () => {
    const missing = parseSkillContent("# No Frontmatter\n", "/repo/a/SKILL.md");
    expect(missing.hasFrontmatter).toBe(false);
    expect(missing.frontmatter).toBeNull();

    const unterminated = parseSkillContent("---\nname: broken\n# Still open", "/repo/a/SKILL.md");
    expect(unterminated.hasFrontmatter).toBe(false);
    expect(unterminated.frontmatterError).toContain("Unterminated");
  });

  it("captures YAML syntax errors and non-object frontmatter", () => {
    const badYaml = parseSkillContent("---\nname: [unclosed\n---\nBody", "/repo/a/SKILL.md");
    expect(badYaml.hasFrontmatter).toBe(true);
    expect(badYaml.frontmatter).toBeNull();
    expect(badYaml.frontmatterError).toBeDefined();

    const arrayYaml = parseSkillContent("---\n- item1\n- item2\n---\nBody", "/repo/a/SKILL.md");
    expect(arrayYaml.hasFrontmatter).toBe(true);
    expect(arrayYaml.frontmatter).toBeNull();
    expect(arrayYaml.frontmatterError).toContain("mapping");
  });
});

describe("extractMarkdownLinks", () => {
  it("extracts inline links with accurate line numbers and skips code blocks/spans", () => {
    const markdown = [
      "See [checklist](references/checklist.md#sec-1) for details.",
      'Run [script](scripts/run.mjs "Run tool") next.',
      "Ignore inline code `[fake](scripts/not-a-link.sh)` here.",
      "```md",
      "[fenced](references/ignored.md)",
      "```",
      "Check [docs](https://example.com/docs) as well.",
    ].join("\n");

    const links = extractMarkdownLinks(markdown, 10);

    expect(links).toHaveLength(3);
    expect(links[0]).toMatchObject({ target: "references/checklist.md", line: 10 });
    expect(links[1]).toMatchObject({ target: "scripts/run.mjs", line: 11 });
    expect(links[2]).toMatchObject({ target: "https://example.com/docs", line: 16 });
  });
});

describe("discoverSkills", () => {
  it("discovers skills inside a root directory and ignores hidden/non-skill dirs", async () => {
    const root = await createTempDir();
    await mkdir(path.join(root, "alpha-skill"), { recursive: true });
    await writeFile(path.join(root, "alpha-skill", "SKILL.md"), "---\nname: alpha-skill\n---\n");
    await mkdir(path.join(root, "empty-folder"), { recursive: true });
    await mkdir(path.join(root, ".hidden-dir"), { recursive: true });
    await writeFile(path.join(root, ".hidden-dir", "SKILL.md"), "---\nname: hidden\n---\n");

    const found = await discoverSkills(root);
    expect(found.map((s) => s.name)).toEqual(["alpha-skill"]);

    // Also works when pointing directly at a single skill directory
    const single = await discoverSkills(path.join(root, "alpha-skill"));
    expect(single.map((s) => s.name)).toEqual(["alpha-skill"]);
  });
});
