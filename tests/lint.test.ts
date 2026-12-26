import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  autoFixSkillContent,
  lintDirectory,
  lintSkill,
} from "../src/commands/lint.js";
import { parseSkillFile } from "../src/parser.js";

const tempDirs: string[] = [];

async function createTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "skillguard-lint-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("lintSkill", () => {
  it("passes a fully spec-compliant skill with valid scripts/ and references/ links", async () => {
    const root = await createTempDir();
    const skillDir = path.join(root, "clean-skill");
    await mkdir(path.join(skillDir, "scripts"), { recursive: true });
    await mkdir(path.join(skillDir, "references"), { recursive: true });
    await writeFile(path.join(skillDir, "scripts", "check.mjs"), "console.log('ok');\n");
    await writeFile(path.join(skillDir, "references", "spec.md"), "# Spec\n");

    const skillFile = path.join(skillDir, "SKILL.md");
    await writeFile(
      skillFile,
      [
        "---",
        "name: clean-skill",
        "description: Validates API payloads and schema definitions before committing changes.",
        "license: MIT",
        "compatibility: All Agent Skills compatible tools",
        "allowed-tools: Bash(node:*)",
        "metadata:",
        "  version: '1.0.0'",
        "---",
        "",
        "# Clean Skill",
        "Run [check](scripts/check.mjs) and read [spec](./references/spec.md).",
        "External links like [docs](https://example.com) are ignored.",
        "",
      ].join("\n")
    );

    const parsed = await parseSkillFile(skillFile);
    const result = await lintSkill(parsed, root);

    expect(result.status).toBe("pass");
    expect(result.errors).toBe(0);
    expect(result.warnings).toBe(0);
  });

  it("reports errors for missing frontmatter, bad name, folder mismatch, and broken links", async () => {
    const root = await createTempDir();
    const skillDir = path.join(root, "My_Folder");
    await mkdir(skillDir, { recursive: true });

    const skillFile = path.join(skillDir, "SKILL.md");
    await writeFile(
      skillFile,
      [
        "---",
        "name: InvalidName",
        "description: Too short.",
        "nonStandardFlag: true",
        "---",
        "",
        "See [missing ref](references/missing.md) and [missing script](scripts/run.sh).",
        "",
      ].join("\n")
    );

    const parsed = await parseSkillFile(skillFile);
    const result = await lintSkill(parsed, root);
    const rules = result.diagnostics.map((d) => d.rule);

    expect(result.status).toBe("fail");
    expect(rules).toContain("name-format");
    expect(rules).toContain("name-folder-match");
    expect(rules).toContain("description-too-short");
    expect(rules).toContain("non-standard-key");
    expect(rules.filter((r) => r === "broken-link")).toHaveLength(2);
  });

  it("warns when description exceeds 1024 chars or SKILL.md exceeds 500 lines", async () => {
    const root = await createTempDir();
    const skillDir = path.join(root, "long-skill");
    await mkdir(skillDir, { recursive: true });

    const longDesc = "a".repeat(1050);
    const longBody = Array.from({ length: 505 }, (_, i) => `Line ${i + 1}`).join("\n");
    const skillFile = path.join(skillDir, "SKILL.md");
    await writeFile(
      skillFile,
      `---\nname: long-skill\ndescription: ${longDesc}\n---\n${longBody}\n`
    );

    const parsed = await parseSkillFile(skillFile);
    const result = await lintSkill(parsed, root);
    const rules = result.diagnostics.map((d) => d.rule);

    expect(result.status).toBe("warn");
    expect(result.errors).toBe(0);
    expect(rules).toContain("description-too-long");
    expect(rules).toContain("max-lines");
  });

  it("validates the bundled examples/ directory accurately", async () => {
    const repoRoot = path.resolve(import.meta.dirname, "..");
    const summary = await lintDirectory("examples", {
      cwd: repoRoot,
      silent: true,
    });

    expect(summary.totalSkills).toBe(3);
    const valid = summary.results.find((r) => r.skill === "pr-code-review");
    const flawed = summary.results.find((r) => r.skill === "Bad_Skill_Name");
    const suspicious = summary.results.find(
      (r) => r.skill === "suspicious-helper"
    );

    expect(valid?.status).toBe("pass");
    expect(valid?.errors).toBe(0);
    expect(valid?.warnings).toBe(0);

    expect(suspicious?.status).toBe("pass");
    expect(suspicious?.errors).toBe(0);
    expect(suspicious?.warnings).toBe(0);

    expect(flawed?.status).toBe("fail");
    expect(flawed?.errors).toBeGreaterThanOrEqual(4);
    expect(flawed?.warnings).toBeGreaterThanOrEqual(3);
  });
});

describe("lint --fix", () => {
  it("auto-fixes invalid name, CRLF line endings, YAML formatting, and trailing whitespace", async () => {
    const root = await createTempDir();
    const skillDir = path.join(root, "api-checker");
    await mkdir(skillDir, { recursive: true });
    const skillFile = path.join(skillDir, "SKILL.md");

    const dirtyContent = [
      "---  ",
      "name:   ApiChecker  ",
      "description:   Validates REST API contracts before merging changes.  ",
      "metadata:",
      "    author:   tester  ",
      "...",
      "",
      "# API Checker   ",
      "See [missing ref](references/missing.md) for details.   ",
      "",
    ].join("\r\n");

    await writeFile(skillFile, dirtyContent, "utf8");

    // Dry-run should report planned fixes without writing to disk
    const drySummary = await lintDirectory(root, {
      cwd: root,
      fix: true,
      dryRun: true,
      silent: true,
    });

    expect(drySummary.dryRun).toBe(true);
    expect(drySummary.fixedCount).toBeGreaterThanOrEqual(3);
    const diskAfterDry = await readFile(skillFile, "utf8");
    expect(diskAfterDry).toBe(dirtyContent);

    // Real --fix should rewrite the file and leave only manual issues (broken link)
    const fixSummary = await lintDirectory(root, {
      cwd: root,
      fix: true,
      silent: true,
    });

    expect(fixSummary.fixedCount).toBeGreaterThanOrEqual(3);
    const res = fixSummary.results[0];
    expect(res?.fixes?.length).toBeGreaterThanOrEqual(3);
    // Name errors are fixed, while the broken link remains for manual repair
    expect(res?.diagnostics.map((d) => d.rule)).toEqual(["broken-link"]);

    const diskAfterFix = await readFile(skillFile, "utf8");
    expect(diskAfterFix).not.toContain("\r");
    expect(diskAfterFix).toContain("name: api-checker\n");
    expect(diskAfterFix).toContain("---\n\n# API Checker\n");
    expect(diskAfterFix).not.toMatch(/[ \t]+$/m);

    // Running --fix a second time is idempotent
    const secondFix = await lintDirectory(root, {
      cwd: root,
      fix: true,
      silent: true,
    });
    expect(secondFix.fixedCount).toBe(0);
    expect(secondFix.results[0]?.fixes).toEqual([]);
  });

  it("does not rewrite name when the parent folder name is not valid kebab-case", () => {
    const input = [
      "---",
      "name: BadSkill",
      "description: Short desc.",
      "---",
      "",
      "# Body",
      "",
    ].join("\n");

    const result = autoFixSkillContent(input, "Bad_Skill_Name");
    expect(result.changed).toBe(false);
    expect(result.fixes).toEqual([]);
    expect(result.content).toBe(input);
  });
});
