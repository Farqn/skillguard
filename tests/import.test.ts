import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { importSkills, renderImportTable } from "../src/commands/import.js";
import { linkOrCopyDir, pathExists } from "../src/utils/fs.js";

// eslint-disable-next-line no-control-regex
const ANSI_REGEX = /\u001B\[[0-9;]*m/g;

const tempDirs: string[] = [];

async function createTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "skillguard-import-test-"));
  tempDirs.push(dir);
  return dir;
}

async function writeAgentSkill(
  projectDir: string,
  agentRelDir: string,
  skillName: string,
  body: string
): Promise<string> {
  const skillDir = path.join(projectDir, agentRelDir, skillName);
  await mkdir(skillDir, { recursive: true });
  await writeFile(
    path.join(skillDir, "SKILL.md"),
    `---\nname: ${skillName}\ndescription: Imported test skill for ${skillName}.\n---\n\n${body}\n`,
    "utf8"
  );
  return skillDir;
}

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("skillguard import", () => {
  it("imports unlinked skills from multiple agent directories and deduplicates identical copies", async () => {
    const projectDir = await createTempDir();

    await writeAgentSkill(projectDir, ".claude/skills", "api-review", "# API Review\nChecklist.");
    await writeAgentSkill(projectDir, ".cursor/skills", "sql-tuning", "# SQL Tuning\nTips.");
    // Identical copy of api-review in .windsurf/skills -> not a conflict
    await writeAgentSkill(projectDir, ".windsurf/skills", "api-review", "# API Review\nChecklist.");

    const summary = await importSkills({ cwd: projectDir, silent: true });

    expect(summary.counts.imported).toBe(2);
    expect(summary.counts.conflicts).toBe(0);
    expect(summary.counts.skippedExists).toBe(0);

    const apiRow = summary.rows.find((r) => r.skill === "api-review");
    expect(apiRow?.action).toBe("IMPORTED");
    expect(apiRow?.foundIn).toEqual([".claude/skills", ".windsurf/skills"]);

    expect(
      await pathExists(path.join(projectDir, ".skills", "api-review", "SKILL.md"))
    ).toBe(true);
    expect(
      await pathExists(path.join(projectDir, ".skills", "sql-tuning", "SKILL.md"))
    ).toBe(true);

    // Table alignment verification
    const table = renderImportTable(summary);
    const widths = table.split("\n").map((l) => l.replace(ANSI_REGEX, "").length);
    for (const w of widths) {
      expect(w).toBe(widths[0]);
    }
  });

  it("skips symlinks/junctions that already point into the canonical .skills/ directory", async () => {
    const projectDir = await createTempDir();

    const canonicalSkill = await writeAgentSkill(
      projectDir,
      ".skills",
      "already-synced",
      "# Synced"
    );
    const linkDest = path.join(projectDir, ".claude", "skills", "already-synced");
    const linkRes = await linkOrCopyDir(canonicalSkill, linkDest);

    await writeAgentSkill(projectDir, ".cursor/skills", "new-skill", "# New");

    const summary = await importSkills({ cwd: projectDir, silent: true });

    // If symlink/junction was created (not copy fallback), already-synced must be skipped completely
    if (!linkRes.fallbackUsed) {
      expect(summary.rows.some((r) => r.skill === "already-synced")).toBe(false);
    }
    expect(summary.rows.find((r) => r.skill === "new-skill")?.action).toBe(
      "IMPORTED"
    );
  });

  it("detects existing skills (SKIPPED) and differing multi-agent copies (CONFLICT)", async () => {
    const projectDir = await createTempDir();

    // Skill already exists in .skills/
    await writeAgentSkill(projectDir, ".skills", "existing-skill", "# Canonical");
    await writeAgentSkill(projectDir, ".claude/skills", "existing-skill", "# Claude copy");

    // Same skill in two agent dirs with differing contents
    await writeAgentSkill(projectDir, ".claude/skills", "diverged-skill", "# Version A");
    await writeAgentSkill(projectDir, ".cursor/skills", "diverged-skill", "# Version B");

    const summary = await importSkills({ cwd: projectDir, silent: true });

    expect(summary.counts.imported).toBe(0);
    expect(summary.counts.skippedExists).toBe(1);
    expect(summary.counts.conflicts).toBe(1);

    expect(
      summary.rows.find((r) => r.skill === "existing-skill")?.action
    ).toBe("SKIPPED (EXISTS)");
    expect(
      summary.rows.find((r) => r.skill === "diverged-skill")?.action
    ).toBe("CONFLICT");

    // Canonical existing-skill must remain untouched
    const existingContent = await readFile(
      path.join(projectDir, ".skills", "existing-skill", "SKILL.md"),
      "utf8"
    );
    expect(existingContent).toContain("# Canonical");
    expect(
      await pathExists(path.join(projectDir, ".skills", "diverged-skill"))
    ).toBe(false);
  });

  it("supports --dry-run and --overwrite cleanly", async () => {
    const projectDir = await createTempDir();

    await writeAgentSkill(projectDir, ".skills", "existing-skill", "# Old");
    await writeAgentSkill(projectDir, ".claude/skills", "existing-skill", "# New");
    await writeAgentSkill(projectDir, ".agent/skills", "fresh-skill", "# Fresh");

    // Dry run should report WOULD IMPORT for fresh-skill and SKIPPED (EXISTS) for existing-skill
    const drySummary = await importSkills({
      cwd: projectDir,
      dryRun: true,
      silent: true,
    });
    expect(drySummary.counts.wouldImport).toBe(1);
    expect(drySummary.counts.skippedExists).toBe(1);
    expect(
      await pathExists(path.join(projectDir, ".skills", "fresh-skill"))
    ).toBe(false);

    // Overwrite should import both and replace existing-skill
    const overwriteSummary = await importSkills({
      cwd: projectDir,
      overwrite: true,
      silent: true,
    });
    expect(overwriteSummary.counts.imported).toBe(2);
    const updatedContent = await readFile(
      path.join(projectDir, ".skills", "existing-skill", "SKILL.md"),
      "utf8"
    );
    expect(updatedContent).toContain("# New");
  });
});
