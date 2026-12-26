import { lstat, mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { initSkill } from "../src/commands/init.js";
import { lintDirectory } from "../src/commands/lint.js";
import { parseAgentList, syncSkills } from "../src/commands/sync.js";
import { resolveTargetDirectories } from "../src/registry.js";
import { pathExists } from "../src/utils/fs.js";

const tempDirs: string[] = [];

async function createTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "skillguard-sync-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("resolveTargetDirectories", () => {
  it("deduplicates shared target paths across agents", () => {
    const resolved = resolveTargetDirectories(["antigravity", "codex"], {
      includeOptional: true,
    });

    expect(resolved).toEqual([
      { dir: ".agent/skills", agents: ["antigravity"] },
      { dir: ".agents/skills", agents: ["antigravity", "codex"] },
    ]);
  });
});

describe("initSkill & syncSkills", () => {
  it("scaffolds a valid skill with --with-scripts that passes lint", async () => {
    const cwd = await createTempDir();

    const initResult = await initSkill("api-design", {
      cwd,
      withScripts: true,
      silent: true,
    });

    expect(initResult.configCreated).toBe(true);
    expect(await pathExists(path.join(cwd, "skillguard.json"))).toBe(true);
    expect(await pathExists(path.join(cwd, ".skills/api-design/SKILL.md"))).toBe(true);
    expect(await pathExists(path.join(cwd, ".skills/api-design/scripts/helper.mjs"))).toBe(true);
    expect(await pathExists(path.join(cwd, ".skills/api-design/references/guide.md"))).toBe(true);

    const lintSummary = await lintDirectory(undefined, { cwd, silent: true });
    expect(lintSummary.errorCount).toBe(0);
    expect(lintSummary.warningCount).toBe(0);
  });

  it("rejects non-kebab-case skill names in init", async () => {
    const cwd = await createTempDir();
    await expect(initSkill("Bad_Name", { cwd, silent: true })).rejects.toThrow(
      /kebab-case/i
    );
  });

  it("syncs skills, skips up-to-date links, supports dry-run, copy, and clean", async () => {
    const cwd = await createTempDir();

    await initSkill("alpha-skill", { cwd, silent: true });
    await initSkill("beta-skill", { cwd, silent: true });

    // 1. Dry-run should not write anything
    const drySummary = await syncSkills({
      cwd,
      agents: ["claude,codex"],
      dryRun: true,
      silent: true,
    });
    expect(drySummary.totals.synced).toBe(4);
    expect(await pathExists(path.join(cwd, ".claude/skills/alpha-skill"))).toBe(false);

    // 2. Real sync creates links
    const firstSync = await syncSkills({
      cwd,
      agents: ["claude,codex"],
      silent: true,
    });
    expect(firstSync.totals.synced).toBe(4);
    expect(await pathExists(path.join(cwd, ".claude/skills/alpha-skill/SKILL.md"))).toBe(true);
    expect(await pathExists(path.join(cwd, ".agents/skills/beta-skill/SKILL.md"))).toBe(true);

    // 3. Second sync skips unchanged links
    const secondSync = await syncSkills({
      cwd,
      agents: ["claude,codex"],
      silent: true,
    });
    if (firstSync.totals.fallbacks === 0) {
      expect(secondSync.totals.skipped).toBe(4);
      expect(secondSync.totals.synced).toBe(0);
    }

    // 4. Add an unrelated custom folder in .claude/skills and remove beta-skill from .skills
    const unrelatedDir = path.join(cwd, ".claude/skills/manual-local-skill");
    await mkdir(unrelatedDir, { recursive: true });
    await writeFile(path.join(unrelatedDir, "README.md"), "Keep me");
    await rm(path.join(cwd, ".skills/beta-skill"), { recursive: true, force: true });

    const cleanSync = await syncSkills({
      cwd,
      agents: ["claude,codex"],
      clean: true,
      silent: true,
    });
    if (firstSync.totals.fallbacks === 0) {
      expect(cleanSync.totals.cleaned).toBe(2);
      expect(await pathExists(path.join(cwd, ".claude/skills/beta-skill"))).toBe(false);
    }
    // Unrelated folder must never be deleted by --clean
    expect(await pathExists(unrelatedDir)).toBe(true);

    // 5. Force copy mode writes independent directories
    const copySync = await syncSkills({
      cwd,
      agents: ["cursor"],
      copy: true,
      silent: true,
    });
    expect(copySync.mode).toBe("copy");
    const copiedStats = await lstat(path.join(cwd, ".cursor/skills/alpha-skill"));
    expect(copiedStats.isSymbolicLink()).toBe(false);
    expect(copiedStats.isDirectory()).toBe(true);
  });

  it("rejects unknown agent IDs with a clear error", async () => {
    const cwd = await createTempDir();
    await initSkill("alpha-skill", { cwd, silent: true });

    await expect(
      syncSkills({ cwd, agents: ["unknown-agent"], silent: true })
    ).rejects.toThrow(/Unknown agent/i);
  });

  it("normalizes the claude-code alias in CLI --agents lists", () => {
    expect(parseAgentList(["claude-code,cursor,claude"])).toEqual([
      "claude",
      "cursor",
    ]);
  });
});
