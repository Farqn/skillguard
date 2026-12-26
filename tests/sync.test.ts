import { lstat, mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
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

  it("preserves unmanaged target directories with different content as conflicts in both symlink and copy modes", async () => {
    const cwd = await createTempDir();
    await initSkill("manual-conflict", { cwd, silent: true });

    const manualDir = path.join(cwd, ".claude/skills/manual-conflict");
    await mkdir(manualDir, { recursive: true });
    await writeFile(
      path.join(manualDir, "SKILL.md"),
      "---\nname: manual-conflict\ndescription: Hand-written local skill.\n---\n\n# Hand-written\n",
      "utf8"
    );
    await writeFile(path.join(manualDir, "notes.txt"), "do not delete me", "utf8");

    // Symlink mode must not destroy unmanaged directory
    const symlinkRes = await syncSkills({
      cwd,
      agents: ["claude"],
      silent: true,
    });
    expect(symlinkRes.totals.conflicts).toBe(1);
    expect(symlinkRes.totals.synced).toBe(0);
    expect(symlinkRes.targets[0]?.entries[0]?.action).toBe("conflict");
    expect((await lstat(manualDir)).isSymbolicLink()).toBe(false);
    expect(await readFile(path.join(manualDir, "notes.txt"), "utf8")).toBe(
      "do not delete me"
    );

    // Copy mode must also not destroy unmanaged directory
    const copyRes = await syncSkills({
      cwd,
      agents: ["claude"],
      copy: true,
      silent: true,
    });
    expect(copyRes.totals.conflicts).toBe(1);
    expect(copyRes.totals.synced).toBe(0);
    expect(copyRes.targets[0]?.entries[0]?.action).toBe("conflict");
    expect(await readFile(path.join(manualDir, "notes.txt"), "utf8")).toBe(
      "do not delete me"
    );

    // Explicit overwrite must back up the conflicting directory before replacing it
    const overwriteRes = await syncSkills({
      cwd,
      agents: ["claude"],
      copy: true,
      overwrite: true,
      silent: true,
    });
    expect(overwriteRes.totals.conflicts).toBe(0);
    expect(overwriteRes.totals.synced).toBe(1);
    const entry = overwriteRes.targets[0]?.entries[0];
    expect(entry?.action).toBe("updated");
    expect(entry?.backupPath).toBeTruthy();
    expect(
      await readFile(path.join(entry!.backupPath!, "notes.txt"), "utf8")
    ).toBe("do not delete me");
  });

  it("tracks skillguard-managed copies so clean updates succeed while user-edited copies conflict", async () => {
    const cwd = await createTempDir();
    await initSkill("tracked-copy", { cwd, silent: true });

    // Initial copy sync creates a managed copy
    const first = await syncSkills({
      cwd,
      agents: ["cursor"],
      copy: true,
      silent: true,
    });
    expect(first.totals.synced).toBe(1);
    expect(first.totals.conflicts).toBe(0);

    // Update source skill -> managed copy has not been edited locally, so copy sync should update cleanly
    const sourceSkillFile = path.join(cwd, ".skills/tracked-copy/SKILL.md");
    await writeFile(
      sourceSkillFile,
      "---\nname: tracked-copy\ndescription: Updated canonical version 2.\n---\n\n# Version 2\n",
      "utf8"
    );
    const second = await syncSkills({
      cwd,
      agents: ["cursor"],
      copy: true,
      silent: true,
    });
    expect(second.totals.conflicts).toBe(0);
    expect(second.totals.synced).toBe(1);
    expect(second.targets[0]?.entries[0]?.action).toBe("updated");
    expect(
      await readFile(path.join(cwd, ".cursor/skills/tracked-copy/SKILL.md"), "utf8")
    ).toContain("Version 2");

    // Now user manually edits the copied skill AND source changes -> must conflict
    await writeFile(
      path.join(cwd, ".cursor/skills/tracked-copy/local-edit.txt"),
      "user edit",
      "utf8"
    );
    await writeFile(
      sourceSkillFile,
      "---\nname: tracked-copy\ndescription: Updated canonical version 3.\n---\n\n# Version 3\n",
      "utf8"
    );

    const third = await syncSkills({
      cwd,
      agents: ["cursor"],
      copy: true,
      silent: true,
    });
    expect(third.totals.conflicts).toBe(1);
    expect(third.totals.synced).toBe(0);
    expect(third.targets[0]?.entries[0]?.action).toBe("conflict");
    expect(
      await readFile(
        path.join(cwd, ".cursor/skills/tracked-copy/local-edit.txt"),
        "utf8"
      )
    ).toBe("user edit");
  });
});
