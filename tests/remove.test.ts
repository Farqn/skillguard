import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { initSkill } from "../src/commands/init.js";
import { lockSkills } from "../src/commands/lock.js";
import { removeSkill } from "../src/commands/remove.js";
import { syncSkills } from "../src/commands/sync.js";
import { LOCKFILE_FILENAME, readLockfile } from "../src/security/lockfile.js";
import { pathExists, SYNC_MANIFEST_FILENAME } from "../src/utils/fs.js";

const tempDirs: string[] = [];

async function createTempDir(prefix = "skillguard-remove-"): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("skillguard remove", () => {
  it("removes a skill from .skills/, cleans up synced agent symlinks and exact copies, preserves unrelated files, and prunes skillguard.lock.json", async () => {
    const cwd = await createTempDir();

    await initSkill("target-skill", { cwd, silent: true });
    await initSkill("keep-skill", { cwd, silent: true });

    // Lock both skills
    await lockSkills(undefined, { cwd, silent: true });

    // Sync claude via symlink/junction and cursor via exact copy
    await syncSkills({ cwd, agents: ["claude"], silent: true });
    await syncSkills({ cwd, agents: ["cursor"], copy: true, silent: true });

    // Create a modified/unrelated user copy in windsurf with the same skill name
    const windsurfCopy = path.join(cwd, ".windsurf", "skills", "target-skill");
    await mkdir(windsurfCopy, { recursive: true });
    await writeFile(
      path.join(windsurfCopy, "SKILL.md"),
      "---\nname: target-skill\ndescription: Custom local user-authored skill that differs from canonical.\n---\n\n# User Local\n",
      "utf8"
    );

    // Create an unrelated symlink in copilot pointing elsewhere
    const foreignDir = await createTempDir("sg-foreign-");
    await writeFile(path.join(foreignDir, "SKILL.md"), "# Foreign\n", "utf8");
    const copilotSkillsDir = path.join(cwd, ".github", "skills");
    await mkdir(copilotSkillsDir, { recursive: true });
    const foreignLink = path.join(copilotSkillsDir, "target-skill");
    let foreignLinkCreated = false;
    try {
      await symlink(
        foreignDir,
        foreignLink,
        process.platform === "win32" ? "junction" : "dir"
      );
      foreignLinkCreated = true;
    } catch {
      foreignLinkCreated = false;
    }

    const summary = await removeSkill("target-skill", { cwd, silent: true });

    expect(summary.removedSource).toBe(true);
    expect(summary.lockfileStatus).toBe("removed");

    // Canonical target-skill removed; keep-skill untouched
    expect(
      await pathExists(path.join(cwd, ".skills", "target-skill"))
    ).toBe(false);
    expect(
      await pathExists(path.join(cwd, ".skills", "keep-skill", "SKILL.md"))
    ).toBe(true);

    // Synced claude link and exact cursor copy were removed
    expect(
      await pathExists(path.join(cwd, ".claude", "skills", "target-skill"))
    ).toBe(false);
    expect(
      await pathExists(path.join(cwd, ".cursor", "skills", "target-skill"))
    ).toBe(false);
    expect(
      await pathExists(path.join(cwd, ".claude", "skills", "keep-skill"))
    ).toBe(true);

    // Unrelated user copy in windsurf was preserved!
    expect(await pathExists(path.join(windsurfCopy, "SKILL.md"))).toBe(true);
    expect(
      summary.agentCleanups.find((c) => c.targetDir === ".windsurf/skills")
        ?.action
    ).toBe("skipped");

    // Foreign symlink in copilot was preserved!
    if (foreignLinkCreated) {
      expect(await pathExists(foreignLink)).toBe(true);
      expect(
        summary.agentCleanups.find((c) => c.targetDir === ".github/skills")
          ?.action
      ).toBe("skipped");
    }

    // Lockfile pruned target-skill while preserving keep-skill
    const lockAfter = await readLockfile(path.join(cwd, LOCKFILE_FILENAME));
    expect(lockAfter!.skills["target-skill"]).toBeUndefined();
    expect(lockAfter!.skills["keep-skill"]).toBeDefined();

    // Sync manifest in .cursor/skills also pruned target-skill while keeping keep-skill
    const cursorManifest = JSON.parse(
      await readFile(
        path.join(cwd, ".cursor", "skills", SYNC_MANIFEST_FILENAME),
        "utf8"
      )
    ) as { managed: Record<string, unknown> };
    expect(cursorManifest.managed["target-skill"]).toBeUndefined();
    expect(cursorManifest.managed["keep-skill"]).toBeDefined();
  });

  it("supports --dry-run without deleting any files or modifying the lockfile", async () => {
    const cwd = await createTempDir();

    await initSkill("dry-remove", { cwd, silent: true });
    await lockSkills(undefined, { cwd, silent: true });
    await syncSkills({ cwd, agents: ["claude", "cursor"], copy: true, silent: true });

    const lockPath = path.join(cwd, LOCKFILE_FILENAME);
    const lockBefore = await readFile(lockPath, "utf8");

    const summary = await removeSkill("dry-remove", {
      cwd,
      dryRun: true,
      silent: true,
    });

    expect(summary.dryRun).toBe(true);
    expect(summary.removedSource).toBe(false);
    expect(summary.lockfileStatus).toBe("would-remove");
    expect(
      summary.agentCleanups.filter((c) => c.action === "would-remove").length
    ).toBe(2);

    // Everything still exists untouched
    expect(
      await pathExists(path.join(cwd, ".skills", "dry-remove", "SKILL.md"))
    ).toBe(true);
    expect(
      await pathExists(path.join(cwd, ".claude", "skills", "dry-remove"))
    ).toBe(true);
    expect(
      await pathExists(path.join(cwd, ".cursor", "skills", "dry-remove"))
    ).toBe(true);
    expect(await readFile(lockPath, "utf8")).toBe(lockBefore);
  });

  it("supports --keep-lock, --dest, and --json output", async () => {
    const cwd = await createTempDir();
    const customDest = "custom-skills";

    await initSkill("keep-lock-skill", { cwd, dir: customDest, silent: true });
    await lockSkills(customDest, { cwd, silent: true });

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const summary = await removeSkill("keep-lock-skill", {
      cwd,
      dest: customDest,
      keepLock: true,
      json: true,
    });

    expect(summary.lockfileStatus).toBe("kept");
    expect(
      await pathExists(path.join(cwd, customDest, "keep-lock-skill"))
    ).toBe(false);

    // Lockfile still retains entry because --keep-lock was set
    const lockAfter = await readLockfile(path.join(cwd, LOCKFILE_FILENAME));
    expect(lockAfter!.skills["keep-lock-skill"]).toBeDefined();

    expect(logSpy).toHaveBeenCalledTimes(1);
    const parsedJson = JSON.parse(String(logSpy.mock.calls[0]?.[0])) as {
      skill: string;
      lockfileStatus: string;
    };
    expect(parsedJson.skill).toBe("keep-lock-skill");
    expect(parsedJson.lockfileStatus).toBe("kept");
  });

  it("rejects path traversal names and fails cleanly when skill is missing", async () => {
    const cwd = await createTempDir();
    await initSkill("existing-skill", { cwd, silent: true });

    await expect(
      removeSkill("../escape", { cwd, silent: true })
    ).rejects.toThrow(/Security violation/i);
    await expect(
      removeSkill("foo/bar", { cwd, silent: true })
    ).rejects.toThrow(/Security violation/i);
    await expect(
      removeSkill("foo\\bar", { cwd, silent: true })
    ).rejects.toThrow(/Security violation/i);
    await expect(
      removeSkill("..", { cwd, silent: true })
    ).rejects.toThrow(/Security violation/i);

    await expect(
      removeSkill("nonexistent-skill", { cwd, silent: true })
    ).rejects.toThrow(/not found/i);
  });
});
