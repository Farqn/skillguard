import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { lintDirectory } from "../src/commands/lint.js";
import { createNewSkill } from "../src/commands/new.js";
import { scanDirectory } from "../src/commands/scan.js";
import { pathExists } from "../src/utils/fs.js";

const tempDirs: string[] = [];

async function createTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "skillguard-new-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("skillguard new", () => {
  it("scaffolds a skill with --with-scripts and --with-references that passes lint and scan cleanly", async () => {
    const cwd = await createTempDir();

    const result = await createNewSkill("api-review", {
      cwd,
      description:
        "Audit REST API handlers for auth, validation: edge cases, and error contracts.",
      withScripts: true,
      withReferences: true,
      silent: true,
    });

    expect(result.skill).toBe("api-review");
    expect(result.destination).toBe(".skills");
    expect(result.overwritten).toBe(false);
    expect(result.synced).toBe(false);
    expect(result.createdFiles).toEqual([
      ".skills/api-review/SKILL.md",
      ".skills/api-review/scripts/run.mjs",
      ".skills/api-review/references/guide.md",
    ]);

    expect(
      await pathExists(path.join(cwd, ".skills", "api-review", "SKILL.md"))
    ).toBe(true);
    expect(
      await pathExists(
        path.join(cwd, ".skills", "api-review", "scripts", "run.mjs")
      )
    ).toBe(true);
    expect(
      await pathExists(
        path.join(cwd, ".skills", "api-review", "references", "guide.md")
      )
    ).toBe(true);

    // Must pass lint with 0 errors and 0 warnings
    const lintSummary = await lintDirectory(undefined, { cwd, silent: true });
    expect(lintSummary.totalSkills).toBe(1);
    expect(lintSummary.errorCount).toBe(0);
    expect(lintSummary.warningCount).toBe(0);
    expect(lintSummary.results[0]?.status).toBe("pass");

    // Must pass scan with SAFE verdict and 0 findings
    const scanSummary = await scanDirectory(undefined, { cwd, silent: true });
    expect(scanSummary.totalSkills).toBe(1);
    expect(scanSummary.totalFilesScanned).toBe(3);
    expect(scanSummary.verdict).toBe("SAFE");
    expect(scanSummary.shouldFail).toBe(false);
    expect(scanSummary.results[0]?.findings).toHaveLength(0);
  });

  it("supports custom --dest and --json output without scripts/references", async () => {
    const cwd = await createTempDir();
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    const result = await createNewSkill("release-notes", {
      cwd,
      dest: "custom-skills",
      json: true,
    });

    expect(result.destination).toBe("custom-skills");
    expect(result.createdFiles).toEqual(["custom-skills/release-notes/SKILL.md"]);
    expect(logSpy).toHaveBeenCalledTimes(1);

    const parsed = JSON.parse(String(logSpy.mock.calls[0]?.[0])) as {
      skill: string;
      destination: string;
      createdFiles: string[];
    };
    expect(parsed.skill).toBe("release-notes");
    expect(parsed.destination).toBe("custom-skills");
    expect(parsed.createdFiles).toEqual(["custom-skills/release-notes/SKILL.md"]);

    const lintSummary = await lintDirectory("custom-skills", {
      cwd,
      silent: true,
    });
    expect(lintSummary.errorCount).toBe(0);
    expect(lintSummary.warningCount).toBe(0);
  });

  it("rejects invalid skill names including uppercase, underscores, length > 64, and path traversal", async () => {
    const cwd = await createTempDir();
    const invalidNames = [
      "",
      "BadName",
      "bad_name",
      "bad name",
      "-leading-hyphen",
      "trailing-hyphen-",
      "double--hyphen",
      "a".repeat(65),
      "../escape",
      "nested/skill",
      "nested\\skill",
      "..\\escape",
    ];

    for (const badName of invalidNames) {
      await expect(
        createNewSkill(badName, { cwd, silent: true })
      ).rejects.toThrow(/Invalid skill name/i);
    }

    await expect(
      createNewSkill("valid-name", { cwd, description: "   ", silent: true })
    ).rejects.toThrow(/description cannot be empty/i);
  });

  it("protects existing skill folders unless --force is provided", async () => {
    const cwd = await createTempDir();

    await createNewSkill("safe-skill", { cwd, silent: true });

    await expect(
      createNewSkill("safe-skill", { cwd, silent: true })
    ).rejects.toThrow(/already exists.*--force/i);

    const overwritten = await createNewSkill("safe-skill", {
      cwd,
      description:
        "Updated custom description replacing the previously generated skill.",
      withReferences: true,
      force: true,
      silent: true,
    });

    expect(overwritten.overwritten).toBe(true);
    const content = await readFile(
      path.join(cwd, ".skills", "safe-skill", "SKILL.md"),
      "utf8"
    );
    expect(content).toContain(
      "Updated custom description replacing the previously generated skill."
    );
    expect(
      await pathExists(
        path.join(cwd, ".skills", "safe-skill", "references", "guide.md")
      )
    ).toBe(true);
  });

  it("automatically syncs to configured agent directories when --sync is set", async () => {
    const cwd = await createTempDir();
    await writeFile(
      path.join(cwd, "skillguard.json"),
      JSON.stringify(
        {
          sourceDir: ".skills",
          agents: ["claude", "cursor"],
          mode: "copy",
        },
        null,
        2
      ),
      "utf8"
    );

    const result = await createNewSkill("synced-skill", {
      cwd,
      sync: true,
      silent: true,
    });

    expect(result.synced).toBe(true);
    expect(result.syncSummary?.skillsCount).toBe(1);
    expect(
      await pathExists(
        path.join(cwd, ".claude", "skills", "synced-skill", "SKILL.md")
      )
    ).toBe(true);
    expect(
      await pathExists(
        path.join(cwd, ".cursor", "skills", "synced-skill", "SKILL.md")
      )
    ).toBe(true);
  });
});
