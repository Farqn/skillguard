import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

// Mock only stageSourceToTemp so we can deterministically test git-cloned root skills
// (which clone into `<tempRoot>/repo` with a `.git/` directory) completely offline.
const { stageMock } = vi.hoisted(() => ({
  stageMock: vi.fn(),
}));

vi.mock("../src/utils/fetch-source.js", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("../src/utils/fetch-source.js")>();
  return {
    ...actual,
    stageSourceToTemp: (...args: unknown[]) => stageMock(...args),
  };
});

import { addSkills } from "../src/commands/add.js";
import { updateSkills } from "../src/commands/update.js";
import {
  computeSkillIntegrity,
  LOCKFILE_FILENAME,
  LOCKFILE_VERSION,
  readLockfile,
  writeLockfile,
} from "../src/security/lockfile.js";
import type { ParsedSource, StagedSource } from "../src/utils/fetch-source.js";
import { pathExists } from "../src/utils/fs.js";

const tempDirs: string[] = [];

async function createTempDir(prefix = "skillguard-rootrepo-"): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function createSimulatedGitClone(
  parsed: ParsedSource,
  skillMdContent: string,
  extraFiles: Record<string, string> = {}
): Promise<StagedSource> {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), "sg-fake-clone-"));
  const repoDir = path.join(tempRoot, "repo");
  await mkdir(path.join(repoDir, ".git"), { recursive: true });
  await writeFile(
    path.join(repoDir, ".git", "HEAD"),
    "ref: refs/heads/main\n",
    "utf8"
  );
  await writeFile(path.join(repoDir, "SKILL.md"), skillMdContent, "utf8");
  for (const [rel, content] of Object.entries(extraFiles)) {
    const full = path.join(repoDir, ...rel.split("/"));
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content, "utf8");
  }

  return {
    tempRoot,
    stagedTargetDir: repoDir,
    parsed,
    resolvedRef: "1111111111111111111111111111111111111111",
    cleanup: async () => {
      await rm(tempRoot, { recursive: true, force: true });
    },
  };
}

afterEach(async () => {
  stageMock.mockReset();
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("H7: root-level git repository skills", () => {
  it("names a root-level git repo skill from valid frontmatter name (not 'repo') and excludes .git", async () => {
    const projectDir = await createTempDir("sg-h7-fm-");
    stageMock.mockImplementation(async (parsed: ParsedSource) =>
      createSimulatedGitClone(
        parsed,
        "---\nname: frontmatter-skill\ndescription: Root skill with valid frontmatter name.\n---\n\n# Root Skill\n"
      )
    );

    const summary = await addSkills("acme/some-repo-name", {
      cwd: projectDir,
      lock: true,
      silent: true,
    });

    expect(summary.installed).toEqual(["frontmatter-skill"]);
    expect(summary.audits[0]?.lint.status).toBe("pass");
    expect(
      await pathExists(
        path.join(projectDir, ".skills", "frontmatter-skill", "SKILL.md")
      )
    ).toBe(true);
    expect(
      await pathExists(
        path.join(projectDir, ".skills", "frontmatter-skill", ".git")
      )
    ).toBe(false);
    expect(await pathExists(path.join(projectDir, ".skills", "repo"))).toBe(
      false
    );
  });

  it("falls back to repository name when root-level SKILL.md lacks a valid frontmatter name", async () => {
    const projectDir = await createTempDir("sg-h7-repo-");
    stageMock.mockImplementation(async (parsed: ParsedSource) =>
      createSimulatedGitClone(
        parsed,
        "---\nname: ../escape\ndescription: Root skill with invalid frontmatter name.\n---\n\n# Unnamed Root Skill\n"
      )
    );

    const summary = await addSkills("https://github.com/acme/awesome-tool.git", {
      cwd: projectDir,
      silent: true,
    });

    expect(summary.installed).toEqual(["awesome-tool"]);
    expect(
      await pathExists(
        path.join(projectDir, ".skills", "awesome-tool", "SKILL.md")
      )
    ).toBe(true);
    expect(
      await pathExists(path.join(projectDir, ".skills", "awesome-tool", ".git"))
    ).toBe(false);
  });

  it("preserves update compatibility for legacy lockfile entries stored under 'repo'", async () => {
    const projectDir = await createTempDir("sg-h7-legacy-");
    const legacySkillDir = path.join(projectDir, ".skills", "repo");
    await mkdir(legacySkillDir, { recursive: true });
    await writeFile(
      path.join(legacySkillDir, "SKILL.md"),
      "---\nname: my-root-skill\ndescription: Legacy v1 installed under repo.\n---\n\n# Legacy V1\n",
      "utf8"
    );

    const v1Integrity = await computeSkillIntegrity(legacySkillDir);
    await writeLockfile(path.join(projectDir, LOCKFILE_FILENAME), {
      version: LOCKFILE_VERSION,
      skills: {
        repo: {
          integrity: v1Integrity.integrity,
          files: v1Integrity.files,
          source: {
            spec: "acme/my-root-skill",
            ref: "0000000",
            installedAt: new Date(0).toISOString(),
          },
          updatedAt: new Date(0).toISOString(),
        },
      },
    });

    stageMock.mockImplementation(async (parsed: ParsedSource) =>
      createSimulatedGitClone(
        parsed,
        "---\nname: my-root-skill\ndescription: Upstream v2 update for legacy repo entry.\n---\n\n# Updated V2\n"
      )
    );

    const summary = await updateSkills("repo", {
      cwd: projectDir,
      silent: true,
    });

    expect(summary.counts.updated).toBe(1);
    expect(summary.results[0]?.skill).toBe("repo");
    expect(
      await readFile(path.join(legacySkillDir, "SKILL.md"), "utf8")
    ).toContain("Updated V2");
    expect(await pathExists(path.join(legacySkillDir, ".git"))).toBe(false);
    const lockAfter = await readLockfile(
      path.join(projectDir, LOCKFILE_FILENAME)
    );
    expect(lockAfter?.skills["repo"]).toBeDefined();
  });

  it("lints updated root-level git repo skills against their resolved skill name (not 'repo')", async () => {
    const projectDir = await createTempDir("sg-h7-update-lint-");
    stageMock.mockImplementationOnce(async (parsed: ParsedSource) =>
      createSimulatedGitClone(
        parsed,
        "---\nname: frontmatter-skill\ndescription: Root skill v1 with valid frontmatter name.\n---\n\n# V1\n"
      )
    );

    await addSkills("acme/some-repo-name", {
      cwd: projectDir,
      lock: true,
      silent: true,
    });

    stageMock.mockImplementationOnce(async (parsed: ParsedSource) =>
      createSimulatedGitClone(
        parsed,
        "---\nname: frontmatter-skill\ndescription: Root skill v2 with valid frontmatter name.\n---\n\n# V2\n"
      )
    );

    const summary = await updateSkills("frontmatter-skill", {
      cwd: projectDir,
      silent: true,
    });

    expect(summary.counts.updated).toBe(1);
    expect(summary.results[0]?.lint?.status).toBe("pass");
    expect(summary.results[0]?.budget?.folderName).toBe("frontmatter-skill");
  });
});
