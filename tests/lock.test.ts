import { mkdir, mkdtemp, readFile, rm, unlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { addSkills } from "../src/commands/add.js";
import { lockSkills, verifySkills } from "../src/commands/lock.js";
import {
  LOCKFILE_FILENAME,
  readLockfile,
  type SkillGuardLockfile,
} from "../src/security/lockfile.js";

const tempDirs: string[] = [];

async function createTempDir(prefix = "skillguard-lock-"): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

async function writeSkillFixture(
  skillsRoot: string,
  name: string,
  body = "# Skill\nClean test fixture.",
  extraFiles: Record<string, string> = {}
): Promise<string> {
  const skillDir = path.join(skillsRoot, name);
  await mkdir(skillDir, { recursive: true });
  await writeFile(
    path.join(skillDir, "SKILL.md"),
    `---\nname: ${name}\ndescription: Valid fixture for ${name} lockfile testing.\n---\n\n${body}\n`,
    "utf8"
  );
  for (const [relPath, content] of Object.entries(extraFiles)) {
    const full = path.join(skillDir, ...relPath.split("/"));
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content, "utf8");
  }
  return skillDir;
}

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("skillguard lock and verify", () => {
  it("generates a deterministic sorted lockfile, skips OS junk files, and is idempotent across re-runs", async () => {
    const projectDir = await createTempDir();
    const skillsDir = path.join(projectDir, ".skills");

    await writeSkillFixture(skillsDir, "zeta-skill", "# Zeta", {
      "scripts/run.sh": "#!/usr/bin/env bash\necho zeta\n",
      "references/guide.md": "# Guide\n",
      ".DS_Store": "mac-junk",
      "scripts/Thumbs.db": "win-junk",
    });
    await writeSkillFixture(skillsDir, "alpha-skill", "# Alpha");

    const first = await lockSkills(undefined, { cwd: projectDir, silent: true });
    expect(first.mode).toBe("lock");
    if (first.mode !== "lock") return;

    expect(first.counts).toEqual({
      LOCKED: 2,
      UPDATED: 0,
      UNCHANGED: 0,
      REMOVED: 0,
    });

    const lockPath = path.join(projectDir, LOCKFILE_FILENAME);
    const firstRaw = await readFile(lockPath, "utf8");
    const parsed = JSON.parse(firstRaw) as SkillGuardLockfile;

    expect(parsed.version).toBe(1);
    // Keys must be deterministically sorted
    expect(Object.keys(parsed.skills)).toEqual(["alpha-skill", "zeta-skill"]);

    const zeta = parsed.skills["zeta-skill"]!;
    expect(zeta.integrity).toMatch(/^[0-9a-f]{64}$/);
    expect(Object.keys(zeta.files)).toEqual([
      "SKILL.md",
      "references/guide.md",
      "scripts/run.sh",
    ]);
    // Ensure .DS_Store and Thumbs.db were excluded
    expect(zeta.files[".DS_Store"]).toBeUndefined();
    expect(zeta.files["scripts/Thumbs.db"]).toBeUndefined();

    // Wait briefly so any timestamp regeneration would produce a different ISO string
    await new Promise((resolve) => setTimeout(resolve, 15));

    const second = await lockSkills(undefined, { cwd: projectDir, silent: true });
    expect(second.mode).toBe("lock");
    if (second.mode !== "lock") return;

    expect(second.counts).toEqual({
      LOCKED: 0,
      UPDATED: 0,
      UNCHANGED: 2,
      REMOVED: 0,
    });

    const secondRaw = await readFile(lockPath, "utf8");
    // Exact byte-for-byte zero diff (no updatedAt churn)
    expect(secondRaw).toBe(firstRaw);
  });

  it("passes verify (and lock --check) on clean state and reports exact drift for tampered, added, deleted, untracked, and missing skills", async () => {
    const projectDir = await createTempDir();
    const skillsDir = path.join(projectDir, ".skills");

    await writeSkillFixture(skillsDir, "skill-a", "# Skill A", {
      "scripts/run.sh": "echo a\n",
      "references/doc.md": "original doc\n",
    });
    await writeSkillFixture(skillsDir, "skill-b", "# Skill B");

    await lockSkills(undefined, { cwd: projectDir, silent: true });

    // 1. Clean verify passes
    const clean = await verifySkills(undefined, { cwd: projectDir, silent: true });
    expect(clean.ok).toBe(true);
    expect(clean.shouldFail).toBe(false);
    expect(clean.counts).toEqual({
      OK: 2,
      MODIFIED: 0,
      UNTRACKED: 0,
      MISSING: 0,
    });

    // `lock --check` works as a non-writing verification alias
    const checkAlias = await lockSkills(undefined, {
      cwd: projectDir,
      check: true,
      silent: true,
    });
    expect(checkAlias.mode).toBe("verify");
    expect(checkAlias.shouldFail).toBe(false);

    // 2. Tamper with a file inside skill-a
    await writeFile(
      path.join(skillsDir, "skill-a", "scripts", "run.sh"),
      "echo tampered\n",
      "utf8"
    );
    const tampered = await verifySkills(undefined, { cwd: projectDir, silent: true });
    expect(tampered.ok).toBe(false);
    expect(tampered.shouldFail).toBe(true);
    expect(tampered.counts).toEqual({
      OK: 1,
      MODIFIED: 1,
      UNTRACKED: 0,
      MISSING: 0,
    });
    const modA = tampered.skills.find((s) => s.skill === "skill-a");
    expect(modA?.status).toBe("MODIFIED");
    expect(modA?.changedFiles).toEqual(["scripts/run.sh"]);
    expect(modA?.addedFiles).toEqual([]);
    expect(modA?.deletedFiles).toEqual([]);

    // 3. Add an extra file inside skill-a AND delete references/doc.md
    await writeFile(
      path.join(skillsDir, "skill-a", "scripts", "extra.sh"),
      "echo extra\n",
      "utf8"
    );
    await unlink(path.join(skillsDir, "skill-a", "references", "doc.md"));

    // 4. Drop a new untracked skill-c and delete locked skill-b
    await writeSkillFixture(skillsDir, "skill-c", "# Untracked C");
    await rm(path.join(skillsDir, "skill-b"), { recursive: true, force: true });

    const drifted = await verifySkills(undefined, { cwd: projectDir, silent: true });
    expect(drifted.ok).toBe(false);
    expect(drifted.shouldFail).toBe(true);
    expect(drifted.counts).toEqual({
      OK: 0,
      MODIFIED: 1,
      UNTRACKED: 1,
      MISSING: 1,
    });

    const driftedA = drifted.skills.find((s) => s.skill === "skill-a");
    expect(driftedA?.status).toBe("MODIFIED");
    expect(driftedA?.addedFiles).toEqual(["scripts/extra.sh"]);
    expect(driftedA?.changedFiles).toEqual(["scripts/run.sh"]);
    expect(driftedA?.deletedFiles).toEqual(["references/doc.md"]);

    const driftedB = drifted.skills.find((s) => s.skill === "skill-b");
    expect(driftedB?.status).toBe("MISSING");

    const driftedC = drifted.skills.find((s) => s.skill === "skill-c");
    expect(driftedC?.status).toBe("UNTRACKED");

    // Re-running lock updates skill-a, locks skill-c, and removes skill-b
    const relocked = await lockSkills(undefined, { cwd: projectDir, silent: true });
    expect(relocked.mode).toBe("lock");
    if (relocked.mode !== "lock") return;
    expect(relocked.counts).toEqual({
      LOCKED: 1,
      UPDATED: 1,
      UNCHANGED: 0,
      REMOVED: 1,
    });

    const verifiedAfterRelock = await verifySkills(undefined, {
      cwd: projectDir,
      silent: true,
    });
    expect(verifiedAfterRelock.ok).toBe(true);
  });

  it("fails cleanly with helpful guidance when lockfile is missing and supports --lockfile and --json", async () => {
    const projectDir = await createTempDir();
    const skillsDir = path.join(projectDir, ".skills");
    await writeSkillFixture(skillsDir, "clean-skill", "# Clean");

    await expect(
      verifySkills(undefined, { cwd: projectDir, silent: true })
    ).rejects.toThrow(/not found.*skillguard lock/i);

    const customLockPath = path.join("locks", "custom.lock.json");
    await lockSkills(undefined, {
      cwd: projectDir,
      lockfile: customLockPath,
      silent: true,
    });

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const verified = await verifySkills(undefined, {
      cwd: projectDir,
      lockfile: customLockPath,
      json: true,
    });
    expect(verified.ok).toBe(true);
    expect(logSpy).toHaveBeenCalledTimes(1);
    const parsedJson = JSON.parse(String(logSpy.mock.calls[0]?.[0])) as {
      ok: boolean;
      lockfilePath: string;
    };
    expect(parsedJson.ok).toBe(true);
    expect(parsedJson.lockfilePath).toBe(customLockPath);
  });

  it("integrates with add --lock and auto-updates an existing lockfile while preserving source provenance", async () => {
    const projectDir = await createTempDir("sg-lock-proj-");
    const sourceA = await createTempDir("sg-lock-src-a-");
    const sourceB = await createTempDir("sg-lock-src-b-");

    await writeSkillFixture(sourceA, "first-skill", "# First installed skill");
    await writeSkillFixture(sourceB, "second-skill", "# Second installed skill");

    // 1. Install first skill with --lock (creates skillguard.lock.json)
    const addFirst = await addSkills(sourceA, {
      cwd: projectDir,
      lock: true,
      silent: true,
    });
    expect(addFirst.installed).toEqual(["first-skill"]);
    expect(addFirst.lockfileUpdated).toBe(true);

    const lockPath = path.join(projectDir, LOCKFILE_FILENAME);
    const lockAfterFirst = await readLockfile(lockPath);
    expect(lockAfterFirst).not.toBeNull();
    expect(Object.keys(lockAfterFirst!.skills)).toEqual(["first-skill"]);
    expect(lockAfterFirst!.skills["first-skill"]?.source?.spec).toBe(sourceA);
    expect(lockAfterFirst!.skills["first-skill"]?.source?.installedAt).toBeTruthy();

    // 2. Install second skill WITHOUT --lock: existing lockfile must auto-update
    const addSecond = await addSkills(sourceB, {
      cwd: projectDir,
      silent: true,
    });
    expect(addSecond.installed).toEqual(["second-skill"]);
    expect(addSecond.lockfileUpdated).toBe(true);

    const lockAfterSecond = await readLockfile(lockPath);
    expect(Object.keys(lockAfterSecond!.skills)).toEqual([
      "first-skill",
      "second-skill",
    ]);
    expect(lockAfterSecond!.skills["first-skill"]?.source?.spec).toBe(sourceA);
    expect(lockAfterSecond!.skills["second-skill"]?.source?.spec).toBe(sourceB);

    // 3. Verify passes on both installed skills
    const verified = await verifySkills(undefined, { cwd: projectDir, silent: true });
    expect(verified.ok).toBe(true);
    expect(verified.counts.OK).toBe(2);

    // 4. Subsequent `skillguard lock` preserves source provenance
    await lockSkills(undefined, { cwd: projectDir, silent: true });
    const lockAfterRelock = await readLockfile(lockPath);
    expect(lockAfterRelock!.skills["first-skill"]?.source?.spec).toBe(sourceA);
    expect(lockAfterRelock!.skills["second-skill"]?.source?.spec).toBe(sourceB);
  });
});
