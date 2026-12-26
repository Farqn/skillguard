import { execFile } from "node:child_process";
import fs from "node:fs";
import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { afterEach, describe, expect, it, vi } from "vitest";

const execFileAsync = promisify(execFile);
import {
  buildManagedHookBlock,
  getHookStatus,
  HOOK_END_MARKER,
  HOOK_START_MARKER,
  installHook,
  uninstallHook,
} from "../src/commands/hook.js";
import { pathExists } from "../src/utils/fs.js";

const tempDirs: string[] = [];

function realPath(p: string): string {
  const resolved = path.resolve(p);
  try {
    return fs.realpathSync.native(resolved);
  } catch {
    try {
      return fs.realpathSync(resolved);
    } catch {
      return resolved;
    }
  }
}

async function createMockRepo(withGit = true): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "skillguard-hook-"));
  tempDirs.push(dir);
  if (withGit) {
    await mkdir(path.join(dir, ".git", "hooks"), { recursive: true });
  }
  return dir;
}

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("skillguard hook", () => {
  it("installs a managed pre-commit hook, reports idempotently, checks status, and removes the file cleanly on uninstall", async () => {
    const repo = await createMockRepo(true);

    // Before install
    const before = await getHookStatus({ cwd: repo, silent: true });
    expect(before.isGitRepo).toBe(true);
    expect(before.installed).toBe(false);
    expect(before.active).toBe(false);

    // Fresh install
    const installed = await installHook({ cwd: repo, silent: true });
    expect(installed.action).toBe("installed");
    expect(installed.skipLint).toBe(false);

    const hookPath = path.join(repo, ".git", "hooks", "pre-commit");
    const content = await readFile(hookPath, "utf8");
    expect(content.startsWith("#!/bin/sh\n")).toBe(true);
    expect(content).toContain(HOOK_START_MARKER);
    expect(content).toContain(HOOK_END_MARKER);
    expect(content).toContain("_sg_run scan");
    expect(content).toContain("_sg_run lint");
    expect(content).not.toContain("\r\n");

    if (process.platform !== "win32") {
      const info = await stat(hookPath);
      expect(info.mode & 0o111).not.toBe(0);
    }

    // Status after install
    const afterInstall = await getHookStatus({ cwd: repo, silent: true });
    expect(afterInstall.isGitRepo).toBe(true);
    expect(afterInstall.installed).toBe(true);
    expect(afterInstall.active).toBe(true);
    expect(afterInstall.skipLint).toBe(false);

    // Idempotent second install
    const second = await installHook({ cwd: repo, silent: true });
    expect(second.action).toBe("already-installed");
    const contentAfterSecond = await readFile(hookPath, "utf8");
    expect(contentAfterSecond).toBe(content);

    // --force with --skip-lint updates the managed block
    const updated = await installHook({
      cwd: repo,
      force: true,
      skipLint: true,
      silent: true,
    });
    expect(updated.action).toBe("updated");
    const updatedContent = await readFile(hookPath, "utf8");
    expect(updatedContent).toContain("_sg_run scan");
    expect(updatedContent).not.toContain("_sg_run lint");

    const statusSkipLint = await getHookStatus({ cwd: repo, silent: true });
    expect(statusSkipLint.skipLint).toBe(true);

    // Uninstall removes file completely since nothing else remains
    const removed = await uninstallHook({ cwd: repo, silent: true });
    expect(removed.action).toBe("removed");
    expect(removed.deletedFile).toBe(true);
    expect(await pathExists(hookPath)).toBe(false);

    // Idempotent uninstall when already absent
    const removedAgain = await uninstallHook({ cwd: repo, silent: true });
    expect(removedAgain.action).toBe("not-installed");
  });

  it("preserves existing user pre-commit hook content on install and uninstall", async () => {
    const repo = await createMockRepo(true);
    const hookPath = path.join(repo, ".git", "hooks", "pre-commit");
    const existingHook = "#!/bin/sh\necho 'custom user pre-commit check'\n";
    await writeFile(hookPath, existingHook, "utf8");

    const installed = await installHook({ cwd: repo, silent: true });
    expect(installed.action).toBe("appended");

    const combined = await readFile(hookPath, "utf8");
    expect(combined).toContain("echo 'custom user pre-commit check'");
    expect(combined).toContain(HOOK_START_MARKER);
    expect(combined).toContain(HOOK_END_MARKER);

    // Uninstall should strip ONLY the managed block and preserve user hook
    const uninstalled = await uninstallHook({ cwd: repo, silent: true });
    expect(uninstalled.action).toBe("cleaned");
    expect(uninstalled.deletedFile).toBe(false);
    expect(await pathExists(hookPath)).toBe(true);

    const restored = await readFile(hookPath, "utf8");
    expect(restored).toContain("echo 'custom user pre-commit check'");
    expect(restored).not.toContain(HOOK_START_MARKER);
    expect(restored).not.toContain(HOOK_END_MARKER);
  });

  it("handles missing .git gracefully across install, uninstall, and status", async () => {
    const nonRepo = await createMockRepo(false);

    await expect(
      installHook({ cwd: nonRepo, silent: true })
    ).rejects.toThrow(/Not a Git repository/i);

    await expect(
      uninstallHook({ cwd: nonRepo, silent: true })
    ).rejects.toThrow(/Not a Git repository/i);

    const status = await getHookStatus({ cwd: nonRepo, silent: true });
    expect(status.isGitRepo).toBe(false);
    expect(status.installed).toBe(false);
    expect(status.active).toBe(false);
  });

  it("supports git worktree .git pointer files and custom sourceDir from skillguard.json", async () => {
    const root = await createMockRepo(false);
    const actualGitDir = path.join(root, "real-git-dir");
    await mkdir(path.join(actualGitDir, "hooks"), { recursive: true });

    const worktree = path.join(root, "worktree");
    await mkdir(worktree, { recursive: true });
    await writeFile(
      path.join(worktree, ".git"),
      `gitdir: ${actualGitDir}\n`,
      "utf8"
    );
    await writeFile(
      path.join(worktree, "skillguard.json"),
      JSON.stringify({ sourceDir: "custom-skills", agents: ["claude"] }),
      "utf8"
    );

    const installed = await installHook({ cwd: worktree, silent: true });
    expect(installed.action).toBe("installed");
    expect(installed.skillsDir).toBe("custom-skills");
    expect(realPath(installed.hookPath)).toBe(
      realPath(path.join(actualGitDir, "hooks", "pre-commit"))
    );

    const content = await readFile(installed.hookPath, "utf8");
    expect(content).toContain("_sg_dir='custom-skills'");
  });

  it("backs up an existing unmanaged pre-commit hook to pre-commit.bak (numbered if needed) before --force overwrite", async () => {
    const repo = await createMockRepo(true);
    const hookPath = path.join(repo, ".git", "hooks", "pre-commit");
    await writeFile(hookPath, "#!/bin/sh\necho 'user hook v1'\n", "utf8");

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const firstForce = await installHook({ cwd: repo, force: true });
    expect(firstForce.action).toBe("installed");
    expect(realPath(firstForce.backupPath!)).toBe(
      realPath(path.join(repo, ".git", "hooks", "pre-commit.bak"))
    );
    expect(await readFile(firstForce.backupPath!, "utf8")).toContain(
      "user hook v1"
    );
    expect(
      logSpy.mock.calls.some((args) =>
        String(args[0]).includes("pre-commit.bak")
      )
    ).toBe(true);

    // Replace hook again with another unmanaged script and --force -> numbered backup pre-commit.bak.1
    await writeFile(hookPath, "#!/bin/sh\necho 'user hook v2'\n", "utf8");
    const secondForce = await installHook({
      cwd: repo,
      force: true,
      silent: true,
    });
    expect(realPath(secondForce.backupPath!)).toBe(
      realPath(path.join(repo, ".git", "hooks", "pre-commit.bak.1"))
    );
    expect(
      await readFile(path.join(repo, ".git", "hooks", "pre-commit.bak"), "utf8")
    ).toContain("user hook v1");
    expect(await readFile(secondForce.backupPath!, "utf8")).toContain(
      "user hook v2"
    );
  });

  it("extracts staged index contents into a temp dir and audits changed skills even outside sourceDir", () => {
    const block = buildManagedHookBlock({ skillsDir: ".skills" });

    // Must extract staged (index) files into a temporary directory rather than scanning working tree
    expect(block).toContain("mktemp -d");
    expect(block).toContain("git checkout-index");
    expect(block).toContain("git ls-files --cached");
    // Must pass the staged target directory to scan and lint (not bare `_sg_run scan` on working tree)
    expect(block).toMatch(/_sg_run scan "\$_sg_target"/);
    expect(block).toMatch(/_sg_run lint "\$_sg_target"/);
    // Must clean up the temporary directory
    expect(block).toContain('rm -rf "$_sg_tmp"');

    // With skipLint: true, lint must be omitted while scan still targets $_sg_target
    const scanOnlyBlock = buildManagedHookBlock({
      skillsDir: ".skills",
      skipLint: true,
    });
    expect(scanOnlyBlock).toMatch(/_sg_run scan "\$_sg_target"/);
    expect(scanOnlyBlock).not.toContain("_sg_run lint");
  });

  it(
    "respects git core.hooksPath (e.g. Husky) and real git worktree common hooks dir",
    async () => {
      // 1. core.hooksPath (Husky)
      const huskyRepo = await createMockRepo(false);
      await execFileAsync("git", ["init"], { cwd: huskyRepo });
      await execFileAsync("git", ["config", "core.hooksPath", ".husky"], {
        cwd: huskyRepo,
      });

      const huskyInstall = await installHook({ cwd: huskyRepo, silent: true });
      expect(realPath(huskyInstall.hookPath)).toBe(
        realPath(path.resolve(huskyRepo, ".husky", "pre-commit"))
      );
      expect(await pathExists(path.join(huskyRepo, ".husky", "pre-commit"))).toBe(
        true
      );

      // 2. Real git worktree -> hooks must go to the main repo's common .git/hooks
      const mainRepo = await createMockRepo(false);
      await execFileAsync("git", ["init"], { cwd: mainRepo });
      await execFileAsync("git", ["config", "user.email", "test@example.com"], {
        cwd: mainRepo,
      });
      await execFileAsync("git", ["config", "user.name", "Test User"], {
        cwd: mainRepo,
      });
      await writeFile(path.join(mainRepo, "README.md"), "init\n", "utf8");
      await execFileAsync("git", ["add", "README.md"], { cwd: mainRepo });
      await execFileAsync("git", ["commit", "--no-gpg-sign", "-m", "init"], {
        cwd: mainRepo,
      });

      const wtParent = await createMockRepo(false);
      const wtDir = path.join(wtParent, "wt-branch");
      await execFileAsync("git", ["worktree", "add", "-b", "wt-test", wtDir], {
        cwd: mainRepo,
      });

      const wtInstall = await installHook({ cwd: wtDir, silent: true });
      expect(realPath(wtInstall.hookPath)).toBe(
        realPath(path.resolve(mainRepo, ".git", "hooks", "pre-commit"))
      );
    },
    15_000
  );

  it("inserts managed block after shebang (before exit 0) and refuses non-shell hooks", async () => {
    // 1. Existing shell hook with exit 0 -> block must appear after shebang and BEFORE exit 0
    const repo = await createMockRepo(true);
    const hookPath = path.join(repo, ".git", "hooks", "pre-commit");
    await writeFile(
      hookPath,
      "#!/bin/sh\necho 'running user checks'\nexit 0\n",
      "utf8"
    );

    await installHook({ cwd: repo, silent: true });
    const content = await readFile(hookPath, "utf8");
    const shebangIdx = content.indexOf("#!/bin/sh");
    const blockIdx = content.indexOf(HOOK_START_MARKER);
    const exitIdx = content.indexOf("exit 0");
    expect(shebangIdx).toBe(0);
    expect(blockIdx).toBeGreaterThan(shebangIdx);
    expect(blockIdx).toBeLessThan(exitIdx);

    // 2. Non-shell (Python) hook -> must stop with clear explanation and preserve file untouched
    const pyRepo = await createMockRepo(true);
    const pyHookPath = path.join(pyRepo, ".git", "hooks", "pre-commit");
    const pyScript = "#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n";
    await writeFile(pyHookPath, pyScript, "utf8");

    await expect(
      installHook({ cwd: pyRepo, silent: true })
    ).rejects.toThrow(/non-shell|python3/i);
    expect(await readFile(pyHookPath, "utf8")).toBe(pyScript);

    // 3. UTF-8 BOM-prefixed non-shell hook must also be refused
    const bomPyRepo = await createMockRepo(true);
    const bomPyHookPath = path.join(bomPyRepo, ".git", "hooks", "pre-commit");
    const bomPyScript = "\uFEFF#!/usr/bin/env python3\nimport sys\nsys.exit(0)\n";
    await writeFile(bomPyHookPath, bomPyScript, "utf8");

    await expect(
      installHook({ cwd: bomPyRepo, silent: true })
    ).rejects.toThrow(/non-shell|python3/i);
    expect(await readFile(bomPyHookPath, "utf8")).toBe(bomPyScript);
  });

  it("supports --no-ignore in hook install and buildManagedHookBlock", async () => {
    const strictBlock = buildManagedHookBlock({
      skillsDir: ".skills",
      noIgnore: true,
    });
    expect(strictBlock).toContain('_sg_run scan --no-ignore "$_sg_target"');

    const repo = await createMockRepo(true);
    const res = await installHook({
      cwd: repo,
      noIgnore: true,
      silent: true,
    });
    expect(res.noIgnore).toBe(true);
    const content = await readFile(res.hookPath, "utf8");
    expect(content).toContain("--no-ignore");
  });
});
