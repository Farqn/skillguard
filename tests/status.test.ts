import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { initSkill } from "../src/commands/init.js";
import { checkStatus, renderStatusTable } from "../src/commands/status.js";
import { syncSkills } from "../src/commands/sync.js";

// eslint-disable-next-line no-control-regex
const ANSI_REGEX = /\u001B\[[0-9;]*m/g;

const tempDirs: string[] = [];

async function createTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "skillguard-status-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("checkStatus & renderStatusTable", () => {
  it("reports NOT SYNCED, SYNCED, OUTDATED, and BROKEN accurately across agents", async () => {
    const cwd = await createTempDir();

    await initSkill("alpha-skill", { cwd, silent: true });
    await initSkill("beta-skill", { cwd, silent: true });

    // 1. Before any sync -> NOT SYNCED across all agents
    const initial = await checkStatus({ cwd, all: true, silent: true });
    expect(initial.sourceSkillsCount).toBe(2);
    expect(initial.targets).toHaveLength(6);
    expect(initial.overallStatus).toBe("NOT SYNCED");
    for (const row of initial.targets) {
      expect(row.status).toBe("NOT SYNCED");
      expect(row.synced).toBe(0);
      expect(row.missing).toBe(2);
      expect(row.staleOrBroken).toBe(0);
    }

    // Verify rendered table alignment (all rows share identical visible width)
    const table = renderStatusTable(initial);
    const widths = table
      .split("\n")
      .map((line) => line.replace(ANSI_REGEX, "").length);
    expect(widths[0]).toBeGreaterThan(50);
    for (const w of widths) {
      expect(w).toBe(widths[0]);
    }

    // 2. Sync claude (symlink/junction) and cursor (copy mode)
    const linkSync = await syncSkills({
      cwd,
      agents: ["claude"],
      silent: true,
    });
    await syncSkills({
      cwd,
      agents: ["cursor"],
      copy: true,
      silent: true,
    });

    const afterSync = await checkStatus({
      cwd,
      agents: ["claude,cursor,codex"],
      silent: true,
    });
    const claudeRow = afterSync.targets.find((t) => t.agentId === "claude");
    const cursorRow = afterSync.targets.find((t) => t.agentId === "cursor");
    const codexRow = afterSync.targets.find((t) => t.agentId === "codex");

    expect(claudeRow?.status).toBe("SYNCED");
    expect(claudeRow?.synced).toBe(2);
    expect(cursorRow?.status).toBe("SYNCED");
    expect(cursorRow?.synced).toBe(2);
    expect(codexRow?.status).toBe("NOT SYNCED");
    expect(afterSync.overallStatus).toBe("OUTDATED");

    // 3. Edit alpha-skill in source -> copy-mode cursor becomes OUTDATED, add gamma-skill -> claude becomes OUTDATED
    await writeFile(
      path.join(cwd, ".skills", "alpha-skill", "SKILL.md"),
      "---\nname: alpha-skill\ndescription: Updated description for drift detection testing.\n---\n\n# Updated\n",
      "utf8"
    );
    await initSkill("gamma-skill", { cwd, silent: true });

    const afterDrift = await checkStatus({
      cwd,
      agents: ["claude,cursor"],
      silent: true,
    });
    const claudeAfterAdd = afterDrift.targets.find(
      (t) => t.agentId === "claude"
    );
    const cursorAfterDrift = afterDrift.targets.find(
      (t) => t.agentId === "cursor"
    );

    expect(claudeAfterAdd?.status).toBe("OUTDATED");
    expect(claudeAfterAdd?.missing).toBe(1);
    expect(cursorAfterDrift?.status).toBe("OUTDATED");
    expect(cursorAfterDrift?.missing).toBe(1);
    expect(cursorAfterDrift?.stale).toBe(1);

    // 4. Delete beta-skill from source -> symlinked claude target now has a dangling link (BROKEN)
    await rm(path.join(cwd, ".skills", "beta-skill"), {
      recursive: true,
      force: true,
    });

    if (linkSync.totals.fallbacks === 0) {
      const afterDelete = await checkStatus({
        cwd,
        agents: ["claude"],
        silent: true,
      });
      expect(afterDelete.targets[0]?.status).toBe("BROKEN");
      expect(afterDelete.targets[0]?.broken).toBe(1);
      expect(afterDelete.overallStatus).toBe("BROKEN");
    }
  });

  it("outputs valid JSON when --json is passed", async () => {
    const cwd = await createTempDir();
    await initSkill("json-skill", { cwd, silent: true });

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    await checkStatus({ cwd, agents: ["antigravity,claude"], json: true });

    expect(logSpy).toHaveBeenCalledTimes(1);
    const parsed = JSON.parse(String(logSpy.mock.calls[0]?.[0])) as {
      sourceSkillsCount: number;
      targets: Array<{ agentId: string; status: string }>;
    };
    expect(parsed.sourceSkillsCount).toBe(1);
    expect(parsed.targets).toHaveLength(2);
    expect(parsed.targets[0]?.status).toBe("NOT SYNCED");
  });

  it("ignores OS metadata files (.DS_Store, Thumbs.db) when comparing copied skills", async () => {
    const cwd = await createTempDir();
    await initSkill("copy-skill", { cwd, silent: true });
    await syncSkills({ cwd, agents: ["cursor"], copy: true, silent: true });

    await writeFile(
      path.join(cwd, ".cursor", "skills", "copy-skill", ".DS_Store"),
      "junk",
      "utf8"
    );
    await writeFile(
      path.join(cwd, ".cursor", "skills", "copy-skill", "Thumbs.db"),
      "junk",
      "utf8"
    );

    const status = await checkStatus({ cwd, agents: ["cursor"], silent: true });
    expect(status.overallStatus).toBe("SYNCED");
    expect(status.targets[0]?.status).toBe("SYNCED");
  });
});
