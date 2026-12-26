import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { budgetDirectory, renderBudgetTable } from "../src/commands/budget.js";
import { classifyBudgetStatus, estimateTokens } from "../src/utils/tokens.js";

const tempDirs: string[] = [];

async function createTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "skillguard-budget-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  vi.restoreAllMocks();
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

// eslint-disable-next-line no-control-regex
const ANSI_REGEX = /\u001B\[[0-9;]*m/g;

describe("estimateTokens", () => {
  it("returns 0 for empty or whitespace-only text", () => {
    expect(estimateTokens("")).toBe(0);
    expect(estimateTokens("   \n\t  ")).toBe(0);
  });

  it("produces realistic token estimates for prose, YAML, and code", () => {
    const prose =
      "Use this skill whenever reviewing TypeScript pull requests for correctness, security, and maintainability.";
    const tokens = estimateTokens(prose);
    expect(tokens).toBeGreaterThanOrEqual(15);
    expect(tokens).toBeLessThanOrEqual(35);

    const yaml = "name: pr-code-review\ndescription: Structured code review checklist.\nlicense: MIT";
    expect(estimateTokens(yaml)).toBeGreaterThan(10);
  });
});

describe("classifyBudgetStatus", () => {
  it("classifies OK, HEAVY, and BLOATED accurately", () => {
    expect(classifyBudgetStatus(80, 400)).toBe("OK");
    expect(classifyBudgetStatus(250, 500)).toBe("HEAVY");
    expect(classifyBudgetStatus(100, 2000)).toBe("HEAVY");
    expect(classifyBudgetStatus(450, 900)).toBe("BLOATED");
    expect(classifyBudgetStatus(100, 4000)).toBe("BLOATED");
  });
});

describe("budgetDirectory & renderBudgetTable", () => {
  it("computes accurate totals and renders an aligned table for examples/", async () => {
    const repoRoot = path.resolve(import.meta.dirname, "..");
    const summary = await budgetDirectory("examples", {
      cwd: repoRoot,
      silent: true,
    });

    expect(summary.totalSkills).toBe(3);
    expect(summary.totals.metadataTokens).toBe(
      summary.skills.reduce((sum, s) => sum + s.metadataTokens, 0)
    );
    expect(summary.totals.bodyTokens).toBe(
      summary.skills.reduce((sum, s) => sum + s.bodyTokens, 0)
    );
    expect(summary.totals.totalTokens).toBe(
      summary.totals.metadataTokens + summary.totals.bodyTokens
    );

    const table = renderBudgetTable(summary);
    const visibleWidths = table
      .split("\n")
      .map((line) => line.replace(ANSI_REGEX, "").length);

    const firstWidth = visibleWidths[0];
    expect(firstWidth).toBeGreaterThan(40);
    for (const width of visibleWidths) {
      expect(width).toBe(firstWidth);
    }
  });

  it("reads budget thresholds from skillguard.json, warns when exceeded, and fails with --strict", async () => {
    const root = await createTempDir();
    const skillDir = path.join(root, ".skills", "verbose-skill");
    await mkdir(skillDir, { recursive: true });

    await writeFile(
      path.join(skillDir, "SKILL.md"),
      [
        "---",
        "name: verbose-skill",
        "description: A deliberately detailed skill description used to test configured budget thresholds.",
        "---",
        "",
        "# Verbose Skill",
        "This is a detailed body ".repeat(40),
      ].join("\n"),
      "utf8"
    );

    await writeFile(
      path.join(root, "skillguard.json"),
      JSON.stringify(
        {
          sourceDir: ".skills",
          budget: {
            maxMetadataTokens: 10,
            maxSkillTokens: 50,
          },
        },
        null,
        2
      ),
      "utf8"
    );

    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    const warnSummary = await budgetDirectory(undefined, { cwd: root });

    expect(warnSummary.exceeded).toBe(true);
    expect(warnSummary.shouldFail).toBe(false);
    expect(warnSummary.violations).toHaveLength(2);
    expect(
      logSpy.mock.calls.some((args) =>
        String(args[0]).includes("budget.maxMetadataTokens")
      )
    ).toBe(true);

    const strictSummary = await budgetDirectory(undefined, {
      cwd: root,
      strict: true,
      silent: true,
    });
    expect(strictSummary.exceeded).toBe(true);
    expect(strictSummary.shouldFail).toBe(true);
  });
});
