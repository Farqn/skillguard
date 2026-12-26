import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { initSkill } from "../src/commands/init.js";
import { CONFIG_FILENAME, CONFIG_SCHEMA_URL, loadConfig } from "../src/registry.js";

const tempDirs: string[] = [];

async function createTempDir(): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), "skillguard-schema-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true }))
  );
});

describe("skillguard.json JSON Schema", () => {
  it("is valid Draft-07 JSON Schema covering all configuration keys and constraints", async () => {
    const repoRoot = path.resolve(import.meta.dirname, "..");
    const schemaPath = path.join(repoRoot, "schemas", "skillguard.schema.json");
    const raw = await readFile(schemaPath, "utf8");
    const schema = JSON.parse(raw) as {
      $schema: string;
      $id: string;
      type: string;
      properties: Record<
        string,
        {
          properties?: Record<
            string,
            {
              enum?: string[];
              items?: {
                enum?: string[];
                required?: string[];
                properties?: Record<string, { maxLength?: number; enum?: string[] }>;
              };
            }
          >;
          items?: { enum?: string[] };
          enum?: string[];
        }
      >;
    };

    expect(schema.$schema).toBe("http://json-schema.org/draft-07/schema#");
    expect(schema.$id).toBe(CONFIG_SCHEMA_URL);
    expect(schema.type).toBe("object");

    const topKeys = Object.keys(schema.properties);
    for (const key of [
      "$schema",
      "source",
      "sourceDir",
      "agents",
      "mode",
      "includeOptionalDirs",
      "scan",
      "budget",
    ]) {
      expect(topKeys).toContain(key);
    }

    // Agents enum coverage
    const agentEnum = schema.properties["agents"]?.items?.enum ?? [];
    for (const agent of [
      "antigravity",
      "claude",
      "cursor",
      "codex",
      "windsurf",
      "copilot",
    ]) {
      expect(agentEnum).toContain(agent);
    }

    // Scan sub-keys
    const scanProps = schema.properties["scan"]?.properties ?? {};
    expect(Object.keys(scanProps)).toEqual(
      expect.arrayContaining([
        "failOn",
        "ignoreRules",
        "ignorePaths",
        "customRules",
      ])
    );
    expect(scanProps["failOn"]?.enum).toEqual([
      "critical",
      "high",
      "medium",
      "low",
    ]);

    const customRuleItem = scanProps["customRules"]?.items;
    expect(customRuleItem?.required).toEqual([
      "id",
      "severity",
      "title",
      "pattern",
    ]);
    expect(Object.keys(customRuleItem?.properties ?? {})).toEqual(
      expect.arrayContaining([
        "id",
        "severity",
        "title",
        "message",
        "pattern",
        "flags",
        "fileTypes",
      ])
    );
    expect(customRuleItem?.properties?.["pattern"]?.maxLength).toBe(500);

    // Budget sub-keys
    const budgetProps = schema.properties["budget"]?.properties ?? {};
    expect(Object.keys(budgetProps)).toEqual(
      expect.arrayContaining(["maxMetadataTokens", "maxSkillTokens"])
    );
  });

  it("writes $schema into newly generated skillguard.json via skillguard init", async () => {
    const cwd = await createTempDir();

    await initSkill("schema-check", { cwd, silent: true });

    const configRaw = await readFile(path.join(cwd, "skillguard.json"), "utf8");
    const parsed = JSON.parse(configRaw) as {
      $schema?: string;
      sourceDir?: string;
      agents?: string[];
    };

    expect(parsed.$schema).toBe(CONFIG_SCHEMA_URL);
    expect(parsed.sourceDir).toBe(".skills");
    expect(Array.isArray(parsed.agents)).toBe(true);
  });

  it("rejects non-object JSON values in skillguard.json cleanly", async () => {
    const cwd = await createTempDir();

    for (const invalidJson of ["null", "[]", '"string"', "42"]) {
      await writeFile(path.join(cwd, CONFIG_FILENAME), invalidJson, "utf8");
      await expect(loadConfig(cwd)).rejects.toThrow(/Expected a JSON object/i);
    }
  });
});
