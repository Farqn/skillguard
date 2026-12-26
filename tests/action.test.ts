import { readFile } from "node:fs/promises";
import path from "node:path";
import { describe, expect, it } from "vitest";
import YAML from "yaml";

describe("action.yml GitHub Action configuration", () => {
  it("exposes a no-ignore input and forwards --no-ignore to skillguard scan when enabled", async () => {
    const repoRoot = path.resolve(import.meta.dirname, "..");
    const raw = await readFile(path.join(repoRoot, "action.yml"), "utf8");
    const action = YAML.parse(raw) as {
      inputs: Record<string, { description?: string; default?: string }>;
      runs: {
        steps: Array<{
          id?: string;
          name?: string;
          env?: Record<string, string>;
          run?: string;
        }>;
      };
    };

    expect(action.inputs["no-ignore"]).toBeDefined();
    expect(action.inputs["no-ignore"]?.default).toBe("false");

    const scanStep = action.runs.steps.find((s) => s.id === "scan");
    expect(scanStep).toBeDefined();
    expect(scanStep?.env?.["NO_IGNORE"]).toBe("${{ inputs.no-ignore }}");
    expect(scanStep?.run).toContain("--no-ignore");
  });
});
