import { writeFile } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import YAML from "yaml";
import { isValidKebabCase, SKILL_FILENAME } from "../parser.js";
import { loadConfig } from "../registry.js";
import { ensureDir, pathExists, removeEntry } from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";
import { syncSkills, type SyncSummary } from "./sync.js";

export interface NewSkillOptions {
  cwd?: string;
  description?: string;
  withScripts?: boolean;
  withReferences?: boolean;
  dest?: string;
  sync?: boolean;
  force?: boolean;
  json?: boolean;
  silent?: boolean;
}

export interface NewSkillResult {
  skill: string;
  destination: string;
  skillDir: string;
  skillFile: string;
  createdFiles: string[];
  overwritten: boolean;
  synced: boolean;
  syncSummary?: SyncSummary;
}

function validateNewSkillName(name: string): void {
  if (
    !name ||
    name.includes("/") ||
    name.includes("\\") ||
    name.includes("..") ||
    name.includes("\0")
  ) {
    throw new Error(
      `Invalid skill name "${name}". Path separators and traversal segments are not allowed; use strict lowercase kebab-case (1-64 chars, e.g. "pr-code-review").`
    );
  }

  if (!isValidKebabCase(name)) {
    throw new Error(
      `Invalid skill name "${name}". Skill names must match ^[a-z0-9]+(?:-[a-z0-9]+)*$ (lowercase kebab-case, 1-64 characters), e.g. "pr-code-review".`
    );
  }
}

function buildSkillMarkdown(
  skillName: string,
  description: string,
  withScripts: boolean,
  withReferences: boolean
): string {
  const title = skillName
    .split("-")
    .map((part) => (part.length > 0 ? part[0]!.toUpperCase() + part.slice(1) : ""))
    .join(" ");

  const frontmatter = YAML.stringify(
    {
      name: skillName,
      description,
      license: "MIT",
      metadata: {
        author: "your-name",
        version: "1.0.0",
      },
    },
    { indent: 2, lineWidth: 0 }
  )
    .replace(/\r\n/g, "\n")
    .trimEnd();

  const resourceItems: string[] = [];
  if (withReferences) {
    resourceItems.push(
      "- Review extended guidance and checklists in [references/guide.md](references/guide.md)."
    );
  }
  if (withScripts) {
    resourceItems.push(
      "- Execute the helper template in [scripts/run.mjs](scripts/run.mjs) when deterministic automation is helpful."
    );
  }

  const resourcesSection =
    resourceItems.length > 0
      ? `\n## Resources\n\n${resourceItems.join("\n")}\n`
      : "";

  return `---
${frontmatter}
---

# ${title}

## When to use

Use this skill when the task involves **${skillName}** workflows and requires consistent, repeatable execution.

## Instructions

1. Inspect the relevant repository files and confirm the exact scope of the request.
2. Apply existing project conventions, style guidelines, and safety checks.
3. Verify the outcome with automated tests or validation commands before finishing.
${resourcesSection}`;
}

function buildStarterScript(skillName: string): string {
  return `#!/usr/bin/env node
/**
 * Starter helper script for the "${skillName}" skill.
 * Run with: node scripts/run.mjs
 */

const args = process.argv.slice(2);
console.log(\`[${skillName}] helper ready\${args.length > 0 ? \`: \${args.join(" ")}\` : ""}\`);
`;
}

function buildStarterReference(skillName: string): string {
  const title = skillName
    .split("-")
    .map((part) => (part.length > 0 ? part[0]!.toUpperCase() + part.slice(1) : ""))
    .join(" ");

  return `# ${title} — Reference Guide

Keep detailed checklists, domain conventions, edge cases, and examples in this file so \`SKILL.md\` stays concise and within the token budget.

## Checklist

- Confirm inputs, constraints, and expected outputs before making changes.
- Keep edits focused, minimal, and consistent with surrounding code.
- Validate results before reporting completion.
`;
}

export async function createNewSkill(
  name: string,
  options: NewSkillOptions = {}
): Promise<NewSkillResult> {
  validateNewSkillName(name);

  let description: string;
  if (options.description !== undefined) {
    const trimmed = options.description.trim();
    if (trimmed.length === 0) {
      throw new Error(
        `Invalid --description value: description cannot be empty.`
      );
    }
    description = trimmed;
  } else {
    description = `Actionable workflow and guidelines for ${name} tasks. Use when the coding agent needs structured instructions for ${name}.`;
  }

  const cwd = path.resolve(options.cwd ?? process.cwd());
  const { config } = await loadConfig(cwd);
  const destRel = options.dest ?? config.sourceDir;
  const destAbs = path.resolve(cwd, destRel);
  const skillDir = path.resolve(destAbs, name);

  // Defense-in-depth containment check against path traversal
  const relFromDest = path.relative(destAbs, skillDir);
  if (
    !relFromDest ||
    relFromDest.startsWith("..") ||
    path.isAbsolute(relFromDest)
  ) {
    throw new Error(
      `Security violation: skill path for "${name}" escapes "${destRel}".`
    );
  }

  const existed = await pathExists(skillDir);
  if (existed && !options.force) {
    const relSkillDir = path.relative(cwd, skillDir).replace(/\\/g, "/");
    throw new Error(
      `Skill "${name}" already exists at ${relSkillDir}. Pass --force to overwrite.`
    );
  }

  if (existed && options.force) {
    await removeEntry(skillDir);
  }

  await ensureDir(skillDir);

  const withScripts = Boolean(options.withScripts);
  const withReferences = Boolean(options.withReferences);
  const createdFilesAbs: string[] = [];

  const skillFile = path.join(skillDir, SKILL_FILENAME);
  await writeFile(
    skillFile,
    buildSkillMarkdown(name, description, withScripts, withReferences),
    "utf8"
  );
  createdFilesAbs.push(skillFile);

  if (withScripts) {
    const scriptsDir = path.join(skillDir, "scripts");
    await ensureDir(scriptsDir);
    const scriptFile = path.join(scriptsDir, "run.mjs");
    await writeFile(scriptFile, buildStarterScript(name), "utf8");
    createdFilesAbs.push(scriptFile);
  }

  if (withReferences) {
    const referencesDir = path.join(skillDir, "references");
    await ensureDir(referencesDir);
    const guideFile = path.join(referencesDir, "guide.md");
    await writeFile(guideFile, buildStarterReference(name), "utf8");
    createdFilesAbs.push(guideFile);
  }

  let syncSummary: SyncSummary | undefined;
  if (options.sync) {
    syncSummary = await syncSkills({
      cwd,
      source: destRel,
      silent: Boolean(options.json || options.silent),
    });
  }

  const result: NewSkillResult = {
    skill: name,
    destination: destRel,
    skillDir: path.relative(cwd, skillDir).replace(/\\/g, "/"),
    skillFile: path.relative(cwd, skillFile).replace(/\\/g, "/"),
    createdFiles: createdFilesAbs.map((file) =>
      path.relative(cwd, file).replace(/\\/g, "/")
    ),
    overwritten: existed,
    synced: Boolean(options.sync),
    ...(syncSummary ? { syncSummary } : {}),
  };

  if (!options.silent) {
    if (options.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      printNewSkillSummary(result);
    }
  }

  return result;
}

function printNewSkillSummary(result: NewSkillResult): void {
  const actionLabel = result.overwritten ? "Recreated" : "Created";
  console.log();
  console.log(
    `${ICONS.success} ${actionLabel} skill ${pc.bold(pc.cyan(result.skill))} in ${pc.cyan(result.destination)}`
  );
  console.log();

  for (const rel of result.createdFiles) {
    console.log(`  ${pc.green("+")} ${rel}`);
  }

  console.log();
  console.log(
    `${ICONS.note} Next: edit ${pc.cyan(result.skillFile)}, then run ${pc.cyan("skillguard lint")} and ${pc.cyan("skillguard scan")}.`
  );
  if (!result.synced) {
    console.log(
      `${ICONS.note} Run ${pc.cyan("skillguard sync")} (or pass ${pc.cyan("--sync")}) to link across your agents.`
    );
  }
  console.log();
}
