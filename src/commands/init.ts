import { writeFile } from "node:fs/promises";
import path from "node:path";
import pc from "picocolors";
import { isValidKebabCase, SKILL_FILENAME } from "../parser.js";
import { loadConfig, writeDefaultConfig } from "../registry.js";
import { ensureDir, pathExists } from "../utils/fs.js";
import { ICONS } from "../utils/icons.js";

export interface InitOptions {
  cwd?: string;
  dir?: string;
  withScripts?: boolean;
  force?: boolean;
  silent?: boolean;
}

export interface InitResult {
  skillName: string;
  skillDir: string;
  skillFile: string;
  createdFiles: string[];
  configCreated: boolean;
  configPath: string;
}

function buildSkillTemplate(skillName: string, withScripts: boolean): string {
  const title = skillName
    .split("-")
    .map((part) => (part.length > 0 ? part[0]!.toUpperCase() + part.slice(1) : ""))
    .join(" ");

  const resourcesSection = withScripts
    ? `
## Resources

- Review detailed guidance in [references/guide.md](references/guide.md).
- Run the helper script in [scripts/helper.mjs](scripts/helper.mjs) when automation is needed.
`
    : "";

  return `---
name: ${skillName}
description: Concise, actionable description of what ${skillName} does and when the coding agent should trigger it.
license: MIT
compatibility: Designed for AI coding agents supporting the Agent Skills specification
metadata:
  author: your-name
  version: "1.0.0"
---

# ${title}

## When to use

Use this skill when working on tasks related to **${skillName}**.

## Instructions

1. Inspect the relevant project files and confirm the scope of the request.
2. Follow repository conventions, coding standards, and existing patterns.
3. Verify all changes with automated tests or checks before finishing.
${resourcesSection}`;
}

const HELPER_SCRIPT_TEMPLATE = `#!/usr/bin/env node
/**
 * Example helper script for this skill.
 * Execute via: node scripts/helper.mjs
 */

console.log("Helper script executed successfully.");
`;

const REFERENCE_GUIDE_TEMPLATE = `# Reference Guide

Add extended checklists, architecture notes, API references, or domain rules here
so that \`SKILL.md\` stays concise and well within the token budget.
`;

export async function initSkill(
  skillName: string,
  options: InitOptions = {}
): Promise<InitResult> {
  const cwd = path.resolve(options.cwd ?? process.cwd());

  if (!isValidKebabCase(skillName)) {
    throw new Error(
      `Invalid skill name "${skillName}". Skill names must be strict kebab-case (lowercase letters, digits, single hyphens, 1-64 characters), e.g. "pr-code-review".`
    );
  }

  const loaded = await loadConfig(cwd);
  const sourceDirRel = options.dir ?? loaded.config.sourceDir;
  const sourceDirAbs = path.resolve(cwd, sourceDirRel);
  const skillDir = path.join(sourceDirAbs, skillName);
  const skillFile = path.join(skillDir, SKILL_FILENAME);

  if ((await pathExists(skillFile)) && !options.force) {
    throw new Error(
      `Skill "${skillName}" already exists at ${path.relative(cwd, skillFile).replace(/\\/g, "/")}. Pass --force to overwrite.`
    );
  }

  await ensureDir(skillDir);
  const createdFiles: string[] = [];

  await writeFile(
    skillFile,
    buildSkillTemplate(skillName, Boolean(options.withScripts)),
    "utf8"
  );
  createdFiles.push(skillFile);

  if (options.withScripts) {
    const scriptsDir = path.join(skillDir, "scripts");
    const referencesDir = path.join(skillDir, "references");
    await ensureDir(scriptsDir);
    await ensureDir(referencesDir);

    const helperFile = path.join(scriptsDir, "helper.mjs");
    const guideFile = path.join(referencesDir, "guide.md");

    await writeFile(helperFile, HELPER_SCRIPT_TEMPLATE, "utf8");
    await writeFile(guideFile, REFERENCE_GUIDE_TEMPLATE, "utf8");
    createdFiles.push(helperFile, guideFile);
  }

  const { configPath, created: configCreated } = await writeDefaultConfig(cwd, {
    sourceDir: sourceDirRel,
  });

  if (!options.silent) {
    console.log();
    console.log(
      `${ICONS.success} Scaffolded skill ${pc.bold(pc.cyan(skillName))}`
    );
    console.log();

    for (const file of createdFiles) {
      const rel = path.relative(cwd, file).replace(/\\/g, "/");
      console.log(`  ${pc.green("+")} ${rel}`);
    }

    if (configCreated) {
      const relConfig = path.relative(cwd, configPath).replace(/\\/g, "/");
      console.log(`  ${pc.green("+")} ${relConfig} ${pc.dim("(default config)")}`);
    }

    console.log();
    console.log(pc.dim("Next steps:"));
    console.log(
      `  1. Edit ${pc.cyan(path.relative(cwd, skillFile).replace(/\\/g, "/"))} with your skill instructions.`
    );
    console.log(`  2. Run ${pc.cyan("skillguard lint")} to validate against the spec.`);
    console.log(`  3. Run ${pc.cyan("skillguard sync")} to link across your agents.`);
    console.log();
  }

  return {
    skillName,
    skillDir,
    skillFile,
    createdFiles,
    configCreated,
    configPath,
  };
}
