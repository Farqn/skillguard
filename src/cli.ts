import { Command } from "commander";
import pc from "picocolors";
import pkg from "../package.json";
import { budgetDirectory } from "./commands/budget.js";
import { initSkill } from "./commands/init.js";
import { lintDirectory } from "./commands/lint.js";
import { scanDirectory } from "./commands/scan.js";
import { checkStatus } from "./commands/status.js";
import { syncSkills } from "./commands/sync.js";
import { ALL_AGENT_IDS } from "./registry.js";
import { ICONS } from "./utils/icons.js";

const program = new Command();

program
  .name("skillguard")
  .description(
    "Manage, sync, lint, and audit AI coding agent skills (SKILL.md) across multiple coding agents."
  )
  .version(pkg.version);

program
  .command("init")
  .description("Scaffold a new spec-compliant SKILL.md skill and default config")
  .argument("<skill-name>", "Skill name in strict kebab-case (e.g. pr-code-review)")
  .option("-d, --dir <path>", "Target source directory for skills (default: .skills)")
  .option("--with-scripts", "Also create scripts/ and references/ subdirectories")
  .option("-f, --force", "Overwrite if the skill already exists")
  .action(async (skillName: string, opts: { dir?: string; withScripts?: boolean; force?: boolean }) => {
    await initSkill(skillName, {
      dir: opts.dir,
      withScripts: opts.withScripts,
      force: opts.force,
    });
  });

program
  .command("sync")
  .description("Sync skills from the canonical source directory to target coding agents")
  .option("-s, --source <dir>", "Source skills directory (overrides skillguard.json)")
  .option(
    "-a, --agents <list>",
    `Comma-separated target agents (${ALL_AGENT_IDS.join(", ")})`
  )
  .option("--all", "Sync to all supported coding agents")
  .option(
    "--include-optional",
    "Also sync optional secondary directories (e.g. .agents/skills for Antigravity)"
  )
  .option("--copy", "Copy files instead of creating symlinks/junctions")
  .option("--dry-run", "Preview sync changes without writing to disk")
  .option(
    "--clean",
    "Remove stale synced links in target directories no longer present in source"
  )
  .action(
    async (opts: {
      source?: string;
      agents?: string;
      all?: boolean;
      includeOptional?: boolean;
      copy?: boolean;
      dryRun?: boolean;
      clean?: boolean;
    }) => {
      await syncSkills({
        source: opts.source,
        agents: opts.agents ? [opts.agents] : undefined,
        all: opts.all,
        includeOptional: opts.includeOptional,
        copy: opts.copy,
        dryRun: opts.dryRun,
        clean: opts.clean,
      });
    }
  );

program
  .command("lint")
  .description("Validate SKILL.md files against the open Agent Skills specification")
  .argument("[dir]", "Directory containing skills (default: sourceDir from config or .skills)")
  .option("--fix", "Automatically apply safe, non-destructive fixes")
  .option("--dry-run", "Preview auto-fixes without modifying files (use with --fix)")
  .option("--json", "Output lint diagnostics as JSON")
  .action(
    async (
      dir: string | undefined,
      opts: { fix?: boolean; dryRun?: boolean; json?: boolean }
    ) => {
      const summary = await lintDirectory(dir, {
        fix: opts.fix,
        dryRun: opts.dryRun,
        json: opts.json,
      });
      if (summary.errorCount > 0) {
        process.exitCode = 1;
      }
    }
  );

program
  .command("scan")
  .description(
    "Audit skills (SKILL.md, scripts/, references/) for security risks and prompt injection"
  )
  .argument("[dir]", "Directory containing skills (default: sourceDir from config or .skills)")
  .option(
    "--fail-on <severity>",
    "Exit with code 1 if findings meet or exceed severity (critical, high, medium, low)",
    "high"
  )
  .option("--json", "Output security scan report as JSON")
  .action(
    async (
      dir: string | undefined,
      opts: { failOn?: string; json?: boolean }
    ) => {
      const summary = await scanDirectory(dir, {
        failOn: opts.failOn,
        json: opts.json,
      });
      if (summary.shouldFail) {
        process.exitCode = 1;
      }
    }
  );

program
  .command("status")
  .description("Show sync health across configured target coding agent directories")
  .option("-s, --source <dir>", "Source skills directory (overrides skillguard.json)")
  .option(
    "-a, --agents <list>",
    `Comma-separated target agents (${ALL_AGENT_IDS.join(", ")})`
  )
  .option("--all", "Check all supported coding agents")
  .option(
    "--include-optional",
    "Also inspect optional secondary directories (e.g. .agents/skills for Antigravity)"
  )
  .option("--json", "Output sync status report as JSON")
  .action(
    async (opts: {
      source?: string;
      agents?: string;
      all?: boolean;
      includeOptional?: boolean;
      json?: boolean;
    }) => {
      await checkStatus({
        source: opts.source,
        agents: opts.agents ? [opts.agents] : undefined,
        all: opts.all,
        includeOptional: opts.includeOptional,
        json: opts.json,
      });
    }
  );

program
  .command("budget")
  .description("Estimate metadata and body token cost per skill")
  .argument("[dir]", "Directory containing skills (default: sourceDir from config or .skills)")
  .option("--json", "Output token budget report as JSON")
  .action(async (dir: string | undefined, opts: { json?: boolean }) => {
    await budgetDirectory(dir, { json: opts.json });
  });

async function main(): Promise<void> {
  try {
    await program.parseAsync(process.argv);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`${ICONS.error} ${pc.red("Error:")} ${message}`);
    if (process.env["DEBUG"] && err instanceof Error && err.stack) {
      console.error(pc.dim(err.stack));
    }
    process.exitCode = 1;
  }
}

void main();
