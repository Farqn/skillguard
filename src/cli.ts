import { Command } from "commander";
import pc from "picocolors";
import { addSkills } from "./commands/add.js";
import { budgetDirectory } from "./commands/budget.js";
import { runDoctor } from "./commands/doctor.js";
import { getHookStatus, installHook, uninstallHook } from "./commands/hook.js";
import { importSkills } from "./commands/import.js";
import { initSkill } from "./commands/init.js";
import { lintDirectory } from "./commands/lint.js";
import { lockSkills, verifySkills } from "./commands/lock.js";
import { createNewSkill } from "./commands/new.js";
import { removeSkill } from "./commands/remove.js";
import { scanDirectory } from "./commands/scan.js";
import { checkStatus } from "./commands/status.js";
import { syncSkills } from "./commands/sync.js";
import { updateSkills } from "./commands/update.js";
import { watchSkills } from "./commands/watch.js";
import { ALL_AGENT_IDS } from "./registry.js";
import { ICONS } from "./utils/icons.js";
import { SKILLGUARD_VERSION } from "./version.js";

const program = new Command();

program
  .name("skillguard")
  .description(
    "Manage, sync, lint, and audit AI coding agent skills (SKILL.md) across multiple coding agents."
  )
  .version(SKILLGUARD_VERSION);

program
  .command("add")
  .description(
    "Safely stage, scan, lint, budget, and install skills from GitHub, Git URL, or local directory"
  )
  .argument("<source>", "GitHub repo (owner/repo), Git URL, or local directory path")
  .option("--skill <name>", "Install only a specific skill from the source")
  .option("--all", "Install all discovered skills from the source")
  .option("-d, --dest <dir>", "Destination skills directory (default: sourceDir from config or .skills)")
  .option(
    "--fail-on <severity>",
    "Block install if findings meet or exceed severity (critical, high, medium, low; default: high or config)"
  )
  .option("-f, --force", "Bypass the security gate even when blocking findings are detected")
  .option("--overwrite", "Overwrite existing skill directories in the destination")
  .option("--dry-run", "Stage, audit, and print report without writing anything")
  .option("--sync", "Run skillguard sync immediately after installing")
  .option("--lock", "Update skillguard.lock.json with installed skill hashes and provenance")
  .option("--json", "Output staging audit and install report as JSON")
  .action(
    async (
      source: string,
      opts: {
        skill?: string;
        all?: boolean;
        dest?: string;
        failOn?: string;
        force?: boolean;
        overwrite?: boolean;
        dryRun?: boolean;
        sync?: boolean;
        lock?: boolean;
        json?: boolean;
      }
    ) => {
      const summary = await addSkills(source, {
        skill: opts.skill,
        all: opts.all,
        dest: opts.dest,
        failOn: opts.failOn,
        force: opts.force,
        overwrite: opts.overwrite,
        dryRun: opts.dryRun,
        sync: opts.sync,
        lock: opts.lock,
        json: opts.json,
      });
      if (summary.shouldFail) {
        process.exitCode = 1;
      }
    }
  );

program
  .command("update")
  .description(
    "Safely check, audit, and update skills from their recorded upstream source provenance"
  )
  .argument("[skill]", "Specific skill name to update (omit to check all tracked skills)")
  .option("--dry-run", "Stage, diff, and audit upstream updates without writing files")
  .option("-f, --force", "Bypass the security gate even when blocking findings are detected")
  .option(
    "--overwrite-local",
    "Overwrite locally modified skills whose on-disk integrity differs from the lockfile"
  )
  .option(
    "--fail-on <level>",
    "Abort updating a skill if findings meet or exceed severity (critical, high, medium, low; default: high or config)"
  )
  .option("--sync", "Run skillguard sync immediately after updating")
  .option("--lockfile <path>", "Path to lockfile (default: skillguard.lock.json)")
  .option("-d, --dest <dir>", "Destination skills directory (default: sourceDir from config or .skills)")
  .option("--json", "Output update audit and diff report as JSON")
  .action(
    async (
      skill: string | undefined,
      opts: {
        dryRun?: boolean;
        force?: boolean;
        overwriteLocal?: boolean;
        failOn?: string;
        sync?: boolean;
        lockfile?: string;
        dest?: string;
        json?: boolean;
      }
    ) => {
      const summary = await updateSkills(skill, {
        dryRun: opts.dryRun,
        force: opts.force,
        overwriteLocal: opts.overwriteLocal,
        failOn: opts.failOn,
        sync: opts.sync,
        lockfile: opts.lockfile,
        dest: opts.dest,
        json: opts.json,
      });
      if (summary.shouldFail) {
        process.exitCode = 1;
      }
    }
  );

program
  .command("remove")
  .alias("rm")
  .description(
    "Cleanly remove a skill from .skills/, synced agent directories, and skillguard.lock.json"
  )
  .argument("<skill>", "Skill name to remove from the canonical skills directory")
  .option("--dry-run", "Preview removal actions without modifying files")
  .option("--keep-lock", "Do not prune the skill entry from skillguard.lock.json")
  .option("-d, --dest <dir>", "Canonical skills directory (default: sourceDir from config or .skills)")
  .option("--lockfile <path>", "Path to lockfile (default: skillguard.lock.json)")
  .option("--json", "Output removal summary as JSON")
  .action(
    async (
      skill: string,
      opts: {
        dryRun?: boolean;
        keepLock?: boolean;
        dest?: string;
        lockfile?: string;
        json?: boolean;
      }
    ) => {
      await removeSkill(skill, {
        dryRun: opts.dryRun,
        keepLock: opts.keepLock,
        dest: opts.dest,
        lockfile: opts.lockfile,
        json: opts.json,
      });
    }
  );

program
  .command("doctor")
  .description(
    "Run a unified workspace health check across config, scan, lint, budget, lockfile, sync, and Git hook"
  )
  .argument("[dir]", "Directory containing skills (default: sourceDir from config or .skills)")
  .option("--strict", "Fail if configured token budget thresholds in skillguard.json are exceeded")
  .option("--lockfile <path>", "Path to lockfile (default: skillguard.lock.json)")
  .option("--no-fail", "Always exit with code 0 even when hard errors are detected")
  .option("--json", "Output unified health check report as JSON")
  .action(
    async (
      dir: string | undefined,
      opts: {
        strict?: boolean;
        lockfile?: string;
        fail?: boolean;
        json?: boolean;
      }
    ) => {
      const summary = await runDoctor(dir, {
        strict: opts.strict,
        lockfile: opts.lockfile,
        noFail: opts.fail === false,
        json: opts.json,
      });
      if (summary.shouldFail) {
        process.exitCode = 1;
      }
    }
  );

program
  .command("import")
  .description(
    "Migrate existing unlinked skills from agent directories into the canonical .skills/ source"
  )
  .option("-d, --dest <dir>", "Destination canonical skills directory (default: sourceDir from config or .skills)")
  .option("--dry-run", "Preview import actions without writing to disk")
  .option("--overwrite", "Overwrite existing skills or resolve multi-agent conflicts")
  .option("--sync", "Run skillguard sync immediately after importing")
  .option("--json", "Output import summary as JSON")
  .action(
    async (opts: {
      dest?: string;
      dryRun?: boolean;
      overwrite?: boolean;
      sync?: boolean;
      json?: boolean;
    }) => {
      await importSkills({
        dest: opts.dest,
        dryRun: opts.dryRun,
        overwrite: opts.overwrite,
        sync: opts.sync,
        json: opts.json,
      });
    }
  );

program
  .command("new")
  .description(
    "Scaffold a new lint- and scan-clean skill inside the canonical skills directory"
  )
  .argument("<name>", "Skill name in strict lowercase kebab-case (1-64 chars, e.g. api-review)")
  .option("--description <text>", "Custom description for SKILL.md frontmatter")
  .option("--with-scripts", "Create a starter scripts/run.mjs helper template")
  .option("--with-references", "Create a starter references/guide.md template")
  .option("-d, --dest <dir>", "Override canonical skills directory (default: sourceDir from config or .skills)")
  .option("--sync", "Run skillguard sync automatically after creating the skill")
  .option("-f, --force", "Overwrite an existing skill folder")
  .option("--json", "Output scaffold summary as JSON")
  .action(
    async (
      name: string,
      opts: {
        description?: string;
        withScripts?: boolean;
        withReferences?: boolean;
        dest?: string;
        sync?: boolean;
        force?: boolean;
        json?: boolean;
      }
    ) => {
      await createNewSkill(name, {
        description: opts.description,
        withScripts: opts.withScripts,
        withReferences: opts.withReferences,
        dest: opts.dest,
        sync: opts.sync,
        force: opts.force,
        json: opts.json,
      });
    }
  );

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
  .option(
    "--overwrite",
    "Back up and replace conflicting unmanaged or locally modified target directories"
  )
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
      overwrite?: boolean;
      dryRun?: boolean;
      clean?: boolean;
    }) => {
      const summary = await syncSkills({
        source: opts.source,
        agents: opts.agents ? [opts.agents] : undefined,
        all: opts.all,
        includeOptional: opts.includeOptional,
        copy: opts.copy,
        overwrite: opts.overwrite,
        dryRun: opts.dryRun,
        clean: opts.clean,
      });
      if (summary.totals.conflicts > 0) {
        process.exitCode = 1;
      }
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
  .command("lock")
  .description(
    "Generate or update cryptographic integrity lockfile (skillguard.lock.json)"
  )
  .argument("[dir]", "Directory containing skills (default: sourceDir from config or .skills)")
  .option("--lockfile <path>", "Path to lockfile (default: skillguard.lock.json)")
  .option("--check", "Verify skills against the lockfile without writing (alias for verify)")
  .option("--json", "Output lock summary as JSON")
  .action(
    async (
      dir: string | undefined,
      opts: { lockfile?: string; check?: boolean; json?: boolean }
    ) => {
      const summary = await lockSkills(dir, {
        lockfile: opts.lockfile,
        check: opts.check,
        json: opts.json,
      });
      if (summary.shouldFail) {
        process.exitCode = 1;
      }
    }
  );

program
  .command("verify")
  .description(
    "Verify skills on disk against the cryptographic integrity lockfile"
  )
  .argument("[dir]", "Directory containing skills (default: sourceDir from config or .skills)")
  .option("--lockfile <path>", "Path to lockfile (default: skillguard.lock.json)")
  .option("--json", "Output verification report as JSON")
  .action(
    async (
      dir: string | undefined,
      opts: { lockfile?: string; json?: boolean }
    ) => {
      const summary = await verifySkills(dir, {
        lockfile: opts.lockfile,
        json: opts.json,
      });
      if (summary.shouldFail) {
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
    "Exit with code 1 if findings meet or exceed severity (critical, high, medium, low; default: high or config)"
  )
  .option(
    "-f, --format <format>",
    "Output format: text, json, sarif, or markdown (default: text)"
  )
  .option(
    "-o, --output <file>",
    "Write scan report to a file (e.g. skillguard.sarif)"
  )
  .option("--json", "Output security scan report as JSON (alias for --format json)")
  .option(
    "--no-ignore",
    "Ignore inline skillguard-ignore directives for strict CI audits"
  )
  .action(
    async (
      dir: string | undefined,
      opts: {
        failOn?: string;
        format?: string;
        output?: string;
        json?: boolean;
        ignore?: boolean;
      }
    ) => {
      const summary = await scanDirectory(dir, {
        failOn: opts.failOn,
        format: opts.format,
        output: opts.output,
        json: opts.json,
        ignoreInlineDirectives: opts.ignore === false,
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
  .option("--strict", "Exit with code 1 if configured budget thresholds in skillguard.json are exceeded")
  .option("--json", "Output token budget report as JSON")
  .action(
    async (
      dir: string | undefined,
      opts: { strict?: boolean; json?: boolean }
    ) => {
      const summary = await budgetDirectory(dir, {
        strict: opts.strict,
        json: opts.json,
      });
      if (summary.shouldFail) {
        process.exitCode = 1;
      }
    }
  );

const hookCommand = program
  .command("hook")
  .description("Manage Git pre-commit hooks for automatic skill auditing");

hookCommand
  .command("install")
  .description("Install a managed skillguard pre-commit hook into .git/hooks")
  .option("--skip-lint", "Only run skillguard scan in the hook (skip lint)")
  .option(
    "--no-ignore",
    "Ignore inline skillguard-ignore directives during pre-commit scans"
  )
  .option(
    "-f, --force",
    "Overwrite an existing pre-commit hook (after creating a backup) or refresh the managed block"
  )
  .action(
    async (opts: {
      skipLint?: boolean;
      ignore?: boolean;
      force?: boolean;
    }) => {
      await installHook({
        skipLint: opts.skipLint,
        noIgnore: opts.ignore === false,
        force: opts.force,
      });
    }
  );

hookCommand
  .command("uninstall")
  .description("Remove the managed skillguard block from .git/hooks/pre-commit")
  .action(async () => {
    await uninstallHook();
  });

hookCommand
  .command("status")
  .description("Show whether the Git pre-commit hook is installed and active")
  .option("--json", "Output hook status as JSON")
  .action(async (opts: { json?: boolean }) => {
    await getHookStatus({ json: opts.json });
  });

program
  .command("watch")
  .description(
    "Watch the skills directory and run scan, lint, and sync on file changes"
  )
  .argument("[dir]", "Directory containing skills (default: sourceDir from config or .skills)")
  .option("-s, --source <dir>", "Source skills directory (overrides skillguard.json)")
  .option(
    "--fail-on <severity>",
    "Severity threshold for scan reporting (critical, high, medium, low)"
  )
  .option(
    "--no-ignore",
    "Ignore inline skillguard-ignore directives during watch scans"
  )
  .option("--no-sync", "Disable automatic skillguard sync after changes")
  .option(
    "-a, --agents <list>",
    `Comma-separated target agents for sync (${ALL_AGENT_IDS.join(", ")})`
  )
  .option("--all", "Sync to all supported coding agents")
  .option(
    "--include-optional",
    "Also sync optional secondary directories during watch"
  )
  .option("--copy", "Copy files instead of creating symlinks/junctions during sync")
  .option("--clean", "Remove stale synced links during sync")
  .option("--debounce <ms>", "Debounce delay in milliseconds (default: 250)")
  .action(
    async (
      dir: string | undefined,
      opts: {
        source?: string;
        failOn?: string;
        ignore?: boolean;
        sync?: boolean;
        agents?: string;
        all?: boolean;
        includeOptional?: boolean;
        copy?: boolean;
        clean?: boolean;
        debounce?: string;
      }
    ) => {
      let debounceMs: number | undefined;
      if (opts.debounce !== undefined) {
        const parsed = Number(opts.debounce);
        if (!Number.isFinite(parsed) || parsed < 0) {
          throw new Error(
            `Invalid --debounce value "${opts.debounce}". Expected a non-negative number of milliseconds.`
          );
        }
        debounceMs = parsed;
      }

      await watchSkills(dir, {
        source: opts.source,
        failOn: opts.failOn,
        ignoreInlineDirectives: opts.ignore === false,
        sync: opts.sync,
        agents: opts.agents ? [opts.agents] : undefined,
        all: opts.all,
        includeOptional: opts.includeOptional,
        copy: opts.copy,
        clean: opts.clean,
        debounceMs,
      });
    }
  );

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
