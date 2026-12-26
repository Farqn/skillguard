# skillguard

[![CI](https://github.com/Farqn/skillguard/actions/workflows/ci.yml/badge.svg)](https://github.com/Farqn/skillguard/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/skillguard.svg)](https://www.npmjs.com/package/skillguard)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-brightgreen.svg)](https://nodejs.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

**Manage, sync, lint, and audit AI coding agent skills (`SKILL.md`) across every coding agent from a single source of truth.**

Developers routinely switch between **Antigravity**, **Claude Code**, **Cursor**, **OpenAI Codex**, **Windsurf**, and **GitHub Copilot**—and each tool expects `SKILL.md` files in a different directory. `skillguard` lets you author skills once inside `.skills/`, keep every agent directory in sync with zero duplication, validate spec compliance in CI, and measure context-window token overhead before bloated skills slow down your agents.

---

## Features

- **Single Source of Truth:** Store canonical skills in `.skills/` and sync them across all coding agents with one command.
- **Cross-Platform Linking:** Uses directory junctions on Windows (no admin/Developer Mode required) and relative symlinks on macOS/Linux, with automatic copy fallback and `--copy` / `--dry-run` / `--clean` flags.
- **Automatic Deduplication:** Automatically merges shared agent paths (e.g., `.agents/skills` across Codex and Antigravity).
- **Agent Skills Spec Linter:** Validates YAML frontmatter, strict `kebab-case` naming, directory matching, description length, cross-agent key portability, line limits, and broken `scripts/` or `references/` links—with `--json` output and CI exit codes.
- **Offline Token Budget Auditor:** Estimates always-loaded metadata tokens vs. on-demand body tokens with color-coded `OK` / `HEAVY` / `BLOATED` badges.

---

## Quick Start

Run directly with `npx` (Node.js 18+ required):

```bash
# 1. Scaffold a new spec-compliant skill (and default skillguard.json)
npx skillguard init pr-code-review --with-scripts

# 2. Validate your skills against the open Agent Skills specification
npx skillguard lint

# 3. Audit context-window token cost
npx skillguard budget

# 4. Sync skills to your configured coding agents
npx skillguard sync
```

Or install globally:

```bash
npm install -g skillguard
```

---

## Supported Agents

| Agent ID | Coding Agent | Default Directory | Optional Directory |
| :--- | :--- | :--- | :--- |
| `antigravity` | Google Antigravity | `.agent/skills` | `.agents/skills` |
| `claude` | Claude Code | `.claude/skills` | — |
| `cursor` | Cursor | `.cursor/skills` | — |
| `codex` | OpenAI Codex | `.agents/skills` | — |
| `windsurf` | Windsurf | `.windsurf/skills` | — |
| `copilot` | GitHub Copilot | `.github/skills` | — |

---

## Configuration (`skillguard.json`)

Running `skillguard init` creates a default `skillguard.json` in your project root:

```json
{
  "sourceDir": ".skills",
  "agents": ["antigravity", "claude", "cursor", "codex"],
  "mode": "symlink",
  "includeOptionalDirs": false
}
```

---

## Command Reference

### `skillguard init <skill-name>`

Scaffolds a new spec-compliant skill at `.skills/<skill-name>/SKILL.md` and creates `skillguard.json` if missing.

```bash
skillguard init api-design --with-scripts
```

| Option | Description |
| :--- | :--- |
| `-d, --dir <path>` | Override the canonical source directory (default: `.skills`) |
| `--with-scripts` | Also scaffold `scripts/` and `references/` starter files |
| `-f, --force` | Overwrite an existing skill directory |

### `skillguard sync`

Syncs all skills from your canonical source directory to target agent directories.

```bash
skillguard sync --agents antigravity,claude,cursor,codex --clean
skillguard sync --all --dry-run
skillguard sync --copy
```

| Option | Description |
| :--- | :--- |
| `-s, --source <dir>` | Override source skills directory |
| `-a, --agents <list>` | Comma-separated agent IDs (`antigravity,claude,cursor,codex,windsurf,copilot`) |
| `--all` | Sync to all supported coding agents |
| `--include-optional` | Include optional agent directories (e.g. `.agents/skills` for Antigravity) |
| `--copy` | Copy skill directories instead of creating symlinks/junctions |
| `--dry-run` | Preview sync actions without modifying the filesystem |
| `--clean` | Remove stale synced links no longer present in the source directory |

### `skillguard lint [dir]`

Audits `SKILL.md` files against the open Agent Skills specification and exits with code `1` on errors.

```bash
skillguard lint
skillguard lint examples --json
```

Checks performed:
- Valid YAML frontmatter block exists and parses cleanly.
- Required fields `name` and `description` are present and non-empty.
- `name` is strict `kebab-case` (1–64 chars) and matches the parent folder name.
- `description` is concise and actionable (warns if `< 20` or `> 1024` chars).
- Warns on non-standard frontmatter keys outside `name`, `description`, `license`, `compatibility`, `metadata`, `allowed-tools`.
- Warns if `SKILL.md` exceeds 500 lines (recommends extracting detail into `references/`).
- Errors if relative markdown links to `scripts/` or `references/` do not exist on disk.

### `skillguard budget [dir]`

Measures always-loaded metadata token overhead and full-body token cost per skill using a fast offline heuristic tokenizer.

```bash
skillguard budget
skillguard budget examples --json
```

---

## Example CLI Output

### `skillguard lint examples`

```text
skillguard lint · scanning examples (2 skills)

  FAIL Bad_Skill_Name examples/Bad_Skill_Name/SKILL.md
         × Skill name "BadSkill" must be strict kebab-case (lowercase letters, digits, single hyphens, 1-64 characters). [name-format]
         × Skill name "BadSkill" does not match parent directory "Bad_Skill_Name". [name-folder-match]
         ! Description is only 13 characters (recommended minimum: 20). Make it specific and actionable so agents know when to trigger it. [description-too-short]
         ! Non-standard frontmatter key "alwaysApply" is outside the open Agent Skills spec and may reduce cross-agent portability. [non-standard-key]
         ! Non-standard frontmatter key "customPriority" is outside the open Agent Skills spec and may reduce cross-agent portability. [non-standard-key]
         × L16 Referenced file "references/missing-rubric.md" does not exist on disk. [broken-link]
         × L17 Referenced file "scripts/missing-analyzer.sh" does not exist on disk. [broken-link]
  PASS pr-code-review examples/pr-code-review/SKILL.md

× 2 skills checked · 4 errors · 3 warnings
```

### `skillguard budget examples`

```text
skillguard budget · token audit for examples

┌──────────────────┬────────────────┬─────────────────┬─────────────┬───────┬────────┐
│ Skill            │ Metadata (tok) │ Full Body (tok) │ Total (tok) │ Lines │ Status │
├──────────────────┼────────────────┼─────────────────┼─────────────┼───────┼────────┤
│ Bad_Skill_Name   │             32 │             186 │         218 │    17 │ OK     │
│ pr-code-review   │            139 │             339 │         478 │    31 │ OK     │
├──────────────────┼────────────────┼─────────────────┼─────────────┼───────┼────────┤
│ TOTAL (2 skills) │            171 │             525 │         696 │    48 │ OK     │
└──────────────────┴────────────────┴─────────────────┴─────────────┴───────┴────────┘

Always-loaded metadata overhead: ~171 tokens across 2 skills.
```

### `skillguard sync --source examples --agents antigravity,claude,cursor,codex --dry-run`

```text
skillguard · syncing 2 skills from examples (symlink)  DRY RUN 

  .agent/skills (antigravity)
    + Bad_Skill_Name would link (symlink)
    + pr-code-review would link (symlink)
  .claude/skills (claude)
    + Bad_Skill_Name would link (symlink)
    + pr-code-review would link (symlink)
  .cursor/skills (cursor)
    + Bad_Skill_Name would link (symlink)
    + pr-code-review would link (symlink)
  .agents/skills (codex)
    + Bad_Skill_Name would link (symlink)
    + pr-code-review would link (symlink)

• 8 synced · 0 skipped (no files modified)
```

---

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```

## License

[MIT](./LICENSE)
