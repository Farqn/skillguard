# Changelog

All notable changes to `@farqn/skillguard` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Protect Unmanaged Target Directories in `skillguard sync`:** Refuses to delete unmanaged or locally modified target directories that differ from the source in both symlink and copy modes, reporting them as conflicts. Tracks skillguard-managed copies via `.skillguard-sync.json` so unmodified copies update cleanly, and adds `--overwrite` to back up conflicting entries under `.skillguard-backups/` before replacing them.
- **Exclude `node_modules` and `.git` During `add` and `update`:** `copyDirectorySafe` during `add` and `replaceDirectoryAtomically` during `update` now always skip `.git` and `node_modules` so unscanned/unverified files cannot be installed, and emit a clear warning whenever `node_modules` is present in the source.
- **Restore Home Subpath Detection in `SHELL_DESTRUCTIVE_RM`:** Restored detection of destructive `rm -rf` targeting home subdirectories such as `~/Documents` and `"$HOME/projects"` (including quoted and `${HOME}` variants) while continuing to permit safe targets like `./dist`, `node_modules`, and targeted `$HOME/.cache/<tool>` cleanup.
- **Security-Gate `skillguard watch` Syncing:** Skills exceeding `--fail-on` (or when `scan` errors) are no longer synced during `watch`. Emits explicit warnings when a previously synced skill becomes unsafe, including noting immediate visibility to agents in symlink mode.
- **Verify Media Magic Bytes Before Skipping Assets:** `inspectBinaryFile` now validates file header magic bytes for allowed media extensions (`.png`, `.jpg`, `.gif`, `.webp`, `.ico`, `.woff`, `.woff2`, `.ttf`, `.otf`, `.mp3`, `.mp4`). Text files disguised with media extensions (e.g., shell scripts named `x.png`) are scanned as text and flagged with `MEDIA_EXTENSION_MISMATCH` (`MEDIUM`).
- **Strict `--no-ignore` Support for CI, Hooks, and Watch:** Added `no-ignore` input to `action.yml` (recommended for repositories accepting external PRs) and `--no-ignore` CLI flags to `skillguard hook install` and `skillguard watch`.

### Fixed

- **Preserve Local Edits in `skillguard update`:** Compares installed skill integrity against `skillguard.lock.json` and skips locally modified skills unless `--overwrite-local` is passed (separate from `--force`).
- **Back Up Unmanaged Pre-Commit Hooks on `hook install --force`:** Saves existing unmanaged hooks to `pre-commit.bak` (numbered `.bak.1`, etc. if present) and prints the backup path before overwriting.
- **Root-Level Git Repository Skill Naming:** `skillguard add` now resolves root-level Git repository skill names from valid frontmatter `name` (falling back to the repository name with `validateSkillNameSafe`) instead of installing as `repo`, while excluding `.git` and preserving `update` compatibility for legacy `repo` lockfile entries.
- **Per-Skill Failure Isolation in `skillguard update`:** Catches fetch/staging errors per skill as `FAILED`, continues processing remaining skills, persists successful updates to `skillguard.lock.json`, and exits non-zero.
- **Pre-Commit Hook Staged Auditing & Compatibility:** `skillguard hook` now resolves the hooks directory via `git rev-parse --git-path hooks` (supporting `core.hooksPath` / Husky and Git worktrees), extracts staged Git index contents into a temporary directory across all changed skills (including outside `sourceDir`), inserts the managed block after the shebang (before `exit 0`), and refuses to inject POSIX shell code into non-shell hooks (e.g. Python).
- **Reduce False Positives in `SHELL_DOWNLOAD_AND_EXECUTE` and `CRED_ENV_EXFILTRATION`:** `SHELL_DOWNLOAD_AND_EXECUTE` no longer matches unrelated commands when a download target is unknown (and treats bare `wget <url>` as targeting `index.html`). `CRED_ENV_EXFILTRATION` now scopes cross-line Markdown correlation to the same fenced code block and reports same-line plain-prose Markdown mentions at `MEDIUM`.

## [1.0.2] - 2026-12-26

### Security

- **Block Inline `skillguard-ignore` Bypass on Untrusted Sources:**
  - Added `ignoreInlineDirectives` option (default `false`) to skill scanning and a `--no-ignore` CLI flag to `skillguard scan` for strict CI audits.
  - `skillguard add` and `skillguard update` now ALWAYS ignore inline `skillguard-ignore` directives when auditing staged external/upstream skills, visibly report detected inline directives and suppressed counts, and emit a `MEDIUM` finding (`SG-SCAN-001`) whenever an untrusted skill attempts to suppress security rules.
- **Opaque & Executable Binary Detection:**
  - Stopped silently skipping suspicious binary files during `skillguard scan`. Benign media assets (`.png`, `.jpg`, `.jpeg`, `.gif`, `.webp`, `.ico`, `.woff`, `.woff2`, `.ttf`, `.otf`, `.mp3`, `.mp4`) continue to be skipped cleanly unless disguised with executable magic bytes.
  - Emits `HIGH` findings (`BINARY_EXECUTABLE_FILE`) for executables, shared libraries, installers, and bytecode (ELF, PE/MZ, Mach-O, WASM, `.exe`, `.dll`, `.so`, `.dylib`, `.wasm`, `.jar`, `.pyc`, `.pyo`, `.class`, `.msi`, `.app`, `.dmg`, `.deb`, `.rpm`, `.apk`) and `MEDIUM` findings (`BINARY_OPAQUE_FILE`) for other unexpected binary blobs that cannot be statically audited.
- **Expanded Destructive Command & Two-Step Download-Then-Execute Detection:**
  - Hardened `SHELL_DESTRUCTIVE_RM` to catch quoted, braced, and reordered-flag destructive targets such as `rm -rf "$HOME"`, `rm -rf "${HOME}"`, `rm -rf '/'`, `rm -rf "~"`, and `rm -fr "$HOME"`.
  - Added `SHELL_DOWNLOAD_AND_EXECUTE` (`CRITICAL`) to detect single-line chained and multi-line (same script or Markdown code block) download-then-execute patterns across Unix (`curl`/`wget` to file followed by `sh`/`bash`/`zsh`/`chmod +x`/`./`/`python`/`node`/`source`/`. `) and PowerShell (`Invoke-WebRequest`/`iwr`/`curl` `-OutFile` followed by `powershell`/`pwsh`/`Start-Process`/`& `/ `.\`).

### Documentation

- Added a **Limitations & Threat Model** section to `README.md` clarifying the offline static defense-in-depth scope of `skillguard scan`, and documented `--no-ignore`.

## [1.0.1] - 2026-12-26

### Fixed

- **Non-Elevated Windows Symlink Handling:**
  - Validate escaping symlinks and junctions in local sources before staging so unprivileged Windows terminals do not fail with `EPERM` prior to the security check.
  - Added `copyDirectorySafe` with junction and copy fallbacks for safe internal symlinks on non-elevated Windows environments.

## [1.0.0] - 2026-12-26

### Added

- **Skill Scaffolder (`skillguard new <name>`):**
  - Strictly validates skill names against Agent Skills naming rules (`^[a-z0-9]+(?:-[a-z0-9]+)*$`, max 64 chars, no path traversal).
  - Generates a lint-clean, scan-clean `<source>/<name>/SKILL.md` with valid YAML frontmatter (`name`, `description`, `license`, `metadata`) and structured sections out of the box.
  - Supports `--description <text>`, `--with-scripts` (`scripts/run.mjs`), `--with-references` (`references/guide.md`), `--dest <dir>`, `--sync`, `--force`, and `--json`.
- **JSON Schema for `skillguard.json` (`schemas/skillguard.schema.json`):**
  - Added a Draft-07 JSON Schema documenting `$schema`, `sourceDir`, `source`, `agents`, `mode`, `includeOptionalDirs`, `scan` (`failOn`, `ignoreRules`, `ignorePaths`, `customRules`), and `budget` (`maxMetadataTokens`, `maxSkillTokens`) for autocomplete and validation in VS Code, Cursor, and Antigravity.
  - `skillguard init` now includes `"$schema"` in newly generated `skillguard.json` files, and `schemas/` ships inside the npm package.
- **Markdown Security Report (`skillguard scan --format markdown` / `md`) & GitHub Actions Summary:**
  - Added GitHub-Flavored Markdown output to `skillguard scan` with a verdict status header, severity counts table, cleanly escaped findings table (`Severity`, `Rule`, `File:Line`, `Message`), empty-state badge when zero findings are detected, and full `--output <file>` support.
  - Updated `action.yml` with an optional `step-summary` input (default: `"true"`) that appends the Markdown audit report to `$GITHUB_STEP_SUMMARY`.
- **Safe Upstream Updater (`skillguard update [skill]`):**
  - Reads `skillguard.lock.json` (or `--lockfile <path>`) to check recorded upstream `source.spec` provenance for one or all tracked skills, skipping untracked/local skills with a clear note.
  - Stages latest upstream revisions into an isolated temporary directory with path-traversal and escaping-symlink guards, diffs file-level SHA-256 hashes (`+ added`, `~ modified`, `- removed`), and skips writing when already `UP TO DATE`.
  - Runs `scan`, `lint`, and `budget` on staged updates before touching `.skills/`, enforcing `--fail-on <level>` (unless overridden with `--force`), atomically replacing `.skills/<skill>`, updating `skillguard.lock.json`, and supporting `--dry-run`, `--sync`, and `--json`.
- **Clean Skill Remover (`skillguard remove <skill>` / `rm`):**
  - Validates skill names against path traversal and removes the canonical skill directory from `.skills/` (or `--dest <dir>`).
  - Safely cleans up matching symlinks/junctions pointing to the skill and exact unmodified synced copies across all supported agent directories without deleting unrelated user files.
  - Prunes the removed skill from `skillguard.lock.json` unless `--keep-lock` is specified, with full `--dry-run` and `--json` support.
- **Unified Workspace Health Check (`skillguard doctor [dir]`):**
  - Runs a single fast diagnostic pass over Config, Security Scan, Spec Lint, Token Budget, Integrity Lockfile, Agent Sync Status, and Git Pre-commit Hook with scannable pass/warn/fail/info indicators.
  - Exits with code `1` on hard errors (critical/high scan findings, lint errors, `--strict` budget violations, or lockfile drift) unless `--no-fail` is passed; supports `--lockfile <path>` and `--json`.
- **GitHub Action Lockfile Verification (`action.yml`):**
  - Added optional `verify` (default: `"false"`) and `lockfile` (default: `"skillguard.lock.json"`) inputs to run `skillguard verify` in CI and fail on tamper or drift.

### Changed

- **Pre-1.0 Release Hardening:**
  - Centralized version metadata in `src/version.ts` so CLI `--version` and SARIF `tool.driver.version` stay automatically synced with `package.json`.
  - Hardened `scan.customRules` regex validation to reject empty patterns, overly long patterns (> 500 chars), and unsupported or duplicate regex flags with clear user-facing error messages.
  - Included `schemas/` and `CHANGELOG.md` in the published npm tarball (`package.json` `files`).

## [0.2.0] - 2026-04-01

### Added

- **Safe Skill Installer (`skillguard add <source>`):** Isolated temporary staging for GitHub shorthand (`owner/repo[/path][#branch]`), full GitHub/Git URLs, and local directories with pre-install `scan`, `lint`, and `budget` gating, path-traversal and escaping-symlink protection, `--dry-run`, `--force`, `--overwrite`, `--sync`, `--lock`, and `--json`.
- **Supply-Chain Integrity Lockfile (`skillguard lock` & `skillguard verify`):** Deterministic SHA-256 file and aggregate hashing into `skillguard.lock.json` (`version: 1`) with provenance tracking and `OK` / `MODIFIED` / `UNTRACKED` / `MISSING` drift reporting.
- **Security & Prompt Injection Scanner (`skillguard scan`):** Static rules for dangerous shell commands, credential exfiltration, prompt injection/stealth concealment, hidden Unicode/BiDi Trojan Source characters, and suspicious Base64 blobs, plus custom regex policies (`scan.customRules`), `ignoreRules`/`ignorePaths`, inline `skillguard-ignore` directives, and `text` / `json` / `sarif` (SARIF 2.1.0) outputs.
- **Reusable GitHub Action (`action.yml`):** Composite GitHub Action running `scan`, `lint`, and `budget` with optional SARIF 2.1.0 upload for GitHub Code Scanning.
- **Existing Repo Migration (`skillguard import`):** Discovers unlinked skills across agent directories, detects conflicts via SHA-256 hashing, and consolidates them into `.skills/`.
- **Sync Health Dashboard (`skillguard status`):** Tabular sync health report (`SYNCED`, `OUTDATED`, `NOT SYNCED`, `BROKEN`) across all configured coding agents.
- **Git Pre-commit Hook Manager (`skillguard hook install | uninstall | status`):** POSIX-compatible, marker-bounded pre-commit hook management preserving existing user hooks.
- **Live Watch Mode (`skillguard watch`):** Recursive debounced file watcher re-running `scan`, `lint`, and `sync` on save.
- **Linter Auto-Fixer (`skillguard lint --fix`):** Safe, non-destructive auto-fixes for YAML formatting, line endings, trailing whitespace, BOM, and mismatched `name` fields.
- **Strict Budget Enforcement (`skillguard budget --strict`):** Configurable `budget.maxMetadataTokens` and `budget.maxSkillTokens` thresholds in `skillguard.json`.

## [0.1.0] - 2026-03-01

### Added

- **Skill Scaffolding (`skillguard init <skill-name>`):** Scaffolds spec-compliant `SKILL.md` skills and default `skillguard.json` configuration.
- **Multi-Agent Skill Sync (`skillguard sync`):** Syncs canonical `.skills/` across Antigravity, Claude Code, Cursor, OpenAI Codex, Windsurf, and GitHub Copilot using Windows junctions / POSIX relative symlinks with automatic copy fallback, `--copy`, `--dry-run`, and `--clean`.
- **Agent Skills Spec Linter (`skillguard lint`):** Validates YAML frontmatter, strict `kebab-case` naming, directory matching, description length, non-standard keys, line limits, and broken resource links.
- **Offline Token Budget Auditor (`skillguard budget`):** Estimates always-loaded metadata vs. body token costs with `OK` / `HEAVY` / `BLOATED` status badges.
