---
name: pr-code-review
description: Perform structured pull request code reviews focusing on correctness, security, edge cases, test coverage, and maintainability. Use whenever reviewing a git diff, branch, or pull request.
license: MIT
compatibility: Works across Antigravity, Claude Code, Cursor, OpenAI Codex, Windsurf, and GitHub Copilot
metadata:
  author: skillguard-team
  version: "1.0.0"
  category: engineering
---

# Pull Request Code Review

## When to use

Activate this skill when the user asks for a code review, diff audit, pre-merge check, or pull request feedback.

## Workflow

1. **Inspect scope first.** Run [scripts/diff-stats.mjs](scripts/diff-stats.mjs) or `git diff --stat` to understand which modules and public interfaces changed.
2. **Audit against the checklist.** Walk through the prioritized criteria in [references/review-checklist.md](references/review-checklist.md), starting with correctness and security before style.
3. **Prioritize actionable feedback.** Group findings into:
   - **Blocking:** Bugs, security flaws, data-loss risks, or breaking API changes.
   - **Suggestions:** Maintainability, performance, or test-coverage improvements.
   - **Nits:** Minor naming or clarity polish (clearly labeled as non-blocking).
4. **Propose concrete fixes.** Include minimal code snippets or exact file and line references for every blocking issue.

## Output expectations

- Keep summaries concise and grounded in files you actually read.
- Do not invent problems if the change is clean; explicitly call out what was verified.
