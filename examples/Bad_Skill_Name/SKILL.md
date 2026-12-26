---
name: BadSkill
description: Reviews code.
alwaysApply: true
customPriority: high
---

# Intentionally Flawed Example Skill

This example skill is intentionally non-compliant so you can test `skillguard lint`:

- Its `name` is neither `kebab-case` nor matching the parent directory `Bad_Skill_Name`.
- Its `description` is shorter than 20 characters.
- It includes non-standard frontmatter keys (`alwaysApply`, `customPriority`).
- It references missing local resources:
  - See [references/missing-rubric.md](references/missing-rubric.md) for rubric details.
  - Run [scripts/missing-analyzer.sh](scripts/missing-analyzer.sh) before approving.
