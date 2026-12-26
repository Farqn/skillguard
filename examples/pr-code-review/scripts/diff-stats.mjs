#!/usr/bin/env node
/**
 * Prints a quick git diff summary against the base branch (default: HEAD~1).
 * Usage: node scripts/diff-stats.mjs [baseRef]
 */
import { execFileSync } from "node:child_process";

const baseRef = process.argv[2] ?? "HEAD~1";

try {
  const output = execFileSync("git", ["diff", "--stat", baseRef], {
    encoding: "utf8",
  });
  console.log(output.trim() || "No changes found.");
} catch (err) {
  console.error(`Could not compute diff stats against "${baseRef}":`, err.message);
  process.exit(1);
}
