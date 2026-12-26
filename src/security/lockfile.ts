import { createHash } from "node:crypto";
import { readdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import type { DiscoveredSkill } from "../parser.js";
import { ensureDir } from "../utils/fs.js";

export const LOCKFILE_FILENAME = "skillguard.lock.json";
export const LOCKFILE_VERSION = 1 as const;

const SKIPPED_DIRS = new Set([".git", "node_modules"]);
const SKIPPED_FILES_LOWER = new Set([".ds_store", "thumbs.db"]);

export interface SkillLockSource {
  spec: string;
  ref?: string;
  installedAt: string;
}

export interface SkillLockEntry {
  integrity: string;
  files: Record<string, string>;
  source?: SkillLockSource;
  updatedAt: string;
}

export interface SkillGuardLockfile {
  version: typeof LOCKFILE_VERSION;
  skills: Record<string, SkillLockEntry>;
}

export interface ComputedSkillIntegrity {
  integrity: string;
  files: Record<string, string>;
}

export type SkillLockChangeStatus =
  | "LOCKED"
  | "UPDATED"
  | "UNCHANGED"
  | "REMOVED";

export interface SkillLockChange {
  skill: string;
  status: SkillLockChangeStatus;
  integrity?: string;
  fileCount: number;
}

export type SkillVerifyStatus = "OK" | "MODIFIED" | "UNTRACKED" | "MISSING";

export interface SkillVerifyEntry {
  skill: string;
  status: SkillVerifyStatus;
  expectedIntegrity?: string;
  actualIntegrity?: string;
  addedFiles: string[];
  changedFiles: string[];
  deletedFiles: string[];
}

export interface VerifyResult {
  ok: boolean;
  skills: SkillVerifyEntry[];
  counts: {
    OK: number;
    MODIFIED: number;
    UNTRACKED: number;
    MISSING: number;
  };
}

/**
 * Deterministic, locale-independent lexicographical string comparison.
 */
export function compareCodeUnit(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function sha256Buffer(buffer: Buffer): string {
  return createHash("sha256").update(buffer).digest("hex");
}

/**
 * Computes the overall deterministic SHA-256 hex digest from a sorted map of
 * `(posixRelativePath + "\0" + fileSha256)` pairs.
 */
export function computeIntegrityDigest(files: Record<string, string>): string {
  const sortedPaths = Object.keys(files).sort(compareCodeUnit);
  const hash = createHash("sha256");

  for (let i = 0; i < sortedPaths.length; i++) {
    const relPath = sortedPaths[i]!;
    const digest = files[relPath]!;
    if (i > 0) {
      hash.update("\n");
    }
    hash.update(`${relPath}\0${digest}`);
  }

  return hash.digest("hex");
}

async function collectSkillRelativeFiles(
  rootDir: string,
  relPrefix = ""
): Promise<string[]> {
  const currentDir = relPrefix ? path.join(rootDir, relPrefix) : rootDir;
  const entries = await readdir(currentDir, { withFileTypes: true });
  entries.sort((a, b) => compareCodeUnit(a.name, b.name));

  const files: string[] = [];

  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      continue;
    }

    if (entry.isDirectory()) {
      if (SKIPPED_DIRS.has(entry.name)) {
        continue;
      }
      const nextPrefix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const nested = await collectSkillRelativeFiles(rootDir, nextPrefix);
      files.push(...nested);
      continue;
    }

    if (entry.isFile()) {
      if (SKIPPED_FILES_LOWER.has(entry.name.toLowerCase())) {
        continue;
      }
      const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      files.push(relPath);
    }
  }

  return files;
}

/**
 * Hashes every file inside a skill directory using exact raw bytes and returns
 * a sorted POSIX file map plus the deterministic aggregate `integrity` digest.
 */
export async function computeSkillIntegrity(
  skillDir: string
): Promise<ComputedSkillIntegrity> {
  const relFiles = await collectSkillRelativeFiles(skillDir);
  relFiles.sort(compareCodeUnit);

  const files: Record<string, string> = {};
  for (const relPath of relFiles) {
    const fullPath = path.join(skillDir, ...relPath.split("/"));
    const rawBytes = await readFile(fullPath);
    files[relPath] = sha256Buffer(rawBytes);
  }

  const integrity = computeIntegrityDigest(files);
  return { integrity, files };
}

function normalizeSource(raw: unknown): SkillLockSource | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj["spec"] !== "string" || obj["spec"].trim().length === 0) {
    return undefined;
  }
  if (
    typeof obj["installedAt"] !== "string" ||
    obj["installedAt"].trim().length === 0
  ) {
    return undefined;
  }

  const ref =
    typeof obj["ref"] === "string" && obj["ref"].trim().length > 0
      ? obj["ref"].trim()
      : undefined;

  return {
    spec: obj["spec"],
    ...(ref !== undefined ? { ref } : {}),
    installedAt: obj["installedAt"],
  };
}

function validateLockfileData(
  parsed: unknown,
  lockfileLabel: string
): SkillGuardLockfile {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(
      `Invalid lockfile "${lockfileLabel}": expected a JSON object.`
    );
  }

  const obj = parsed as Record<string, unknown>;
  if (obj["version"] !== LOCKFILE_VERSION) {
    throw new Error(
      `Unsupported lockfile version in "${lockfileLabel}": expected version ${LOCKFILE_VERSION}.`
    );
  }

  if (
    !obj["skills"] ||
    typeof obj["skills"] !== "object" ||
    Array.isArray(obj["skills"])
  ) {
    throw new Error(
      `Invalid lockfile "${lockfileLabel}": "skills" must be an object.`
    );
  }

  const rawSkills = obj["skills"] as Record<string, unknown>;
  const sortedNames = Object.keys(rawSkills).sort(compareCodeUnit);
  const skills: Record<string, SkillLockEntry> = {};

  for (const skillName of sortedNames) {
    const rawEntry = rawSkills[skillName];
    if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) {
      throw new Error(
        `Invalid lockfile "${lockfileLabel}": entry for skill "${skillName}" must be an object.`
      );
    }

    const entryObj = rawEntry as Record<string, unknown>;
    if (
      typeof entryObj["integrity"] !== "string" ||
      entryObj["integrity"].trim().length === 0
    ) {
      throw new Error(
        `Invalid lockfile "${lockfileLabel}": skill "${skillName}" is missing a valid "integrity" digest.`
      );
    }

    if (
      !entryObj["files"] ||
      typeof entryObj["files"] !== "object" ||
      Array.isArray(entryObj["files"])
    ) {
      throw new Error(
        `Invalid lockfile "${lockfileLabel}": skill "${skillName}" is missing a valid "files" map.`
      );
    }

    const rawFiles = entryObj["files"] as Record<string, unknown>;
    const sortedFiles = Object.keys(rawFiles).sort(compareCodeUnit);
    const files: Record<string, string> = {};
    for (const filePath of sortedFiles) {
      const digest = rawFiles[filePath];
      if (typeof digest !== "string" || digest.trim().length === 0) {
        throw new Error(
          `Invalid lockfile "${lockfileLabel}": skill "${skillName}" has an invalid hash for "${filePath}".`
        );
      }
      files[filePath] = digest;
    }

    const updatedAt =
      typeof entryObj["updatedAt"] === "string" &&
      entryObj["updatedAt"].trim().length > 0
        ? entryObj["updatedAt"]
        : new Date(0).toISOString();

    const source = normalizeSource(entryObj["source"]);

    skills[skillName] = {
      integrity: entryObj["integrity"],
      files,
      ...(source ? { source } : {}),
      updatedAt,
    };
  }

  return {
    version: LOCKFILE_VERSION,
    skills,
  };
}

/**
 * Reads and validates an existing lockfile. Returns `null` if the file does not exist.
 */
export async function readLockfile(
  lockfilePath: string
): Promise<SkillGuardLockfile | null> {
  let raw: string;
  try {
    raw = await readFile(lockfilePath, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return null;
    }
    throw new Error(
      `Failed to read lockfile "${lockfilePath}": ${(err as Error).message}`
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Failed to parse lockfile "${lockfilePath}": ${(err as Error).message}`
    );
  }

  return validateLockfileData(parsed, lockfilePath);
}

/**
 * Serializes a lockfile with deterministic key ordering for `skills` and `files`.
 */
export function serializeLockfile(lockfile: SkillGuardLockfile): string {
  const sortedSkillNames = Object.keys(lockfile.skills).sort(compareCodeUnit);
  const sortedSkills: Record<string, SkillLockEntry> = {};

  for (const skillName of sortedSkillNames) {
    const entry = lockfile.skills[skillName]!;
    const sortedFilePaths = Object.keys(entry.files).sort(compareCodeUnit);
    const sortedFiles: Record<string, string> = {};
    for (const filePath of sortedFilePaths) {
      sortedFiles[filePath] = entry.files[filePath]!;
    }

    const normalizedEntry: SkillLockEntry = {
      integrity: entry.integrity,
      files: sortedFiles,
      ...(entry.source ? { source: entry.source } : {}),
      updatedAt: entry.updatedAt,
    };
    sortedSkills[skillName] = normalizedEntry;
  }

  const canonical: SkillGuardLockfile = {
    version: LOCKFILE_VERSION,
    skills: sortedSkills,
  };

  return `${JSON.stringify(canonical, null, 2)}\n`;
}

/**
 * Writes a deterministically formatted lockfile to disk.
 */
export async function writeLockfile(
  lockfilePath: string,
  lockfile: SkillGuardLockfile
): Promise<void> {
  await ensureDir(path.dirname(lockfilePath));
  await writeFile(lockfilePath, serializeLockfile(lockfile), "utf8");
}

/**
 * Builds the next lockfile state from discovered skills, preserving existing
 * `source` provenance and `updatedAt` timestamps when a skill's integrity hash
 * has not changed.
 */
export async function buildLockfileFromSkills(
  discovered: readonly DiscoveredSkill[],
  existing: SkillGuardLockfile | null,
  options: {
    now?: string;
    sourceOverrides?: Readonly<Record<string, SkillLockSource>>;
  } = {}
): Promise<{
  lockfile: SkillGuardLockfile;
  changes: SkillLockChange[];
}> {
  const now = options.now ?? new Date().toISOString();
  const sourceOverrides = options.sourceOverrides ?? {};
  const sortedSkills = [...discovered].sort((a, b) =>
    compareCodeUnit(a.name, b.name)
  );

  const nextSkills: Record<string, SkillLockEntry> = {};
  const changes: SkillLockChange[] = [];
  const discoveredNames = new Set<string>();

  for (const skill of sortedSkills) {
    discoveredNames.add(skill.name);
    const computed = await computeSkillIntegrity(skill.skillDir);
    const prev = existing?.skills[skill.name];
    const source = sourceOverrides[skill.name] ?? prev?.source;

    if (!prev) {
      nextSkills[skill.name] = {
        integrity: computed.integrity,
        files: computed.files,
        ...(source ? { source } : {}),
        updatedAt: now,
      };
      changes.push({
        skill: skill.name,
        status: "LOCKED",
        integrity: computed.integrity,
        fileCount: Object.keys(computed.files).length,
      });
    } else if (prev.integrity === computed.integrity) {
      nextSkills[skill.name] = {
        integrity: computed.integrity,
        files: computed.files,
        ...(source ? { source } : {}),
        updatedAt: prev.updatedAt,
      };
      changes.push({
        skill: skill.name,
        status: "UNCHANGED",
        integrity: computed.integrity,
        fileCount: Object.keys(computed.files).length,
      });
    } else {
      nextSkills[skill.name] = {
        integrity: computed.integrity,
        files: computed.files,
        ...(source ? { source } : {}),
        updatedAt: now,
      };
      changes.push({
        skill: skill.name,
        status: "UPDATED",
        integrity: computed.integrity,
        fileCount: Object.keys(computed.files).length,
      });
    }
  }

  if (existing) {
    const existingNames = Object.keys(existing.skills).sort(compareCodeUnit);
    for (const prevName of existingNames) {
      if (!discoveredNames.has(prevName)) {
        const prevEntry = existing.skills[prevName]!;
        changes.push({
          skill: prevName,
          status: "REMOVED",
          fileCount: Object.keys(prevEntry.files).length,
        });
      }
    }
  }

  changes.sort((a, b) => compareCodeUnit(a.skill, b.skill));

  return {
    lockfile: {
      version: LOCKFILE_VERSION,
      skills: nextSkills,
    },
    changes,
  };
}

/**
 * Merges newly installed skills (with provenance) into an existing lockfile
 * without altering unrelated existing skill entries.
 */
export async function upsertSkillsInLockfile(
  existing: SkillGuardLockfile,
  installedSkills: readonly DiscoveredSkill[],
  sourceOverrides: Readonly<Record<string, SkillLockSource>>,
  now: string = new Date().toISOString()
): Promise<SkillGuardLockfile> {
  const mergedSkills: Record<string, SkillLockEntry> = { ...existing.skills };

  for (const skill of installedSkills) {
    const computed = await computeSkillIntegrity(skill.skillDir);
    const prev = existing.skills[skill.name];
    const source = sourceOverrides[skill.name] ?? prev?.source;
    const updatedAt =
      prev && prev.integrity === computed.integrity ? prev.updatedAt : now;

    mergedSkills[skill.name] = {
      integrity: computed.integrity,
      files: computed.files,
      ...(source ? { source } : {}),
      updatedAt,
    };
  }

  const sortedNames = Object.keys(mergedSkills).sort(compareCodeUnit);
  const sortedSkills: Record<string, SkillLockEntry> = {};
  for (const name of sortedNames) {
    sortedSkills[name] = mergedSkills[name]!;
  }

  return {
    version: LOCKFILE_VERSION,
    skills: sortedSkills,
  };
}

/**
 * Verifies discovered skills on disk against a loaded lockfile and classifies
 * every skill as `OK`, `MODIFIED`, `UNTRACKED`, or `MISSING`.
 */
export async function verifySkillsAgainstLockfile(
  discovered: readonly DiscoveredSkill[],
  lockfile: SkillGuardLockfile
): Promise<VerifyResult> {
  const discoveredByName = new Map<string, DiscoveredSkill>(
    discovered.map((s) => [s.name, s])
  );
  const allNames = Array.from(
    new Set([...Object.keys(lockfile.skills), ...discoveredByName.keys()])
  ).sort(compareCodeUnit);

  const results: SkillVerifyEntry[] = [];
  const counts = {
    OK: 0,
    MODIFIED: 0,
    UNTRACKED: 0,
    MISSING: 0,
  };

  for (const skillName of allNames) {
    const locked = lockfile.skills[skillName];
    const onDisk = discoveredByName.get(skillName);

    if (locked && !onDisk) {
      counts.MISSING++;
      results.push({
        skill: skillName,
        status: "MISSING",
        expectedIntegrity: locked.integrity,
        addedFiles: [],
        changedFiles: [],
        deletedFiles: Object.keys(locked.files).sort(compareCodeUnit),
      });
      continue;
    }

    if (!locked && onDisk) {
      const computed = await computeSkillIntegrity(onDisk.skillDir);
      counts.UNTRACKED++;
      results.push({
        skill: skillName,
        status: "UNTRACKED",
        actualIntegrity: computed.integrity,
        addedFiles: Object.keys(computed.files).sort(compareCodeUnit),
        changedFiles: [],
        deletedFiles: [],
      });
      continue;
    }

    // Present in both lockfile and on disk
    const computed = await computeSkillIntegrity(onDisk!.skillDir);
    const expectedFiles = locked!.files;
    const actualFiles = computed.files;

    const addedFiles: string[] = [];
    const changedFiles: string[] = [];
    const deletedFiles: string[] = [];

    const allFiles = Array.from(
      new Set([...Object.keys(expectedFiles), ...Object.keys(actualFiles)])
    ).sort(compareCodeUnit);

    for (const filePath of allFiles) {
      const exp = expectedFiles[filePath];
      const act = actualFiles[filePath];
      if (exp === undefined && act !== undefined) {
        addedFiles.push(filePath);
      } else if (exp !== undefined && act === undefined) {
        deletedFiles.push(filePath);
      } else if (exp !== act) {
        changedFiles.push(filePath);
      }
    }

    const matchesIntegrity =
      locked!.integrity === computed.integrity &&
      addedFiles.length === 0 &&
      changedFiles.length === 0 &&
      deletedFiles.length === 0;

    if (matchesIntegrity) {
      counts.OK++;
      results.push({
        skill: skillName,
        status: "OK",
        expectedIntegrity: locked!.integrity,
        actualIntegrity: computed.integrity,
        addedFiles: [],
        changedFiles: [],
        deletedFiles: [],
      });
    } else {
      counts.MODIFIED++;
      results.push({
        skill: skillName,
        status: "MODIFIED",
        expectedIntegrity: locked!.integrity,
        actualIntegrity: computed.integrity,
        addedFiles,
        changedFiles,
        deletedFiles,
      });
    }
  }

  const ok =
    counts.MODIFIED === 0 && counts.UNTRACKED === 0 && counts.MISSING === 0;

  return {
    ok,
    skills: results,
    counts,
  };
}
