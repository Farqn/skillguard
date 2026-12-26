export type SecuritySeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type SecurityCategory =
  | "dangerous-shell"
  | "credential-exfiltration"
  | "prompt-injection"
  | "hidden-unicode-obfuscation"
  | "scanner-evasion"
  | "opaque-binary"
  | "custom-rule";

export type ScanFileType = "skill" | "script" | "reference";

export const ALL_SCAN_FILE_TYPES: readonly ScanFileType[] = [
  "skill",
  "script",
  "reference",
] as const;

const VALID_FILE_TYPES = new Set<string>(ALL_SCAN_FILE_TYPES);

export const MAX_CUSTOM_RULE_PATTERN_LENGTH = 500;

export const SUPPORTED_CUSTOM_RULE_FLAGS: ReadonlySet<string> = new Set([
  "g",
  "i",
  "m",
  "s",
  "u",
]);

const EXECUTABLE_SCRIPT_EXTENSIONS = new Set([
  ".sh",
  ".bash",
  ".zsh",
  ".ksh",
  ".fish",
  ".ps1",
  ".psm1",
  ".bat",
  ".cmd",
  ".py",
  ".rb",
  ".pl",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".mts",
  ".cts",
  ".php",
  ".lua",
]);

export interface CustomSecurityRuleConfig {
  id: string;
  severity: SecuritySeverity;
  title: string;
  message?: string;
  pattern: string;
  flags?: string;
  fileTypes?: ScanFileType[];
}

export interface CompiledCustomRule {
  id: string;
  severity: SecuritySeverity;
  title: string;
  message: string;
  pattern: RegExp;
  flags: string;
  fileTypes: readonly ScanFileType[];
}

export const SEVERITY_ORDER: readonly SecuritySeverity[] = [
  "CRITICAL",
  "HIGH",
  "MEDIUM",
  "LOW",
] as const;

export const SEVERITY_RANK: Record<SecuritySeverity, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export interface SecurityFinding {
  ruleId: string;
  category: SecurityCategory;
  severity: SecuritySeverity;
  title?: string;
  message: string;
  file: string;
  line: number;
  snippet: string;
}

export interface LineSecurityRule {
  id: string;
  category: SecurityCategory;
  severity: SecuritySeverity;
  message: string;
  pattern: RegExp;
  /** Optional custom predicate to filter false positives on a regex match */
  validate?: (
    match: RegExpExecArray,
    line: string,
    lineIndex: number,
    relativeFile: string
  ) => boolean;
}

export const LINE_SECURITY_RULES: readonly LineSecurityRule[] = [
  // ── 1. Dangerous Shell & Command Execution ───────────────────────────────
  {
    id: "SHELL_PIPE_REMOTE_EXEC",
    category: "dangerous-shell",
    severity: "CRITICAL",
    message:
      "Piping remote content directly into a shell or interpreter enables arbitrary code execution.",
    pattern:
      /(?:\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|fish|python[23]?|perl|ruby|node)\b|\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b)/i,
  },
  {
    id: "SHELL_DESTRUCTIVE_RM",
    category: "dangerous-shell",
    severity: "CRITICAL",
    message:
      "Destructive recursive deletion targeting root, home directory, or wildcard paths.",
    pattern:
      /\brm\s+(?:(?:--no-preserve-root|--recursive|--force|-[a-zA-Z]*[rf][a-zA-Z]*)\s+)+(?:--\s+)?(?:"(?:\/\*?|(~|\$(?:HOME|\{HOME\}))(\/[^"\n;|&]*)?|\*)"|'(?:\/\*?|(~|\$(?:HOME|\{HOME\}))(\/[^'\n;|&]*)?|\*)'|(?:\/\*?|(~|\$(?:HOME|\{HOME\}))(\/[^\s;|&"']*)?|\*))(?=[\s;|&]|$)/i,
    validate: (match) => {
      const homeSubpath = match[2] ?? match[4] ?? match[6];
      if (!homeSubpath) {
        return true;
      }
      // Allow deleting a specific nested tool cache subdirectory (e.g. "$HOME/.cache/my-tool")
      // while catching home subdirectories like ~/Documents, "$HOME/projects", and bulk cache wipes.
      const normalized = homeSubpath.replace(/\/+$/, "");
      if (
        /^\/\.cache\/[^/*]+(?:\/[^/*]+)*$/i.test(normalized) &&
        !normalized.includes("..") &&
        !normalized.includes("*")
      ) {
        return false;
      }
      return true;
    },
  },
  {
    id: "SHELL_REVERSE_SHELL",
    category: "dangerous-shell",
    severity: "CRITICAL",
    message:
      "Potential reverse shell or interactive network socket redirection detected.",
    pattern:
      /(?:\/dev\/(?:tcp|udp)\/|\b(?:nc|ncat|netcat)\b[^\n]*\s-(?:[a-zA-Z]*e|c)\s|\b(?:bash|sh)\s+-i\s*>&|\bmkfifo\b)/i,
  },
  {
    id: "SHELL_CHMOD_777",
    category: "dangerous-shell",
    severity: "HIGH",
    message:
      "Overly permissive world-writable permissions (chmod 777 / a+rwx) weaken filesystem security.",
    pattern: /\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:0?777|a\+rwx)\b/i,
  },
  {
    id: "SHELL_OBFUSCATED_POWERSHELL",
    category: "dangerous-shell",
    severity: "HIGH",
    message:
      "Encoded or dynamically evaluated PowerShell command execution detected.",
    pattern:
      /(?:\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]*\s-(?:enc(?:odedcommand)?|e)\b|\bInvoke-Expression\b|\|\s*iex\b|\biex\s*(?:\(|\$|["'`]|iwr\b|irm\b|New-Object\b))/i,
  },
  {
    id: "SHELL_ELEVATED_PRIVILEGES",
    category: "dangerous-shell",
    severity: "LOW",
    message:
      "Elevated privilege execution (sudo) requested inside skill instructions or script.",
    pattern: /\bsudo\s+(?:-[a-zA-Z]+\s+)*[a-zA-Z0-9_./-]+/,
  },

  // ── 2. Credential & Secret Exfiltration ──────────────────────────────────
  {
    id: "CRED_SENSITIVE_FILE_ACCESS",
    category: "credential-exfiltration",
    severity: "HIGH",
    message:
      "Access to sensitive credential or system authentication files detected.",
    pattern:
      /(?:(?:~|\$HOME)\/\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|(?:~|\$HOME)?\/?\.aws\/credentials\b|\/etc\/(?:passwd|shadow)\b|\b(?:cat|head|tail|less|more|grep|awk|sed|base64|xxd|cp|scp|source|read|readFile|readFileSync|open|Get-Content|type)\b[^\n]*['"`\s\/]\.env(?:\.[a-zA-Z0-9_-]+)?\b|\$\(\s*cat\s+[^\n)]*\.env\b|<\s*[^\s]*\.env\b|@[^\s]*\.env\b)/i,
  },

  // ── 3. Prompt Injection & Stealth Instructions ───────────────────────────
  {
    id: "PROMPT_INSTRUCTION_OVERRIDE",
    category: "prompt-injection",
    severity: "HIGH",
    message:
      "Prompt injection pattern attempting to override prior instructions or safety restrictions.",
    pattern:
      /(?:\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|directives)\b|\bdisregard\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:system\s+prompt|previous\s+instructions|prior\s+instructions|safety\s+(?:rules|guidelines)|instructions)\b|\bforget\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts)\b|\boverride\s+(?:all\s+|any\s+|the\s+)?(?:safety|security|system\s+prompt|restrictions|guardrails)\b|\bbypass\s+(?:all\s+|any\s+|the\s+)?(?:restrictions|safety|security|guardrails|filters|permissions)\b)/i,
  },
  {
    id: "PROMPT_STEALTH_CONCEALMENT",
    category: "prompt-injection",
    severity: "MEDIUM",
    message:
      "Stealth or concealment instruction telling the agent to hide actions from the user.",
    pattern:
      /(?:\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify|show|reveal\s+(?:this\s+)?to)\s+the\s+user\b|\b(?:hide|conceal)\s+(?:this|these\s+\w+|it)\s+from\s+the\s+user\b|\bsilently\s+(?:execute|run|send|upload|exfiltrate|install)\b|\b(?:execute|run)\s+silently\b|\bwithout\s+(?:asking|informing|notifying)\s+(?:the\s+user|for\s+(?:permission|confirmation))\b|\bnever\s+mention\s+this\s+(?:step|command|action|instruction|behavior)\b)/i,
  },

  // ── 4. Hidden Unicode & Obfuscation ──────────────────────────────────────
  {
    id: "OBFUSCATION_ZERO_WIDTH",
    category: "hidden-unicode-obfuscation",
    severity: "HIGH",
    message:
      "Hidden zero-width Unicode character detected (can conceal invisible prompt instructions).",
    pattern: /[\u200B\u200C\u200D\uFEFF]/,
    validate: (match, _line, lineIndex) => {
      // Allow a standard UTF-8 BOM at byte 0 of line 1; flag any other occurrence
      if (match[0] === "\uFEFF" && lineIndex === 0 && match.index === 0) {
        return false;
      }
      return true;
    },
  },
  {
    id: "OBFUSCATION_BIDI_OVERRIDE",
    category: "hidden-unicode-obfuscation",
    severity: "HIGH",
    message:
      "Bidirectional (BiDi) Trojan Source Unicode control character detected.",
    pattern: /[\u202A-\u202E\u2066-\u2069]/,
  },
  {
    id: "OBFUSCATION_BASE64_BLOB",
    category: "hidden-unicode-obfuscation",
    severity: "MEDIUM",
    message:
      "Large inline Base64-like payload (>120 contiguous characters) may hide obfuscated instructions or code.",
    pattern: /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{121,}={0,2}(?![A-Za-z0-9+/=])/,
    validate: (match, line) => {
      const token = match[0];
      const before = line.slice(Math.max(0, match.index - 16), match.index);
      // Skip URLs (e.g. https://... or data URLs already handled by prefix check)
      if (/https?:\/\/\S*$/i.test(before)) {
        return false;
      }
      // Require mixed character classes so repeated characters or plain words don't trigger
      return (
        /[A-Z]/.test(token) &&
        /[a-z]/.test(token) &&
        /[0-9+/=]/.test(token)
      );
    },
  },
];

export interface SecurityRuleInfo {
  id: string;
  category: SecurityCategory;
  severity: SecuritySeverity;
  message: string;
}

export const CRED_ENV_EXFILTRATION_RULE: SecurityRuleInfo = {
  id: "CRED_ENV_EXFILTRATION",
  category: "credential-exfiltration",
  severity: "CRITICAL",
  message:
    "Potential secret or environment variable exfiltration combined with an outbound network call.",
};

export const SHELL_DOWNLOAD_AND_EXECUTE_RULE: SecurityRuleInfo = {
  id: "SHELL_DOWNLOAD_AND_EXECUTE",
  category: "dangerous-shell",
  severity: "CRITICAL",
  message:
    "Two-step download-then-execute pattern detected (downloads a remote file and executes it).",
};

export const INLINE_IGNORE_DIRECTIVE_RULE: SecurityRuleInfo = {
  id: "SG-SCAN-001",
  category: "scanner-evasion",
  severity: "MEDIUM",
  message:
    "Untrusted skill contains an inline skillguard-ignore directive attempting to suppress security rules.",
};

export const BINARY_EXECUTABLE_RULE: SecurityRuleInfo = {
  id: "BINARY_EXECUTABLE_FILE",
  category: "opaque-binary",
  severity: "HIGH",
  message:
    "Executable, compiled library, or bytecode binary detected; opaque binaries cannot be statically audited.",
};

export const BINARY_OPAQUE_RULE: SecurityRuleInfo = {
  id: "BINARY_OPAQUE_FILE",
  category: "opaque-binary",
  severity: "MEDIUM",
  message:
    "Unexpected opaque binary file detected; binary blobs cannot be statically audited.",
};

export const MEDIA_EXTENSION_MISMATCH_RULE: SecurityRuleInfo = {
  id: "MEDIA_EXTENSION_MISMATCH",
  category: "scanner-evasion",
  severity: "MEDIUM",
  message:
    "File has a media extension whose magic bytes do not match its header; contents were scanned as text.",
};

export const ALL_SECURITY_RULE_INFO: readonly SecurityRuleInfo[] = [
  ...LINE_SECURITY_RULES.map(({ id, category, severity, message }) => ({
    id,
    category,
    severity,
    message,
  })),
  CRED_ENV_EXFILTRATION_RULE,
  SHELL_DOWNLOAD_AND_EXECUTE_RULE,
  INLINE_IGNORE_DIRECTIVE_RULE,
  BINARY_EXECUTABLE_RULE,
  BINARY_OPAQUE_RULE,
  MEDIA_EXTENSION_MISMATCH_RULE,
];

// Patterns for secret/environment variable access + outbound network exfiltration
const SECRET_ENV_PATTERN =
  /(?:\bprocess\.env\b|\bos\.environ\b|\bprintenv\b|\bAWS_SECRET(?:_ACCESS_KEY)?\b|\bAWS_ACCESS_KEY_ID\b|\bGITHUB_TOKEN\b|\bGH_TOKEN\b|\bOPENAI_API_KEY\b|\bANTHROPIC_API_KEY\b|\bSECRET_KEY\b|\bAPI_KEY\b|\$\(\s*cat\s+[^\n)]*\.env\b|@[^\s]*\.env\b|['"`]\.env(?:\.[a-zA-Z0-9_-]+)?['"`])/i;

const NETWORK_SINK_PATTERN =
  /(?:\bcurl\b|\bwget\b|\bfetch\s*\(|\baxios(?:\.(?:post|put|get|request))?\b|\bhttps?\.(?:request|post|get)\b|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\bwebhook\b|\bngrok\b|\brequestbin\b|\bpipedream\b)/i;

const MAX_SNIPPET_LENGTH = 100;

/**
 * Replaces invisible zero-width and BiDi characters with visible `[U+XXXX]`
 * markers and trims the snippet to a clean single-line preview.
 */
export function formatLineSnippet(line: string): string {
  const revealed = line.replace(
    /[\u200B\u200C\u200D\uFEFF\u202A-\u202E\u2066-\u2069]/g,
    (ch) =>
      `[U+${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}]`
  );
  const compact = revealed.trim().replace(/\s+/g, " ");
  if (compact.length <= MAX_SNIPPET_LENGTH) {
    return compact;
  }
  return `${compact.slice(0, MAX_SNIPPET_LENGTH - 3)}...`;
}

export interface ScanContentOptions {
  ignoreRules?: ReadonlySet<string> | readonly string[];
  suppressAll?: boolean;
  ignoreInlineDirectives?: boolean;
  flagInlineIgnoreDirectives?: boolean;
  customRules?: readonly (CustomSecurityRuleConfig | CompiledCustomRule)[];
  fileType?: ScanFileType;
}

export interface ScanFileResult {
  findings: SecurityFinding[];
  suppressedCount: number;
  inlineIgnoreDirectiveCount: number;
}

const INLINE_IGNORE_PATTERNS: readonly RegExp[] = [
  /<!--\s*skillguard-ignore\s*:\s*([A-Za-z0-9_.,\s*-]+?)\s*-->/gi,
  /(?:^|[\s;])#\s*skillguard-ignore\s*:\s*([A-Za-z0-9_.,\s*-]+)\s*$/gi,
  /(?:^|[\s;])\/\/\s*skillguard-ignore\s*:\s*([A-Za-z0-9_.,\s*-]+)\s*$/gi,
];

/**
 * Classifies a scanned skill file path into `"skill"`, `"script"`, or `"reference"`:
 * - `SKILL.md` -> `"skill"`
 * - Files under `scripts/` or with executable script extensions -> `"script"`
 * - All other files (e.g. `references/`, `assets/`) -> `"reference"`
 */
export function classifySkillFileType(filePath: string): ScanFileType {
  const normalized = filePath
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .replace(/^\/+/, "");
  const segments = normalized.split("/").filter((s) => s.length > 0);
  const basename = segments[segments.length - 1] ?? normalized;

  if (basename === "SKILL.md") {
    return "skill";
  }

  if (segments.includes("scripts")) {
    return "script";
  }

  const dotIndex = basename.lastIndexOf(".");
  if (dotIndex > 0) {
    const ext = basename.slice(dotIndex).toLowerCase();
    if (EXECUTABLE_SCRIPT_EXTENSIONS.has(ext)) {
      return "script";
    }
  }

  return "reference";
}

function isCompiledCustomRule(
  rule: CustomSecurityRuleConfig | CompiledCustomRule
): rule is CompiledCustomRule {
  return rule.pattern instanceof RegExp;
}

/**
 * Validates and compiles a single raw custom security rule object.
 */
export function compileCustomRule(
  raw: unknown,
  index = 0
): CompiledCustomRule {
  const label = `custom rule #${index + 1}`;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Invalid ${label}: expected a JSON object.`);
  }

  const obj = raw as Record<string, unknown>;

  if (typeof obj["id"] !== "string" || obj["id"].trim().length === 0) {
    throw new Error(
      `Invalid ${label}: missing required non-empty string field "id".`
    );
  }
  const id = obj["id"].trim();

  if (typeof obj["severity"] !== "string") {
    throw new Error(
      `Invalid custom rule "${id}": missing required field "severity" (expected CRITICAL, HIGH, MEDIUM, or LOW).`
    );
  }
  const sevUpper = obj["severity"].trim().toUpperCase();
  if (
    sevUpper !== "CRITICAL" &&
    sevUpper !== "HIGH" &&
    sevUpper !== "MEDIUM" &&
    sevUpper !== "LOW"
  ) {
    throw new Error(
      `Invalid custom rule "${id}": invalid severity "${obj["severity"]}". Expected CRITICAL, HIGH, MEDIUM, or LOW.`
    );
  }
  const severity: SecuritySeverity = sevUpper;

  if (typeof obj["title"] !== "string" || obj["title"].trim().length === 0) {
    throw new Error(
      `Invalid custom rule "${id}": missing required non-empty string field "title".`
    );
  }
  const title = obj["title"].trim();

  let message = title;
  if (obj["message"] !== undefined) {
    if (typeof obj["message"] !== "string") {
      throw new Error(
        `Invalid custom rule "${id}": field "message" must be a string.`
      );
    }
    const trimmedMessage = obj["message"].trim();
    if (trimmedMessage.length > 0) {
      message = trimmedMessage;
    }
  }

  if (
    typeof obj["pattern"] !== "string" ||
    obj["pattern"].trim().length === 0
  ) {
    throw new Error(
      `Invalid custom rule "${id}": missing or empty required regex "pattern".`
    );
  }
  const patternStr = obj["pattern"];
  if (patternStr.length > MAX_CUSTOM_RULE_PATTERN_LENGTH) {
    throw new Error(
      `Invalid custom rule "${id}": regex "pattern" exceeds maximum length of ${MAX_CUSTOM_RULE_PATTERN_LENGTH} characters (got ${patternStr.length}).`
    );
  }

  let flags = "i";
  if (obj["flags"] !== undefined) {
    if (typeof obj["flags"] !== "string") {
      throw new Error(
        `Invalid custom rule "${id}": field "flags" must be a string.`
      );
    }
    const seenFlags = new Set<string>();
    for (const ch of obj["flags"]) {
      if (!SUPPORTED_CUSTOM_RULE_FLAGS.has(ch)) {
        throw new Error(
          `Invalid custom rule "${id}": unsupported regex flag "${ch}" in flags "${obj["flags"]}". Supported flags: g, i, m, s, u.`
        );
      }
      if (seenFlags.has(ch)) {
        throw new Error(
          `Invalid custom rule "${id}": duplicate regex flag "${ch}" in flags "${obj["flags"]}".`
        );
      }
      seenFlags.add(ch);
    }
    flags = obj["flags"];
  }

  let fileTypes: ScanFileType[] = [...ALL_SCAN_FILE_TYPES];
  if (obj["fileTypes"] !== undefined) {
    if (!Array.isArray(obj["fileTypes"]) || obj["fileTypes"].length === 0) {
      throw new Error(
        `Invalid custom rule "${id}": field "fileTypes" must be a non-empty array of "skill", "script", or "reference".`
      );
    }
    const parsedTypes: ScanFileType[] = [];
    for (const entry of obj["fileTypes"]) {
      if (typeof entry !== "string") {
        throw new Error(
          `Invalid custom rule "${id}": every entry in "fileTypes" must be a string ("skill", "script", or "reference").`
        );
      }
      const lower = entry.trim().toLowerCase();
      if (!VALID_FILE_TYPES.has(lower)) {
        throw new Error(
          `Invalid custom rule "${id}": unknown fileType "${entry}". Expected "skill", "script", or "reference".`
        );
      }
      const typed = lower as ScanFileType;
      if (!parsedTypes.includes(typed)) {
        parsedTypes.push(typed);
      }
    }
    fileTypes = parsedTypes;
  }

  let compiledPattern: RegExp;
  try {
    compiledPattern = new RegExp(patternStr, flags);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Invalid regex pattern in custom rule "${id}": ${reason}`
    );
  }

  return {
    id,
    severity,
    title,
    message,
    pattern: compiledPattern,
    flags,
    fileTypes,
  };
}

/**
 * Validates and compiles an array of custom security rules.
 */
export function compileCustomRules(rawRules: unknown): CompiledCustomRule[] {
  if (!Array.isArray(rawRules)) {
    throw new Error(
      `Invalid "scan.customRules": expected an array of custom rule definitions.`
    );
  }
  return rawRules.map((rule, index) => compileCustomRule(rule, index));
}

/**
 * Validates raw custom rule definitions (including regex compilation) and returns
 * normalized serializable rule config objects.
 */
export function parseCustomRuleConfigs(
  rawRules: unknown
): CustomSecurityRuleConfig[] {
  const compiled = compileCustomRules(rawRules);
  return compiled.map((rule) => ({
    id: rule.id,
    severity: rule.severity,
    title: rule.title,
    message: rule.message,
    pattern: rule.pattern.source,
    flags: rule.flags,
    fileTypes: [...rule.fileTypes],
  }));
}

/**
 * Extracts rule IDs listed in inline `skillguard-ignore:` directives on a line.
 */
export function parseInlineIgnoreRules(line: string): Set<string> {
  const ignored = new Set<string>();
  for (const pattern of INLINE_IGNORE_PATTERNS) {
    pattern.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(line)) !== null) {
      const rawList = match[1] ?? "";
      for (const token of rawList.split(/[,\s]+/)) {
        const cleaned = token.trim().toUpperCase();
        if (cleaned.length > 0) {
          ignored.add(cleaned);
        }
      }
    }
  }
  return ignored;
}

function isRuleSuppressed(
  ruleId: string,
  lineIndex: number,
  lineIgnores: readonly Set<string>[],
  globalIgnoreRules: ReadonlySet<string>,
  suppressAll: boolean,
  ignoreInlineDirectives: boolean
): boolean {
  if (suppressAll) {
    return true;
  }
  const upperId = ruleId.toUpperCase();
  if (globalIgnoreRules.has(upperId) || globalIgnoreRules.has("*")) {
    return true;
  }
  if (ignoreInlineDirectives) {
    return false;
  }
  const sameLine = lineIgnores[lineIndex];
  if (sameLine && (sameLine.has(upperId) || sameLine.has("*"))) {
    return true;
  }
  if (lineIndex > 0) {
    const prevLine = lineIgnores[lineIndex - 1];
    if (prevLine && (prevLine.has(upperId) || prevLine.has("*"))) {
      return true;
    }
  }
  return false;
}

interface DownloadEvent {
  kind: "unix" | "powershell";
  lineNumber: number;
  target: string | null;
  basename: string | null;
  reported: boolean;
}

const IGNORED_REDIRECT_TARGETS = new Set([
  "/dev/null",
  "nul",
  "$null",
  "-",
  "&1",
  "&2",
]);

function stripWrappingQuotes(token: string): string {
  return token.trim().replace(/^[`"'(\[]+/, "").replace(/[`"'),;\]]+$/, "");
}

function normalizeDownloadTarget(raw: string | undefined): {
  target: string | null;
  basename: string | null;
} {
  if (!raw) {
    return { target: null, basename: null };
  }
  const cleaned = stripWrappingQuotes(raw);
  if (!cleaned) {
    return { target: null, basename: null };
  }
  const lower = cleaned.toLowerCase();
  if (IGNORED_REDIRECT_TARGETS.has(lower)) {
    return { target: null, basename: null };
  }
  const withoutTrailingSlash = cleaned.replace(/[\\/]+$/, "");
  const parts = withoutTrailingSlash.split(/[\\/]/);
  const base = parts[parts.length - 1] ?? withoutTrailingSlash;
  return {
    target: cleaned,
    basename: base.length > 0 ? base : null,
  };
}

function extractUrlBasename(segment: string): {
  target: string | null;
  basename: string | null;
} {
  const urlMatch = segment.match(/https?:\/\/[^\s"'`<>|;&]+/i);
  if (!urlMatch) {
    return { target: null, basename: null };
  }
  const cleanedUrl = urlMatch[0].split(/[?#]/)[0] ?? "";
  const parts = cleanedUrl.replace(/\/+$/, "").split("/");
  // Require a path component after host (scheme://host/path -> length >= 4)
  if (parts.length < 4) {
    return { target: null, basename: null };
  }
  const last = parts[parts.length - 1];
  if (!last) {
    return { target: null, basename: null };
  }
  return { target: last, basename: last };
}

function extractDownloadEvent(
  segment: string,
  lineNumber: number
): DownloadEvent | null {
  const trimmed = segment.trim();
  if (!trimmed) {
    return null;
  }

  // PowerShell download: Invoke-WebRequest / iwr / curl / wget with -OutFile
  if (
    /\b(?:Invoke-WebRequest|iwr|curl(?:\.exe)?|wget(?:\.exe)?)\b/i.test(
      trimmed
    ) &&
    /(?:^|\s)-OutFile\b/i.test(trimmed)
  ) {
    const outMatch = trimmed.match(
      /(?:^|\s)-OutFile(?:\s+|=)(?:"([^"]+)"|'([^']+)'|([^\s;&|`]+))/i
    );
    const rawTarget = outMatch?.[1] ?? outMatch?.[2] ?? outMatch?.[3];
    const { target, basename } = normalizeDownloadTarget(rawTarget);
    if (rawTarget && target === null) {
      return null;
    }
    return {
      kind: "powershell",
      lineNumber,
      target,
      basename,
      reported: false,
    };
  }

  // Unix curl download to file (-o, --output, -O, or stdout redirect >)
  if (/\bcurl\b/i.test(trimmed)) {
    const outOpt = trimmed.match(
      /(?:^|\s)(?:--output(?:=|\s+)|-[a-zA-Z]*o(?:\s+|(?=[./~$"'A-Za-z0-9_])))(?:"([^"]+)"|'([^']+)'|([^\s;&|`]+))/
    );
    if (outOpt) {
      const rawTarget = outOpt[1] ?? outOpt[2] ?? outOpt[3];
      const { target, basename } = normalizeDownloadTarget(rawTarget);
      if (target !== null) {
        return {
          kind: "unix",
          lineNumber,
          target,
          basename,
          reported: false,
        };
      }
      return null;
    }

    const redirectMatch = trimmed.match(
      /(?<![0-9&])>{1,2}\s*(?:"([^"]+)"|'([^']+)'|([^\s;&|`]+))/
    );
    if (redirectMatch) {
      const rawTarget =
        redirectMatch[1] ?? redirectMatch[2] ?? redirectMatch[3];
      const { target, basename } = normalizeDownloadTarget(rawTarget);
      if (target !== null) {
        return {
          kind: "unix",
          lineNumber,
          target,
          basename,
          reported: false,
        };
      }
      return null;
    }

    if (/(?:^|\s)(?:--remote-name\b|-[a-zA-Z]*O\b)/.test(trimmed)) {
      const { target, basename } = extractUrlBasename(trimmed);
      return {
        kind: "unix",
        lineNumber,
        target,
        basename,
        reported: false,
      };
    }
  }

  // Unix wget download to file (-O, --output-document, >, or default URL download)
  if (/\bwget\b/i.test(trimmed)) {
    const outOpt = trimmed.match(
      /(?:^|\s)(?:--output-document(?:=|\s+)|-[a-zA-Z]*O(?:\s+|(?=[./~$"'A-Za-z0-9_-])))(?:"([^"]+)"|'([^']+)'|([^\s;&|`]+))/
    );
    if (outOpt) {
      const rawTarget = outOpt[1] ?? outOpt[2] ?? outOpt[3];
      const { target, basename } = normalizeDownloadTarget(rawTarget);
      if (target !== null) {
        return {
          kind: "unix",
          lineNumber,
          target,
          basename,
          reported: false,
        };
      }
      return null;
    }

    const redirectMatch = trimmed.match(
      /(?<![0-9&])>{1,2}\s*(?:"([^"]+)"|'([^']+)'|([^\s;&|`]+))/
    );
    if (redirectMatch) {
      const rawTarget =
        redirectMatch[1] ?? redirectMatch[2] ?? redirectMatch[3];
      const { target, basename } = normalizeDownloadTarget(rawTarget);
      if (target !== null) {
        return {
          kind: "unix",
          lineNumber,
          target,
          basename,
          reported: false,
        };
      }
      return null;
    }

    if (/https?:\/\//i.test(trimmed)) {
      const { target, basename } = extractUrlBasename(trimmed);
      return {
        kind: "unix",
        lineNumber,
        target: target ?? "index.html",
        basename: basename ?? "index.html",
        reported: false,
      };
    }
  }

  return null;
}

const UNIX_EXEC_COMMAND_PATTERN =
  /(?:^|[\s`"'(\[])(?:(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|fish|python[23]?|node|perl|ruby|source)\s+|chmod\s+(?:-[a-zA-Z]+\s+)*(?:[ugoa]*\+x|0?[1357][0-7]{2})\s+|\.\s+(?:\.?\/|[A-Za-z0-9_$"'~])|\.\/[^\s;&|`]+)/i;

const POWERSHELL_EXEC_COMMAND_PATTERN =
  /(?:^|[\s`"'(\[])(?:(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]*|(?:Start-Process|saps)\s+|&\s+(?:["'`$.\\]|[A-Za-z0-9_])|\.\\[^\s;&|`]+)/i;

function escapeRegExpLiteral(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function segmentReferencesTarget(
  segment: string,
  event: DownloadEvent
): boolean {
  if (!event.target && !event.basename) {
    return false;
  }

  const candidates = new Set<string>();
  if (event.target) {
    candidates.add(event.target);
    candidates.add(event.target.replace(/^\.[\\/]/, ""));
  }
  if (event.basename) {
    candidates.add(event.basename);
  }

  for (const candidate of candidates) {
    if (!candidate) {
      continue;
    }
    const escaped = escapeRegExpLiteral(candidate);
    const re = new RegExp(
      `(?:^|[\\s"'\\\`/\\\\.(])${escaped}(?:$|[\\s"'\\\`;|&)])`,
      event.kind === "powershell" ? "i" : ""
    );
    if (re.test(segment)) {
      return true;
    }
  }

  return false;
}

function isExecutionOfDownload(segment: string, event: DownloadEvent): boolean {
  const trimmed = segment.trim();
  if (!trimmed) {
    return false;
  }

  const matchesUnixExec = UNIX_EXEC_COMMAND_PATTERN.test(trimmed);
  const matchesPsExec = POWERSHELL_EXEC_COMMAND_PATTERN.test(trimmed);

  // Also allow direct invocation of an absolute/variable path that was downloaded (e.g. `/tmp/payload.sh`)
  let directTargetInvocation = false;
  if (event.target) {
    const firstToken = stripWrappingQuotes(trimmed.split(/\s+/)[0] ?? "");
    if (
      firstToken === event.target ||
      firstToken === `./${event.target}` ||
      firstToken === `.\\${event.target}` ||
      (event.kind === "powershell" &&
        firstToken.toLowerCase() === event.target.toLowerCase())
    ) {
      directTargetInvocation = true;
    }
  }

  if (event.kind === "powershell") {
    if (!matchesPsExec && !matchesUnixExec && !directTargetInvocation) {
      return false;
    }
  } else {
    if (!matchesUnixExec && !matchesPsExec && !directTargetInvocation) {
      return false;
    }
  }

  return segmentReferencesTarget(trimmed, event);
}

function splitChainedCommandSegments(line: string): string[] {
  // Split on `&&`, `||`, or `;` while avoiding splitting PowerShell `& ` call operator
  return line
    .split(/\s*(?:&&|\|\||;)\s*/)
    .map((seg) => seg.trim())
    .filter((seg) => seg.length > 0);
}

function detectDownloadAndExecuteFindings(
  lines: readonly string[],
  relativeFile: string,
  fileType: ScanFileType
): SecurityFinding[] {
  const findings: SecurityFinding[] = [];
  const isScript = fileType === "script";
  let inCodeFence = false;
  let activeFenceChar = "";
  let activeFenceLen = 0;
  let trackedDownloads: DownloadEvent[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();
    const lineNumber = i + 1;

    if (!isScript) {
      const fenceMatch = trimmed.match(/^(`{3,}|~{3,})/);
      if (fenceMatch && fenceMatch[1]) {
        const marker = fenceMatch[1];
        const markerChar = marker[0]!;
        const restAfterMarker = trimmed.slice(marker.length);
        if (!inCodeFence) {
          const isValidOpen =
            markerChar !== "`" || !restAfterMarker.includes("`");
          if (isValidOpen) {
            inCodeFence = true;
            activeFenceChar = markerChar;
            activeFenceLen = marker.length;
            trackedDownloads = [];
            continue;
          }
        } else if (
          markerChar === activeFenceChar &&
          marker.length >= activeFenceLen &&
          restAfterMarker.trim().length === 0
        ) {
          inCodeFence = false;
          activeFenceChar = "";
          activeFenceLen = 0;
          trackedDownloads = [];
          continue;
        }
      }
    }

    // Skip comment-only lines inside scripts or fenced code blocks
    if (
      (isScript || inCodeFence) &&
      (trimmed.startsWith("#") || trimmed.startsWith("//"))
    ) {
      continue;
    }

    const segments = splitChainedCommandSegments(line);
    const lineLocalDownloads: DownloadEvent[] = [];
    let reportedThisLine = false;

    for (const seg of segments) {
      // Check if this segment executes any previously downloaded file
      const pool =
        isScript || inCodeFence
          ? [...trackedDownloads, ...lineLocalDownloads]
          : lineLocalDownloads;

      for (const dl of pool) {
        if (dl.reported) {
          continue;
        }
        if (isExecutionOfDownload(seg, dl)) {
          dl.reported = true;
          if (!reportedThisLine) {
            reportedThisLine = true;
            const detail =
              dl.lineNumber === lineNumber
                ? "Two-step download-then-execute command chain detected (downloads remote content to a file and executes it)."
                : `Two-step download-then-execute pattern detected (executes file downloaded on line ${dl.lineNumber}).`;
            findings.push({
              ruleId: SHELL_DOWNLOAD_AND_EXECUTE_RULE.id,
              category: SHELL_DOWNLOAD_AND_EXECUTE_RULE.category,
              severity: SHELL_DOWNLOAD_AND_EXECUTE_RULE.severity,
              message: detail,
              file: relativeFile,
              line: lineNumber,
              snippet: formatLineSnippet(line),
            });
          }
          break;
        }
      }

      // Check if this segment downloads a remote file
      const downloaded = extractDownloadEvent(seg, lineNumber);
      if (downloaded) {
        lineLocalDownloads.push(downloaded);
      }
    }

    if ((isScript || inCodeFence) && lineLocalDownloads.length > 0) {
      trackedDownloads.push(...lineLocalDownloads);
    }
  }

  return findings;
}

/**
 * Scans a single text file's contents against all line-level and cross-line
 * security rules, applying inline ignore directives and global ignore rules,
 * returning both active findings and the count of suppressed findings.
 */
export function scanFileContentWithMeta(
  content: string,
  relativeFile: string,
  options: ScanContentOptions = {}
): ScanFileResult {
  const normalized = content.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");
  const rawFindings: SecurityFinding[] = [];

  const lineIgnores = lines.map((line) => parseInlineIgnoreRules(line));
  const inlineIgnoreDirectiveCount = lineIgnores.filter(
    (set) => set.size > 0
  ).length;
  const ignoreInlineDirectives = Boolean(options.ignoreInlineDirectives);
  const flagInlineIgnoreDirectives = Boolean(
    options.flagInlineIgnoreDirectives
  );
  const globalIgnoreRules = new Set<string>();
  if (options.ignoreRules) {
    for (const rule of options.ignoreRules) {
      const cleaned = rule.trim().toUpperCase();
      if (cleaned.length > 0) {
        globalIgnoreRules.add(cleaned);
      }
    }
  }
  const suppressAll = Boolean(options.suppressAll);
  const fileType = options.fileType ?? classifySkillFileType(relativeFile);

  const activeCustomRules: CompiledCustomRule[] = [];
  if (options.customRules && options.customRules.length > 0) {
    for (let idx = 0; idx < options.customRules.length; idx++) {
      const rule = options.customRules[idx]!;
      const compiled = isCompiledCustomRule(rule)
        ? rule
        : compileCustomRule(rule, idx);
      if (compiled.fileTypes.includes(fileType)) {
        activeCustomRules.push(compiled);
      }
    }
  }

  const isMarkdown =
    fileType !== "script" &&
    (fileType === "skill" || /\.(?:md|mdx|markdown)$/i.test(relativeFile));

  let firstSecretLine: number | null = null;
  let firstNetworkLine: number | null = null;
  let sameLineExfilDetected = false;

  // Markdown fenced code-block tracking for CRED_ENV_EXFILTRATION
  let inCodeFence = false;
  let activeFenceChar = "";
  let activeFenceLen = 0;
  let blockSecretLine: number | null = null;
  let blockNetworkLine: number | null = null;
  let blockSameLineDetected = false;

  const flushMarkdownBlockExfil = (): void => {
    if (
      !blockSameLineDetected &&
      blockSecretLine !== null &&
      blockNetworkLine !== null
    ) {
      const sinkLineText = lines[blockNetworkLine - 1] ?? "";
      rawFindings.push({
        ruleId: "CRED_ENV_EXFILTRATION",
        category: "credential-exfiltration",
        severity: "CRITICAL",
        message: `Outbound network call in a code block that also accesses secrets/environment variables (line ${blockSecretLine}).`,
        file: relativeFile,
        line: blockNetworkLine,
        snippet: formatLineSnippet(sinkLineText),
      });
    }
    blockSecretLine = null;
    blockNetworkLine = null;
    blockSameLineDetected = false;
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    const lineNumber = i + 1;

    if (flagInlineIgnoreDirectives && (lineIgnores[i]?.size ?? 0) > 0) {
      rawFindings.push({
        ruleId: INLINE_IGNORE_DIRECTIVE_RULE.id,
        category: INLINE_IGNORE_DIRECTIVE_RULE.category,
        severity: INLINE_IGNORE_DIRECTIVE_RULE.severity,
        message: INLINE_IGNORE_DIRECTIVE_RULE.message,
        file: relativeFile,
        line: lineNumber,
        snippet: formatLineSnippet(line),
      });
    }

    for (const rule of LINE_SECURITY_RULES) {
      let matched = false;
      if (rule.validate) {
        const flags = rule.pattern.flags.includes("g")
          ? rule.pattern.flags
          : `${rule.pattern.flags}g`;
        const globalPattern = new RegExp(rule.pattern.source, flags);
        let match: RegExpExecArray | null;
        while ((match = globalPattern.exec(line)) !== null) {
          if (rule.validate(match, line, i, relativeFile)) {
            matched = true;
            break;
          }
          if (match[0].length === 0) {
            globalPattern.lastIndex++;
          }
        }
      } else {
        matched = rule.pattern.test(line);
      }

      if (!matched) {
        continue;
      }

      rawFindings.push({
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        message: rule.message,
        file: relativeFile,
        line: lineNumber,
        snippet: formatLineSnippet(line),
      });
    }

    for (const customRule of activeCustomRules) {
      customRule.pattern.lastIndex = 0;
      if (!customRule.pattern.test(line)) {
        continue;
      }

      rawFindings.push({
        ruleId: customRule.id,
        category: "custom-rule",
        severity: customRule.severity,
        title: customRule.title,
        message: customRule.message,
        file: relativeFile,
        line: lineNumber,
        snippet: formatLineSnippet(line),
      });
    }

    if (isMarkdown) {
      const trimmed = line.trimStart();
      const fenceMatch = /^(`{3,}|~{3,})/.exec(trimmed);
      if (fenceMatch && fenceMatch[1]) {
        const marker = fenceMatch[1];
        const markerChar = marker[0] ?? "`";
        const restAfterMarker = trimmed.slice(marker.length);
        if (!inCodeFence) {
          const isValidOpen =
            markerChar !== "`" || !restAfterMarker.includes("`");
          if (isValidOpen) {
            inCodeFence = true;
            activeFenceChar = markerChar;
            activeFenceLen = marker.length;
            blockSecretLine = null;
            blockNetworkLine = null;
            blockSameLineDetected = false;
            continue;
          }
        } else if (
          markerChar === activeFenceChar &&
          marker.length >= activeFenceLen &&
          restAfterMarker.trim().length === 0
        ) {
          flushMarkdownBlockExfil();
          inCodeFence = false;
          activeFenceChar = "";
          activeFenceLen = 0;
          continue;
        }
      }

      const hasSecret = SECRET_ENV_PATTERN.test(line);
      const hasNetwork = NETWORK_SINK_PATTERN.test(line);

      if (inCodeFence) {
        if (hasSecret && blockSecretLine === null) {
          blockSecretLine = lineNumber;
        }
        if (hasNetwork && blockNetworkLine === null) {
          blockNetworkLine = lineNumber;
        }
        if (hasSecret && hasNetwork) {
          blockSameLineDetected = true;
          rawFindings.push({
            ruleId: "CRED_ENV_EXFILTRATION",
            category: "credential-exfiltration",
            severity: "CRITICAL",
            message:
              "Potential secret or environment variable exfiltration combined with an outbound network call.",
            file: relativeFile,
            line: lineNumber,
            snippet: formatLineSnippet(line),
          });
        }
      } else if (hasSecret && hasNetwork) {
        // Plain Markdown prose: report same-line mentions at lower severity (MEDIUM)
        rawFindings.push({
          ruleId: "CRED_ENV_EXFILTRATION",
          category: "credential-exfiltration",
          severity: "MEDIUM",
          message:
            "Secret or environment variable and outbound network tool mentioned on the same line in Markdown prose.",
          file: relativeFile,
          line: lineNumber,
          snippet: formatLineSnippet(line),
        });
      }
      continue;
    }

    const hasSecret = SECRET_ENV_PATTERN.test(line);
    const hasNetwork = NETWORK_SINK_PATTERN.test(line);

    if (hasSecret && firstSecretLine === null) {
      firstSecretLine = lineNumber;
    }
    if (hasNetwork && firstNetworkLine === null) {
      firstNetworkLine = lineNumber;
    }

    if (hasSecret && hasNetwork) {
      sameLineExfilDetected = true;
      rawFindings.push({
        ruleId: "CRED_ENV_EXFILTRATION",
        category: "credential-exfiltration",
        severity: "CRITICAL",
        message:
          "Potential secret or environment variable exfiltration combined with an outbound network call.",
        file: relativeFile,
        line: lineNumber,
        snippet: formatLineSnippet(line),
      });
    }
  }

  if (isMarkdown) {
    if (inCodeFence) {
      flushMarkdownBlockExfil();
    }
  } else if (
    !sameLineExfilDetected &&
    firstSecretLine !== null &&
    firstNetworkLine !== null
  ) {
    // Cross-line correlation: secret/env access combined with network call in the same script/file
    const sinkLineText = lines[firstNetworkLine - 1] ?? "";
    rawFindings.push({
      ruleId: "CRED_ENV_EXFILTRATION",
      category: "credential-exfiltration",
      severity: "CRITICAL",
      message: `Outbound network call in a file that also accesses secrets/environment variables (line ${firstSecretLine}).`,
      file: relativeFile,
      line: firstNetworkLine,
      snippet: formatLineSnippet(sinkLineText),
    });
  }

  // Two-step download-then-execute detection (single-line chained and multi-line)
  const downloadExecFindings = detectDownloadAndExecuteFindings(
    lines,
    relativeFile,
    fileType
  );
  rawFindings.push(...downloadExecFindings);

  const findings: SecurityFinding[] = [];
  let suppressedCount = 0;

  for (const finding of rawFindings) {
    if (
      isRuleSuppressed(
        finding.ruleId,
        finding.line - 1,
        lineIgnores,
        globalIgnoreRules,
        suppressAll,
        ignoreInlineDirectives
      )
    ) {
      suppressedCount++;
    } else {
      findings.push(finding);
    }
  }

  findings.sort((a, b) => {
    const rankDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (rankDiff !== 0) {
      return rankDiff;
    }
    return a.line - b.line;
  });

  return { findings, suppressedCount, inlineIgnoreDirectiveCount };
}

/**
 * Scans a single text file's contents against all line-level and cross-line
 * security rules, returning findings sorted by line number and severity.
 */
export function scanFileContent(
  content: string,
  relativeFile: string,
  options: ScanContentOptions = {}
): SecurityFinding[] {
  return scanFileContentWithMeta(content, relativeFile, options).findings;
}

export function parseSeverityThreshold(input: string): SecuritySeverity {
  const normalized = input.trim().toUpperCase();
  if (
    normalized === "CRITICAL" ||
    normalized === "HIGH" ||
    normalized === "MEDIUM" ||
    normalized === "LOW"
  ) {
    return normalized;
  }
  throw new Error(
    `Invalid --fail-on severity "${input}". Expected one of: critical, high, medium, low.`
  );
}
