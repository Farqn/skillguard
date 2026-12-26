import type { ScanSummary } from "../commands/scan.js";
import { SKILLGUARD_VERSION } from "../version.js";
import {
  ALL_SECURITY_RULE_INFO,
  type CustomSecurityRuleConfig,
  type SecurityCategory,
  type SecurityFinding,
  type SecuritySeverity,
} from "./rules.js";

export const SARIF_SCHEMA_URI =
  "https://json.schemastore.org/sarif-2.1.0.json";
export const SARIF_VERSION = "2.1.0";
export const SKILLGUARD_INFORMATION_URI =
  "https://github.com/Farqn/skillguard";

export type SarifLevel = "error" | "warning" | "note";

export interface SarifMessage {
  text: string;
}

export interface SarifReportingDescriptor {
  id: string;
  shortDescription: SarifMessage;
  fullDescription?: SarifMessage;
  defaultConfiguration: {
    level: SarifLevel;
  };
  properties: {
    tags: string[];
    severity: SecuritySeverity;
    "security-severity": string;
  };
}

export interface SarifArtifactLocation {
  uri: string;
  uriBaseId: string;
}

export interface SarifRegion {
  startLine: number;
  snippet?: {
    text: string;
  };
}

export interface SarifPhysicalLocation {
  artifactLocation: SarifArtifactLocation;
  region: SarifRegion;
}

export interface SarifLocation {
  physicalLocation: SarifPhysicalLocation;
}

export interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: SarifLevel;
  message: SarifMessage;
  locations: SarifLocation[];
  properties?: {
    skill: string;
    category: SecurityCategory;
    severity: SecuritySeverity;
  };
}

export interface SarifRun {
  tool: {
    driver: {
      name: string;
      version: string;
      informationUri: string;
      rules: SarifReportingDescriptor[];
    };
  };
  results: SarifResult[];
}

export interface SarifLog {
  $schema: typeof SARIF_SCHEMA_URI;
  version: typeof SARIF_VERSION;
  runs: SarifRun[];
}

const RULE_INFO_BY_ID = new Map(
  ALL_SECURITY_RULE_INFO.map((rule) => [rule.id, rule])
);

/**
 * Maps skillguard finding severities to SARIF 2.1.0 levels:
 * CRITICAL / HIGH -> "error", MEDIUM -> "warning", LOW -> "note".
 */
export function mapSeverityToSarifLevel(
  severity: SecuritySeverity
): SarifLevel {
  switch (severity) {
    case "CRITICAL":
    case "HIGH":
      return "error";
    case "MEDIUM":
      return "warning";
    case "LOW":
      return "note";
  }
}

/**
 * Maps skillguard severities to numeric GitHub Code Scanning CVSS-like scores.
 */
function mapSeverityToSecurityScore(severity: SecuritySeverity): string {
  switch (severity) {
    case "CRITICAL":
      return "9.0";
    case "HIGH":
      return "7.5";
    case "MEDIUM":
      return "5.0";
    case "LOW":
      return "3.0";
  }
}

/**
 * Normalizes a relative artifact file path into a POSIX-compliant SARIF URI
 * (forward slashes even on Windows, no leading "./").
 */
export function normalizeSarifUri(filePath: string): string {
  return filePath
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .replace(/^\/+/, "");
}

function buildCustomRuleDescriptor(
  rule: CustomSecurityRuleConfig
): SarifReportingDescriptor {
  const shortText = rule.title;
  const fullText = rule.message && rule.message !== rule.title ? rule.message : undefined;

  return {
    id: rule.id,
    shortDescription: {
      text: shortText,
    },
    ...(fullText ? { fullDescription: { text: fullText } } : {}),
    defaultConfiguration: {
      level: mapSeverityToSarifLevel(rule.severity),
    },
    properties: {
      tags: ["security", "custom-rule"],
      severity: rule.severity,
      "security-severity": mapSeverityToSecurityScore(rule.severity),
    },
  };
}

function buildRuleDescriptor(
  finding: SecurityFinding,
  customRulesById: ReadonlyMap<string, CustomSecurityRuleConfig>
): SarifReportingDescriptor {
  const custom = customRulesById.get(finding.ruleId);
  if (custom) {
    return buildCustomRuleDescriptor(custom);
  }

  const known = RULE_INFO_BY_ID.get(finding.ruleId);
  const severity = known?.severity ?? finding.severity;
  const category = known?.category ?? finding.category;
  const shortText = finding.title ?? known?.message ?? finding.message;
  const fullText =
    finding.title && finding.message !== finding.title
      ? finding.message
      : undefined;

  return {
    id: finding.ruleId,
    shortDescription: {
      text: shortText,
    },
    ...(fullText ? { fullDescription: { text: fullText } } : {}),
    defaultConfiguration: {
      level: mapSeverityToSarifLevel(severity),
    },
    properties: {
      tags: ["security", category],
      severity,
      "security-severity": mapSeverityToSecurityScore(severity),
    },
  };
}

/**
 * Converts a ScanSummary (containing only active, non-suppressed findings)
 * into a GitHub Code Scanning-compatible SARIF 2.1.0 document.
 */
export function generateSarifReport(
  summary: ScanSummary,
  customRules: readonly CustomSecurityRuleConfig[] = []
): SarifLog {
  const customRulesById = new Map<string, CustomSecurityRuleConfig>(
    customRules.map((rule) => [rule.id, rule])
  );
  const rules: SarifReportingDescriptor[] = [];
  const ruleIndexById = new Map<string, number>();
  const results: SarifResult[] = [];

  for (const skillResult of summary.results) {
    for (const finding of skillResult.findings) {
      let ruleIndex = ruleIndexById.get(finding.ruleId);
      if (ruleIndex === undefined) {
        ruleIndex = rules.length;
        ruleIndexById.set(finding.ruleId, ruleIndex);
        rules.push(buildRuleDescriptor(finding, customRulesById));
      }

      const startLine = Math.max(1, Math.trunc(finding.line) || 1);
      const region: SarifRegion = {
        startLine,
        ...(finding.snippet ? { snippet: { text: finding.snippet } } : {}),
      };

      results.push({
        ruleId: finding.ruleId,
        ruleIndex,
        level: mapSeverityToSarifLevel(finding.severity),
        message: {
          text: finding.message,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: normalizeSarifUri(finding.file),
                uriBaseId: "%SRCROOT%",
              },
              region,
            },
          },
        ],
        properties: {
          skill: skillResult.skill,
          category: finding.category,
          severity: finding.severity,
        },
      });
    }
  }

  for (const customRule of customRules) {
    if (!ruleIndexById.has(customRule.id)) {
      ruleIndexById.set(customRule.id, rules.length);
      rules.push(buildCustomRuleDescriptor(customRule));
    }
  }

  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: "skillguard",
            version: SKILLGUARD_VERSION,
            informationUri: SKILLGUARD_INFORMATION_URI,
            rules,
          },
        },
        results,
      },
    ],
  };
}
