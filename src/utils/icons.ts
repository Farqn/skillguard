import pc from "picocolors";

/**
 * Crisp, non-emoji status icons that render at reliable single-cell width
 * across Windows PowerShell, Windows Terminal, macOS Terminal, and Linux shells.
 */
export const ICONS = {
  error: pc.red("×"),
  warning: pc.yellow("!"),
  success: pc.green("✓"),
  info: pc.yellow("•"),
  note: pc.cyan("i"),
} as const;
