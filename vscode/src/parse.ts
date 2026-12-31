/**
 * Pure helpers for talking to the CodeGuardian CLI.
 *
 * Nothing in this file imports `vscode`, so it can be unit-tested with plain
 * `node --test` (see parse.test.ts). extension.ts is the only file that
 * touches the VS Code API.
 *
 * The JSON schema below is the real output of `codeguardian scan --json`
 * (codeguardian/cli.py::_scan, findings built in codeguardian/project.py):
 *
 *   - Without a baseline: a bare array of findings.
 *   - With `--baseline`: `{ "summary": {new, known, resolved}, "findings": [...] }`
 *     where `findings` holds only the new findings (the CLI does the
 *     baseline filtering; the extension never re-implements it).
 *
 * Each finding: { id, rule, severity ("high"|"medium"|"low"), confidence,
 * title, message, path (relative to the scanned root), line (1-based),
 * snippet (redacted), status, area }. There is no column and no help URL in
 * the current schema; both are read defensively if a future CLI adds them.
 */

import * as path from 'node:path';

export interface Finding {
  id?: string;
  rule: string;
  severity: string;
  confidence?: string;
  title: string;
  message: string;
  /** Path relative to the scanned workspace root, as the CLI reports it. */
  path: string;
  /** 1-based line number, as the CLI reports it. */
  line: number;
  snippet?: string;
  status?: string;
  area?: string;
  /** Not in the current CLI schema; used for the diagnostic link if present. */
  url?: string;
  /** Not in the current CLI schema; 1-based column if a future CLI adds it. */
  column?: number;
}

export interface BaselineSummary {
  new: number;
  known: number;
  resolved: number;
}

export interface ScanResult {
  findings: Finding[];
  /** Present only when the CLI ran with --baseline. */
  summary?: BaselineSummary;
  /** Entries dropped because they did not match the finding shape. */
  dropped: number;
}

function asFinding(raw: unknown): Finding | undefined {
  if (typeof raw !== 'object' || raw === null) {
    return undefined;
  }
  const f = raw as Record<string, unknown>;
  if (typeof f.path !== 'string' || f.path === '' ||
      typeof f.line !== 'number' || !Number.isFinite(f.line)) {
    return undefined;
  }
  const str = (v: unknown): string | undefined =>
    typeof v === 'string' && v !== '' ? v : undefined;
  return {
    id: str(f.id),
    rule: str(f.rule) ?? 'codeguardian',
    severity: str(f.severity) ?? 'medium',
    confidence: str(f.confidence),
    title: str(f.title) ?? str(f.rule) ?? 'CodeGuardian finding',
    message: str(f.message) ?? '',
    path: f.path,
    line: Math.max(1, Math.floor(f.line)),
    snippet: str(f.snippet),
    status: str(f.status),
    area: str(f.area),
    url: str(f.url) ?? str(f.helpUri),
    column: typeof f.column === 'number' && Number.isFinite(f.column)
      ? Math.max(1, Math.floor(f.column))
      : undefined,
  };
}

/**
 * Parse stdout of `codeguardian scan --json` (either shape, see header).
 * Throws on text that is not JSON or matches neither shape.
 */
export function parseScanOutput(text: string): ScanResult {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error('CodeGuardian CLI did not print JSON. ' +
      'Check the "codeguardian.command" setting points at the real CLI.');
  }
  let rawFindings: unknown;
  let summary: BaselineSummary | undefined;
  if (Array.isArray(data)) {
    rawFindings = data;
  } else if (typeof data === 'object' && data !== null &&
             Array.isArray((data as Record<string, unknown>).findings)) {
    const obj = data as Record<string, unknown>;
    rawFindings = obj.findings;
    const s = obj.summary as Record<string, unknown> | undefined;
    if (s && typeof s === 'object') {
      const num = (v: unknown): number =>
        typeof v === 'number' && Number.isFinite(v) ? v : 0;
      summary = { new: num(s.new), known: num(s.known), resolved: num(s.resolved) };
    }
  } else {
    throw new Error('Unexpected CodeGuardian JSON shape: expected an array ' +
      'of findings or { summary, findings }.');
  }
  const findings: Finding[] = [];
  let dropped = 0;
  for (const raw of rawFindings as unknown[]) {
    const finding = asFinding(raw);
    if (finding) {
      findings.push(finding);
    } else {
      dropped++;
    }
  }
  return { findings, summary, dropped };
}

export type SeverityName = 'error' | 'warning' | 'information' | 'hint';

/**
 * CLI severity -> diagnostic severity name (extension.ts maps the name to
 * vscode.DiagnosticSeverity). The CLI emits high/medium/low; the extra
 * aliases only guard against future or imported severities.
 */
export function severityName(severity: string): SeverityName {
  switch (severity.toLowerCase()) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
      return 'information';
    case 'info':
    case 'hint':
      return 'hint';
    default:
      return 'warning';
  }
}

export interface ScanOptions {
  /** Pass --baseline (only when .codeguardian-baseline.json exists). */
  baseline: boolean;
  /** Explicit baseline file; defaults to <root>/.codeguardian-baseline.json. */
  baselinePath?: string;
  /** Absolute path for --report, when generating the HTML report. */
  reportPath?: string;
  /** Extra user-configured arguments, appended verbatim. */
  extraArgs?: string[];
}

/** Arguments for one `scan` run against a workspace root. */
export function buildScanArgs(root: string, options: ScanOptions): string[] {
  const args = ['scan', root, '--json'];
  if (options.baseline) {
    // The CLI returns only new findings plus the {new, known, resolved}
    // summary. Without a path it defaults to
    // <root>/.codeguardian-baseline.json; a subfolder scan passes the
    // workspace root's baseline file explicitly.
    args.push('--baseline');
    if (options.baselinePath) {
      args.push(options.baselinePath);
    }
  }
  if (options.reportPath) {
    args.push('--report', options.reportPath);
  }
  if (options.extraArgs) {
    args.push(...options.extraArgs);
  }
  return args;
}

/**
 * Split the configured command into argv, honouring single/double quotes, so
 * settings like `python -m codeguardian` or `"/opt/my tools/codeguardian"`
 * work. The result is executed without a shell.
 */
export function splitCommandLine(command: string): string[] {
  const parts: string[] = [];
  let current = '';
  let quote: '"' | "'" | undefined;
  let started = false;
  for (const ch of command) {
    if (quote) {
      if (ch === quote) {
        quote = undefined;
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      started = true;
    } else if (/\s/.test(ch)) {
      if (started || current !== '') {
        parts.push(current);
        current = '';
        started = false;
      }
    } else {
      current += ch;
    }
  }
  if (started || current !== '') {
    parts.push(current);
  }
  return parts;
}

/** Findings grouped by their (relative) path, order preserved. */
export function groupByPath(findings: Finding[]): Map<string, Finding[]> {
  const groups = new Map<string, Finding[]>();
  for (const finding of findings) {
    const group = groups.get(finding.path);
    if (group) {
      group.push(finding);
    } else {
      groups.set(finding.path, [finding]);
    }
  }
  return groups;
}

export function countBySeverity(findings: Finding[]): Record<SeverityName, number> {
  const counts: Record<SeverityName, number> = {
    error: 0, warning: 0, information: 0, hint: 0,
  };
  for (const finding of findings) {
    counts[severityName(finding.severity)]++;
  }
  return counts;
}

/**
 * Baseline decision, kept pure so it is unit-testable: pass `--baseline`
 * only when the user left `codeguardian.useBaseline` on AND a
 * `.codeguardian-baseline.json` actually exists in that root. In every
 * other combination the CLI reports all findings.
 */
export function shouldUseBaseline(
  useBaselineSetting: boolean, baselineFileExists: boolean): boolean {
  return useBaselineSetting && baselineFileExists;
}

/** Concrete install command shown when the CLI cannot be found. */
export const CLI_INSTALL_COMMAND =
  'git clone https://github.com/ajmedinaf/CodeGuardian && ' +
  'python -m pip install ./CodeGuardian';

export interface SpawnErrorAdvice {
  /** What went wrong, in one sentence. */
  headline: string;
  /** What the user can do about it. */
  hint: string;
  /** True when offering to copy CLI_INSTALL_COMMAND makes sense. */
  showInstallCommand: boolean;
}

/**
 * Turn a spawn failure (the CLI process never started) into an actionable
 * message. ENOENT gets the concrete install command; the other codes get
 * the fix that actually applies to them instead of a generic failure.
 */
export function describeSpawnError(
  code: string | undefined, command: string): SpawnErrorAdvice {
  switch (code) {
    case 'ENOENT':
      return {
        headline: `could not find "${command}".`,
        hint: `Install the CLI with: ${CLI_INSTALL_COMMAND} — or point ` +
          'the "codeguardian.command" setting at it (e.g. ' +
          '"python -m codeguardian" or a full path).',
        showInstallCommand: true,
      };
    case 'EACCES':
    case 'EPERM':
      return {
        headline: `"${command}" exists but is not executable ` +
          `(${code}: permission denied).`,
        hint: 'Make it executable (chmod +x) or point the ' +
          '"codeguardian.command" setting at the real executable. ' +
          'The extension runs the command without a shell.',
        showInstallCommand: false,
      };
    case 'EINVAL':
      return {
        headline: `could not launch "${command}" (EINVAL).`,
        hint: 'On Windows this usually means a .cmd/.bat shim, which ' +
          'cannot be launched without a shell. Set ' +
          '"codeguardian.command" to the full path of the .exe, or to ' +
          '"python -m codeguardian".',
        showInstallCommand: false,
      };
    case 'EISDIR':
    case 'ENOTDIR':
      return {
        headline: `"${command}" does not point at an executable file ` +
          `(${code}).`,
        hint: 'Check the "codeguardian.command" setting: it must be the ' +
          'CLI executable itself (or "python -m codeguardian"), not a ' +
          'folder.',
        showInstallCommand: false,
      };
    case 'ENOEXEC':
      return {
        headline: `"${command}" is not a runnable executable (ENOEXEC).`,
        hint: 'It may be a binary for another OS/architecture or a ' +
          'script without a shebang. Reinstall the CLI or point ' +
          '"codeguardian.command" at a working copy.',
        showInstallCommand: true,
      };
    default:
      return {
        headline: `could not start "${command}"` +
          `${code ? ` (${code})` : ''}.`,
        hint: 'Check the "codeguardian.command" setting and the ' +
          'CodeGuardian output channel for details.',
        showInstallCommand: false,
      };
  }
}

/**
 * Root a command should act on: the folder picked in the Explorer, the
 * folder containing the file picked in the editor, or (no pick) the first
 * workspace root. Pure string work; the caller stats the path.
 */
export function resolveTargetRoot(
  targetPath: string | undefined,
  targetIsDirectory: boolean,
  workspaceRoots: string[]): string | undefined {
  if (!targetPath) {
    return workspaceRoots[0];
  }
  if (targetIsDirectory) {
    return targetPath;
  }
  const trimmed = targetPath.replace(/[\\/]+$/, '');
  const cut = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'));
  return cut > 0 ? trimmed.slice(0, cut) : workspaceRoots[0];
}

/**
 * Baseline file for a scan root: `<root>/.codeguardian-baseline.json`, or
 * the nearest ancestor's up to (and including) the workspace root that
 * contains it — so scanning a subfolder from a menu still honours the
 * workspace baseline. Never looks above a workspace root, and for a root
 * outside every workspace only checks the root itself. `exists` is
 * injected so this stays unit-testable.
 */
export function findBaselineFile(
  root: string,
  workspaceRoots: string[],
  exists: (candidate: string) => boolean,
  filename = '.codeguardian-baseline.json',
): string | undefined {
  const containing = workspaceRoots
    .filter((ws) => root === ws || root.startsWith(ws + path.sep))
    .sort((a, b) => b.length - a.length)[0];
  let dir = root;
  for (;;) {
    const candidate = path.join(dir, filename);
    if (exists(candidate)) {
      return candidate;
    }
    if (!containing || dir === containing) {
      return undefined;
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      return undefined;
    }
    dir = parent;
  }
}
