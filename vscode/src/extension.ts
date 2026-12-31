/**
 * CodeGuardian for VS Code: a thin shell over the installed CLI.
 *
 * The extension never re-implements rules and never applies a patch. It runs
 * `codeguardian scan <root> --json`, publishes the findings as diagnostics,
 * and offers commands to scan, open the HTML report, and launch the local
 * browser review UI (where accept/reject happens).
 *
 * Baseline behaviour: when `.codeguardian-baseline.json` exists in a
 * workspace root (and `codeguardian.useBaseline` is on), the scan passes
 * `--baseline`, so the CLI itself filters out known findings and only new
 * ones become diagnostics. Without a baseline file every finding is shown.
 * Note the HTML report is written by the CLI from the full, unfiltered
 * state even in baseline mode.
 */

import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import {
  Finding,
  ScanResult,
  buildScanArgs,
  countBySeverity,
  groupByPath,
  parseScanOutput,
  severityName,
  splitCommandLine,
} from './parse';

const BASELINE_FILENAME = '.codeguardian-baseline.json';
const MAX_BUFFER = 64 * 1024 * 1024;

let diagnostics: vscode.DiagnosticCollection;
let statusBar: vscode.StatusBarItem;
let output: vscode.OutputChannel;
let scanning = false;
let scanQueued = false;
let saveTimer: NodeJS.Timeout | undefined;

interface Settings {
  command: string;
  scanOnSave: boolean;
  useBaseline: boolean;
  reportPath: string;
  scanArgs: string[];
}

function settings(): Settings {
  const cfg = vscode.workspace.getConfiguration('codeguardian');
  return {
    command: cfg.get<string>('command', 'codeguardian'),
    scanOnSave: cfg.get<boolean>('scanOnSave', true),
    useBaseline: cfg.get<boolean>('useBaseline', true),
    reportPath: cfg.get<string>('reportPath', 'codeguardian-report.html'),
    scanArgs: cfg.get<string[]>('scanArgs', []),
  };
}

const SEVERITIES: Record<string, vscode.DiagnosticSeverity> = {
  error: vscode.DiagnosticSeverity.Error,
  warning: vscode.DiagnosticSeverity.Warning,
  information: vscode.DiagnosticSeverity.Information,
  hint: vscode.DiagnosticSeverity.Hint,
};

function toDiagnostic(finding: Finding, uri: vscode.Uri): vscode.Diagnostic {
  const line = finding.line - 1;
  // The CLI reports no column. If the file is open, underline its trimmed
  // line; otherwise mark from the reported column (or 0) across the snippet.
  const open = vscode.workspace.textDocuments.find(
    (doc) => doc.uri.toString() === uri.toString());
  let range: vscode.Range;
  if (open && line < open.lineCount) {
    const text = open.lineAt(line).text;
    const start = text.length - text.trimStart().length;
    range = new vscode.Range(line, start, line, Math.max(start + 1, text.trimEnd().length));
  } else {
    const start = (finding.column ?? 1) - 1;
    const width = Math.max(1, finding.snippet?.length ?? 1);
    range = new vscode.Range(line, start, line, start + width);
  }
  const message = finding.message
    ? `${finding.title} — ${finding.message}`
    : finding.title;
  const diagnostic = new vscode.Diagnostic(
    range, message, SEVERITIES[severityName(finding.severity)]);
  diagnostic.source = 'CodeGuardian';
  diagnostic.code = finding.url
    ? { value: finding.rule, target: vscode.Uri.parse(finding.url) }
    : finding.rule;
  return diagnostic;
}

interface CliRun {
  stdout: string;
  stderr: string;
  code: number | null;
  spawnError?: NodeJS.ErrnoException;
}

function runCli(args: string[]): Promise<CliRun> {
  const [program, ...prefix] = splitCommandLine(settings().command);
  return new Promise((resolve) => {
    if (!program) {
      resolve({
        stdout: '', stderr: '', code: null,
        spawnError: Object.assign(new Error('empty command'), { code: 'ENOENT' }),
      });
      return;
    }
    execFile(program, [...prefix, ...args],
      { maxBuffer: MAX_BUFFER, windowsHide: true },
      (error, stdout, stderr) => {
        const err = error as (NodeJS.ErrnoException & { code?: unknown }) | null;
        resolve({
          stdout: stdout.toString(),
          stderr: stderr.toString(),
          code: typeof err?.code === 'number' ? err.code : (error ? null : 0),
          spawnError: err && typeof err.code === 'string'
            ? (err as NodeJS.ErrnoException)
            : undefined,
        });
      });
  });
}

function setStatus(text: string, tooltip: string): void {
  statusBar.text = text;
  statusBar.tooltip = tooltip;
  statusBar.show();
}

async function reportCliFailure(run: CliRun, context: string): Promise<void> {
  if (run.spawnError?.code === 'ENOENT') {
    const choice = await vscode.window.showErrorMessage(
      `CodeGuardian: could not run "${settings().command}". ` +
      'Install the CLI or point the setting at it.',
      'Open Settings');
    if (choice === 'Open Settings') {
      void vscode.commands.executeCommand(
        'workbench.action.openSettings', 'codeguardian.command');
    }
    return;
  }
  const detail = run.stderr.trim().split('\n').pop() ?? '';
  void vscode.window.showErrorMessage(
    `CodeGuardian ${context} failed${detail ? `: ${detail}` : ''} ` +
    '(see the CodeGuardian output channel).');
}

interface FolderScan {
  folder: vscode.WorkspaceFolder;
  result: ScanResult;
  reportFile?: string;
}

/**
 * Scan every workspace folder. With `withReport`, the CLI also writes the
 * HTML report (first folder only) and its path comes back in the result.
 */
async function scanWorkspace(withReport: boolean): Promise<FolderScan[] | undefined> {
  const folders = vscode.workspace.workspaceFolders ?? [];
  if (folders.length === 0) {
    void vscode.window.showInformationMessage(
      'CodeGuardian: open a folder first, then scan.');
    return undefined;
  }
  if (scanning) {
    scanQueued = true;
    return undefined;
  }
  scanning = true;
  setStatus('$(loading~spin) CodeGuardian', 'CodeGuardian is scanning…');
  try {
    const cfg = settings();
    const scans: FolderScan[] = [];
    for (const folder of folders) {
      const root = folder.uri.fsPath;
      const baseline = cfg.useBaseline &&
        fs.existsSync(path.join(root, BASELINE_FILENAME));
      const reportFile = withReport && scans.length === 0
        ? (path.isAbsolute(cfg.reportPath)
          ? cfg.reportPath
          : path.join(root, cfg.reportPath))
        : undefined;
      const args = buildScanArgs(root, {
        baseline, reportPath: reportFile, extraArgs: cfg.scanArgs,
      });
      output.appendLine(`$ ${cfg.command} ${args.join(' ')}`);
      const run = await runCli(args);
      if (run.stderr.trim()) {
        output.appendLine(run.stderr.trim());
      }
      // `scan` without --fail exits 0 even with findings; exit 2 is a real
      // error. Still try to parse stdout before giving up.
      let result: ScanResult | undefined;
      try {
        result = parseScanOutput(run.stdout);
      } catch {
        result = undefined;
      }
      if (!result || run.spawnError) {
        setStatus('$(warning) CodeGuardian',
          'CodeGuardian scan failed. Click to retry.');
        await reportCliFailure(run, 'scan');
        return undefined;
      }
      if (result.dropped > 0) {
        output.appendLine(
          `Ignored ${result.dropped} malformed finding(s) in CLI output.`);
      }
      scans.push({ folder, result, reportFile });
    }

    diagnostics.clear();
    let total = 0;
    const tooltipLines: string[] = [];
    for (const { folder, result } of scans) {
      total += result.findings.length;
      for (const [relPath, findings] of groupByPath(result.findings)) {
        const uri = vscode.Uri.file(path.join(folder.uri.fsPath, relPath));
        diagnostics.set(uri, findings.map((f) => toDiagnostic(f, uri)));
      }
      const counts = countBySeverity(result.findings);
      let line = `${folder.name}: ${result.findings.length} finding(s)` +
        ` (${counts.error} high, ${counts.warning} medium, ` +
        `${counts.information + counts.hint} low)`;
      if (result.summary) {
        line += ` — baseline: ${result.summary.new} new, ` +
          `${result.summary.known} known, ${result.summary.resolved} resolved`;
      }
      tooltipLines.push(line);
    }
    setStatus(
      total === 0 ? '$(shield) CodeGuardian: 0' : `$(shield) CodeGuardian: ${total}`,
      tooltipLines.join('\n') + '\nClick to re-scan.');
    return scans;
  } finally {
    scanning = false;
    if (scanQueued) {
      scanQueued = false;
      void scanWorkspace(false);
    }
  }
}

async function openReport(): Promise<void> {
  const scans = await scanWorkspace(true);
  const reportFile = scans?.find((s) => s.reportFile)?.reportFile;
  if (!reportFile) {
    return;
  }
  if (!fs.existsSync(reportFile)) {
    void vscode.window.showErrorMessage(
      `CodeGuardian: the CLI did not write the report at ${reportFile}.`);
    return;
  }
  output.appendLine(`HTML report: ${reportFile}`);
  await vscode.env.openExternal(vscode.Uri.file(reportFile));
}

/**
 * Launch the local browser review UI in a terminal (the CLI opens the
 * browser itself and serves until Ctrl+C). The editor never applies a
 * patch; accept/reject happens there.
 */
function reviewWorkspace(): void {
  const folders = vscode.workspace.workspaceFolders ?? [];
  if (folders.length === 0) {
    void vscode.window.showInformationMessage(
      'CodeGuardian: open a folder first, then review.');
    return;
  }
  const root = folders[0].uri.fsPath;
  const quote = (s: string): string => process.platform === 'win32'
    ? `"${s.replace(/"/g, '\\"')}"`
    : `'${s.replace(/'/g, `'\\''`)}'`;
  const terminal = vscode.window.createTerminal({ name: 'CodeGuardian review' });
  terminal.show();
  terminal.sendText(`${settings().command} ${quote(root)}`);
}

export function activate(context: vscode.ExtensionContext): void {
  diagnostics = vscode.languages.createDiagnosticCollection('codeguardian');
  output = vscode.window.createOutputChannel('CodeGuardian');
  statusBar = vscode.window.createStatusBarItem(
    vscode.StatusBarAlignment.Left, 50);
  statusBar.command = 'codeguardian.scanWorkspace';
  setStatus('$(shield) CodeGuardian', 'Click to scan the workspace.');

  context.subscriptions.push(
    diagnostics,
    output,
    statusBar,
    vscode.commands.registerCommand('codeguardian.scanWorkspace',
      () => scanWorkspace(false)),
    vscode.commands.registerCommand('codeguardian.openReport', openReport),
    vscode.commands.registerCommand('codeguardian.reviewWorkspace',
      reviewWorkspace),
    vscode.commands.registerCommand('codeguardian.clearDiagnostics', () => {
      diagnostics.clear();
      setStatus('$(shield) CodeGuardian', 'Click to scan the workspace.');
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (!settings().scanOnSave ||
          !vscode.workspace.getWorkspaceFolder(doc.uri)) {
        return;
      }
      if (saveTimer) {
        clearTimeout(saveTimer);
      }
      saveTimer = setTimeout(() => void scanWorkspace(false), 500);
    }),
  );
}

export function deactivate(): void {
  if (saveTimer) {
    clearTimeout(saveTimer);
  }
}
