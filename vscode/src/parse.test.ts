/**
 * Unit tests for the pure CLI-parsing helpers. Run with `npm test`
 * (compiles first, then `node --test`). No VS Code harness needed because
 * parse.ts does not import `vscode`.
 *
 * The fixtures are verbatim `codeguardian scan --json` output captured from
 * the CLI in this repository (a file containing `eval(s)` and a hardcoded
 * password), so a schema change in the CLI breaks these tests loudly.
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  buildScanArgs,
  countBySeverity,
  groupByPath,
  parseScanOutput,
  severityName,
  splitCommandLine,
} from './parse';

const BARE_ARRAY = JSON.stringify([
  {
    id: '432ac3cdbe267c62', rule: 'py/secret', severity: 'high',
    confidence: 'high', title: 'Password or key written in the code',
    message: 'Everyone with access to the repository can read it.',
    path: 'a.py', line: 2, snippet: 'password = "***REDACTED***"',
    status: 'open', area: 'source',
  },
  {
    id: '307cce791a646f0a', rule: 'py/eval', severity: 'medium',
    confidence: 'medium', title: 'eval() runs any code it is given',
    message: 'If the text comes from a user, they can run commands on your machine.',
    path: 'a.py', line: 1, snippet: 'eval(s)', status: 'open', area: 'source',
  },
]);

const BASELINE_SHAPE = JSON.stringify({
  summary: { new: 0, known: 2, resolved: 0 },
  findings: [],
});

test('parses the bare-array shape (no baseline)', () => {
  const result = parseScanOutput(BARE_ARRAY);
  assert.equal(result.summary, undefined);
  assert.equal(result.dropped, 0);
  assert.equal(result.findings.length, 2);
  assert.equal(result.findings[0].rule, 'py/secret');
  assert.equal(result.findings[0].line, 2);
  assert.equal(result.findings[1].path, 'a.py');
});

test('parses the {summary, findings} shape (--baseline)', () => {
  const result = parseScanOutput(BASELINE_SHAPE);
  assert.deepEqual(result.summary, { new: 0, known: 2, resolved: 0 });
  assert.equal(result.findings.length, 0);
});

test('drops malformed entries instead of failing the whole scan', () => {
  const result = parseScanOutput(JSON.stringify([
    { rule: 'x', path: 'a.py', line: 1 },
    { rule: 'y' },              // no path/line
    'not an object',
    { path: 'b.py', line: '3' }, // line must be a number
  ]));
  assert.equal(result.findings.length, 1);
  assert.equal(result.dropped, 3);
  // Missing optional fields get safe defaults.
  assert.equal(result.findings[0].severity, 'medium');
  assert.equal(result.findings[0].title, 'x');
});

test('rejects non-JSON and unknown shapes', () => {
  assert.throws(() => parseScanOutput('usage: codeguardian ...'), /did not print JSON/);
  assert.throws(() => parseScanOutput('{"nope": true}'), /Unexpected/);
});

test('severity mapping covers the CLI severities', () => {
  assert.equal(severityName('high'), 'error');
  assert.equal(severityName('medium'), 'warning');
  assert.equal(severityName('low'), 'information');
  assert.equal(severityName('HIGH'), 'error');
  assert.equal(severityName('something-new'), 'warning');
});

test('buildScanArgs: plain, baseline, report, extra args', () => {
  assert.deepEqual(buildScanArgs('/ws', { baseline: false }),
    ['scan', '/ws', '--json']);
  assert.deepEqual(buildScanArgs('/ws', { baseline: true }),
    ['scan', '/ws', '--json', '--baseline']);
  assert.deepEqual(
    buildScanArgs('/ws', {
      baseline: true, reportPath: '/ws/r.html', extraArgs: ['--findings', 'x.sarif'],
    }),
    ['scan', '/ws', '--json', '--baseline', '--report', '/ws/r.html',
     '--findings', 'x.sarif']);
});

test('splitCommandLine handles plain, multi-word and quoted commands', () => {
  assert.deepEqual(splitCommandLine('codeguardian'), ['codeguardian']);
  assert.deepEqual(splitCommandLine('python -m codeguardian'),
    ['python', '-m', 'codeguardian']);
  assert.deepEqual(splitCommandLine('"/opt/my tools/codeguardian" --flag'),
    ['/opt/my tools/codeguardian', '--flag']);
  assert.deepEqual(splitCommandLine("  'C:\\Program Files\\cg.exe' "),
    ['C:\\Program Files\\cg.exe']);
  assert.deepEqual(splitCommandLine(''), []);
});

test('groupByPath and countBySeverity', () => {
  const { findings } = parseScanOutput(BARE_ARRAY);
  const groups = groupByPath(findings);
  assert.deepEqual([...groups.keys()], ['a.py']);
  assert.equal(groups.get('a.py')?.length, 2);
  assert.deepEqual(countBySeverity(findings),
    { error: 1, warning: 1, information: 0, hint: 0 });
});
