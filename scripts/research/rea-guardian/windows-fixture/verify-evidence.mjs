import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyFixtureTrial } from './verify-events.mjs';

const scenarios = ['close', 'parent-exit', 'guardian-death', 'cancel-before-leaf', 'cancel-after-ready', 'blocked-input', 'repeat-close', 'stale-leaf-identity', 'observer-loss'];
const sources = ['Guardian.cs', 'Observer.cs', 'Controller.cs', 'Program.cs', 'ObserverSelfCheck.cs'];
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const text = new TextDecoder('utf-8', { fatal: true });

function readEvidence(directory, name) {
  const file = path.join(directory, name);
  const stat = lstatSync(file);
  assert.ok(stat.isFile() && stat.size <= 32768, 'Invalid evidence file: ' + name);
  return readFileSync(file);
}

function readReceipt(directory, name) {
  const raw = text.decode(readEvidence(directory, name)).replaceAll('\r\n', '\n');
  const receipt = JSON.parse(raw);
  // Both producers use two-space JSON. Round-tripping rejects duplicate keys.
  assert.equal(raw, JSON.stringify(receipt, null, 2) + '\n', 'Ambiguous receipt: ' + name);
  return receipt;
}

export function verifyEvidenceBundle(directory, identity) {
  const { runId, attempt, commit } = identity;
  assert.match(runId, /^[1-9]\d*$/);
  assert.match(attempt, /^[1-9]\d*$/);
  assert.match(commit, /^[0-9a-f]{40}$/);
  const streams = scenarios.flatMap(name => [name + '.jsonl', name + '.stderr']);
  assert.deepEqual(readdirSync(directory).sort(), ['run.json', 'build.json', 'cases.json', ...streams].sort());
  const run = readReceipt(directory, 'run.json');
  assert.deepEqual([run.runId, run.attempt, run.commit], [runId, attempt, commit], 'Wrong GitHub run identity');
  assert.equal(run.imageOS, 'win22');
  assert.match(run.imageVersion, /^\d+(?:\.\d+)+$/);

  const build = readReceipt(directory, 'build.json');
  assert.equal(build.scope, 'fixed-fixture-build');
  assert.equal(build.observerCheck, 'self-check-passed');
  assert.equal(build.liveTreeRun, false);
  assert.match(build.compilerSha256, /^[0-9a-f]{64}$/);
  assert.match(build.fixtureSha256, /^[0-9a-f]{64}$/);
  const expectedSources = Object.fromEntries(sources.map(name =>
    [name, hash(readFileSync(path.join(import.meta.dirname, name)))]));
  assert.deepEqual(build.sources, expectedSources, 'Build sources differ from the checked-out fixture');

  const summary = readReceipt(directory, 'cases.json');
  assert.equal(summary.scope, 'fixed-fixture-only');
  assert.equal(summary.providerAdmitted, false);
  assert.equal(summary.isolationQualified, false);
  assert.equal(Object.hasOwn(summary, 'failure'), false);
  assert.equal(summary.fixtureSha256, build.fixtureSha256);
  assert.equal(path.win32.basename(path.win32.dirname(summary.evidenceDirectory)), 'anti-bla-' + runId + '-' + attempt);
  assert.match(path.win32.basename(summary.evidenceDirectory), /^fixed-tree-[A-Za-z0-9]+$/);
  assert.deepEqual(summary.cases.map(row => row.scenario), scenarios);
  assert.equal(new Set(summary.cases.map(row => row.challenge)).size, scenarios.length, 'Reused case challenge');

  const caseByProcess = new Map();
  const cases = summary.cases.map(row => {
    const stdout = readEvidence(directory, row.scenario + '.jsonl');
    const stderr = readEvidence(directory, row.scenario + '.stderr');
    const observerLost = row.scenario === 'observer-loss';
    assert.equal(row.result, observerLost ? 'unknown' : 'fixture-case-observed');
    assert.equal(row.exit, observerLost ? 4 : 0);
    assert.equal(row.signal, null);
    assert.equal(row.spawnError, null);
    assert.match(row.challenge, /^[0-9a-f]{32}$/);
    assert.equal(stderr.length, 0, 'Unexpected controller error output');
    assert.equal(hash(stderr), row.stderrSha256);
    assert.equal(hash(stdout), row.stdoutSha256);
    const verified = verifyFixtureTrial(stdout, row, caseByProcess);
    return { scenario: row.scenario, result: row.result, events: verified.events,
      elapsedMs: verified.elapsedMs, runnerElapsedMs: row.runnerElapsedMs };
  });
  return { scope: 'fixed-fixture-only', runId, attempt, commit, imageVersion: run.imageVersion,
    fixtureSha256: build.fixtureSha256, cases, providerAdmitted: false, isolationQualified: false };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const [directory, runId, attempt, commit, ...extra] = process.argv.slice(2);
    assert.ok(directory && !extra.length, 'Expected evidence directory, GitHub run ID, attempt and commit');
    console.log(JSON.stringify(verifyEvidenceBundle(directory, { runId, attempt, commit }), null, 2));
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}
