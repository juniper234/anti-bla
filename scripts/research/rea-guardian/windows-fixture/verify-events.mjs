import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const MAX_BYTES = 16384;
const maxFileTime = (1n << 64n) - 1n;
const scenarios = new Set(['close', 'parent-exit', 'guardian-death', 'cancel-before-leaf', 'cancel-after-ready', 'blocked-input', 'repeat-close', 'stale-leaf-identity', 'observer-loss']);
const actionsAfterReadiness = {
  close: ['requesting-close'],
  'stale-leaf-identity': ['stale-leaf-identity-rejected', 'tree-alive-after-rejection', 'requesting-close'],
  'cancel-after-ready': ['ready-job-accounted', 'ready-job-members', 'requesting-cancel', 'cancelled-job-accounted'],
  'parent-exit': ['root-exit-acknowledged', 'root-exited-leaf-alive', 'requesting-close'],
  'guardian-death': ['guardian-alive', 'terminating-guardian', 'guardian-exited'],
  'observer-loss': ['leaf-witness-disposed', 'requesting-close'],
  'blocked-input': ['partial-close-read', 'tree-alive-with-partial-input', 'guardian-watchdog-exited'],
  'repeat-close': ['first-close-request', 'first-close-receipt', 'tree-exited-before-repeat', 'second-close-request', 'second-close-receipt']
};
const stringToken = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;
const integerToken = /(?:0|[1-9][0-9]*)/y;
const fail = message => { throw new Error(`Invalid fixture events: ${message}`); };

// Controller rows are flat objects of strings and nonnegative integers. Parse
// this closed subset explicitly so escaped duplicate keys cannot disappear in
// JSON.parse; nested values, exponents, comments and extra fields are refused.
function parseRow(line) {
  let position = 0;
  const row = Object.create(null);
  const whitespace = () => { while (line[position] === ' ' || line[position] === '\t') position++; };
  const takeString = () => {
    stringToken.lastIndex = position;
    const match = stringToken.exec(line);
    if (!match) fail('malformed string');
    position = stringToken.lastIndex;
    return JSON.parse(match[0]);
  };
  whitespace();
  if (line[position++] !== '{') fail('row must be an object');
  whitespace();
  if (line[position] === '}') fail('empty object');
  for (;;) {
    whitespace();
    const key = takeString();
    if (Object.hasOwn(row, key)) fail('duplicate key');
    whitespace();
    if (line[position++] !== ':') fail('missing colon');
    whitespace();
    let value;
    if (line[position] === '"') value = takeString();
    else {
      integerToken.lastIndex = position;
      const match = integerToken.exec(line);
      if (!match) fail('invalid value');
      position = integerToken.lastIndex;
      value = Number(match[0]);
      if (!Number.isSafeInteger(value)) fail('integer out of range');
    }
    row[key] = value;
    whitespace();
    const delimiter = line[position++];
    if (delimiter === '}') break;
    if (delimiter !== ',') fail('invalid object delimiter');
  }
  whitespace();
  if (position !== line.length) fail('trailing row data');
  return row;
}

export function verifyFixtureTrial(bytes, trial, caseByProcess) {
  if (!Number.isSafeInteger(trial.runnerElapsedMs) || trial.runnerElapsedMs < 0) fail('missing or invalid runner duration');
  return verifyFixtureEvents(bytes, trial.scenario, trial.challenge, caseByProcess, trial.runnerElapsedMs);
}

/** Check one complete controller JSONL transcript. It proves only the shape of
 * supplied bytes, not process identity, guest isolation, or event authenticity.
 * A suite caller supplies a fresh map for the sequential cases on one guest. */
export function verifyFixtureEvents(bytes, expectedScenario, expectedRunId, caseByProcess, runnerElapsedMs = Infinity) {
  if (!scenarios.has(expectedScenario)) fail('unsupported scenario');
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > MAX_BYTES) fail('byte size');
  let input;
  try { input = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch { fail('invalid UTF-8'); }
  if (!input.endsWith('\n')) fail('incomplete final row');
  const lines = input.slice(0, -1).split('\n').map(line => line.endsWith('\r') ? line.slice(0, -1) : line);
  const startupCancellation = expectedScenario === 'cancel-before-leaf';
  const expected = startupCancellation
    ? ['root-alive', 'sentinel-alive', 'root-awaiting-leaf-permission', 'startup-job-accounted', 'startup-job-members', 'requesting-cancel',
      'cancelled-job-accounted', 'root-exited-sentinel-alive']
    : ['root-alive', 'sentinel-alive', 'leaf-alive', 'fixture-tree-ready',
    ...actionsAfterReadiness[expectedScenario],
    expectedScenario === 'observer-loss' ? 'root-exited-leaf-unobservable-sentinel-alive' : 'tree-exited-sentinel-alive'];
  expected.push('sentinel-teardown', expectedScenario === 'observer-loss' ? 'fixture-case-unknown' : 'fixture-case-observed');
  if (lines.length !== expected.length) fail('incomplete or repeated rows');
  let runId, elapsed = -1;
  let closeNonce, closeReceipt, preCancelTotal, preCancelActive, leafIdentity, guardianIdentity, sentinelIdentity;
  let deadlineMs = expectedScenario === 'blocked-input' ? 45000 : 15000;
  const roleByPid = new Map();
  const processKeys = [];
  for (let i = 0; i < lines.length; i++) {
    const row = parseRow(lines[i]);
    const processIdentity = i < (startupCancellation ? 2 : 3) || expected[i] === 'guardian-alive';
    const required = ['run', 'case', 'event', 'elapsedMs'];
    if (processIdentity) required.push('pid', 'creationFileTime');
    if (expected[i] === 'stale-leaf-identity-rejected') {
      required.push('pid', 'claimedCreationFileTime', 'observedCreationFileTime');
      const creation = BigInt(leafIdentity.creationFileTime);
      if (row.pid !== leafIdentity.pid || row.observedCreationFileTime !== leafIdentity.creationFileTime ||
          creation <= 1n || row.claimedCreationFileTime !== String(creation - 1n)) fail('stale leaf identity');
    }
    if (expectedScenario === 'repeat-close' && expected[i].endsWith('-request')) {
      required.push('requestNonce');
      if (!/^[0-9a-f]{32}$/.test(row.requestNonce) || row.requestNonce === closeNonce) fail('invalid or reused close nonce');
      closeNonce = row.requestNonce;
    }
    if (expectedScenario === 'repeat-close' && expected[i].endsWith('-receipt')) {
      required.push('requestNonce', 'receiptId');
      if (row.requestNonce !== closeNonce || !/^[0-9a-f]{32}$/.test(row.receiptId)) fail('unbound close receipt');
      if (closeReceipt !== undefined && row.receiptId !== closeReceipt) fail('inconsistent close receipt');
      closeReceipt = row.receiptId;
    }
    if (expected[i] === 'guardian-watchdog-exited') required.push('exitCode');
    if (expected[i] === 'sentinel-teardown') {
      required.push('pid', 'creationFileTime', 'terminationIssued', 'exitCode');
      if (row.pid !== sentinelIdentity.pid || row.creationFileTime !== sentinelIdentity.creationFileTime ||
          row.terminationIssued !== 1 || row.exitCode !== 49) fail('sentinel teardown evidence');
    }
    if (expected[i] === 'guardian-exited') {
      required.push('pid', 'creationFileTime', 'terminationIssued', 'exitCode', 'controllerExitCode');
      if (row.pid !== guardianIdentity.pid || row.creationFileTime !== guardianIdentity.creationFileTime ||
          row.terminationIssued !== 1 || row.exitCode !== 47 || row.controllerExitCode !== 47) fail('guardian termination evidence');
    }
    if (expected[i] === 'root-exited-leaf-alive') {
      required.push('exitCode');
      if (row.exitCode !== 23) fail('cooperative root exit code');
    }
    if (expected[i] === 'startup-job-accounted' || expected[i] === 'ready-job-accounted') {
      required.push('totalProcesses', 'activeProcesses');
      if (startupCancellation) {
        if (row.activeProcesses !== 1 || row.totalProcesses !== 1) fail('startup Job counts');
      } else if (!Number.isInteger(row.activeProcesses) || !Number.isInteger(row.totalProcesses) ||
          row.activeProcesses < 2 || row.totalProcesses < row.activeProcesses || row.totalProcesses > 0xffffffff) {
        fail('ready Job counts');
      }
      preCancelTotal = row.totalProcesses;
      preCancelActive = row.activeProcesses;
    }
    if (expected[i] === 'startup-job-members' || expected[i] === 'ready-job-members') {
      required.push('memberPids');
      if (typeof row.memberPids !== 'string') fail('pre-cancel Job member list');
      const fields = row.memberPids.split(',');
      if (fields.length !== preCancelActive || fields.length > 6) fail('pre-cancel Job member count');
      const members = fields.map(Number);
      for (const [index, pid] of members.entries()) {
        if (!Number.isInteger(pid) || pid < 1 || pid > 2147483647 || String(pid) !== fields[index] ||
            (index > 0 && pid <= members[index - 1])) fail('pre-cancel Job member PID');
      }
      const roles = members.map(pid => roleByPid.get(pid));
      if (!roles.includes('root-alive') || roles.includes('sentinel-alive') ||
          (!startupCancellation && !roles.includes('leaf-alive'))) fail('pre-cancel Job membership');
    }
    if (expected[i] === 'cancelled-job-accounted') {
      required.push('totalProcesses', 'activeProcesses');
      if (row.totalProcesses !== preCancelTotal || row.activeProcesses !== 0) {
        fail('cancellation Job counts');
      }
    }
    if (Object.keys(row).length !== required.length || required.some(key => !Object.hasOwn(row, key))) fail('incorrect fields');
    if (typeof row.run !== 'string' || !/^[a-f0-9]{32}$/.test(row.run)) fail('invalid run');
    if (runId === undefined) runId = row.run;
    if (row.run !== runId || row.case !== expectedScenario || row.event !== expected[i]) fail('identity or event order');
    if (!Number.isSafeInteger(row.elapsedMs) || row.elapsedMs < 0 || row.elapsedMs < elapsed || row.elapsedMs > deadlineMs) fail('elapsed time');
    if (row.event === 'tree-alive-with-partial-input' && row.elapsedMs - elapsed < 1000) fail('partial-input observation interval');
    if (row.event === 'guardian-watchdog-exited') {
      if (row.exitCode !== 124 || row.elapsedMs < 30000) fail('guardian watchdog evidence');
      deadlineMs = Math.min(deadlineMs, row.elapsedMs + 5000);
    }
    elapsed = row.elapsedMs;
    if (processIdentity) {
      if (!Number.isSafeInteger(row.pid) || row.pid < 1 || row.pid > 2147483647 || roleByPid.has(row.pid)) fail('process identity');
      roleByPid.set(row.pid, row.event);
      if (typeof row.creationFileTime !== 'string' || !/^[1-9][0-9]{0,19}$/.test(row.creationFileTime) ||
          BigInt(row.creationFileTime) > maxFileTime) fail('creation FILETIME');
      if (caseByProcess) {
        const key = `${row.pid}/${row.creationFileTime}`;
        if (caseByProcess.has(key)) fail(`process identity ${key} from ${caseByProcess.get(key)} reused in ${expectedScenario}`);
        processKeys.push(key);
      }
      if (row.event === 'leaf-alive') leafIdentity = row;
      if (row.event === 'guardian-alive') guardianIdentity = row;
      if (row.event === 'sentinel-alive') sentinelIdentity = row;
    }
  }
  if (expectedRunId !== undefined && runId !== expectedRunId) fail('transcript belongs to another invocation');
  if (elapsed > runnerElapsedMs) fail('controller elapsed time exceeds runner duration');
  for (const key of processKeys) caseByProcess.set(key, expectedScenario);
  return Object.freeze({ schema: 'anti-bla.fixture-events-diagnostic/1', scenario: expectedScenario, runId,
    events: lines.length, elapsedMs: elapsed, status: 'observed-format-only', authenticated: false,
    releaseAuthority: false, admissionAuthority: false });
}

async function main() {
  if (process.argv.length !== 3 || !scenarios.has(process.argv[2])) fail('expected one scenario');
  const buffer = Buffer.alloc(MAX_BYTES);
  let used = 0;
  for await (const chunk of process.stdin) {
    if (chunk.length > MAX_BYTES - used) fail('byte size');
    chunk.copy(buffer, used); used += chunk.length;
  }
  process.stdout.write(JSON.stringify(verifyFixtureEvents(buffer.subarray(0, used), process.argv[2])) + '\n');
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { await main(); } catch (error) { process.stderr.write(`${error.message}\n`); process.exitCode = 2; }
}
