import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { verifyEvidenceBundle } from '../../scripts/research/rea-guardian/windows-fixture/verify-evidence.mjs';
import { recordFixtureCases } from '../../scripts/research/rea-guardian/windows-fixture/case-receipt.mjs';

const identity = Object.freeze({ runId: '123', attempt: '1', commit: 'a'.repeat(40) });
const scenarios = ['close', 'parent-exit', 'guardian-death', 'cancel-before-leaf', 'cancel-after-ready', 'blocked-input', 'repeat-close', 'stale-leaf-identity', 'observer-loss'];
const sources = ['Guardian.cs', 'Observer.cs', 'Controller.cs', 'Program.cs', 'ObserverSelfCheck.cs'];
const fixtureSha256 = 'b'.repeat(64);
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const json = value => Buffer.from(JSON.stringify(value, null, 2) + '\n');
const read = (dir, name) => JSON.parse(readFileSync(path.join(dir, name), 'utf8'));
const save = (dir, name, value) => writeFileSync(path.join(dir, name), json(value));

function transcript(scenario, challenge) {
  let events = scenario === 'cancel-before-leaf'
    ? ['root-alive', 'sentinel-alive', 'root-awaiting-leaf-permission', 'startup-job-accounted', 'startup-job-members',
      'requesting-cancel', 'cancelled-job-accounted',
      'root-exited-sentinel-alive']
    : ['root-alive', 'sentinel-alive', 'leaf-alive', 'fixture-tree-ready',
    ...(scenario === 'parent-exit' ? ['root-exit-acknowledged', 'root-exited-leaf-alive'] : []),
    ...(scenario === 'observer-loss' ? ['leaf-witness-disposed'] : []),
    ...(scenario === 'stale-leaf-identity' ? ['stale-leaf-identity-rejected', 'tree-alive-after-rejection'] : []),
    ...(scenario === 'blocked-input' ? ['partial-close-read', 'tree-alive-with-partial-input', 'guardian-watchdog-exited']
      : scenario === 'guardian-death' ? ['guardian-alive', 'terminating-guardian', 'guardian-exited'] : ['requesting-close']),
    scenario === 'observer-loss' ? 'root-exited-leaf-unobservable-sentinel-alive' : 'tree-exited-sentinel-alive'];
  if (scenario === 'repeat-close') {
    events = ['root-alive', 'sentinel-alive', 'leaf-alive', 'fixture-tree-ready', 'first-close-request',
      'first-close-receipt', 'tree-exited-before-repeat', 'second-close-request', 'second-close-receipt',
      'tree-exited-sentinel-alive'];
  }
  if (scenario === 'cancel-after-ready') {
    events = ['root-alive', 'sentinel-alive', 'leaf-alive', 'fixture-tree-ready', 'ready-job-accounted',
      'ready-job-members', 'requesting-cancel', 'cancelled-job-accounted', 'tree-exited-sentinel-alive'];
  }
  events.push('sentinel-teardown', scenario === 'observer-loss' ? 'fixture-case-unknown' : 'fixture-case-observed');
  const blockedTimes = [10, 20, 30, 40, 50, 1050, 30050, 30060, 30065, 30070];
  // Adjacent trials reuse PIDs one FILETIME tick apart, above Number's exact range.
  const firstCreation = 134405130983161840n + BigInt(scenarios.indexOf(scenario));
  const rows = events.map((event, index) => ({ run: challenge, case: scenario, event,
    elapsedMs: scenario === 'blocked-input' ? blockedTimes[index] : index * 2,
    ...(['root-alive', 'sentinel-alive', 'leaf-alive'].includes(event)
      ? { pid: [111, 222, 333][index], creationFileTime: String(firstCreation + BigInt(index)) } : {}),
    ...(event === 'stale-leaf-identity-rejected'
      ? { pid: 333, claimedCreationFileTime: String(firstCreation + 1n), observedCreationFileTime: String(firstCreation + 2n) } : {}),
    ...(event === 'ready-job-accounted' ? { totalProcesses: 3, activeProcesses: 3 } : {}),
    ...(event === 'ready-job-members' ? { memberPids: '111,333,444' } : {}),
    ...(event === 'startup-job-accounted' ? { totalProcesses: 1, activeProcesses: 1 } : {}),
    ...(event === 'startup-job-members' ? { memberPids: '111' } : {}),
    ...(event === 'cancelled-job-accounted' ? { totalProcesses: scenario === 'cancel-after-ready' ? 3 : 1, activeProcesses: 0 } : {}),
    ...(event === 'guardian-watchdog-exited' ? { exitCode: 124 } : {}),
    ...(['guardian-alive', 'guardian-exited'].includes(event) ? { pid: 444, creationFileTime: String(firstCreation + 3n) } : {}),
    ...(event === 'guardian-exited' ? { terminationIssued: 1, exitCode: 47, controllerExitCode: 47 } : {}),
    ...(event === 'sentinel-teardown' ? { pid: 222, creationFileTime: String(firstCreation + 1n), terminationIssued: 1, exitCode: 49 } : {}),
    ...(event === 'root-exited-leaf-alive' ? { exitCode: 23 } : {}),
    ...(event.startsWith('first-close-') ? { requestNonce: 'a'.repeat(32) } : {}),
    ...(event.startsWith('second-close-') ? { requestNonce: 'b'.repeat(32) } : {}),
    ...(event.endsWith('-receipt') ? { receiptId: 'c'.repeat(32) } : {}) }));
  return Buffer.from(rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n');
}

function evidenceDirectory(t) {
  const dir = mkdtempSync(path.join(tmpdir(), 'anti-bla-evidence-test-'));
  const relative = path.relative(path.resolve(tmpdir()), path.resolve(dir));
  assert.ok(relative && relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function bundle(t) {
  const dir = evidenceDirectory(t);
  const sourceHashes = Object.fromEntries(sources.map(name => [name, sha256(readFileSync(
    new URL(`../../scripts/research/rea-guardian/windows-fixture/${name}`, import.meta.url)))]));
  save(dir, 'run.json', { ...identity, imageOS: 'win22', imageVersion: '20261123.376.1' });
  save(dir, 'build.json', { scope: 'fixed-fixture-build', compilerSha256: 'c'.repeat(64), sources: sourceHashes,
    fixtureSha256, observerCheck: 'self-check-passed', liveTreeRun: false });
  const cases = scenarios.map((scenario, index) => {
    const challenge = String(index + 1).repeat(32), stdout = transcript(scenario, challenge), stderr = Buffer.alloc(0);
    writeFileSync(path.join(dir, `${scenario}.jsonl`), stdout);
    writeFileSync(path.join(dir, `${scenario}.stderr`), stderr);
    const lost = scenario === 'observer-loss';
    return { scenario, result: lost ? 'unknown' : 'fixture-case-observed', challenge, exit: lost ? 4 : 0, signal: null,
      runnerElapsedMs: scenario === 'blocked-input' ? 30150 : 150,
      stdoutSha256: sha256(stdout), stderrSha256: sha256(stderr), spawnError: null };
  });
  save(dir, 'cases.json', { scope: 'fixed-fixture-only', fixtureSha256, cases, providerAdmitted: false,
    isolationQualified: false, evidenceDirectory: 'D:\\a\\_temp\\anti-bla-123-1\\fixed-tree-ABC123' });
  return dir;
}

test('accepts a complete synthetic fixture-only bundle', async t => {
  const result = await verifyEvidenceBundle(bundle(t), identity);
  assert.ok(Array.isArray(result.cases));
  assert.equal(result.cases.length, 9);
  assert.equal(result.cases.at(-1).result, 'unknown');
});

test('abrupt receipt-writer exit preserves completed, interrupted and unstarted cases', t => {
  const dir = evidenceDirectory(t);
  const writer = new URL('../../scripts/research/rea-guardian/windows-fixture/case-receipt.mjs', import.meta.url);
  // Only the receipt writer runs in the child. Exit during the second synthetic observation.
  const child = spawnSync(process.execPath, ['--input-type=module', '-e', `
    import { recordFixtureCases } from ${JSON.stringify(writer.href)};
    const cases = ['close', 'parent-exit', 'guardian-death'].map(scenario => ({ scenario, result: 'not-run' }));
    recordFixtureCases({ evidenceDirectory: process.argv[1], cases }, row => {
      if (row.scenario === 'parent-exit') process.exit(17);
      row.exit = 0;
      return 'fixture-case-observed';
    });
  `, dir], { encoding: 'utf8', timeout: 10000 });
  assert.ifError(child.error);
  assert.equal(child.status, 17, child.stderr);
  const receipt = read(dir, 'cases.json');
  assert.deepEqual(receipt.cases.map(row => row.result), ['fixture-case-observed', 'unknown', 'not-run']);
  assert.equal(receipt.cases[0].exit, 0);
  assert.match(receipt.cases[0].challenge, /^[0-9a-f]{32}$/);
  assert.match(receipt.cases[1].challenge, /^[0-9a-f]{32}$/);
  assert.notEqual(receipt.cases[0].challenge, receipt.cases[1].challenge);
  assert.equal(Object.hasOwn(receipt.cases[1], 'exit'), false);
  assert.equal(Object.hasOwn(receipt.cases[2], 'challenge'), false);
});

test('a receipt writer refuses to start in a directory containing a previous receipt', t => {
  const dir = evidenceDirectory(t);
  save(dir, 'cases.json', { prior: true });
  let started = false;
  assert.throws(() => recordFixtureCases({ evidenceDirectory: dir, cases: [{ scenario: 'close', result: 'not-run' }] },
    () => { started = true; }), { code: 'EEXIST' });
  assert.equal(started, false);
  assert.deepEqual(read(dir, 'cases.json'), { prior: true });
});

test('a failed replacement leaves the last complete checkpoint readable', t => {
  const dir = evidenceDirectory(t), cases = [{ scenario: 'close', result: 'not-run' }];
  assert.throws(() => recordFixtureCases({ evidenceDirectory: dir, cases }, () => {
    writeFileSync(path.join(dir, 'cases.json.pending'), '{', { flag: 'wx' });
    return 'fixture-case-observed';
  }), { code: 'EEXIST' });
  assert.equal(read(dir, 'cases.json').cases[0].result, 'unknown');
});

test('a caught observation failure preserves its exit and the unstarted cases', t => {
  const dir = evidenceDirectory(t);
  const cases = ['close', 'parent-exit'].map(scenario => ({ scenario, result: 'not-run' }));
  assert.throws(() => recordFixtureCases({ evidenceDirectory: dir, cases }, row => {
    row.exit = 2;
    throw new Error('incomplete observation');
  }), /incomplete observation/);
  const receipt = read(dir, 'cases.json');
  assert.equal(receipt.failure, 'incomplete observation');
  assert.equal(receipt.cases[0].exit, 2);
  assert.deepEqual(receipt.cases.map(row => row.result), ['unknown', 'not-run']);
});

test('an unwritable failure receipt still reports the observation error and the checkpoint error', t => {
  const dir = evidenceDirectory(t);
  const cases = ['close', 'parent-exit', 'guardian-death'].map(scenario => ({ scenario, result: 'not-run' }));
  const observationError = new Error('leaf witness disconnected');
  assert.throws(() => recordFixtureCases({ evidenceDirectory: dir, cases }, row => {
    if (row.scenario === 'close') return 'fixture-case-observed';
    writeFileSync(path.join(dir, 'cases.json.pending'), '{', { flag: 'wx' });
    throw observationError;
  }), error => {
    assert.match(error.message, /parent-exit/);
    assert.match(error.message, /leaf witness disconnected/);
    assert.match(error.message, /EEXIST/);
    assert.ok(error instanceof AggregateError);
    assert.equal(error.errors[0], observationError);
    assert.equal(error.errors[1].code, 'EEXIST');
    return true;
  });
  assert.deepEqual(read(dir, 'cases.json').cases.map(row => row.result), ['fixture-case-observed', 'unknown', 'not-run']);
  assert.equal(readFileSync(path.join(dir, 'cases.json.pending'), 'utf8'), '{');
});

test('the runner must observe at least the duration claimed by the controller', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'blocked-input');
  const last = readFileSync(path.join(dir, 'blocked-input.jsonl'), 'utf8').trimEnd().split('\n').at(-1);
  const elapsedMs = JSON.parse(last).elapsedMs;
  for (const runnerElapsedMs of [undefined, null, -1, 100, elapsedMs - 1, String(elapsedMs), elapsedMs + 0.5, Number.MAX_SAFE_INTEGER + 1]) {
    trial.runnerElapsedMs = runnerElapsedMs;
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity), /runner duration/);
  }
  for (const runnerElapsedMs of [elapsedMs, elapsedMs + 100]) {
    trial.runnerElapsedMs = runnerElapsedMs;
    save(dir, 'cases.json', receipt);
    const checked = verifyEvidenceBundle(dir, identity).cases.find(row => row.scenario === 'blocked-input');
    assert.deepEqual([checked.elapsedMs, checked.runnerElapsedMs], [elapsedMs, runnerElapsedMs]);
  }
});

for (const scenario of ['close', 'cancel-before-leaf', 'observer-loss']) {
  test(`${scenario} requires an explicit teardown of the original sentinel after its survival observation`, t => {
    const dir = bundle(t), receipt = read(dir, 'cases.json');
    const trial = receipt.cases.find(row => row.scenario === scenario);
    const file = path.join(dir, scenario + '.jsonl'), original = readFileSync(file, 'utf8');
    const originalRows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    const birth = originalRows.find(row => row.event === 'sentinel-alive').creationFileTime;
    for (const change of ['missing', 'early', { pid: 111 }, { creationFileTime: String(BigInt(birth) - 1n) },
      { terminationIssued: 0 }, { terminationIssued: '1' }, { exitCode: 3 }, { exitCode: '49' }]) {
      const rows = structuredClone(originalRows);
      const i = rows.findIndex(row => row.event === 'sentinel-teardown');
      if (change === 'missing') rows.splice(i, 1);
      else if (change === 'early') {
        rows[i].elapsedMs = rows[i - 1].elapsedMs;
        [rows[i - 1], rows[i]] = [rows[i], rows[i - 1]];
      }
      else Object.assign(rows[i], change);
      const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
      writeFileSync(file, changed);
      trial.stdoutSha256 = sha256(changed);
      save(dir, 'cases.json', receipt);
      assert.throws(() => verifyEvidenceBundle(dir, identity), /Invalid fixture events/);
    }
  });
}

test('parent exit requires both the pipe acknowledgment and the witnessed cooperative exit code', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'parent-exit');
  const file = path.join(dir, 'parent-exit.jsonl'), original = readFileSync(file, 'utf8');
  for (const [acknowledged, exitCode] of [[false, undefined], [false, 23], [true, undefined],
    [true, 0], [true, 2], [true, 3], [true, 259], [true, '23']]) {
    let rows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    if (!acknowledged) rows = rows.filter(row => row.event !== 'root-exit-acknowledged');
    rows.find(row => row.event === 'root-exited-leaf-alive').exitCode = exitCode;
    const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity), /Invalid fixture events/);
  }
});

test('guardian death requires an issued termination and matching identity and exit status', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'guardian-death');
  const file = path.join(dir, trial.scenario + '.jsonl'), original = readFileSync(file, 'utf8');
  const guardian = original.trimEnd().split('\r\n').map(line => JSON.parse(line)).find(row => row.event === 'guardian-alive');
  for (const update of [null, { pid: 111 }, { creationFileTime: String(BigInt(guardian.creationFileTime) - 1n) },
    { exitCode: 0, controllerExitCode: 0 }, { exitCode: 124 }, { controllerExitCode: 48 },
    { controllerExitCode: undefined }, { exitCode: '47' },
    { terminationIssued: undefined }, { terminationIssued: 0 }, { terminationIssued: '1' }]) {
    let rows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    if (update === null) rows = rows.filter(row => !['guardian-alive', 'guardian-exited'].includes(row.event));
    else Object.assign(rows.find(row => row.event === 'guardian-exited'), update);
    const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity), /Invalid fixture events/);
  }
});

test('accepts a CRLF run receipt as written on Windows', async t => {
  const dir = bundle(t), file = path.join(dir, 'run.json');
  writeFileSync(file, readFileSync(file, 'utf8').replaceAll('\n', '\r\n'));
  const result = await verifyEvidenceBundle(dir, identity);
  assert.equal(result.cases.length, 9);
});

for (const [scenario, role] of [['cancel-before-leaf', 'root-alive'], ['observer-loss', 'leaf-alive']]) {
  test(`rejects a process identity copied from close into ${scenario} even after rehashing`, t => {
    const dir = bundle(t), receipt = read(dir, 'cases.json');
    const source = JSON.parse(readFileSync(path.join(dir, 'close.jsonl'), 'utf8').split('\n')[0]);
    const trial = receipt.cases.find(row => row.scenario === scenario);
    const file = path.join(dir, scenario + '.jsonl');
    const rows = readFileSync(file, 'utf8').trimEnd().split('\n').map(line => JSON.parse(line));
    // Keep all PIDs distinct inside this transcript, including for a cross-role copy.
    rows.find(row => row.event === 'root-alive').pid = 777;
    Object.assign(rows.find(row => row.event === role), { pid: source.pid, creationFileTime: source.creationFileTime });
    const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity), /process identity.*close.*reused/i);
  });
}

test('a stale identity refusal must match the live leaf and its exact Windows creation time', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'stale-leaf-identity');
  const file = path.join(dir, trial.scenario + '.jsonl'), original = readFileSync(file, 'utf8');
  const leaf = original.trimEnd().split('\r\n').map(line => JSON.parse(line)).find(row => row.event === 'leaf-alive');
  const staleTime = String(BigInt(leaf.creationFileTime) - 1n);
  for (const [event, update] of [
    ['stale-leaf-identity-rejected', { pid: 222 }],
    ['stale-leaf-identity-rejected', { observedCreationFileTime: staleTime }],
    ['stale-leaf-identity-rejected', { claimedCreationFileTime: leaf.creationFileTime }],
    ['stale-leaf-identity-rejected', { claimedCreationFileTime: '0' + staleTime }],
    ['stale-leaf-identity-rejected', { event: 'fixture-case-unknown' }],
    ['tree-alive-after-rejection', { event: 'requesting-close' }]
  ]) {
    const rows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    Object.assign(rows.find(row => row.event === event), update);
    const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity));
  }
});

test('cancellation after readiness requires a witnessed tree and unchanged cumulative Job membership', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'cancel-after-ready');
  const file = path.join(dir, trial.scenario + '.jsonl'), original = readFileSync(file, 'utf8');
  for (const [event, updates] of [
    ['fixture-tree-ready', { event: 'root-awaiting-leaf-permission' }],
    ['ready-job-accounted', { activeProcesses: 1 }], ['ready-job-accounted', { totalProcesses: 2 }],
    ['ready-job-accounted', { activeProcesses: '3' }], ['ready-job-accounted', { totalProcesses: 4294967296 }],
    ['requesting-cancel', { event: 'requesting-close' }], ['cancelled-job-accounted', { totalProcesses: 4 }],
    ['cancelled-job-accounted', { totalProcesses: 2 }], ['cancelled-job-accounted', { activeProcesses: 1 }],
    ['tree-exited-sentinel-alive', { event: 'root-exited-sentinel-alive' }]
  ]) {
    const rows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    Object.assign(rows.find(row => row.event === event), updates);
    const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity));
  }
});

test('a cancellation receipt must place the witnessed root and leaf inside the ready Job and the sentinel outside', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'cancel-after-ready');
  const file = path.join(dir, trial.scenario + '.jsonl'), original = readFileSync(file, 'utf8');
  // The old count-only receipt and every altered list retain valid stream hashes.
  for (const memberPids of [undefined, '333,444,555', '111,444,555', '111,222,333', '111,333',
    '111,333,333', '333,111,444', '0111,333,444', '111,333,2147483648', '111,333,4e2', 333]) {
    let rows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    if (memberPids === undefined) rows = rows.filter(row => row.event !== 'ready-job-members');
    else rows.find(row => row.event === 'ready-job-members').memberPids = memberPids;
    const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity), /Invalid fixture events/);
  }
});

test('ready Job membership accepts two through six observed PIDs and rejects an oversized complete list', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'cancel-after-ready');
  const file = path.join(dir, trial.scenario + '.jsonl'), original = readFileSync(file, 'utf8');
  const pids = [111, 333, 444, 555, 666, 777, 888];
  for (let count = 2; count <= pids.length; count++) {
    const rows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    Object.assign(rows.find(row => row.event === 'ready-job-accounted'), { activeProcesses: count, totalProcesses: count });
    rows.find(row => row.event === 'ready-job-members').memberPids = pids.slice(0, count).join(',');
    rows.find(row => row.event === 'cancelled-job-accounted').totalProcesses = count;
    const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    if (count <= 6) assert.doesNotThrow(() => verifyEvidenceBundle(dir, identity));
    else assert.throws(() => verifyEvidenceBundle(dir, identity), /pre-cancel Job member count/);
  }
});

test('repeated close requires two matched replies around an observed cleanup', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'repeat-close');
  const file = path.join(dir, 'repeat-close.jsonl'), original = readFileSync(file, 'utf8');
  for (const mutate of [
    rows => { rows.find(row => row.event === 'second-close-receipt').receiptId = 'd'.repeat(32); },
    rows => { rows.find(row => row.event === 'second-close-receipt').requestNonce = 'a'.repeat(32); },
    rows => { rows.find(row => row.event === 'first-close-receipt').requestNonce = 'b'.repeat(32); },
    rows => { for (const row of rows.filter(r => r.event.startsWith('second-close-'))) row.requestNonce = 'a'.repeat(32); },
    rows => { for (const row of rows.filter(r => r.event.endsWith('-receipt'))) row.receiptId = 'invalid'; },
    rows => { rows.find(row => row.event === 'tree-exited-before-repeat').event = 'fixture-tree-ready'; }
  ]) {
    const rows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    mutate(rows);
    const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity));
  }
});

test('blocked input requires a consumed prefix, a watchdog exit and bounded cleanup', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'blocked-input');
  const file = path.join(dir, 'blocked-input.jsonl'), original = readFileSync(file, 'utf8');
  for (const [before, after] of [
    ['partial-close-read', 'requesting-close'], ['"exitCode":124', '"exitCode":0'],
    ['"elapsedMs":30050', '"elapsedMs":29999'], ['"elapsedMs":50}', '"elapsedMs":29999}'],
    ['"elapsedMs":30070', '"elapsedMs":35051']
  ]) {
    const changed = original.replace(before, after);
    assert.notEqual(changed, original);
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity));
  }
});

test('a late exit observation cannot substitute for a live tree one second after the incomplete request', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const trial = receipt.cases.find(row => row.scenario === 'blocked-input');
  const file = path.join(dir, 'blocked-input.jsonl'), original = readFileSync(file, 'utf8');
  for (const sampledAt of [undefined, 1049, 1050, 30050]) {
    let rows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    if (sampledAt === undefined) rows = rows.filter(row => row.event !== 'tree-alive-with-partial-input');
    else rows.find(row => row.event === 'tree-alive-with-partial-input').elapsedMs = sampledAt;
    const changed = rows.map(row => JSON.stringify(row)).join('\r\n') + '\r\n';
    writeFileSync(file, changed);
    trial.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    if (sampledAt === undefined || sampledAt < 1050) assert.throws(() => verifyEvidenceBundle(dir, identity), /Invalid fixture events/);
    else assert.doesNotThrow(() => verifyEvidenceBundle(dir, identity));
  }
});

test('startup cancellation requires the witnessed root alone in the Job before cancellation and no survivors afterward', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const row = receipt.cases.find(entry => entry.scenario === 'cancel-before-leaf');
  const file = path.join(dir, row.scenario + '.jsonl'), original = readFileSync(file, 'utf8');
  for (const [event, update] of [
    ['startup-job-members', null], ['startup-job-accounted', null],
    ['startup-job-members', { memberPids: '222' }], ['startup-job-members', { memberPids: '444' }],
    ['startup-job-members', { memberPids: '111,444' }], ['startup-job-members', { memberPids: '0111' }],
    ['startup-job-accounted', { activeProcesses: 0 }], ['startup-job-accounted', { totalProcesses: 2 }],
    ['root-awaiting-leaf-permission', { event: 'leaf-alive' }], ['requesting-cancel', { event: 'requesting-close' }],
    ['cancelled-job-accounted', { totalProcesses: 2 }], ['cancelled-job-accounted', { activeProcesses: 1 }],
    ['root-exited-sentinel-alive', { event: 'tree-exited-sentinel-alive' }]
  ]) {
    let rows = original.trimEnd().split('\r\n').map(line => JSON.parse(line));
    if (update === null) rows = rows.filter(item => item.event !== event);
    else Object.assign(rows.find(item => item.event === event), update);
    const changed = Buffer.from(rows.map(item => JSON.stringify(item)).join('\r\n') + '\r\n');
    writeFileSync(file, changed);
    row.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity));
  }
});

test('observer loss cannot certify a clean exit or accept a generic error', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const lost = receipt.cases.at(-1);
  for (const [result, exit] of [['fixture-case-observed', 4], ['unknown', 0], ['unknown', 2]]) {
    Object.assign(lost, { result, exit });
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity));
  }
});

test('observer loss requires proof of the missing witness even when output hashes match', t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  const lost = receipt.cases.at(-1), file = path.join(dir, 'observer-loss.jsonl');
  const raw = readFileSync(file, 'utf8');
  for (const event of ['leaf-witness-disposed', 'root-exited-leaf-unobservable-sentinel-alive', 'fixture-case-unknown']) {
    const changed = Buffer.from(raw.replace(event, 'fixture-case-observed'));
    writeFileSync(file, changed);
    lost.stdoutSha256 = sha256(changed);
    save(dir, 'cases.json', receipt);
    assert.throws(() => verifyEvidenceBundle(dir, identity));
  }
});

test('rejects a source hash that differs from the adjacent C# source', async t => {
  const dir = bundle(t), receipt = read(dir, 'build.json');
  receipt.sources['Guardian.cs'] = 'd'.repeat(64);
  save(dir, 'build.json', receipt);
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});

test('rejects changed transcript bytes even when the JSONL remains valid', async t => {
  const dir = bundle(t), file = path.join(dir, 'close.jsonl');
  const changed = readFileSync(file, 'utf8').replace('"elapsedMs":0', '"elapsedMs":1');
  writeFileSync(file, changed);
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});

test('rejects nonempty stderr even when its recorded digest agrees', async t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json'), stderr = Buffer.from('unexpected failure\n');
  writeFileSync(path.join(dir, 'close.stderr'), stderr);
  receipt.cases[0].stderrSha256 = sha256(stderr);
  save(dir, 'cases.json', receipt);
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});

test('rejects a fixture image hash inconsistent between build and cases', async t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  receipt.fixtureSha256 = 'f'.repeat(64);
  save(dir, 'cases.json', receipt);
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});

test('rejects an evidence path belonging to another run', async t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  receipt.evidenceDirectory = 'D:\\a\\_temp\\anti-bla-124-1\\fixed-tree-ABC123';
  save(dir, 'cases.json', receipt);
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});

for (const name of ['build.json', 'cases.json', 'run.json', ...scenarios.flatMap(s => [`${s}.jsonl`, `${s}.stderr`])]) {
  test(`rejects missing ${name}`, async t => {
    const dir = bundle(t);
    unlinkSync(path.join(dir, name));
    await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
  });
}

test('rejects swapped trial transcripts even when their recorded byte hashes are updated', async t => {
  const dir = bundle(t), a = readFileSync(path.join(dir, 'close.jsonl')), b = readFileSync(path.join(dir, 'parent-exit.jsonl'));
  writeFileSync(path.join(dir, 'close.jsonl'), b);
  writeFileSync(path.join(dir, 'parent-exit.jsonl'), a);
  const receipt = read(dir, 'cases.json');
  receipt.cases[0].stdoutSha256 = sha256(b);
  receipt.cases[1].stdoutSha256 = sha256(a);
  save(dir, 'cases.json', receipt);
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});

test('rejects a reused case challenge even when the transcript and digest agree', async t => {
  const dir = bundle(t), receipt = read(dir, 'cases.json');
  receipt.cases[1].challenge = receipt.cases[0].challenge;
  const changed = transcript('parent-exit', receipt.cases[1].challenge);
  writeFileSync(path.join(dir, 'parent-exit.jsonl'), changed);
  receipt.cases[1].stdoutSha256 = sha256(changed);
  save(dir, 'cases.json', receipt);
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});

test('a verification retry must use the attempt that produced the Windows records', t => {
  const dir = bundle(t);
  assert.equal(verifyEvidenceBundle(dir, identity).attempt, '1');
  assert.throws(() => verifyEvidenceBundle(dir, { ...identity, attempt: '2' }), /Wrong GitHub run identity/);
});

test('rejects a run receipt bound to a different commit', async t => {
  const dir = bundle(t), receipt = read(dir, 'run.json');
  receipt.commit = 'e'.repeat(40);
  save(dir, 'run.json', receipt);
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});

test('rejects duplicate run identity keys even when the last commit matches', async t => {
  const dir = bundle(t), file = path.join(dir, 'run.json');
  const source = readFileSync(file, 'utf8');
  writeFileSync(file, source.replace(`"commit": "${identity.commit}"`, `"commit": "${'e'.repeat(40)}",\n  "commit": "${identity.commit}"`));
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});

for (const field of ['providerAdmitted', 'isolationQualified']) {
  test(`rejects false ${field} elevation`, async t => {
    const dir = bundle(t), receipt = read(dir, 'cases.json');
    receipt[field] = true;
    save(dir, 'cases.json', receipt);
    await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
  });
}

test('rejects a build receipt claiming a live tree run', async t => {
  const dir = bundle(t), receipt = read(dir, 'build.json');
  receipt.liveTreeRun = true;
  save(dir, 'build.json', receipt);
  await assert.rejects(async () => verifyEvidenceBundle(dir, identity));
});
