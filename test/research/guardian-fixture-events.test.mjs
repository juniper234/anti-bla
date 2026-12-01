import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyFixtureEvents } from '../../scripts/research/rea-guardian/windows-fixture/verify-events.mjs';

const run = '0123456789abcdef0123456789abcdef';
function rows(scenario = 'close') {
  const events = ['root-alive', 'sentinel-alive', 'leaf-alive', 'fixture-tree-ready',
    ...(scenario === 'parent-exit' ? ['root-exit-acknowledged', 'root-exited-leaf-alive'] : []),
    ...(scenario === 'guardian-death' ? ['guardian-alive', 'terminating-guardian', 'guardian-exited'] : ['requesting-close']),
    'tree-exited-sentinel-alive', 'sentinel-teardown', 'fixture-case-observed'];
  return events.map((event, i) => ({ run, case: scenario, event, elapsedMs: i * 3,
    ...(['guardian-alive', 'guardian-exited'].includes(event) ? { pid: 444, creationFileTime: '10000003' } : {}),
    ...(event === 'guardian-exited' ? { terminationIssued: 1, exitCode: 47, controllerExitCode: 47 } : {}),
    ...(event === 'sentinel-teardown' ? { pid: 222, creationFileTime: '10000001', terminationIssued: 1, exitCode: 49 } : {}),
    ...(event === 'root-exited-leaf-alive' ? { exitCode: 23 } : {}),
    ...(i < 3 ? { pid: [111, 222, 333][i], creationFileTime: String(10000000 + i) } : {}) }));
}
const encode = (values, newline = '\n') => Buffer.from(values.map(row => JSON.stringify(row)).join(newline) + newline);

for (const scenario of ['close', 'parent-exit', 'guardian-death']) test(`complete ${scenario} trace is diagnostic only`, () => {
  const values = rows(scenario), output = verifyFixtureEvents(encode(values, '\r\n'), scenario);
  assert.deepEqual(output, { schema: 'anti-bla.fixture-events-diagnostic/1', scenario, runId: run,
    events: values.length, elapsedMs: (values.length - 1) * 3, status: 'observed-format-only',
    authenticated: false, releaseAuthority: false, admissionAuthority: false });
});

test('a valid transcript cannot satisfy another controller invocation', () => {
  const transcript = encode(rows());
  assert.equal(verifyFixtureEvents(transcript, 'close', run).runId, run);
  assert.throws(() => verifyFixtureEvents(transcript, 'close', 'f'.repeat(32)), /another invocation/);
});

test('sentinel survival alone cannot certify its later teardown', () => {
  const withoutTeardown = rows().filter(row => row.event !== 'sentinel-teardown');
  assert.throws(() => verifyFixtureEvents(encode(withoutTeardown), 'close', run), /Invalid fixture events/);
});

test('rejects missing, repeated, reordered, unknown and wrong-scenario records', () => {
  const original = rows();
  const mutations = [original.slice(0, -1), [...original, original.at(-1)],
    [original[1], original[0], ...original.slice(2)],
    original.map((r, i) => i === 4 ? { ...r, event: 'fixture-case-unknown' } : r),
    original.map((r, i) => i === 4 ? { ...r, case: 'guardian-death' } : r),
    original.map((r, i) => i === 4 ? { ...r, run: 'f'.repeat(32) } : r),
    [...original.slice(0, 3), original[2], ...original.slice(3)]];
  for (const mutated of mutations) assert.throws(() => verifyFixtureEvents(encode(mutated), 'close'));
  assert.throws(() => verifyFixtureEvents(encode(rows()), 'parent-exit'));
  assert.throws(() => verifyFixtureEvents(encode(rows()), 'unknown'));
});

test('rejects repeated PIDs and noncanonical or out-of-range process identities', () => {
  const original = rows();
  for (const mutation of [{ pid: 111 }, { pid: 0 }, { pid: -1 }, { pid: 2147483648 }, { pid: 1.5 },
    { creationFileTime: '0' }, { creationFileTime: '01' }, { creationFileTime: '-1' },
    { creationFileTime: '18446744073709551616' }, { creationFileTime: 123 }]) {
    assert.throws(() => verifyFixtureEvents(encode(original.map((r, i) => i === 1 ? { ...r, ...mutation } : r)), 'close'));
  }
});

test('requires nondecreasing bounded elapsed integers and closed event objects', () => {
  const original = rows();
  for (const mutation of [{ elapsedMs: -1 }, { elapsedMs: 1.2 }, { elapsedMs: 15001 }, { elapsedMs: 0 }, { extra: true }]) {
    assert.throws(() => verifyFixtureEvents(encode(original.map((r, i) => i === 3 ? { ...r, ...mutation } : r)), 'close'));
  }
  assert.throws(() => verifyFixtureEvents(encode(original.map((r, i) => i === 0 ? (({ pid, ...rest }) => rest)(r) : r)), 'close'));
  const bounded = original.map((r, i) => ({ ...r, elapsedMs: i === original.length - 1 ? 15000 : 0 }));
  assert.equal(verifyFixtureEvents(encode(bounded), 'close').elapsedMs, 15000);
});

test('rejects duplicate JSON keys, trailing fragments, invalid UTF-8 and overlong inputs', () => {
  const source = encode(rows()).toString();
  assert.throws(() => verifyFixtureEvents(Buffer.from(source.replace('"event":"root-alive"', '"event":"root-alive","\\u0065vent":"root-alive"')), 'close'));
  assert.throws(() => verifyFixtureEvents(Buffer.from(source.trimEnd()), 'close'));
  assert.throws(() => verifyFixtureEvents(Buffer.concat([Buffer.from(source), Buffer.from([0xff])]), 'close'));
  assert.throws(() => verifyFixtureEvents(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(source)]), 'close'));
  assert.throws(() => verifyFixtureEvents(Buffer.alloc(16385, 0x20), 'close'));
  assert.throws(() => verifyFixtureEvents('not bytes', 'close'));
  assert.throws(() => verifyFixtureEvents(Buffer.from(source + '\n'), 'close'));
});
