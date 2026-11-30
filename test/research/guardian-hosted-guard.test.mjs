import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import { syncBuiltinESMExports } from 'node:module';
import { fileURLToPath } from 'node:url';

test('invalid hosted context is rejected before entering the fixture build', async t => {
  const originalArgv = process.argv, originalExitCode = process.exitCode;
  const platform = Object.getOwnPropertyDescriptor(process, 'platform');
  const arch = Object.getOwnPropertyDescriptor(process, 'arch');
  const names = ['GITHUB_ACTIONS', 'RUNNER_ENVIRONMENT', 'GITHUB_REPOSITORY', 'GITHUB_REF', 'GITHUB_EVENT_NAME', 'SystemRoot'];
  const originalEnv = Object.fromEntries(names.map(name => [name, process.env[name]]));
  let buildAttempts = 0; const errors = [];
  try {
    Object.defineProperty(process, 'platform', { ...platform, value: 'win32' });
    Object.defineProperty(process, 'arch', { ...arch, value: 'x64' });
    process.argv = [process.execPath, fileURLToPath(new URL('../../scripts/research/rea-guardian/windows-fixture/run-guest.mjs', import.meta.url)), '--in-disposable-guest'];
    Object.assign(process.env, { GITHUB_ACTIONS: 'true', RUNNER_ENVIRONMENT: 'self-hosted',
      GITHUB_REPOSITORY: 'juniper234/anti-bla', GITHUB_REF: 'refs/heads/qa/windows-fixed-tree',
      GITHUB_EVENT_NAME: 'push', SystemRoot: 'C:\\Windows' });
    const originalRealpath = fs.realpathSync, temp = tmpdir();
    t.mock.method(fs, 'realpathSync', (value, ...args) => {
      if (value === temp) { buildAttempts++; throw new Error('fixture build was entered'); }
      return Reflect.apply(originalRealpath, fs, [value, ...args]);
    });
    t.mock.method(console, 'error', message => errors.push(message));
    syncBuiltinESMExports();
    await import('../../scripts/research/rea-guardian/windows-fixture/run-guest.mjs?invalid-hosted-control');
    assert.equal(buildAttempts, 0);
    assert.deepEqual(errors, ['The fixed tree requires the dedicated hosted QA job.']);
    assert.equal(process.exitCode, 2);
  } finally {
    t.mock.restoreAll(); syncBuiltinESMExports();
    Object.defineProperty(process, 'platform', platform);
    Object.defineProperty(process, 'arch', arch);
    for (const name of names) if (originalEnv[name] === undefined) delete process.env[name]; else process.env[name] = originalEnv[name];
    process.argv = originalArgv; process.exitCode = originalExitCode;
  }
});
