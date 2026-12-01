import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { performance } from 'node:perf_hooks';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyFixtureTrial } from './verify-events.mjs';
import { buildFixture, digest } from './build-fixture.mjs';

function run() {
  if (process.platform !== 'win32' || process.arch !== 'x64' || process.argv.length !== 3 ||
      process.argv[2] !== '--in-disposable-guest') {
    throw new Error('Use 64-bit Windows in an independently verified disposable guest.');
  }
  if (process.env.GITHUB_ACTIONS === 'true') {
    if (process.env.RUNNER_ENVIRONMENT !== 'github-hosted' || process.env.GITHUB_REPOSITORY !== 'juniper234/anti-bla' ||
        process.env.GITHUB_REF !== 'refs/heads/qa/windows-fixed-tree' || process.env.GITHUB_EVENT_NAME !== 'push') {
      throw new Error('The fixed tree requires the dedicated hosted QA job.');
    }
  }
  const { directory: parent, env, exe, receipt } = buildFixture(tmpdir(), true);
  if (process.env.GITHUB_ACTIONS === 'true') {
    const powershell = path.join(env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
    const script = fileURLToPath(new URL('./restrict-hosted-fixture.ps1', import.meta.url));
    const policy = spawnSync(powershell, ['-NoProfile', '-NonInteractive', '-File', script, exe],
      { windowsHide: true, timeout: 60000, stdio: 'inherit' });
    if (policy.error || policy.status !== 0) throw new Error('Hosted fixture firewall preflight failed.');
  }
  const options = { env, windowsHide: true, shell: false, maxBuffer: 16384, cwd: parent };
  const cases = ['close', 'parent-exit', 'guardian-death', 'cancel-before-leaf', 'cancel-after-ready', 'blocked-input', 'repeat-close', 'stale-leaf-identity', 'observer-loss']
    .map(scenario => ({ scenario, result: 'not-run' }));
  const summary = { scope: 'fixed-fixture-only', fixtureSha256: receipt.fixtureSha256, cases,
    providerAdmitted: false, isolationQualified: false, evidenceDirectory: parent };
  console.log('Fixture evidence directory: ' + parent);
  const caseByProcess = new Map();
  try {
    for (const status of cases) {
      status.result = 'unknown';
      const { scenario } = status;
      if (digest(readFileSync(exe)) !== receipt.fixtureSha256) throw new Error('Changed fixture image on disk');
      status.challenge = randomBytes(16).toString('hex');
      const timeout = scenario === 'blocked-input' ? 65000 : 35000;
      const started = performance.now();
      const outcome = spawnSync(exe, ['exercise', scenario, status.challenge], { ...options, timeout });
      status.runnerElapsedMs = Math.ceil(performance.now() - started);
      const stdout = outcome.stdout ?? Buffer.alloc(0);
      const stderr = outcome.stderr ?? Buffer.alloc(0);
      writeFileSync(path.join(parent, scenario + '.jsonl'), stdout, { flag: 'wx' });
      writeFileSync(path.join(parent, scenario + '.stderr'), stderr, { flag: 'wx' });
      Object.assign(status, { exit: outcome.status, signal: outcome.signal, stdoutSha256: digest(stdout),
        stderrSha256: digest(stderr), spawnError: outcome.error?.code ?? null });
      const observerLost = scenario === 'observer-loss';
      if (outcome.error || outcome.signal || outcome.status !== (observerLost ? 4 : 0) || stderr.length) {
        throw new Error('Controller did not return the expected exit for ' + scenario);
      }
      verifyFixtureTrial(stdout, status, caseByProcess);
      if (digest(readFileSync(exe)) !== receipt.fixtureSha256) throw new Error('Fixture image changed during the case');
      status.result = observerLost ? 'unknown' : 'fixture-case-observed';
    }
  } catch (error) {
    summary.failure = error.message;
    throw error;
  } finally {
    writeFileSync(path.join(parent, 'cases.json'), JSON.stringify(summary, null, 2) + '\n', { flag: 'wx' });
  }
  console.log(JSON.stringify(summary));
}

try { run(); }
catch (error) { console.error(error.message); process.exitCode = 2; }
