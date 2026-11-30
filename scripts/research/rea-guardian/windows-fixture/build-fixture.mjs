import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

export const digest = bytes => createHash('sha256').update(bytes).digest('hex');

export function buildFixture(parent, verifyObserver = false) {
  if (process.platform !== 'win32' || process.arch !== 'x64') throw new Error('64-bit Windows required');
  const systemRoot = process.env.SystemRoot;
  if (!systemRoot || !path.win32.isAbsolute(systemRoot)) throw new Error('Missing system directory');
  const framework = path.join(systemRoot, 'Microsoft.NET', 'Framework64', 'v4.0.30319');
  const compiler = path.join(framework, 'csc.exe');
  const directory = mkdtempSync(path.join(realpathSync(parent), 'fixed-tree-'));
  const temp = path.join(directory, 'temp');
  mkdirSync(temp);
  const env = { SystemRoot: systemRoot, WINDIR: systemRoot, TEMP: temp, TMP: temp };
  const fixtureSources = ['Guardian.cs', 'Observer.cs', 'Controller.cs', 'Program.cs'];
  const sourceHashes = {};
  for (const name of [...fixtureSources, 'ObserverSelfCheck.cs']) {
    const source = readFileSync(path.join(import.meta.dirname, name));
    writeFileSync(path.join(directory, name), source, { flag: 'wx' });
    sourceHashes[name] = digest(source);
  }
  const options = { env, cwd: directory, windowsHide: true, shell: false, timeout: 60000, maxBuffer: 16384 };
  function checked(executable, args) {
    const result = spawnSync(executable, args, options);
    if (result.error || result.status !== 0) {
      throw new Error('Build or self-check failed: ' + [result.error?.message, result.stdout, result.stderr].filter(Boolean).join(' '));
    }
  }
  const flags = ['/nologo', '/noconfig', '/target:exe', '/platform:x64', '/optimize+', '/warn:4', '/warnaserror+',
    '/reference:' + path.join(framework, 'System.dll'), '/reference:' + path.join(framework, 'System.Core.dll')];
  checked(compiler, [...flags, '/out:FixedTree.exe', ...fixtureSources]);
  checked(compiler, [...flags, '/out:CheckObserver.exe', 'Observer.cs', 'ObserverSelfCheck.cs']);
  if (verifyObserver) checked(path.join(directory, 'CheckObserver.exe'), []);
  const exe = path.join(directory, 'FixedTree.exe');
  const receipt = { scope: 'fixed-fixture-build', compilerSha256: digest(readFileSync(compiler)), sources: sourceHashes,
    fixtureSha256: digest(readFileSync(exe)), observerCheck: verifyObserver ? 'self-check-passed' : 'not-run', liveTreeRun: false };
  writeFileSync(path.join(directory, 'build.json'), JSON.stringify(receipt, null, 2) + '\n', { flag: 'wx' });
  return { directory, env, exe, receipt };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const [parent = tmpdir(), flag, ...extra] = process.argv.slice(2);
    if ((flag && flag !== '--check-observer') || extra.length) throw new Error('Expected [output parent] [--check-observer]');
    const { directory, receipt } = buildFixture(parent, flag === '--check-observer');
    console.log(JSON.stringify({ directory, ...receipt }));
  } catch (error) { console.error(error.message); process.exitCode = 2; }
}
