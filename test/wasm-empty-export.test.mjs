import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { inspectWasm } from '../dist/formats/wasm.js';
import { inspectSqlite } from '../dist/formats/sqlite.js';
import { inspectModel } from '../dist/formats/model.js';
import { operations } from '../dist/contracts.js';
import { AnalysisService } from '../dist/service.js';

// Two function exports, empty and "x", both point to the same inert local body.
const wasm = Buffer.from('0061736d0100000001040160000003020100070802000000017800000a040102000b', 'hex');
// One imported function is exported under an empty name; no local body exists.
const imported = Buffer.from('0061736d01000000010401600000020701016d01660000070401000000', 'hex');
const bodySha = 'f09a7a12954169ae595d12d870e69a4c0092003157d72523d626d2a3990241e2';

function assertSelected(analysis) {
  assert.equal(analysis.status, 'ok');
  assert.equal(analysis.selected.name.preview, '');
  assert.equal(analysis.selected.name.byteLength, 0);
  assert.equal(analysis.selected.body.base64, 'AAs=');
  assert.equal(analysis.selected.body.sha256, bodySha);
  assert.equal(analysis.selected.aliasCount, 2);
  assert.deepEqual(analysis.exports.entries, []);
}

test('direct WASM selection distinguishes empty export from omitted selector', () => {
  const inventory = inspectWasm(wasm);
  assert.equal(inventory.status, 'ok');
  assert.deepEqual(inventory.exports.entries.map(entry => entry.name.preview), ['', 'x']);
  assert.equal(inventory.selected, undefined);
  assertSelected(inspectWasm(wasm, { exportName: '' }));
  const named = inspectWasm(wasm, { exportName: 'x' });
  assert.equal(named.status, 'ok'); assert.equal(named.selected.name.preview, 'x');
  const tail = inspectWasm(wasm, { exportName: '', offset: 1, limit: 1 });
  assert.equal(tail.status, 'ok'); assert.equal(tail.selected.body.base64, 'Cw==');
  assert.equal(tail.selected.body.sha256, bodySha);
  assert.equal(inspectWasm(wasm, { exportName: '', offset: 3 }).status, 'error');
  assert.equal(inspectWasm(wasm, { exportName: '', limit: 101 }).status, 'ok');
  assert.equal(inspectWasm(wasm, { limit: 101 }).status, 'error');
});

test('empty imported export and malformed module never produce local body', () => {
  const external = inspectWasm(imported, { exportName: '' });
  assert.equal(external.status, 'unknown'); assert.equal(external.selected, undefined);
  const malformed = inspectWasm(wasm.subarray(0, -1), { exportName: '' });
  assert.notEqual(malformed.status, 'ok'); assert.equal(malformed.selected, undefined);
});

test('empty SQLite and model selectors remain invalid', () => {
  assert.equal(operations.inspect_sqlite.safeParse({ path: 'x', table: '' }).success, false);
  assert.equal(operations.inspect_model.safeParse({ path: 'x', tensor: '' }).success, false);
  for (const result of [inspectSqlite(Buffer.alloc(0), { table: '' }), inspectModel(Buffer.alloc(0), { tensor: '' })]) {
    assert.equal(result.status, 'error'); assert.match(result.reason, /selector/);
  }
});

test('service, MCP and CLI select an empty export without executing it', async () => {
  const root = await mkdtemp(join(tmpdir(), 'wasm-empty-export-'));
  const file = join(root, 'owned.wasm'); let service, client;
  try {
    await writeFile(file, wasm);
    service = await AnalysisService.create({ roots: [root] });
    const result = await service.run('inspect_wasm', { path: file, exportName: '' });
    assert.equal(result.status, 'ok'); assertSelected(result.analysis);
    const inventory = await service.run('inspect_wasm', { path: file });
    assert.equal(inventory.status, 'ok'); assert.equal(inventory.analysis.exports.entries.length, 2);

    client = new Client({ name: 'wasm-empty-export-test', version: '1' });
    const cli = resolve('dist/cli.js');
    await client.connect(new StdioClientTransport({ command: process.execPath, args: [cli, 'serve', '--root', root], stderr: 'pipe' }));
    const reply = await client.callTool({ name: 'inspect_wasm', arguments: { path: file, exportName: '' } });
    const mcp = JSON.parse(reply.content[0].text);
    assert.equal(mcp.status, 'ok'); assertSelected(mcp.analysis);
    const processResult = spawnSync(process.execPath, [cli, 'inspect-wasm', file, '--root', root, '--export-name', ''],
      { encoding: 'utf8', timeout: 30000, windowsHide: true });
    assert.equal(processResult.status, 0, processResult.stderr + processResult.stdout);
    const command = JSON.parse(processResult.stdout); assert.equal(command.status, 'ok'); assertSelected(command.analysis);
  } finally { await client?.close(); await service?.close(); await rm(root, { recursive: true, force: true }); }
});
