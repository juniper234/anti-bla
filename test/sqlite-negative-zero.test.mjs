import test from 'node:test';
import assert from 'node:assert/strict';
import { makeSqliteRealFixture } from './helpers/sqlite-real-fixture.mjs';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { inspectSqlite } from '../dist/formats/sqlite.js';

const cases = [
  { name: 'negative', bytes: '8000000000000000', value: -0, flag: true },
  { name: 'positive', bytes: '0000000000000000', value: 0, flag: undefined },
  { name: 'nonzero', bytes: '3ff4000000000000', value: 1.25, flag: undefined },
];

function check(result, c, offset, wire) {
  assert.equal(result.status, 'ok');
  const field = result.rows[0].values[0];
  assert.equal(field.type, 'real');
  assert.equal(Object.is(field.value, wire && Object.is(c.value, -0) ? 0 : c.value), true);
  assert.equal(field.negativeZero, c.flag);
  assert.deepEqual(field.sourceRanges, [{ offset, length: 8 }]);
}

test('SQLite REAL direct result preserves negative zero and source coordinates', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'sqlite-real-direct-'));
  try {
    const make = makeSqliteRealFixture(root);
    for (const c of cases) {
      const { bytes, offset } = make(c), result = inspectSqlite(bytes, { table: 't' });
      check(result, c, offset, false);
      check(JSON.parse(JSON.stringify(result)), c, offset, true);
    }
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('SQLite REAL CLI JSON preserves negative zero without flagging other values', () => {
  const root = mkdtempSync(path.join(tmpdir(), 'sqlite-real-cli-'));
  try {
    const make = makeSqliteRealFixture(root), cli = path.resolve('dist/cli.js');
    for (const c of cases) {
      const { bytes, offset } = make(c), file = path.join(root, `${c.name}.sqlite`);
      writeFileSync(file, bytes);
      const proc = spawnSync(process.execPath, [cli, 'inspect-sqlite', file, '--root', root, '--table', 't'], { encoding: 'utf8', timeout: 30000, windowsHide: true });
      assert.equal(proc.status, 0, proc.stdout + proc.stderr);
      check(JSON.parse(proc.stdout).analysis, c, offset, true);
    }
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test('SQLite REAL MCP JSON preserves negative zero without flagging other values', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'sqlite-real-mcp-'));
  const client = new Client({ name: 'sqlite-real-test', version: '1' });
  try {
    const make = makeSqliteRealFixture(root), cli = path.resolve('dist/cli.js');
    await client.connect(new StdioClientTransport({ command: process.execPath, args: [cli, 'serve', '--root', root], stderr: 'pipe' }));
    for (const c of cases) {
      const { bytes, offset } = make(c), file = path.join(root, `${c.name}.sqlite`);
      writeFileSync(file, bytes);
      const reply = await client.callTool({ name: 'inspect_sqlite', arguments: { path: file, table: 't' } });
      check(JSON.parse(reply.content[0].text).analysis, c, offset, true);
    }
  } finally { await client.close(); rmSync(root, { recursive: true, force: true }); }
});
