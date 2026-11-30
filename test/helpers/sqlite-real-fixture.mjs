import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import path from 'node:path';

export function makeSqliteRealFixture(root) {
  const file = path.join(root, 'seed.sqlite');
  const db = new DatabaseSync(file);
  try { db.exec('CREATE TABLE t (x REAL); INSERT INTO t VALUES (0.5)'); }
  finally { db.close(); }
  const original = readFileSync(file), needle = Buffer.from('3fe0000000000000', 'hex');
  const offset = original.indexOf(needle);
  assert.ok(offset >= 0);
  assert.equal(original.indexOf(needle, offset + 1), -1);
  return c => {
    const bytes = Buffer.from(original);
    Buffer.from(c.bytes, 'hex').copy(bytes, offset);
    return { bytes, offset };
  };
}
