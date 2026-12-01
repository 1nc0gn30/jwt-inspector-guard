import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const TamperDiff = require('../public/tamper_diff.js');

test('diffObjects reports added, removed, changed and same fields in sorted order', () => {
  const before = { alg: 'HS256', kid: 'key-1', aud: 'api', stable: 1 };
  const after = { alg: 'none', aud: 'api', role: 'admin', stable: 1 };
  const out = TamperDiff.diffObjects(before, after);
  const byKey = Object.fromEntries(out.map((e) => [e.key, e]));
  assert.deepEqual(Object.keys(byKey), [...Object.keys(byKey)].sort());
  assert.equal(byKey.alg.kind, 'changed');
  assert.equal(byKey.alg.before, 'HS256');
  assert.equal(byKey.alg.after, 'none');
  assert.equal(byKey.kid.kind, 'removed');
  assert.equal(byKey.role.kind, 'added');
  assert.equal(byKey.aud.kind, 'same');
  assert.equal(byKey.stable.kind, 'same');
});

test('diffObjects neutralizes hostile values and caps output', () => {
  const evil = { x: 'A|B\nC', big: 'z'.repeat(500) };
  const out = TamperDiff.diffObjects({}, evil);
  const row = out.find((e) => e.key === 'x');
  assert.ok(!row.after.includes('|') && !row.after.includes('\n'));
  const big = out.find((e) => e.key === 'big');
  assert.ok(big.after.length <= 301 && big.after.endsWith('…'));
  const many = {};
  for (let i = 0; i < 300; i++) many[`k${i}`] = i;
  assert.ok(TamperDiff.diffObjects({}, many).length <= TamperDiff.MAX_ENTRIES);
});

test('summarizeDiff counts kinds and diffObjects rejects invalid input', () => {
  const s = TamperDiff.summarizeDiff([
    { kind: 'added' }, { kind: 'added' }, { kind: 'removed' }, { kind: 'changed' }, { kind: 'same' },
  ]);
  assert.deepEqual(s, { added: 2, removed: 1, changed: 1, total: 5 });
  for (const bad of [[null, {}], [{}, null], [[], {}], [{}, 'x'], [42, {}]]) {
    assert.throws(() => TamperDiff.diffObjects(bad[0], bad[1]), /plain object/);
  }
});
