'use strict';
// Unit tests for the pure client-side batch-inspection engine (public/batch_guard.js).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const BatchGuard = require('../public/batch_guard.js');

const NOW = 1_700_000_000; // fixed epoch for deterministic tests

// Build a real-looking compact JWT given arbitrary claims.
function makeToken(header, payload, sig = 'dGVzdHNpZw') {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b64(header)}.${b64(payload)}.${sig}`;
}

const OK_HEADER = { alg: 'HS256', typ: 'JWT' };

test('parseTokens: splits per line, drops blanks/comments, dedupes', () => {
  const t = makeToken(OK_HEADER, { exp: NOW + 3600 });
  const blob = `# header comment\n${t}\n\n// js comment\n${t}\nsecond.thing.here\n`;
  const out = BatchGuard.parseTokens(blob);
  assert.equal(out.length, 2);        // one real token + one malformed
  assert.equal(out[0], t);            // first occurrence preserved
  assert.equal(out[1], 'second.thing.here');
});

test('lintToken: ACTIVE token scores high, no blocker findings first', () => {
  const tok = makeToken(OK_HEADER, { sub: 'u1', exp: NOW + 3600 });
  const r = BatchGuard.lintToken(tok, NOW);
  assert.equal(r.parse, 'ok');
  assert.equal(r.alg, 'HS256');
  assert.equal(r.expStatus, 'ACTIVE');
  assert.equal(r.expDeltaSec, 3600);
  assert.ok(r.score >= 85, 'active token should be LOW risk');
  assert.equal(r.risk, 'LOW');
  assert.equal(r.findings[0].severity, 'LOW');
});

test('lintToken: alg:none forged token is CRITICAL and sorts to front', () => {
  const tok = makeToken({ alg: 'none', typ: 'JWT' }, { sub: 'admin', role: 'root' });
  const r = BatchGuard.lintToken(tok, NOW);
  assert.equal(r.findings[0].title, 'alg:none / Unsigned Token');
  assert.equal(r.findings[0].severity, 'CRITICAL'); // worst finding first
  assert.equal(r.risk, 'CRITICAL');
  // 100 - 55(alg none) - 15(missing exp) = 30, and this input lacks exp -> score 30
  assert.equal(r.expStatus, 'NO_EXP');
  assert.equal(r.score, 30);
});

test('lintToken: expired token flagged HIGH with correct delta', () => {
  const tok = makeToken(OK_HEADER, { exp: NOW - 300 });
  const r = BatchGuard.lintToken(tok, NOW);
  assert.equal(r.expStatus, 'EXPIRED');
  assert.equal(r.expDeltaSec, 300);
  // 100 - 20(expired) = 80 -> MEDIUM band (mirrors tool's lintLocal thresholds)
  assert.equal(r.score, 80);
  assert.equal(r.risk, 'MEDIUM');
  assert.equal(r.findings[0].title, 'Expired Token');
});

test('lintToken: sensitive credential claims give a CRITICAL finding', () => {
  const tok = makeToken(OK_HEADER, { exp: NOW + 100, password: 'hunter2', api_key: 'x' });
  const r = BatchGuard.lintToken(tok, NOW);
  assert.equal(r.findings[0].severity, 'CRITICAL');
  assert.equal(r.findings[0].title, 'Sensitive Claims Exposed');
  // 100 - 35(sensitive) = 65 -> MEDIUM band
  assert.equal(r.score, 65);
  assert.equal(r.risk, 'MEDIUM');
});

test('lintToken: malformed token is CRITICAL with a single structural finding', () => {
  const r = BatchGuard.lintToken('not.a.valid.dot.count.ok', NOW);
  assert.equal(r.parse, 'malformed');
  assert.equal(r.risk, 'CRITICAL');
  assert.equal(r.findings[0].title, 'Malformed JWT Structure');
});

test('lintToken: jku + empty signature accumulate findings worst-first', () => {
  const h = { alg: 'RS256', typ: 'JWT', jku: 'https://evil.example/keys.json' };
  const tok = `${Buffer.from(JSON.stringify(h)).toString('base64url')}.${Buffer.from(JSON.stringify({ exp: NOW + 100 })).toString('base64url')}.`;
  const r = BatchGuard.lintToken(tok, NOW);
  assert.equal(r.findings[0].severity, 'CRITICAL'); // empty signature on RS256 is worst
  assert.equal(r.findings[0].title, 'Empty Signature');
  assert.equal(r.findings[1].severity, 'HIGH'); // jku
  // 100 - 45(empty sig) - 30(jku) = 25 -> CRITICAL band
  assert.equal(r.score, 25);
  assert.equal(r.risk, 'CRITICAL');
});

test('auditBatch: sorts malformed weak tokens first, aggregates summary', () => {
  const forge = makeToken({ alg: 'none', typ: 'JWT' }, { sub: 'admin' });  // score 30 CRITICAL
  const good = makeToken(OK_HEADER, { sub: 'u1', exp: NOW + 7200 });       // LOW
  const leaked = makeToken(OK_HEADER, { exp: NOW + 10, secret: 's3cr3t' }); // 65 MEDIUM
  const res = BatchGuard.auditBatch(`${forge}\n${good}\n${leaked}\nbad.token\n`, NOW);

  assert.equal(res.rows.length, 4);
  assert.equal(res.summary.total, 4);
  assert.equal(res.summary.valid, 3);
  assert.equal(res.summary.malformed, 1);      // 'bad.token' -> 3 segments
  assert.equal(res.summary.critical, 2);       // alg:none + malformed 'bad.token'
  assert.equal(res.summary.medium, 1);         // leaked secret
  assert.equal(res.summary.high, 0);
  assert.equal(res.summary.low, 1);            // good token
});

test('auditBatch: summary counts match actual per-row risk (recomputed)', () => {
  const forge = makeToken({ alg: 'none', typ: 'JWT' }, { sub: 'admin' });
  const good = makeToken(OK_HEADER, { sub: 'u1', exp: NOW + 7200 });
  const res = BatchGuard.auditBatch(`${forge}\n${good}\n`, NOW);
  // forge = CRITICAL, good = LOW, malformed none
  assert.equal(res.summary.critical, 1);
  assert.equal(res.summary.low, 1);
  assert.equal(res.summary.valid, 2);
  assert.equal(res.summary.malformed, 0);
  assert.equal(res.rows[0].risk, 'CRITICAL'); // worst first
  assert.equal(res.rows[1].risk, 'LOW');
});

test('auditBatch: worst-first ordering is ascending score', () => {
  const res = BatchGuard.auditBatch([
    makeToken(OK_HEADER, { sub: 'a', exp: NOW + 3600 }),   // LOW
    makeToken(OK_HEADER, { sub: 'b', exp: NOW - 9 }),     // HIGH (expired)
    makeToken({ alg: 'none' }, { sub: 'c' })              // CRITICAL
  ].join('\n'), NOW);
  for (let i = 1; i < res.rows.length; i++) {
    assert.ok(res.rows[i - 1].score <= res.rows[i].score, 'rows must be sorted ascending');
  }
  assert.equal(res.rows[0].risk, 'CRITICAL');
});

test('toCsv: emits header + one row per token with topFinding populated', () => {
  const forge = makeToken(OK_HEADER, { exp: NOW + 1 });
  const res = BatchGuard.auditBatch(forge, NOW);
  const csv = BatchGuard.toCsv(res.rows);
  const lines = csv.trim().split('\n');
  assert.equal(lines.length, 2); // header + 1
  assert.match(lines[0], /^#,alg,typ,expStatus,expDeltaSec,entropy,score,risk,topFinding$/);
  assert.match(lines[1], /^1,HS256,JWT,ACTIVE,/); // columns line up
});

test('toCsv: quoting escapes a literal comma/quotes inside a finding title', () => {
  const rows = [{
    token: 'x', parse: 'ok', alg: 'HS256', typ: 'JWT', expStatus: 'ACTIVE',
    expDeltaSec: 1, entropy: 4.6, score: 90, risk: 'LOW',
    findings: [{ severity: 'LOW', title: 'A "cited", complex title' }]
  }];
  const csv = BatchGuard.toCsv(rows);
  const row = csv.trim().split('\n')[1];
  assert.match(row, /"A ""cited"", complex title"/);
});

test('toCsv: alg:none token scores 45 (alg deduction, no exp deduction)', () => {
  const request = makeToken({ alg: 'none' }, { exp: NOW + 1 });
  const res = BatchGuard.auditBatch(request, NOW);
  const csv = BatchGuard.toCsv(res.rows);
  assert.match(csv, /alg:none \/ Unsigned Token/); // topFinding column populated
  assert.equal(res.rows[0].score, 45);
});
