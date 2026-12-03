'use strict';
// Unit tests for the pure token-lifetime engine (public/token_lifetime.js).
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const TokenLifetime = require('../public/token_lifetime.js');

const NOW = 1_700_000_000; // fixed epoch for deterministic tests

test('ACTIVE token: remaining, age, lifetime, pctConsumed', () => {
  const payload = { iat: NOW - 3600, exp: NOW + 7200, nbf: NOW - 60 };
  const a = TokenLifetime.analyze(payload, NOW);
  assert.equal(a.status, 'ACTIVE');
  assert.equal(a.remainingSec, 7200);
  assert.equal(a.ageSec, 3600);
  assert.equal(a.nbfSec, -60);
  assert.equal(a.lifetimeSec, 10800);
  assert.equal(a.pctConsumed, 33); // (3600/10800)*100
});

test('EXPIRED token: remaining clamped 0, secPastExp positive', () => {
  const payload = { iat: NOW - 4000, exp: NOW - 500 };
  const a = TokenLifetime.analyze(payload, NOW);
  assert.equal(a.status, 'EXPIRED');
  assert.equal(a.remainingSec, 0);
  assert.equal(a.secPastExp, 500);
  assert.equal(a.pctConsumed, 100);
});

test('NOT_YET_VALID when nbf is in the future', () => {
  const payload = { nbf: NOW + 300, exp: NOW + 7200 };
  const a = TokenLifetime.analyze(payload, NOW);
  assert.equal(a.status, 'NOT_YET_VALID');
  assert.equal(a.nbfSec, 300);
  assert.equal(a.remainingSec, 7200);
});

test('NO_EXP when neither exp nor nbf present', () => {
  const a = TokenLifetime.analyze({ iat: NOW - 10 }, NOW);
  assert.equal(a.status, 'NO_EXP');
  assert.equal(a.remainingSec, 0);
  assert.equal(a.lifetimeSec, null);
  assert.equal(a.pctConsumed, null);
});

test('nbf later than exp => status stays ACTIVE once nbf passes (nbf<now<exp)', () => {
  const payload = { nbf: NOW - 1, exp: NOW + 100 };
  const a = TokenLifetime.analyze(payload, NOW);
  assert.equal(a.status, 'ACTIVE');
});

test('expires_at provider alias is honored when exp missing', () => {
  const payload = { expires_at: NOW + 60 };
  const a = TokenLifetime.analyze(payload, NOW);
  assert.equal(a.status, 'ACTIVE');
  assert.equal(a.remainingSec, 60);
});

test('null / non-numeric claims are ignored safely', () => {
  const payload = { exp: 'not-a-number', iat: null, nbf: 'x' };
  const a = TokenLifetime.analyze(payload, NOW);
  assert.equal(a.status, 'NO_EXP');
  const b = TokenLifetime.analyze(null, NOW);
  assert.equal(b.status, 'NO_EXP');
});

test('hms formatting', () => {
  assert.equal(TokenLifetime.hms(0), '0:00');
  assert.equal(TokenLifetime.hms(45), '0:45');
  assert.equal(TokenLifetime.hms(59), '0:59');
  assert.equal(TokenLifetime.hms(60), '1:00');
  assert.equal(TokenLifetime.hms(90), '1:30');
  assert.equal(TokenLifetime.hms(3600), '1:00:00');
  assert.equal(TokenLifetime.hms(3661), '1:01:01');
  assert.equal(TokenLifetime.hms(90061), '1d 1:01:01');
  assert.equal(TokenLifetime.hms(-5), '0:00'); // clamps negatives
});

test('compact formatting', () => {
  assert.equal(TokenLifetime.compact(0), '0s');
  assert.equal(TokenLifetime.compact(45), '45s');
  assert.equal(TokenLifetime.compact(120), '2m 0s');
  assert.equal(TokenLifetime.compact(3725), '1h 2m');
  assert.equal(TokenLifetime.compact(90061), '1d 1h');
});

test('statusLabel human strings', () => {
  assert.equal(
    TokenLifetime.statusLabel({ iat: NOW - 60, exp: NOW + 3661 }, NOW),
    '1:01:01 left'
  );
  assert.equal(
    TokenLifetime.statusLabel({ exp: NOW - 120 }, NOW),
    'EXPIRED 2m 0s past exp'
  );
  assert.equal(
    TokenLifetime.statusLabel({ nbf: NOW + 45, exp: NOW + 3600 }, NOW),
    'unlocks in 0:45'
  );
  assert.equal(TokenLifetime.statusLabel({ iat: NOW - 10 }, NOW), 'no exp claim');
});

test('default now uses Date.now() when nowSec omitted (sanity)', () => {
  const payload = { iat: Math.floor(Date.now() / 1000) - 5, exp: Math.floor(Date.now() / 1000) + 86400 };
  const a = TokenLifetime.analyze(payload);
  assert.equal(a.status, 'ACTIVE');
  assert.ok(a.remainingSec > 86000 && a.remainingSec <= 86400);
});
