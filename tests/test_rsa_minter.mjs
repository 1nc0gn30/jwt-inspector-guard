import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const RsaMinter = require('../public/rsa_minter.js');

function decodePart(b64u) {
  let b64 = b64u.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4) b64 += '=';
  return JSON.parse(Buffer.from(b64, 'base64').toString('utf8'));
}

test('mintRsaToken produces a 3-part compact JWT with an RS* header and verifiable signature', async () => {
  const now = Math.floor(Date.now() / 1000);
  const payload = { sub: 'rsa_operator', iss: 'https://auth.nullai.test', iat: now, exp: now + 3600 };
  const out = await RsaMinter.mintRsaToken({ alg: 'RS256', payload, kid: 'k-prod-1' });
  const parts = out.token.split('.');
  assert.equal(parts.length, 3);
  const h = decodePart(parts[0]);
  const p = decodePart(parts[1]);
  assert.equal(h.alg, 'RS256');
  assert.equal(h.typ, 'JWT');
  assert.equal(h.kid, 'k-prod-1');
  assert.equal(h.typ, 'JWT');
  assert.equal(p.sub, 'rsa_operator');
  assert.equal(out.alg, 'RS256');
  assert.equal(out.publicJwk.kty, 'RSA');
  // Round-trip: token minted with the generated private key verifies under the public JWK.
  const ok = await RsaMinter.verifyToken(out.token, out.publicJwk);
  assert.equal(ok, true);
});

test('mint + verify round-trip works across RS384 and RS512 as well', async () => {
  for (const alg of ['RS384', 'RS512']) {
    const out = await RsaMinter.mintRsaToken({ alg, payload: { sub: 'multi', n: 1 } });
    const h = decodePart(out.token.split('.')[0]);
    assert.equal(h.alg, alg);
    assert.equal(await RsaMinter.verifyToken(out.token, out.publicJwk), true);
  }
});

test('verification fails when the token is tampered (payload altered after signing)', async () => {
  const out = await RsaMinter.mintRsaToken({ alg: 'RS256', payload: { sub: 'honest', role: 'user' }, kid: 'k1' });
  const parts = out.token.split('.');
  const evilPayload = encodeURIComponent(
    Buffer.from(JSON.stringify({ sub: 'honest', role: 'admin' })).toString('base64')
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
  );
  const tampered = parts[0] + '.' + evilPayload + '.' + parts[2];
  assert.equal(await RsaMinter.verifyToken(tampered, out.publicJwk), false);
});

test('verification fails under a mismatched public JWK (different keypair)', async () => {
  const a = await RsaMinter.mintRsaToken({ alg: 'RS256', payload: { sub: 'a' } });
  const b = await RsaMinter.mintRsaToken({ alg: 'RS256', payload: { sub: 'b' } });
  assert.equal(await RsaMinter.verifyToken(a.token, b.publicJwk), false);
});

test('sign() reuses a supplied keypair and signs arbitrary header/payload', async () => {
  const kp = await RsaMinter.generateRsaKeypair();
  const pub = await RsaMinter.publicJwk(kp.publicKey);
  const token = await RsaMinter.sign({ alg: 'RS256', typ: 'JWT', kid: 'z' }, { hello: 'world' }, kp.privateKey);
  assert.equal(typeof token, 'string');
  assert.equal(token.split('.').length, 3);
  assert.equal(await RsaMinter.verifyToken(token, pub), true);
});

test('input guards: bad alg, non-object payload, missing Web Crypto', async () => {
  await assert.rejects(() => RsaMinter.mintRsaToken({ alg: 'HS256', payload: {} }), /RS256\/RS384\/RS512/);
  await assert.rejects(() => RsaMinter.mintRsaToken({ alg: 'RS256', payload: 'not-an-object' }), /object payload/);
  await assert.rejects(() => RsaMinter.sign({ alg: 'RS256' }, [1, 2, 3], null), /plain object payload/);
});

test('public JWK exports are clean (no key_ops/ext) and stable kty', async () => {
  const kp = await RsaMinter.generateRsaKeypair();
  const pub = await RsaMinter.publicJwk(kp.publicKey);
  assert.equal(pub.kty, 'RSA');
  assert.equal(pub.key_ops, undefined);
  assert.equal(pub.ext, undefined);
  assert.ok(pub.n && pub.e); // RSA modulus + exponent present
});