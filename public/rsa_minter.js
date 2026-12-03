/**
 * RsaMinter — Web Crypto RSA-2048 keypair generation and RS256/RS384/RS512
 * JWT minting, fully client-side with zero network egress.
 *
 * Browser: <script src="rsa_minter.js"> exposes window.RsaMinter.
 * Node:    require('./public/rsa_minter.js') returns the same API and runs
 *          against globalThis.crypto (Node >= 19 ships Web Crypto).
 *
 * The mint helper is intentionally kept free of DOM/IO so it can be unit
 * tested in Node and reused by the workstation UI.
 */
(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.RsaMinter = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var subtle = (function () {
    if (typeof globalThis !== 'undefined' && globalThis.crypto) return globalThis.crypto.subtle;
    if (typeof self !== 'undefined' && self.crypto) return self.crypto.subtle;
    return null;
  })();

  if (!subtle) {
    throw new Error('Web Crypto (crypto.subtle) is required. Node >= 19 or a modern browser.');
  }

  var ALG_HASH = { RS256: 'SHA-256', RS384: 'SHA-384', RS512: 'SHA-512' };

  function b64u(bytes) {
    var bin = '';
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return typeof btoa !== 'undefined'
      ? btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
      : Buffer.from(bin, 'binary').toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function encodeB64uJson(obj) {
    return b64u(new TextEncoder().encode(JSON.stringify(obj)));
  }

  /** Derive the WebCrypto hash name for an RS AES algorithm string. */
  function hashFor(alg) {
    var h = ALG_HASH[alg];
    if (!h) throw new Error('Unsupported RSA signing algorithm: ' + alg + ' (use RS256/RS384/RS512)');
    return h;
  }

  /**
   * Generate an extractable RSA-2048 signing keypair bound to the supplied hash.
   * @param {string} [hash='SHA-256'] hashFor(alg) result — the RS algorithm's digest.
   * @returns {Promise<{publicKey: CryptoKey, privateKey: CryptoKey}>}
   */
  async function generateRsaKeypair(hash) {
    return subtle.generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: hash || 'SHA-256' },
      true,
      ['sign', 'verify']
    );
  }

  /** Export a CryptoKey as a clean public JWK (key_ops/ext/alg stripped so one RSA-2048 key can verify any of RS256/384/512). */
  async function publicJwk(publicKey) {
    var j = await subtle.exportKey('jwk', publicKey);
    delete j.key_ops;
    delete j.ext;
    delete j.alg;
    return j;
  }

  /** Export the private CryptoKey as JWK (kept local for minting in Node tests). */
  async function privateJwk(privateKey) {
    return subtle.exportKey('jwk', privateKey);
  }

  /**
   * Sign an arbitrary header/payload pair and return the compact JWT.
   * @param {{alg:string, kid?:string}} headerObj
   * @param {object} payloadObj
   * @param {CryptoKey} privateKey
   */
  async function sign(headerObj, payloadObj, privateKey) {
    if (!headerObj || typeof headerObj !== 'object') throw new Error('RsaMinter.sign requires a header object');
    if (!payloadObj || typeof payloadObj !== 'object' || Array.isArray(payloadObj)) {
      throw new Error('RsaMinter.sign requires a plain object payload');
    }
    var alg = headerObj.alg;
    var hB64 = encodeB64uJson(headerObj);
    var pB64 = encodeB64uJson(payloadObj);
    var data = new TextEncoder().encode(hB64 + '.' + pB64);
    var sig = await subtle.sign({ name: 'RSASSA-PKCS1-v1_5', hash: hashFor(alg) }, privateKey, data);
    return hB64 + '.' + pB64 + '.' + b64u(new Uint8Array(sig));
  }

  /**
   * Full mint pipeline: generate an RSA-2048 keypair, build an RS header with
   * kid/typ, sign the supplied payload, and return the token plus public JWK.
   * @returns {Promise<{token:string, header:object, publicJwk:object, alg:string}>}
   */
  async function mintRsaToken(opts) {
    var alg = (opts && opts.alg) || 'RS256';
    hashFor(alg); // validate early
    var payload = (opts && opts.payload) || {};
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new Error('RsaMinter.mintRsaToken requires an object payload');
    }
    var kid = (opts && opts.kid) || 'ephemeral-rsa2048';
    var kp = await generateRsaKeypair(hashFor(alg));
    var header = { alg: alg, typ: 'JWT', kid: kid };
    var token = await sign(header, payload, kp.privateKey);
    return {
      token: token,
      header: header,
      publicJwk: await publicJwk(kp.publicKey),
      alg: alg
    };
  }

  /** Verify an existing RS token against a public JWK (uses the same Web Crypto path as the UI). */
  async function verifyToken(token, publicJwk) {
    var parts = String(token || '').split('.');
    if (parts.length !== 3) throw new Error('Malformed compact JWT');
    var h = JSON.parse(decodeURIComponent(escape(atob(parts[0].replace(/-/g, '+').replace(/_/g, '/') + '==='.slice(0, (4 - (parts[0].length % 4)) % 4 || 0)))));
    var alg = h.alg;
    var pub = Object.assign({}, publicJwk);
    var key = await subtle.importKey('jwk', pub, { name: 'RSASSA-PKCS1-v1_5', hash: hashFor(alg) }, false, ['verify']);
    var sigB64 = parts[2].replace(/-/g, '+').replace(/_/g, '/');
    while (sigB64.length % 4) sigB64 += '=';
    var sigBytes = typeof atob !== 'undefined' ? atob(sigB64) : Buffer.from(sigB64, 'base64').toString('binary');
    var sigBuf = new Uint8Array(sigBytes.length);
    for (var i = 0; i < sigBytes.length; i++) sigBuf[i] = sigBytes.charCodeAt(i);
    return subtle.verify(
      { name: 'RSASSA-PKCS1-v1_5', hash: hashFor(alg) },
      key,
      sigBuf,
      new TextEncoder().encode(parts[0] + '.' + parts[1])
    );
  }

  return {
    generateRsaKeypair: generateRsaKeypair,
    publicJwk: publicJwk,
    privateJwk: privateJwk,
    sign: sign,
    mintRsaToken: mintRsaToken,
    verifyToken: verifyToken,
    hashFor: hashFor
  };
});