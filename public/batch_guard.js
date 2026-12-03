/**
 * batch_guard.js — Client-side JWT Batch Inspector engine (pure logic, no DOM).
 *
 * Mirrors the single-token lint rules of index.html's inline linter so that a
 * pasted list of captured JWTs (Burp, logs, dumps) can be triaged in one pass:
 *   - parse/dedupe a multi-token blob (one token per line; // and # are comments)
 *   - decode header + payload per token
 *   - compute entropy, exp status, security score + risk band, top finding
 *   - sort worst-first and summarize risk bands
 *   - emit a CSV row stream for triage/export
 *
 * Zero network, zero egress — everything runs in the browser's Web Crypto-free
 * pure JS path with a fixed (injected) clock for deterministic tests.
 *
 * Browser: <script src="batch_guard.js"> exposes window.BatchGuard.
 * Node:    require('../public/batch_guard.js') returns the same object.
 */
(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.BatchGuard = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  function b64uToBytes(seg) {
    var norm = String(seg || '').replace(/-/g, '+').replace(/_/g, '/');
    while (norm.length % 4) norm += '=';
    var bin = atob(norm);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function decodeB64uJson(seg) {
    try {
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b64uToBytes(seg)));
    } catch (e) { return null; }
  }

  /** Shannon entropy in bits/char (0 for empty/atomic input). */
  function calcEntropy(str) {
    if (!str) return 0;
    var counts = {};
    for (var i = 0; i < str.length; i++) counts[str[i]] = (counts[str[i]] || 0) + 1;
    var len = str.length, e = 0;
    for (var k in counts) {
      var p = counts[k] / len;
      e -= p * Math.log2(p);
    }
    return e;
  }

  /** Split a blob into individual tokens, dedupe preserving first occurrence. */
  function parseTokens(rawText) {
    var seen = {};
    var tokens = [];
    String(rawText || '').split(/\r?\n/).forEach(function (line) {
      var t = (line || '').trim();
      if (!t || t.indexOf('//') === 0 || t.charAt(0) === '#') return;
      if (seen[t]) return;
      seen[t] = true;
      tokens.push(t);
    });
    return tokens;
  }

  /**
   * Lint a single token. Mirrors the inline linter's findings (self-contained
   * so the engine is pure and Node-testable). nowSec injectable for tests.
   * @returns {object} parse (ok|malformed), header, payload, sig,
   *   alg, typ, entropy, expStatus, expDeltaSec, score, risk, findings[top first]
   */
  function lintToken(token, nowSec) {
    var now = typeof nowSec === 'number' && isFinite(nowSec)
      ? Math.floor(nowSec)
      : Math.floor(Date.now() / 1000);
    var parts = String(token || '').split('.');
    var row = {
      token: token,
      parse: parts.length === 3 ? 'ok' : 'malformed',
      header: null, payload: null, sig: parts[2] || null,
      alg: 'UNKNOWN', typ: 'JWT', entropy: calcEntropy(token),
      expStatus: 'UNKNOWN', expDeltaSec: null,
      score: 0, risk: 'CRITICAL', findings: []
    };
    if (row.parse !== 'ok') {
      row.findings.push({ severity: 'CRITICAL', title: 'Malformed JWT Structure',
        description: 'Expected header.payload.signature (3 dot-separated Base64URL segments).' });
      return row;
    }
    row.header = decodeB64uJson(parts[0]);
    row.payload = decodeB64uJson(parts[1]);
    var header = row.header, payload = row.payload;
    if (header) row.alg = String(header.alg || 'UNKNOWN');
    if (header && header.typ) row.typ = String(header.typ);

    var findings = [];
    var score = 100;
    var algUpper = row.alg.toUpperCase();

    // --- header findings (worst first) ---
    if (!header || !header.alg || algUpper === 'NONE') {
      score -= 55;
      findings.push({ severity: 'CRITICAL', title: 'alg:none / Unsigned Token',
        description: 'alg "' + row.alg + '" — forgeable if the verifier does not pin an algorithm allowlist.' });
    }
    if (!row.sig && row.alg.toUpperCase() !== 'NONE') {
      score -= 45;
      findings.push({ severity: 'CRITICAL', title: 'Empty Signature',
        description: 'Algorithm ' + row.alg + ' declared but the signature segment is empty.' });
    }
    if (header && header.jku) {
      score -= 30;
      findings.push({ severity: 'HIGH', title: 'jku Header (CVE-2018-0114)',
        description: 'Untrusted jku key URL in header may enable SSRF / key spoofing.' });
    }
    if (header && header.x5u) {
      score -= 30;
      findings.push({ severity: 'HIGH', title: 'x5u Header',
        description: 'Untrusted x5u certificate URL in header.' });
    }
    if (header && header.jwk && String(header.typ || '').toLowerCase() !== 'dpop+jwt') {
      score -= 25;
      findings.push({ severity: 'HIGH', title: 'Inline jwk Header',
        description: 'Embedded public JWK outside a DPoP proof context.' });
    }
    if (header && header.kid !== undefined) {
      var kidStr = String(header.kid);
      if (/\.\.|\/dev\/null|\/etc\/|['";]|union\s+select/i.test(kidStr)) {
        score -= 35;
        findings.push({ severity: 'CRITICAL', title: 'Dangerous kid (CVE-2018-1000531)',
          description: 'kid contains path-traversal / SQL injection patterns.' });
      }
    }

    // --- payload findings ---
    if (payload && typeof payload === 'object') {
      if (payload.exp === undefined) {
        score -= 15;
        findings.push({ severity: 'MEDIUM', title: 'Missing exp Claim',
          description: 'Token never expires automatically (RFC 7519 exp absent).' });
        row.expStatus = 'NO_EXP';
      } else if (typeof payload.exp === 'number' && payload.exp < now) {
        score -= 20;
        row.expStatus = 'EXPIRED';
        row.expDeltaSec = Math.max(0, now - Math.floor(payload.exp));
        findings.push({ severity: 'HIGH', title: 'Expired Token',
          description: 'exp ' + Math.round(row.expDeltaSec / 60) + ' minutes in the past.' });
      } else if (typeof payload.exp === 'number') {
        row.expStatus = 'ACTIVE';
        row.expDeltaSec = Math.floor(payload.exp) - now;
      }
      if (typeof payload.nbf === 'number' && payload.nbf > now + 30) {
        score -= 10;
        findings.push({ severity: 'MEDIUM', title: 'Not Yet Active (nbf future)',
          description: 'nbf is ' + (payload.nbf - now) + 's in the future.' });
      }
      var sensitiveRe = /(password|passwd|secret|api[_-]?key|private[_-]?key|ssn|credit[_-]?card|seed|aws[_-]?key)/i;
      var leakedKeys = Object.keys(payload).filter(function (k) { return sensitiveRe.test(k); });
      if (leakedKeys.length > 0) {
        score -= 35;
        findings.push({ severity: 'CRITICAL', title: 'Sensitive Claims Exposed',
          description: 'Cleartext (not encrypted) JWT leaks: ' + leakedKeys.join(', ') + '.' });
      }
    }

    score = Math.max(0, score);
    findings.sort(function (a, b) {
      var o = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
      var sa = o[a.severity] !== undefined ? o[a.severity] : 4;
      var sb = o[b.severity] !== undefined ? o[b.severity] : 4;
      return sa - sb;
    });
    row.score = score;
    row.risk = score >= 85 ? 'LOW' : score >= 60 ? 'MEDIUM' : score >= 40 ? 'HIGH' : 'CRITICAL';
    row.findings = findings;
    if (findings.length === 0) {
      row.findings.push({ severity: 'LOW', title: 'No Blocking Finding',
        description: 'No obvious issuer-pinning or credential exposure detected.' });
    }
    return row;
  }

  /**
   * Lint a whole blob. @returns {rows, summary, tokens}
   * rows sorted worst-first (ascending score). summary counts by risk band.
   */
  function auditBatch(rawText, nowSec) {
    var tokens = parseTokens(rawText);
    var rows = tokens.map(function (t) { return lintToken(t, nowSec); });
    rows.sort(function (a, b) { return a.score - b.score || a.entropy - b.entropy; });
    var summary = {
      total: rows.length,
      valid: rows.filter(function (r) { return r.parse === 'ok'; }).length,
      malformed: rows.filter(function (r) { return r.parse !== 'ok'; }).length,
      low: 0, medium: 0, high: 0, critical: 0,
      avgScore: rows.length ? Math.round(rows.reduce(function (s, r) { return s + r.score; }, 0) / rows.length) : 0
    };
    rows.forEach(function (r) {
      if (r.risk === 'CRITICAL') summary.critical++;
      else if (r.risk === 'HIGH') summary.high++;
      else if (r.risk === 'MEDIUM') summary.medium++;
      else summary.low++;
    });
    return { rows: rows, summary: summary, tokens: tokens };
  }

  /** Minimal CSV export (index, alg, typ, expStatus, score, risk, topFinding). */
  function toCsv(rows) {
    var esc = function (v) {
      v = String(v === null || v === undefined ? '' : v);
      return (/[",\n]/.test(v)) ? '"' + v.replace(/"/g, '""') + '"' : v;
    };
    var head = ['#', 'alg', 'typ', 'expStatus', 'expDeltaSec', 'entropy', 'score', 'risk', 'topFinding'];
    var lines = [head.join(',')];
    rows.forEach(function (r, i) {
      lines.push([i + 1, r.alg, r.typ, r.expStatus, r.expDeltaSec === null ? '' : r.expDeltaSec,
        r.entropy.toFixed(3), r.score, r.risk,
        r.findings.length ? r.findings[0].title : ''].map(esc).join(','));
    });
    return lines.join('\n');
  }

  return {
    parseTokens: parseTokens,
    lintToken: lintToken,
    auditBatch: auditBatch,
    toCsv: toCsv,
    calcEntropy: calcEntropy
  };
});
