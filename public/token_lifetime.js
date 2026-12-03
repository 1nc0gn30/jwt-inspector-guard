/**
 * TokenLifetime — pure, DOM-free JWT temporal-lifetime engine.
 *
 * An auditor mints HS/RS/ES tokens and needs to see them AGE in real time:
 * seconds remaining until `exp`, elapsed since `iat`, the `nbf` unlock
 * countdown, and how much of the token's configured lifetime has been
 * consumed. The Decode panel previously rendered expiry only once, statically,
 * at inspect time — there was no live clock and no nbf/age/consumption view.
 *
 * This module is intentionally free of DOM/IO so it can be unit tested in
 * Node (node:test) and reused by the workstation UI's 1-second ticker.
 *
 * Browser: <script src="token_lifetime.js"> exposes window.TokenLifetime.
 * Node:    require('./public/token_lifetime.js') returns the same API.
 */
(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.TokenLifetime = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  /** Extract a numeric claim (exp/iat/nbf) as seconds; null if absent/non-numeric. */
  function numClaim(payload, key) {
    if (!payload || typeof payload !== 'object') return null;
    var v = payload[key];
    return (typeof v === 'number' && isFinite(v)) ? Math.floor(v) : null;
  }

  /**
   * Classify a token's temporal state.
   * @returns {object} status: 'ACTIVE'|'EXPIRED'|'NOT_YET_VALID'|'NO_EXP',
   *   remainingSec (to exp; 0 if expired or no exp), ageSec (since iat; null if none),
   *   nbfSec (seconds until nbf; negative once active; null if none),
   *   lifetimeSec (exp-iat; null if incomplete), pctConsumed (0-100; null if incomplete).
   */
  function analyzeToken(payload, nowSec) {
    var now = (typeof nowSec === 'number' && isFinite(nowSec)) ? Math.floor(nowSec) : Math.floor(Date.now() / 1000);
    var exp = numClaim(payload, 'exp');
    var iat = numClaim(payload, 'iat');
    var nbf = numClaim(payload, 'nbf');

    var exp2 = numClaim(payload, 'expires_at'); // some providers use expires_at
    if (exp === null && exp2 !== null) exp = exp2;

    var status = 'ACTIVE';
    if (exp === null && nbf === null) {
      status = 'NO_EXP';
    } else {
      if (nbf !== null && now < nbf) status = 'NOT_YET_VALID';
      else if (exp !== null && now >= exp) status = 'EXPIRED';
    }

    var remainingSec = (exp !== null) ? Math.max(0, exp - now) : 0;
    var secPastExp = (exp !== null) ? Math.max(0, now - exp) : 0;
    var nbfSec = (nbf !== null) ? (nbf - now) : null;
    var ageSec = (iat !== null) ? Math.max(0, now - iat) : null;
    var lifetimeSec = (exp !== null && iat !== null) ? Math.max(0, exp - iat) : null;
    var pctConsumed = null;
    if (lifetimeSec !== null && lifetimeSec > 0) {
      pctConsumed = Math.min(100, Math.max(0, Math.round(((now - iat) / lifetimeSec) * 100)));
    } else if (lifetimeSec !== null) {
      pctConsumed = 100;
    }

    return {
      status: status,
      now,
      exp: exp,
      iat: iat,
      nbf: nbf,
      remainingSec: remainingSec,
      secPastExp: secPastExp,
      ageSec: ageSec,
      nbfSec: nbfSec,
      lifetimeSec: lifetimeSec,
      pctConsumed: pctConsumed
    };
  }

  /** Human "Nd HH:MM:SS" from a positive seconds value (clamped >= 0). */
  function hms(totalSec) {
    var s = Math.max(0, Math.floor(totalSec || 0));
    var d = Math.floor(s / 86400);
    s -= d * 86400;
    var h = Math.floor(s / 3600);
    s -= h * 3600;
    var m = Math.floor(s / 60);
    s -= m * 60;
    var pad = function (n) { return n < 10 ? '0' + n : '' + n; };
    var hh = '' + h, mm = pad(m), ss = pad(s);
    if (d > 0) return d + 'd ' + hh + ':' + mm + ':' + ss;
    if (h > 0) return hh + ':' + mm + ':' + ss;
    if (m > 0) return m + ':' + ss;
    return '0:' + ss;
  }

  /** Short human "1d 2h" / "3m 12s" for compact labels (age / nbf). */
  function compact(totalSec) {
    var s = Math.max(0, Math.floor(totalSec || 0));
    var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600),
        m = Math.floor((s % 3600) / 60), sec = s % 60;
    if (d > 0) return d + 'd ' + h + 'h';
    if (h > 0) return h + 'h ' + m + 'm';
    if (m > 0) return m + 'm ' + sec + 's';
    return sec + 's';
  }

  /**
   * One-line status label for the lifetime stat tile.
   * @returns {string} e.g. "24h 03:59:59 left", "EXPIRED 12m 04s ago",
   *   "unlocks in 0:45", "no exp claim".
   */
  function statusLabel(payload, nowSec) {
    var a = analyzeToken(payload, nowSec);
    switch (a.status) {
      case 'NOT_YET_VALID': return 'unlocks in ' + hms(a.nbfSec);
      case 'EXPIRED': return 'EXPIRED ' + compact(a.secPastExp) + ' past exp';
      case 'NO_EXP': return 'no exp claim';
      case 'ACTIVE': return hms(a.remainingSec) + ' left';
      default: return 'unknown';
    }
  }

  return {
    analyze: analyzeToken,
    analyzeToken: analyzeToken,
    hms: hms,
    compact: compact,
    statusLabel: statusLabel
  };
});
