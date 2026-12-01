/**
 * TamperDiff — framework-free object diff for JWT claim/header mutation review.
 * Browser: <script src="tamper_diff.js"> exposes window.TamperDiff.
 * Node: require('./public/tamper_diff.js') returns the same API.
 */
(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.TamperDiff = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var MAX_ENTRIES = 200;
  var MAX_VALUE_LEN = 300;

  function flatValue(v) {
    if (v === undefined) return '—';
    var s;
    try {
      s = typeof v === 'string' ? v : JSON.stringify(v);
    } catch (e) {
      s = String(v);
    }
    if (s == null) s = '—';
    s = String(s).split('\\').join('\\\\').split('|').join('/').split('\r\n').join(' ').split('\n').join(' ').trim();
    return s.length > MAX_VALUE_LEN ? s.slice(0, MAX_VALUE_LEN) + '…' : s;
  }

  function diffObjects(before, after) {
    if (!before || typeof before !== 'object' || Array.isArray(before)) {
      throw new Error('diffObjects requires a plain object as `before`');
    }
    if (!after || typeof after !== 'object' || Array.isArray(after)) {
      throw new Error('diffObjects requires a plain object as `after`');
    }
    var keys = {};
    var out = [];
    var k;
    for (k in before) { if (Object.prototype.hasOwnProperty.call(before, k)) keys[k] = true; }
    for (k in after) { if (Object.prototype.hasOwnProperty.call(after, k)) keys[k] = true; }
    var names = Object.keys(keys).sort();
    for (var i = 0; i < names.length && out.length < MAX_ENTRIES; i++) {
      var name = names[i];
      var hasB = Object.prototype.hasOwnProperty.call(before, name);
      var hasA = Object.prototype.hasOwnProperty.call(after, name);
      var kind = 'same';
      if (hasB && !hasA) kind = 'removed';
      else if (!hasB && hasA) kind = 'added';
      else if (JSON.stringify(before[name]) !== JSON.stringify(after[name])) kind = 'changed';
      out.push({ key: String(name).slice(0, 80), before: flatValue(before[name]), after: flatValue(after[name]), kind: kind });
    }
    return out;
  }

  function summarizeDiff(entries) {
    var added = 0, removed = 0, changed = 0;
    for (var i = 0; i < entries.length; i++) {
      if (entries[i].kind === 'added') added++;
      else if (entries[i].kind === 'removed') removed++;
      else if (entries[i].kind === 'changed') changed++;
    }
    return { added: added, removed: removed, changed: changed, total: entries.length };
  }

  return {
    MAX_ENTRIES: MAX_ENTRIES,
    diffObjects: diffObjects,
    summarizeDiff: summarizeDiff
  };
});
