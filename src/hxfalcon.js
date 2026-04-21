'use strict';
// Kling hxfalcon signature generator
// Ported from kling-web-federation-core/index.esm-CIK9Dy6l.js

// ── String XOR decode ────────────────────────────────────────────────
function we(t) {
  return String.fromCharCode.apply(null,
    Array.from(t).map(c => c.charCodeAt(0) ^ 14));
}

// ── typeof polyfill ──────────────────────────────────────────────────
function Se(t) { return typeof t; }

// ── Serialize config → signInput string ──────────────────────────────
function Ee(t) {
  if (t && typeof t === 'string') return t;
  var n = (function(url) {
    var e = url;
    if (/http(s)?:\/\/([\w-]+\.)+[\w-]+(\/[\w- .\/?%&=]*)?/.test(url)) {
      var parts = url.split('//'), idx = parts[1].indexOf('/');
      e = parts[1].substring(idx);
    }
    if (e.indexOf('?') !== -1) e = e.split('?')[0];
    return e;
  })(t.url);

  var merged = Object.assign({}, t.query, t.form);
  n += Object.keys(merged)
    .reduce(function(acc, key) {
      if (~key.indexOf('__NS')) return acc;
      if (typeof merged[key] !== 'object' || merged[key] instanceof Array) {
        acc.push(key + '=' + merged[key]);
      } else {
        acc.push(key + '=[object Object]');
      }
      return acc;
    }, [])
    .sort(function(a, b) { return a === b ? 0 : a < b ? -1 : 1; })
    .join('');

  if (t.requestBody && Object.keys(t.requestBody).length)
    n += JSON.stringify(t.requestBody);

  return n;
}

// ── Ce: number → LE byte array ───────────────────────────────────────
function Ce(t, len) {
  len = len || 4;
  if (len >= 4 && t >= 4294967296) return [255, 255, 255, 255];
  var n = [];
  for (var i = 0; i <= len - 1; i++) n[i] = t >>> 8 * i & 255;
  return n;
}

// ── Ie: string → codepoint array ────────────────────────────────────
function Ie(t) {
  return Array.from(t).map(c => c.codePointAt(0) || 0);
}

// ── Ae: ChaCha20 ────────────────────────────────────────────────────
function Ae(key, nonce) {
  var counter = 0, state = new Array(16), output = new Array(16);
  function rotl(v, n) {
    return (v << n & 0xFFFFFFFF) | (v >>> (32 - n));
  }
  function qround(s, a, b, c, d) {
    s[a] = s[a] + s[b] & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = rotl(s[d], 16);
    s[c] = s[c] + s[d] & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = rotl(s[b], 12);
    s[a] = s[a] + s[b] & 0xFFFFFFFF; s[d] ^= s[a]; s[d] = rotl(s[d], 8);
    s[c] = s[c] + s[d] & 0xFFFFFFFF; s[b] ^= s[c]; s[b] = rotl(s[b], 7);
  }
  function block() {
    var t, w = new Array(state.length);
    for (t = 0; t < state.length; ++t) w[t] = state[t];
    for (t = 0; t < 20; t += 2) {
      qround(w, 0, 4, 8, 12); qround(w, 1, 5, 9, 13);
      qround(w, 2, 6, 10, 14); qround(w, 3, 7, 11, 15);
      qround(w, 0, 5, 10, 15); qround(w, 1, 6, 11, 12);
      qround(w, 2, 7, 8, 13); qround(w, 3, 4, 9, 14);
    }
    for (t = 0; t < 16; ++t) output[t] = w[t] + state[t] & 0xFFFFFFFF;
  }
  function nextByte() {
    if (counter === 64) { ++state[12]; block(); counter = 0; }
    var b = output[counter >> 2] >> ((3 & counter) << 3) & 255;
    ++counter;
    return b > 127 ? b - 256 : b < -128 ? b + 256 : b;
  }
  this.chachaEncrypt = function(data) {
    counter = 0;
    state[0] = 394484062; state[1] = 2378328696; state[2] = 630790222; state[3] = 1922531795;
    for (var i = 0; i < 8; i++) state[i + 4] = key[i];
    state[12] = 1; state[13] = nonce[0]; state[14] = nonce[1]; state[15] = nonce[2];
    block();
    var out = new Uint8Array(data.length);
    for (var i = 0; i < data.length; i++) out[i] = data[i] ^ nextByte();
    return out;
  };
}

// ── Base64 ──────────────────────────────────────────────────────────
var Ue = [], De = [];
var Le = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
for (var _i = 0; _i < Le.length; ++_i) { Ue[_i] = Le[_i]; De[Le.charCodeAt(_i)] = _i; }

function je(t) { return Ue[t >> 18 & 63] + Ue[t >> 12 & 63] + Ue[t >> 6 & 63] + Ue[63 & t]; }
function Me(t, e, n) {
  var r, arr = [];
  for (var o = e; o < n; o += 3) {
    r = (t[o] << 16 & 16711680) + (t[o + 1] << 8 & 65280) + (255 & t[o + 2]);
    arr.push(je(r));
  }
  return arr.join('');
}
function Be(t) {
  var e, n = t.length, r = n % 3, arr = [];
  for (var o = 0, a = n - r; o < a; o += 16383)
    arr.push(Me(t, o, o + 16383 > a ? a : o + 16383));
  if (r === 1) { e = t[n - 1]; arr.push(Ue[e >> 2] + Ue[e << 4 & 63] + '=='); }
  else if (r === 2) { e = (t[n - 2] << 8) + t[n - 1]; arr.push(Ue[e >> 10] + Ue[e >> 4 & 63] + Ue[e << 2 & 63] + '='); }
  return arr.join('');
}

// ── Ve: Guard / device info collector ────────────────────────────────
function VeGuard() {
  this.count = 100;
  this.infoCache = [];
  // In Node.js we don't have document.scripts
  try { this.infoCache.push(68, 0, ...Ce(0, 4)); } catch(e) {}
}
VeGuard.prototype.collectDeviceInfo = function() {
  var SECS = (typeof window !== 'undefined' ? window : global).SECS || { s: '', c: 0 };
  var h = this.count;
  this.count += 1;
  var t;
  try {
    t = [45, 61, 0, 2].concat(
      this.infoCache,
      [112, 0].concat(Ce(h || 0, 4)),
      [114, 1].concat(Ce((SECS.s && SECS.s.length) || 0, 2), Ie(SECS.s || '')),
      [115, 0].concat(Ce(SECS.c || 0, 4))
    );
  } catch(e) {
    t = [45, 61, 0, 2].concat([117, 1].concat(Ce(100, 2), Ie((e && e.stack && e.stack.substr(0, 100)) || '')));
  }
  var xored = [];
  for (var i = 0; i < t.length; i++) xored.push(35 ^ t[i]);
  var encrypted = Be(
    new Ae(
      [4183807412, 394484062, 1106561997, 2378328696, 630790222, 2546784104, 2891127470, 1922531795],
      [2215853858, 1643070585, 1849059804]
    ).chachaEncrypt(xored)
  );
  // base64 → base64url
  return encrypted.replace(/[+/=]/g, function(c) {
    return { '+': '-', '/': '_', '=': '.' }[c];
  });
};

// ── qe: BLAKE2b-like hash (b2sFn) ───────────────────────────────────
function qe() {
  var rounds;
  function rotr(v, n) { return (v >>> n & 0xFFFFFFFF) | (v << (32 - n) & 0xFFFFFFFF); }
  function G(h, a, b, c, d, x, y) {
    h[a] = h[a] + h[b] & 0xFFFFFFFF; h[a] = h[a] + x & 0xFFFFFFFF;
    h[d] ^= h[a]; h[d] = rotr(h[d], 16);
    h[c] = h[c] + h[d] & 0xFFFFFFFF; h[b] ^= h[c]; h[b] = rotr(h[b], 12);
    h[a] = h[a] + h[b] & 0xFFFFFFFF; h[a] = h[a] + y;
    h[d] ^= h[a]; h[d] = rotr(h[d], 8);
    h[c] = h[c] + h[d] & 0xFFFFFFFF;
    h[b] ^= h[c]; h[b] = rotr(h[b], 7);
  }
  function compress(h, msg, offset, blockLen, last, iv) {
    var v = new Array(16), m = new Array(16);
    for (var j = 0; j < 16; ++j) m[j] = 0;
    for (j = 0; j < 8; j++) v[j] = h[j];
    for (j = 0; j < 8; j++) v[j + 8] = 0xFFFFFFFF & iv[j];
    v[12] ^= blockLen;
    if (last) v[14] ^= 0xFFFFFFFF;
    for (j = 0; j < Math.min(64, msg.length - offset); j++) m[j % 16] ^= msg[offset + j];
    for (j = 0; j < rounds; j++) {
      G(v, 0, 4, 8, 12, m[sigma[j][0]], m[sigma[j][1]]);
      G(v, 1, 5, 9, 13, m[sigma[j][2]], m[sigma[j][3]]);
      G(v, 2, 6, 10, 14, m[sigma[j][4]], m[sigma[j][5]]);
      G(v, 3, 7, 11, 15, m[sigma[j][6]], m[sigma[j][7]]);
      G(v, 0, 5, 10, 15, m[sigma[j][8]], m[sigma[j][9]]);
      G(v, 1, 6, 11, 12, m[sigma[j][10]], m[sigma[j][11]]);
      G(v, 2, 7, 8, 13, m[sigma[j][12]], m[sigma[j][13]]);
      G(v, 3, 4, 9, 14, m[sigma[j][14]], m[sigma[j][15]]);
    }
    for (j = 0; j < 8; j++) h[j] ^= v[j] ^ v[j + 8];
    return h;
  }

  var sigma = [
    [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15],
    [14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3],
    [11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4],
    [7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8],
    [9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13],
    [2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9],
    [12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11],
    [13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10],
    [6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5],
    [10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0]
  ];
  var IV = [2837534710, 2845986804, 2436420605, 706843635, 719254516, 2557931286, 2596197199, 2432949778];
  for (var a = 0; a < 8; ++a) IV[a] &= 0xFFFFFFFF;
  rounds = 10;

  this.b2sFn = function(data) {
    var bytesProcessed = 0, n = data.length, pos = 0;
    var h = IV.slice();
    h[0] ^= 16842784;  // param block
    while (n > 64) {
      n -= 64;
      bytesProcessed += 64;
      compress(h, data, pos, bytesProcessed, false, IV);
      pos += 64;
    }
    bytesProcessed += n;
    return compress(h, data, pos, bytesProcessed, true, IV);
  };
}

// ── He: string → Int8Array ───────────────────────────────────────────
function He(t) {
  var e = unescape(encodeURIComponent(t));
  return new Int8Array(e.split('').map(c => c.charCodeAt(0) || 0));
}

// ── Ge: int32 array → hex string ─────────────────────────────────────
function Ge(t) {
  var e = '';
  t.forEach(function(v) {
    var n = (v >>> 0).toString(16);
    var r = 8 - n.length;
    // Original uses "0" * r which in JS = 0 (number), then 0 + n = "0" + n
    // This is the original browser behavior - only prepends single "0"
    e += (r > 0 ? "0" * r + n : n);
  });
  return e;
}

// ── Ke: XOR byte arrays ─────────────────────────────────────────────
function Ke(t, e) {
  var n = 0, r = new Int8Array(t.length);
  while (n < t.length) {
    for (var i = 0; i < e.length; i++) {
      r[n] = t[n] ^ (255 & e[i]);
      n++;
    }
  }
  return r;
}

// ── We: hex → signed int ────────────────────────────────────────────
function We(t) {
  var e = parseInt(t, 16);
  var n = Math.pow(2, t.length / 2 * 8);
  if (e > n / 2 - 1) e -= n;
  return e;
}

// ── Fe: hex string → signed byte array ──────────────────────────────
function Fe(t) {
  var e = [];
  for (var n = 0; n < t.length; n += 2) e.push(We(t.substr(n, 2)));
  return e;
}

// ── ze: number → hex LE ─────────────────────────────────────────────
function ze(t, _e, n) {
  var bytes = [];
  if ((n = n || 4) > 4 && t > 0xFFFFFFFF) {
    var bin = t.toString(2);
    var hi = parseInt(bin.substr(0, bin.length - 16), 2);
    for (var i = 0; i <= n - 1; i++)
      bytes[i] = (i === 0 || i === 1)
        ? parseInt(bin.substr(bin.length - 8 * (i + 1), 8), 2)
        : hi >>> 8 * (i - 2) & 255;
  } else {
    for (var i = 0; i <= n - 1; i++) bytes[i] = t >>> 8 * i & 255;
  }
  var r = '';
  for (var j = 0; j < bytes.length; j++)
    r += bytes[j] === 0 ? '00' : (bytes[j] < 16 ? '0' : '') + bytes[j].toString(16);
  return r;
}

// ── Je: byte array → hex ────────────────────────────────────────────
function Je(t) {
  var e = '';
  for (var n = 0; n < t.length; n++) {
    var b = 255 & t[n];
    e += b === 0 ? '00' : (b < 16 ? '0' : '') + b.toString(16);
  }
  return e;
}

// ── Qe: XOR for large numbers ───────────────────────────────────────
function Qe(t, e) {
  var n = t.toString(2), r = e.toString(2);
  var len = Math.max(n.length, r.length);
  var na = ('0'.repeat(len - n.length) + n).split('');
  var ra = ('0'.repeat(len - r.length) + r).split('');
  var s = na.map(function(bit, i) {
    if (bit === '0' && ra[i] === '0') return '0';
    if ((bit === '0' && ra[i] === '1') || (bit === '1' && ra[i] === '0')) return '1';
    return '0';
  }).join('');
  return parseInt(s, 2);
}

// ── Ye: checksum ────────────────────────────────────────────────────
function Ye(t) {
  var e = Fe(t), n = 0;
  for (var r = 0; r < e.length; r++) n += 255 & e[r];
  if (n > 255) { n = ~n; n += 1; }
  n &= 255;
  return n === 0 ? '00' : (n < 16 ? '0' : '') + n.toString(16);
}

// ── Xe: LFSR stream cipher (tmsFn) ──────────────────────────────────
function Xe() {
  var t, e, n, r, i, o, a, s, c, u, l, h, d, f;
  function p(x) {
    var f2 = 0, pn = 1 & n, gv = 1 & r;
    for (var v = 0; v < 8; v++) {
      var m;
      if (1 & e) {
        e = e ^ i >> 1 & 0xFFFFFFFF | l;
        if (1 & n) { n = n ^ o >> 1 & 0xFFFFFFFF | h; pn = 1; }
        else { n = n >> 1 & 0xFFFFFFFF & c; pn = 0; }
      } else {
        e = e >> 1 & 0xFFFFFFFF & s;
        if (1 & r) { r = r ^ a >> 1 & 0xFFFFFFFF | d; gv = 1; }
        else { r = r >> 1 & 0xFFFFFFFF & u; gv = 0; }
      }
      m = f2 << 1 & 0xFFFFFFFF | pn ^ gv;
      f2 = m > 127 ? m - 256 : m < -128 ? m + 256 : m;
    }
    if (f2 + 3 !== 0) f2 += 3;
    return x ^ f2;
  }

  e = 0; n = 0; r = 0; i = 0; o = 0; a = 0;
  s = 0; c = 0; u = 0; l = 0; h = 0; d = 0;

  f = new Int8Array([98, 0, 0, 128, 49, 117, 185, 253, 224, 172, 104, 36, 223, 155, 87, 19,
    32, 0, 0, 64, 2, 0, 0, 16, 255, 255, 255, 127, 255, 255, 255, 63,
    0, 0, 0, 240, 0, 0, 0, 192, 0, 0, 0, 128, 255, 255, 255, 15]);

  this.tmsFn = function(g) {
    e = new Int32Array(f.slice(12, 16).buffer)[0];
    n = new Int32Array(f.slice(8, 12).buffer)[0];
    r = new Int32Array(f.slice(4, 8).buffer)[0];
    i = new Int32Array(f.slice(0, 4).buffer)[0];
    o = new Int32Array(f.slice(16, 20).buffer)[0];
    a = new Int32Array(f.slice(20, 24).buffer)[0];
    s = new Int32Array(f.slice(24, 28).buffer)[0];
    c = new Int32Array(f.slice(28, 32).buffer)[0];
    u = new Int32Array(f.slice(44, 48).buffer)[0];
    l = new Int32Array(f.slice(40, 44).buffer)[0];
    h = new Int32Array(f.slice(36, 40).buffer)[0];
    d = new Int32Array(f.slice(32, 36).buffer)[0];

    // Seed from constant
    var seedStr = we('X{t:hMFv`?MA');
    var a2 = seedStr.length;
    var s2 = new Int8Array(Array.from(seedStr).map(c => c.codePointAt(0) || 0)).slice(0, a2);
    for (var j = 0; j < 4; j++) {
      e = (e <<= 8) | s2[j + 4];
      n = (n <<= 8) | s2[j + 4];
      r = (r <<= 8) | s2[j + 4];
    }
    if (e === 0) e = 324508639;
    if (n === 0) n = 610839776;
    if (r === 0) r = 4256789809;

    var v = new Int8Array(g.length);
    for (var m = 0; m < g.length; m++) v[m] = p(g[m]);
    return v;
  };
}

// ── tn: Main signer ─────────────────────────────────────────────────
function HxFalcon() {
  var t = Date.now();
  this.encoder = new qe();
  this.encrypter = new Xe();
  this.guard = new VeGuard();
  this.startupRandom = Date.now();
  this.cnt = 100;
  this.caver = 2;
  this.sdkver = '1.0.2';
  this.initCost = Date.now() - t;
}

HxFalcon.prototype.encode = function(config) {
  // Set SECS (stack trace info) like original code
  try { for (;;) throw new Error(); } catch(err) {
    var stackLen = err.stack.length;
    var g = typeof global !== 'undefined' ? global : {};
    g.SECS = {
      s: stackLen > 100 ? err.stack.substr(stackLen - 100, 100) : err.stack,
      c: this.cnt
    };
  }

  var r2 = Date.now();
  var i2 = ''; // hex body

  // Serialize input
  var o2 = Ee(config);

  // Get device info
  var a2 = this.guard.collectDeviceInfo() || '';
  var s2 = a2 ? we('F[J\\Q') + a2 : '';  // "HUDR_" + deviceInfo

  // Hash the input
  var inputWithInfo = o2 + (a2 && we('F[J\\Q') + a2 || '');  // wait, s2 already has HUDR_
  // Actually looking at original: s2 = (a2 = guard.collectDeviceInfo() || "") && we("F[J\\Q") + a2 || ""
  // and then: c2 = convert(o2 + s2 + ...) but let me re-read...
  // Actually: c2 = ...(o2) + (s2 = ... && we("F[J\\Q") + a2 || "")
  // Wait, let me re-read the original more carefully from the source...
  // The source says: 
  //   o2 = Ee(t2)
  //   s2 = (a2 = we("aldkmz") === Se(this.guard) && this.guard.collectDeviceInfo() || "") && we("F[J\\Q") + a2 || ""
  //   c2 = convert((o2) + (...))
  // Hmm, s2's definition: 
  //   a2 = (we("aldkmz") === Se(this.guard)) && this.guard.collectDeviceInfo() || ""
  //   so a2 = typeof guard === "object" ? guard.collectDeviceInfo() : ""
  //   s2 = a2 ? ("HUDR_" + a2) : ""
  // 
  //   c2 = convert(o2 + s2_for_body)
  //   where s2_for_body = a2 && we("F[J\\Q") + a2 || ""
  //   That IS s2. So it's: c2 = convert(o2 + s2)
  //   But wait, that can't be right - s2 is what becomes the prefix of the token.
  //   Let me re-read the original code line by exact line:
  //
  //   c2 = function(t3){...}((o2 = Ee(t2)) + (s2 = (a2 = ...) && we("F[J\\Q") + a2 || ""))
  //   ...then later:
  //   p2 = s2 + we("*FKQ") + (i2 = final_xor_processing(i2 += Ye(f2), Ye(i2)))
  //
  //   So s2 = "HUDR_" + deviceInfo 
  //   And the input to hashing is: o2 + s2 = signInput + "HUDR_" + deviceInfo

  // Convert to int32 array padded to multiple of 4
  var inputStr = o2 + s2;
  var inputBytes = He(inputStr);
  var padding = inputBytes.length % 4 === 0 ? 0 : 4 - inputBytes.length % 4;
  var padded = new Int8Array(inputBytes.length + padding);
  for (var idx = 0; idx < inputBytes.length; ++idx) padded[idx] = inputBytes[idx];
  var c2 = new Array(padded.length / 4);
  for (idx = 0; idx < padded.length; idx += 4)
    c2[idx / 4] = new Int32Array(padded.slice(idx, idx + 4).buffer)[0];

  // BLAKE2b hash
  var u2 = He(Ge(this.encoder.b2sFn(c2)));

  // LFSR cipher
  var l2 = Je(Ke(Fe(Je(this.encrypter.tmsFn(u2)).substr(0, 8)), [45, 211, 69, 192]));

  // Build hex body
  i2 += we(':L;:');  // "4B54" - version header
  i2 += ze(43469, false, 2);  // constant
  i2 += we('ol');  // "ab"

  var h2 = this.startupRandom || 100;
  var d2 = this.cnt++;

  i2 += ze(h2, false, 6);  // startup random timestamp
  i2 += ze(Math.floor(281474976710655 * Math.random()), false, 6);  // random
  i2 += we('>?>>>>>>>>');  // "0100000000"
  i2 += ze(3131873467 ^ d2, false, 4);  // counter XOR constant
  i2 += l2;  // LFSR output
  i2 += ze(Qe(Date.now(), 3360347992), false, 6);  // timestamp XOR constant
  var f2 = Je(Ke(Fe(we('k>>>>>>>>>>>>>')), [123, 86, 62, 218]));  // "e0000000000000" XOR'd
  i2 += f2;

  // Checksum + final XOR
  i2 += Ye(f2);
  i2 = (function(body, chk) {
    var n = Fe(body + chk);
    var len = n.length;
    var r = new Int8Array(len);
    var last = n[len - 1];
    for (var a = 0; a < len - 1; a++) r[a] = 255 & (n[a] ^ last);
    r[a] = last;
    return Je(r);
  })(i2, Ye(i2));

  // Final token: HUDR_<deviceInfo>$HE_<hexBody>
  var p2 = s2 + we('*FKQ') + i2;  // "$HE_"

  return {
    signRes: p2,
    signInput: o2,
    error: '',
    report: {
      projectInfo: config.projectInfo || {},
      name: we('fvhQkxk`z'),  // "pthSuccess" or similar
      duration: Date.now() - r2,
      value: { init: this.initCost, input: o2, res: p2 },
      log: { url: config.url || '', caver: this.caver, sdkver: this.sdkver }
    }
  };
};

// ── Singleton ────────────────────────────────────────────────────────
var _instance = null;

function generateHxFalcon(config) {
  if (!_instance) _instance = new HxFalcon();
  var result = _instance.encode(config);
  return result.signRes;
}

function generateForUrl(url, params, body) {
  var config = {
    url: url,
    query: Object.assign({}, params, { caver: '2' }),
    form: null,
    requestBody: body || {},
    projectInfo: { appKey: 'q5yq4bjUut', radarId: '0abb8037ac', debug: false }
  };
  return generateHxFalcon(config);
}

module.exports = { generateHxFalcon, generateForUrl, HxFalcon };
