// pow-worker.js solves a code page's proof-of-work challenge (pow.go) off
// the page's thread. It is started by code.js, served from this host, and
// allowed by the page's worker-src, which names it exactly.
//
// Given a salt (hex) and a difficulty in bits, it finds the first counter n
// such that SHA-256(salt || n), with n as eight bytes big endian, starts with
// that many zero bits, and posts back { n: n, ms: time taken, tries: n + 1 }.
// The hashing is the browser's own (crypto.subtle.digest), in batches, so
// that the calls run together rather than one promise at a time. On any
// failure it posts { error }.
"use strict";

var BATCH = 1024;

function fromHex(s) {
  var out = new Uint8Array(s.length / 2);
  for (var i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

self.onmessage = function (ev) {
  var salt = fromHex(String(ev.data && ev.data.salt || ""));
  var bits = ev.data && ev.data.bits | 0;
  if (!salt.length || bits < 1 || bits > 32 || !self.crypto || !self.crypto.subtle) {
    self.postMessage({ error: "unsupported" });
    return;
  }
  var t0 = Date.now();
  var n = 0;
  var len = salt.length;

  function input(c) {
    var b = new Uint8Array(len + 8);
    b.set(salt);
    var v = new DataView(b.buffer);
    v.setUint32(len, Math.floor(c / 4294967296));
    v.setUint32(len + 4, c >>> 0);
    return b;
  }

  function zeroBits(buf) {
    return Math.clz32(new DataView(buf).getUint32(0));
  }

  function batch() {
    var calls = [];
    for (var i = 0; i < BATCH; i++) calls.push(self.crypto.subtle.digest("SHA-256", input(n + i)));
    Promise.all(calls).then(function (hashes) {
      for (var i = 0; i < hashes.length; i++) {
        if (zeroBits(hashes[i]) >= bits) {
          self.postMessage({ n: n + i, ms: Date.now() - t0, tries: n + i + 1 });
          return;
        }
      }
      n += BATCH;
      batch();
    }, function (e) {
      self.postMessage({ error: String(e) });
    });
  }
  batch();
};
