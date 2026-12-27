// Shared by the passphrase page and the worker. Every file is AES-256-GCM: 12 bytes of iv, then the data. d/list starts with 16 bytes of salt.
(function (self) {
  var BASE = new URL('./', self.document ? document.currentScript.src : self.location.href).href, DB = 'vault ' + BASE, HOURS = 12, ROUNDS = 3000000;

  function store(mode, run) {
    return new Promise(function (done, fail) {
      var open = indexedDB.open(DB, 1);
      open.onupgradeneeded = function () { open.result.createObjectStore('k'); };
      open.onerror = function () { fail(open.error); };
      open.onsuccess = function () {
        var db = open.result, t = db.transaction('k', mode), r = run(t.objectStore('k'));
        t.oncomplete = function () { db.close(); done(r.result); };
        t.onerror = t.onabort = function () { db.close(); fail(t.error); };
      };
    });
  }
  function load(name, cache) {
    return fetch(BASE + 'd/' + name, { cache: cache || 'default' }).then(function (r) { if (!r.ok) throw new Error(name + ' ' + r.status); return r.arrayBuffer(); });
  }
  function decrypt(key, buf, from) {
    return crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(buf, from, 12) }, key, new Uint8Array(buf, from + 12));
  }
  function list(key, buf) {
    return decrypt(key, buf, 16).then(function (b) { return JSON.parse(new TextDecoder().decode(b)); });
  }

  self.vault = {
    BASE: BASE,
    // The key itself cannot be read out of the browser, and it is asked for again after 12 hours.
    savedKey: function (anyAge) { return store('readonly', function (s) { return s.get('key'); }).then(function (v) { return v && (anyAge || v.until > Date.now()) ? v.key : null; }); },
    forget: function () { return store('readwrite', function (s) { return s.delete('key'); }); },
    manifest: function (key) { return load('list', 'no-cache').then(function (b) { return list(key, b); }); },
    unlock: function (typed) {
      var plain = typed.toLowerCase().replace(/[^a-z0-9]/g, '');
      return Promise.all([load('list', 'no-cache'), crypto.subtle.importKey('raw', new TextEncoder().encode(plain), 'PBKDF2', false, ['deriveKey'])]).then(function (a) {
        return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array(a[0], 0, 16), iterations: ROUNDS }, a[1], { name: 'AES-GCM', length: 256 }, false, ['decrypt']).then(function (key) {
          return list(key, a[0]).then(function () { return true; }, function () { return false; }).then(function (right) {
            return right && store('readwrite', function (s) { return s.put({ key: key, until: Date.now() + HOURS * 3600e3 }, 'key'); }).then(function () { return true; });
          });
        });
      });
    },
    open: function (key, entry) { // entry: [file, content type, gzipped]
      return load(entry[0]).then(function (b) { return decrypt(key, b, 0); }).then(function (b) {
        return new Response(entry[2] ? new Blob([b]).stream().pipeThrough(new DecompressionStream('gzip')) : b, { headers: { 'Content-Type': entry[1] } });
      });
    },
  };
})(self);
