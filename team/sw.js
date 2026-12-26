// Answers every request under this folder with the decrypted file, or with the passphrase page while there is no key.
importScripts('vault.js');
let known; // { key, files } while the worker is awake

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || !url.href.startsWith(vault.BASE)) return;
  const name = decodeURIComponent(url.pathname.slice(new URL(vault.BASE).pathname.length));
  if (/^(d\/|sw\.js$|vault\.js$)/.test(name)) return;
  e.respondWith(answer(name === '' || name.endsWith('/') ? name + 'index.html' : name, e.request.destination === 'document'));
});

async function answer(name, page) {
  const key = await vault.savedKey(!page); // an open page keeps working after the 12 hours, the next one asks again
  if (!key) { known = null; return page ? lock() : new Response('locked', { status: 403 }); }
  if (page || !known) {
    try { known = { key, files: await vault.manifest(key) }; } catch (err) {
      if (err.name !== 'OperationError') return page ? lock() : Response.error(); // offline: keep the key
      await vault.forget(); known = null; // the passphrase was changed
      return page ? lock() : new Response('locked', { status: 403 });
    }
  }
  const entry = known.files[name];
  return entry ? vault.open(known.key, entry) : new Response('Not found', { status: 404 });
}
const lock = () => fetch(vault.BASE + 'index.html', { cache: 'no-cache' });
