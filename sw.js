// Serves the locked site. Every file is fetched encrypted from d/ and opened here, so the site itself needs no changes.
const HERE = new URL('./', location.href);
const STORE = 'locked-site:' + HERE.pathname; // other sites can share this origin

const db = (mode, use) =>
  new Promise((done, fail) => {
    const o = indexedDB.open(STORE, 1);
    o.onupgradeneeded = () => o.result.createObjectStore('k');
    o.onerror = () => fail(o.error);
    o.onsuccess = () => {
      const t = o.result.transaction('k', mode),
        r = use(t.objectStore('k'));
      t.oncomplete = () => (o.result.close(), done(r.result));
      t.onabort = () => (o.result.close(), fail(t.error));
    };
  });
let key, list;
// kept as bytes, because Safari can't store a CryptoKey here (bugs.webkit.org/show_bug.cgi?id=183167)
const load = (raw) => (raw instanceof ArrayBuffer ? crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['decrypt']) : raw);
const getKey = async () => (key ||= await load(await db('readonly', (s) => s.get('key'))));
async function forget() {
  key = list = undefined;
  await db('readwrite', (s) => s.delete('key'));
  await caches.delete(STORE);
}

// iv, then the encrypted bytes. The name is checked too, so files can't be swapped for one another
const open = async (k, buf, name) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: buf.slice(0, 12), additionalData: new TextEncoder().encode(name) }, k, buf.slice(12));

// The list of files. fresh: ask the network first, so a new version is picked up when the page is opened
async function getList(k, fresh) {
  if (list && !fresh) return list;
  const cache = await caches.open(STORE),
    url = new URL('list', HERE).href;
  let r = fresh ? undefined : await cache.match(url);
  if (!r) {
    const net = await fetch(url, { cache: 'no-store' }).catch(() => {});
    r = net?.ok ? net : await cache.match(url);
    if (!r) throw new Error('offline');
  }
  const buf = await r.arrayBuffer(),
    now = JSON.parse(new TextDecoder().decode(await open(k, buf, 'list')));
  await cache.put(url, new Response(buf)).catch(() => {});
  if (fresh) {
    // drop files from older versions
    const keep = new Set(Object.values(now).map((f) => new URL('d/' + f.at, HERE).href).concat(url));
    for (const q of await cache.keys()) if (!keep.has(q.url)) await cache.delete(q);
  }
  return (list = now);
}

async function serve(k, path, all) {
  const f = all[path];
  if (!f) return new Response('Not found', { status: 404 });
  const cache = await caches.open(STORE),
    url = new URL('d/' + f.at, HERE).href;
  let r = await cache.match(url);
  if (!r) {
    r = await fetch(url);
    if (!r.ok) return new Response('Not found', { status: r.status });
    cache.put(url, r.clone()).catch(() => {}); // a full disk only means fetching it again
  }
  return new Response(await open(k, await r.arrayBuffer(), f.at), { headers: { 'Content-Type': f.type, 'Cache-Control': 'no-store' } });
}

async function answer(e, path) {
  const page = e.request.mode === 'navigate',
    k = await getKey().catch(() => {});
  if (!k) return fetch(e.request);
  let all;
  try {
    all = await getList(k, page);
  } catch (err) {
    // the password was changed: ask for the new one
    if (err.name === 'OperationError') await forget();
    return fetch(e.request);
  }
  return serve(k, path, all);
}

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(clients.claim()));
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== HERE.origin || !u.pathname.startsWith(HERE.pathname)) return;
  const path = decodeURIComponent(u.pathname.slice(HERE.pathname.length)) || 'index.html';
  // the lock's own files, and everything when ?lock asks for the lock page
  if (/^(lock\.(js|json)|sw\.js|list|d\/.*)$/.test(path) || (e.request.mode === 'navigate' && u.searchParams.has('lock'))) return;
  e.respondWith(answer(e, path));
});
self.addEventListener('message', (e) => {
  const reply = (t) => e.ports[0]?.postMessage(t);
  e.waitUntil(
    (async () => {
      if (e.data.forget) return forget().then(() => reply('ok'));
      if (e.data.have) return reply((await getKey()) ? 'ok' : 'no');
      if (e.data.key) {
        const k = await load(e.data.key);
        await getList(k, true);
        await db('readwrite', (s) => s.put(e.data.key, 'key'));
        key = k;
        reply('ok');
      }
    })().catch((err) => reply(`${err.name}: ${err.message}`)),
  );
});
