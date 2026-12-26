// The lock page. Turns the password into the key, checks it, and hands it to sw.js, which then serves the real site.
const $ = (id) => document.getElementById(id);
const say = (t) => ($('say').textContent = t);
const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

// must match tidy() in encrypt.mjs: case, spaces and dashes don't matter
const tidy = (s) => s.normalize('NFKC').toLowerCase().trim().replace(/[\s\-_]+/g, '-');

async function unlock(password) {
  const lock = await (await fetch('lock.json', { cache: 'no-store' })).json();
  const typed = await crypto.subtle.importKey('raw', new TextEncoder().encode(tidy(password)), 'PBKDF2', false, ['deriveKey']);
  const outer = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: bytes(lock.salt), iterations: lock.rounds }, typed, { name: 'AES-GCM', length: 256 }, false, ['unwrapKey']);
  // the browser will use this key but never show it to a script again
  return crypto.subtle.unwrapKey('raw', bytes(lock.key), outer, { name: 'AES-GCM', iv: bytes(lock.iv) }, 'AES-GCM', false, ['decrypt']);
}

function ask(message) {
  return new Promise((done, fail) => {
    const c = new MessageChannel();
    c.port1.onmessage = (e) => done(e.data);
    setTimeout(() => fail(new Error('no answer')), 20000);
    navigator.serviceWorker.ready.then((r) => r.active.postMessage(message, [c.port2]));
  });
}

async function open() {
  // reloads without a query, so that ?lock does not lock it again
  sessionStorage.setItem('tries', 1 + Number(sessionStorage.getItem('tries') || 0));
  location.replace(location.pathname);
}

(async () => {
  if (!('serviceWorker' in navigator) || !crypto.subtle) {
    $('b').disabled = true;
    return say('This browser can’t open the page. Try a normal window in Safari, Chrome, Edge or Firefox.');
  }
  const ready = navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' });
  ready.catch(() => say('This browser is blocking part of the page. Try a normal window, not a private one.'));
  $('f').onsubmit = async (e) => {
    e.preventDefault();
    $('b').disabled = true;
    say('Checking…');
    let key;
    try {
      key = await unlock($('p').value);
    } catch (err) {
      say(err.name === 'OperationError' ? 'That password isn’t right.' : 'Could not reach the site. Check your connection and try again.');
      $('b').disabled = false;
      $('p').select();
      return;
    }
    try {
      await ready;
      if ((await ask({ key })) !== 'ok') throw new Error('refused');
      sessionStorage.removeItem('tries');
      say('Opening…');
      open();
    } catch {
      say('The password is right, but this browser would not open the page. Reload and try again.');
      $('b').disabled = false;
    }
  };
  // a forced reload skips the worker, so this page shows although the key is already here
  try {
    await ready;
    if (new URLSearchParams(location.search).has('lock')) await ask({ forget: true });
    else if (Number(sessionStorage.getItem('tries') || 0) < 3 && (await ask({ have: true })) === 'ok') open();
  } catch {}
})();
