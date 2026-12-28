/* OráculoAuxiliar · descifra cada archivo al vuelo con la clave guardada en este dispositivo. Sin clave solo se ve la página de acceso.
   Lo que se guarda para usar sin conexión sigue cifrado. Los vídeos y audios no se guardan: pesan. */
'use strict';
const BASE = '/oraculo/', CACHE = 'oraculo-cifrado-1', TIPOS = {html: 'text/html; charset=utf-8', json: 'application/json', mp4: 'video/mp4', mp3: 'audio/mpeg', vtt: 'text/vtt; charset=utf-8', js: 'text/javascript', css: 'text/css', png: 'image/png', webp: 'image/webp', svg: 'image/svg+xml'};
const te = new TextEncoder(), hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
self.addEventListener('install', e => e.waitUntil(caches.open(CACHE).then(c => c.add(new Request(BASE, {cache: 'no-cache'}))).then(() => self.skipWaiting())));
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));

/* almacén de claves (el mismo que usa la página de acceso) */
const bd = () => new Promise((ok, no) => { const r = indexedDB.open('oraculo-acceso', 1); r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); });
async function op(modo, f) { const d = await bd(); try { return await new Promise((ok, no) => { const t = d.transaction('k', modo), r = f(t.objectStore('k')); t.oncomplete = () => ok(r.result); t.onerror = t.onabort = () => no(t.error); }); } finally { d.close(); } }
const lee = () => op('readonly', s => s.get('llave')), guarda = v => op('readwrite', s => s.put(v, 'llave')), borra = () => op('readwrite', s => s.delete('llave'));

/* con la llave de la contraseña abre la copia de la clave maestra */
async function abreMaestra(id, kek) {
  const m = await (await fetch(BASE + 'llaves/llaves.json', {cache: 'no-cache'})).json();
  const b = new Uint8Array(await (await fetch(`${BASE}llaves/${id.slice(0, 2)}.bin?${m.kid}`)).arrayBuffer());
  for (let i = 0; i + 76 <= b.length; i += 76) if (hex(b.subarray(i, i + 16)) === id) {
    const K = await crypto.subtle.decrypt({name: 'AES-GCM', iv: b.subarray(i + 16, i + 28), additionalData: te.encode(m.kid)}, kek, b.subarray(i + 28, i + 76));
    const h = await crypto.subtle.importKey('raw', K, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']), sub = t => crypto.subtle.sign('HMAC', h, te.encode(t));
    return {id, kek, sal: m.sal, kid: m.kid, nombres: await crypto.subtle.importKey('raw', await sub('nombres'), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']), contenido: await crypto.subtle.importKey('raw', await sub('contenido'), 'AES-GCM', false, ['decrypt'])};
  }
  return null;
}

async function baja(k, f) {   // primero la red, para recibir actualizaciones; sin conexión, la copia guardada (cifrada)
  const u = BASE + 'c/' + hex(await crypto.subtle.sign('HMAC', k.nombres, te.encode(f))).slice(0, 40), media = /\.mp[34]$/.test(f);
  let r; try { r = await fetch(u, {cache: 'no-cache'}); } catch (e) { r = await caches.match(u); if (!r) throw e; return abre(k, f, r); }
  if (!r.ok) return null;
  const cp = media ? null : r.clone(), d = await abre(k, f, r);
  if (cp) caches.open(CACHE).then(c => c.put(u, cp)).catch(() => {});
  return d;
}
async function abre(k, f, r) { const b = new Uint8Array(await r.arrayBuffer()); return crypto.subtle.decrypt({name: 'AES-GCM', iv: b.subarray(0, 12), additionalData: te.encode(f)}, k.contenido, b.subarray(12)); }

const recientes = new Map();   // los tres últimos vídeos o audios: el navegador los pide por trozos
function dato(k, f) {
  if (!/\.mp[34]$/.test(f)) return baja(k, f);
  if (!recientes.has(f)) { const p = baja(k, f); recientes.set(f, p); p.then(d => d || recientes.delete(f), () => recientes.delete(f)); if (recientes.size > 3) recientes.delete(recientes.keys().next().value); }
  return recientes.get(f);
}
const acceso = async () => { let r; try { r = await fetch(BASE, {cache: 'no-cache'}); } catch { r = await caches.match(BASE); } return new Response(r.body, {headers: {'Content-Type': TIPOS.html, 'Cache-Control': 'no-store'}}); };
const sinPermiso = e => e.request.mode === 'navigate' ? acceso() : new Response('Hace falta la contraseña.', {status: 401});

async function responde(e, f) {
  let k = await lee().catch(() => null), d = null, fallo = null; if (!k) return sinPermiso(e);
  try { d = await dato(k, f); } catch (x) { fallo = x; }
  if (!d) {   // ¿ha cambiado la clave maestra? se vuelve a abrir con la misma contraseña, salvo que esté anulada
    let m; try { m = await (await fetch(BASE + 'llaves/llaves.json', {cache: 'no-cache'})).json(); } catch { return new Response('Sin conexión, y esta página no se ha abierto antes en este dispositivo.', {status: 503, headers: {'Content-Type': 'text/plain; charset=utf-8'}}); }
    if (m.kid !== k.kid) {
      recientes.clear(); const n = m.sal === k.sal ? await abreMaestra(k.id, k.kek).catch(() => null) : null;
      if (!n) { await borra(); return sinPermiso(e); }
      await guarda(k = n); try { d = await dato(k, f); } catch (x) { fallo = x; }
    }
    if (!d) return new Response(fallo ? 'No se ha podido abrir. Vuelve a intentarlo.' : 'Esta página no existe.', {status: fallo ? 502 : 404, headers: {'Content-Type': 'text/plain; charset=utf-8'}});
  }
  const h = {'Content-Type': TIPOS[f.split('.').pop()] || 'application/octet-stream', 'Cache-Control': 'no-store', 'Accept-Ranges': 'bytes'}, n = d.byteLength, g = /^bytes=(\d*)-(\d*)$/.exec(e.request.headers.get('range') || '');
  if (!g || (!g[1] && !g[2])) return new Response(d, {headers: {...h, 'Content-Length': n}});
  const a = g[1] ? +g[1] : Math.max(0, n - g[2]), z = g[1] && g[2] ? Math.min(+g[2], n - 1) : n - 1;
  if (a > z) return new Response(null, {status: 416, headers: {'Content-Range': `bytes */${n}`}});
  return new Response(d.slice(a, z + 1), {status: 206, headers: {...h, 'Content-Range': `bytes ${a}-${z}/${n}`, 'Content-Length': z - a + 1}});
}

self.addEventListener('fetch', e => {
  const u = new URL(e.request.url); if (e.request.method !== 'GET' || u.origin !== location.origin || !u.pathname.startsWith(BASE)) return;
  let f = decodeURIComponent(u.pathname.slice(BASE.length)); if (!f || f.endsWith('/')) f += 'index.html';
  if (/^(c|icons|llaves)\/|^(sw\.js|manifest\.webmanifest|robots\.txt|404\.html)$/.test(f)) return;
  if (e.request.mode === 'navigate' && u.search === '?salir') { recientes.clear(); e.respondWith(borra().then(acceso)); return; }
  e.respondWith(responde(e, f));
});
