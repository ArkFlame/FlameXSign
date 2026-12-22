'use strict';

const https = require('https');
const dns = require('dns').promises;
const net = require('net');
const path = require('path');
const { URL } = require('url');

function ipv4IsPublic(address) {
  const parts = address.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && (b === 168 || (b === 0 && c === 0) || (b === 0 && c === 2) || (b === 88 && c === 99))) return false;
  if (a === 198 && ((b === 18 || b === 19) || (b === 51 && c === 100))) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}

function ipv6Words(address) {
  const normalized = address.toLowerCase().split('%')[0];
  if (normalized.includes('.')) {
    const lastColon = normalized.lastIndexOf(':');
    const v4 = normalized.slice(lastColon + 1);
    if (!ipv4IsPublic(v4)) return null;
    const parts = v4.split('.').map(Number);
    return [...normalized.slice(0, lastColon).split(':').filter(Boolean).map((part) => parseInt(part, 16)), (parts[0] << 8) | parts[1], (parts[2] << 8) | parts[3]];
  }
  const halves = normalized.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const parse = (items) => items.map((part) => (/^[0-9a-f]{1,4}$/.test(part) ? parseInt(part, 16) : NaN));
  const l = parse(left); const r = parse(right);
  if ([...l, ...r].some(Number.isNaN)) return null;
  const missing = 8 - l.length - r.length;
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 1)) return null;
  return [...l, ...Array(Math.max(0, missing)).fill(0), ...r];
}

function isPublicAddress(address) {
  const family = net.isIP(address);
  if (family === 4) return ipv4IsPublic(address);
  if (family !== 6) return false;
  const words = ipv6Words(address);
  if (!words || words.length !== 8) return false;
  // Only global-unicast 2000::/3 is accepted. Exclude protocol assignments,
  // documentation, 6to4 and Teredo ranges that can tunnel to private IPv4.
  if ((words[0] & 0xe000) !== 0x2000) return false;
  if (words[0] === 0x2001 && (words[1] === 0 || (words[1] & 0xff00) === 0x0d00)) return false;
  if (words[0] === 0x2002) return false;
  return true;
}

async function resolvePublicAddresses(hostname, resolveAddresses = dns.lookup, timeoutMs = 15000) {
  let timer;
  const resolved = await Promise.race([
    Promise.resolve().then(() => resolveAddresses(hostname, { all: true, verbatim: true })),
    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Tiempo de espera agotado al resolver el servidor del documento')), timeoutMs); }),
  ]).finally(() => clearTimeout(timer));
  const addresses = Array.isArray(resolved) ? resolved : [resolved];
  if (!addresses.length || addresses.some((item) => !item || !isPublicAddress(item.address))) {
    throw new Error('El servidor del documento no resuelve a una dirección pública segura');
  }
  return addresses;
}

function safeFilename(url) {
  let name;
  try { name = decodeURIComponent(path.posix.basename(url.pathname)); } catch (_) { name = path.posix.basename(url.pathname); }
  name = String(name || '').replace(/[\u0000-\u001f\u007f/\\]/g, '_').slice(0, 120);
  return name || '(sin nombre)';
}

/** Download a consented remote PDF. Each redirect target requires a fresh local approval. */
function fetchPdfFromUrl(rawUrl, {
  maxBytes = 32 * 1024 * 1024,
  timeoutMs = 15000,
  ca = null,
  maxRedirects = 3,
  confirmDownload,
  resolveAddresses = dns.lookup,
  requestImpl = https.request,
} = {}) {
  function validateUrl(raw) {
    let url;
    try { url = new URL(String(raw || '')); } catch (_) { throw new Error('URL de documento inválida'); }
    if (url.protocol !== 'https:') throw new Error('Solo se permiten documentos HTTPS');
    if (url.username || url.password) throw new Error('URL con credenciales no permitida');
    return url;
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (err) => { if (!settled) { settled = true; reject(err); } };
    const ok = (value) => { if (!settled) { settled = true; resolve(value); } };

    const attempt = async (url, redirectsLeft) => {
      try {
        const addresses = await resolvePublicAddresses(url.hostname, resolveAddresses, timeoutMs);
        if (typeof confirmDownload !== 'function') throw new Error('No hay confirmación local disponible para descargar el documento');
        const approved = await confirmDownload({ filename: safeFilename(url), origin: url.origin, url: url.toString() });
        if (!approved) throw new Error('Descarga del documento cancelada');
        const req = requestImpl({
          protocol: url.protocol,
          hostname: url.hostname,
          port: url.port || 443,
          path: url.pathname + url.search,
          method: 'GET',
          headers: { Accept: 'application/pdf,application/octet-stream;q=0.9,*/*;q=0.1', 'User-Agent': 'FlameXSign/1.2' },
          timeout: timeoutMs,
          ca: ca || undefined,
          rejectUnauthorized: true,
          lookup: (_hostname, options, callback) => {
            if (options && options.all) return callback(null, addresses);
            return callback(null, addresses[0].address, addresses[0].family);
          },
        }, (res) => {
          if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
            res.resume();
            if (redirectsLeft <= 0) return fail(new Error('Demasiadas redirecciones al descargar el documento'));
            if (!res.headers.location) return fail(new Error('Redirección sin Location'));
            let next;
            try { next = validateUrl(new URL(String(res.headers.location), url).toString()); } catch (e) { return fail(e); }
            void attempt(next, redirectsLeft - 1).catch(fail);
            return;
          }
          if (res.statusCode !== 200) {
            res.resume();
            return fail(new Error('El servidor de documentos respondió HTTP ' + res.statusCode));
          }
          const chunks = [];
          let total = 0;
          res.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (total > maxBytes) { res.destroy(); return fail(new Error('Documento remoto demasiado grande')); }
            chunks.push(chunk);
          });
          res.on('end', () => {
            if (settled) return;
            const buffer = Buffer.concat(chunks);
            if (buffer.subarray(0, 5).toString('latin1') !== '%PDF-') return fail(new Error('El documento remoto no es un PDF válido'));
            ok({ buffer, url, contentType: String(res.headers['content-type'] || '') });
          });
          res.on('error', fail);
        });
        req.on('timeout', () => req.destroy(new Error('Tiempo de espera agotado al descargar el documento')));
        req.on('error', fail);
        req.end();
      } catch (e) { fail(e); }
    };

    let initial;
    try { initial = validateUrl(rawUrl); } catch (e) { return fail(e); }
    void attempt(initial, maxRedirects).catch(fail);
  });
}

module.exports = { fetchPdfFromUrl, isPublicAddress, safeFilename };
