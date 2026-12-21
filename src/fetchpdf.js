'use strict';

const https = require('https');
const { URL } = require('url');

/**
 * Descarga un PDF remoto para el caso observado en proXSign.js:
 * PDFProperties("files", [url]). Se restringe a orígenes HTTPS exactos
 * (por defecto el origen de SCBA), sin redirecciones, sin cookies y con
 * límite de tamaño. El contenido debe comenzar con %PDF-.
 */
function fetchPdfFromUrl(rawUrl, {
  allowedOrigins = [],
  maxBytes = 32 * 1024 * 1024,
  timeoutMs = 15000,
  ca = null,
  maxRedirects = 3,
} = {}) {
  const allowed = new Set(allowedOrigins || []);

  function validateUrl(raw) {
    let url;
    try {
      url = new URL(String(raw || ''));
    } catch (_) {
      throw new Error('URL de documento inválida');
    }
    if (url.protocol !== 'https:') {
      throw new Error('Solo se permiten documentos HTTPS');
    }
    if (url.username || url.password) {
      throw new Error('URL con credenciales no permitida');
    }
    if (!allowed.has(url.origin)) {
      throw new Error('Origen de documento no autorizado');
    }
    return url;
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    const ok = (value) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    const attempt = (url, redirectsLeft) => {
      let req;
      try {
        req = https.request({
          protocol: url.protocol,
          hostname: url.hostname,
          port: url.port || 443,
          path: url.pathname + url.search,
          method: 'GET',
          headers: {
            Accept: 'application/pdf,application/octet-stream;q=0.9,*/*;q=0.1',
            'User-Agent': 'FlameXSign/1.2',
          },
          timeout: timeoutMs,
          ca: ca || undefined,
          rejectUnauthorized: true,
        }, (res) => {
          const status = res.statusCode;
          if ([301, 302, 303, 307, 308].includes(status)) {
            res.resume();
            if (redirectsLeft <= 0) return fail(new Error('Demasiadas redirecciones al descargar el documento'));
            const loc = res.headers.location;
            if (!loc) return fail(new Error('Redirección sin Location'));
            let next;
            try {
              // Resolver relativo y revalidar HTTPS + origen exacto en cada salto.
              next = validateUrl(new URL(String(loc), url).toString());
            } catch (e) {
              return fail(e);
            }
            return attempt(next, redirectsLeft - 1);
          }
          if (status !== 200) {
            res.resume();
            return fail(new Error('El servidor de documentos respondió HTTP ' + status));
          }
          const chunks = [];
          let total = 0;
          res.on('data', (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (total > maxBytes) {
              res.destroy();
              return fail(new Error('Documento remoto demasiado grande'));
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            if (settled) return;
            const buf = Buffer.concat(chunks);
            if (buf.subarray(0, 5).toString('latin1') !== '%PDF-') {
              return fail(new Error('El documento remoto no es un PDF válido'));
            }
            ok({ buffer: buf, url, contentType: String(res.headers['content-type'] || '') });
          });
          res.on('error', (err) => fail(err));
        });
      } catch (e) {
        return fail(e);
      }
      req.on('timeout', () => {
        req.destroy(new Error('Tiempo de espera agotado al descargar el documento'));
      });
      req.on('error', (err) => fail(err));
      req.end();
    };

    let initial;
    try {
      initial = validateUrl(rawUrl);
    } catch (e) {
      return fail(e);
    }
    attempt(initial, maxRedirects);
  });
}

module.exports = { fetchPdfFromUrl };
