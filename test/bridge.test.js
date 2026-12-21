'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const https = require('https');
const { execFileSync } = require('child_process');
const { PDFDocument, StandardFonts } = require('pdf-lib');

const PROJECT = path.resolve(__dirname, '..');
const SOFTHSM_CONF = process.env.SOFTHSM2_CONF || '';
const SOFTHSM_MODULE = process.env.SOFTHSM2_MODULE
  || process.env.SCBA_BRIDGE_PKCS11
  || [
    '/usr/lib/softhsm/libsofthsm2.so',
    '/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so',
  ].find((candidate) => fs.existsSync(candidate))
  || '/usr/lib/softhsm/libsofthsm2.so';

if (!SOFTHSM_CONF || !fs.existsSync(SOFTHSM_MODULE)) {
  test('Suite SoftHSM', { skip: !SOFTHSM_CONF ? 'Ejecute scripts/test-softhsm.sh para crear un token temporal' : 'Módulo SoftHSM ausente: ' + SOFTHSM_MODULE }, () => {});
} else {
  process.env.SOFTHSM2_CONF = SOFTHSM_CONF;
  const { loadConfig, SCBA_ORIGIN, IDENTIFIER } = require('../src/config');
  const { Pkcs11Token } = require('../src/pkcs11');
  const { createBridgeServer } = require('../src/server');
  const { createLogger } = require('../src/logger');
  const { verifyXmlSignature } = require('../src/xmlsign');
  const { verifyPdfSignature, extractPdfSignature } = require('../src/pdfsign');
  const { fetchPdfFromUrl } = require('../src/fetchpdf');

  const TEST_PIN = '1234'; // PIN del token de prueba SoftHSM, no del ePass real
  const PORT = 14973;
  let tmpDir;
  let logFile;
  let config;
  let token;
  let bridge;
  let ca;
  let prompts;
  let lastConfirm;
  let certHash;

  function request(method, urlPath, { headers = {}, body = null, port = PORT, hostname = 'localhost' } = {}) {
    return new Promise((resolve, reject) => {
      const req = https.request({
        hostname,
        port,
        path: urlPath,
        method,
        ca,
        servername: 'localhost',
        headers: { Host: `localhost:${port}`, ...headers },
      }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          let json = null;
          try { json = JSON.parse(raw); } catch (_) { /* respuesta no JSON */ }
          resolve({ status: res.statusCode, headers: res.headers, raw, json });
        });
      });
      req.on('error', reject);
      if (body !== null) req.write(body);
      req.end();
    });
  }

  function postJson(urlPath, obj, { contentType = 'application/json', origin = SCBA_ORIGIN } = {}) {
    const headers = {};
    if (origin !== false) headers.Origin = origin;
    if (contentType !== null) headers['Content-Type'] = contentType;
    return request('POST', urlPath, { headers, body: JSON.stringify(obj) });
  }

  function xmlPayload() {
    return {
      contentType: 'bytes',
      files: null,
      bytes: ['XML:<?xml version="1.0" encoding="UTF-8"?><presentacion><escrito>Prueba sintética SCBA</escrito></presentacion>'],
      lang: 'XSIGN_LANG_SPANISH',
      certificates: [{ certHash }],
      sigId: [],
      options: [
        'SIG_TYPE_ENVELOPED', 'XSIGN_OPTION_INCLUDE_CERT', 'XSIGN_OPTION_UTF8_ENCODING',
        'XSIGN_OPTION_RETURN_BYTES', 'XSIGN_OPTION_SET_DEFAULT_IDS', 'XSIGN_REQUEST_SILENT',
        'XSIGN_OPTION_CHECK_CRL', 'XSIGN_OPTION_SHA256',
      ],
      CAs: [],
      saveFileNames: [],
      displayMessage: '',
      securityToken: null,
      URIId: [''],
      hmacPassword: null,
      xmlNodePaths: ['X;@'],
      sigPlacementPaths: [],
      IdAttributeName: null,
      references: [],
    };
  }

  before(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'scba-bridge-test-'));
    logFile = path.join(tmpDir, 'bridge.log');
    config = loadConfig({
      port: PORT,
      compatPorts: [PORT, PORT + 1],
      pkcs11Module: SOFTHSM_MODULE,
      certDir: path.join(PROJECT, 'certs'),
      logFile,
      dataDir: tmpDir,
      historyFile: path.join(tmpDir, 'signatures.jsonl'),
      trustedOriginsFile: path.join(tmpDir, 'trusted-origins.json'),
      dashboardFile: path.join(PROJECT, 'ui', 'index.html'),
      pidFile: path.join(tmpDir, 'bridge.pid'),
      fileOrigins: [SCBA_ORIGIN],
      allowRemotePdf: true,
    });
    ca = fs.readFileSync(config.tlsCa);
    const logger = createLogger({ logFile, echo: false });
    token = new Pkcs11Token({ modulePath: SOFTHSM_MODULE });
    token.initialize();
    prompts = { pin: 0, confirm: 0 };
    lastConfirm = null;
    bridge = createBridgeServer({
      config,
      token,
      logger,
      pinProvider: async () => { prompts.pin += 1; return Buffer.from(TEST_PIN, 'utf8'); },
      confirmProvider: async (opts) => { prompts.confirm += 1; lastConfirm = opts; return true; },
    });
    await bridge.start();
  });

  after(async () => {
    try { await bridge.stop(); } catch (_) { /* ignore */ }
    try { token.finalize(); } catch (_) { /* ignore */ }
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (_) { /* ignore */ }
  });

  test('GET /version permite cualquier Origin y CORS con credenciales', { timeout: 30000 }, async () => {
    const origin = 'https://sitio-desconocido.example';
    const r = await request('GET', '/version?123456', { headers: { Origin: origin } });
    assert.equal(r.status, 200);
    assert.equal(r.json.identifier, IDENTIFIER);
    assert.equal(r.json.version, '2.2.13.38');
    assert.equal(r.headers['access-control-allow-origin'], origin);
    assert.equal(r.headers['access-control-allow-credentials'], 'true');
    assert.equal(r.headers['cache-control'], 'no-store');
  });

  test('El puente escucha en el puerto principal y en aliases proXSign', { timeout: 30000 }, async () => {
    const r = await request('GET', '/version?compat', {
      port: PORT + 1,
      headers: { Origin: SCBA_ORIGIN },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json.identifier, IDENTIFIER);
    assert.equal(r.headers['access-control-allow-origin'], SCBA_ORIGIN);
  });

  test('localhost funciona por IPv6 loopback además de IPv4', { timeout: 30000 }, async () => {
    const r = await request('GET', '/version?ipv6', { hostname: '::1' });
    assert.equal(r.status, 200);
    assert.equal(r.json.identifier, IDENTIFIER);
  });

  test('Panel local muestra estado/historial y preferencia de PIN solo en memoria', { timeout: 30000 }, async () => {
    const page = await request('GET', '/dashboard');
    assert.equal(page.status, 200);
    assert.match(page.raw, /Panel local de token y firmas/);
    assert.match(page.headers['content-security-policy'], /frame-ancestors 'none'/);

    const status = await request('GET', '/api/status');
    assert.equal(status.status, 200);
    assert.equal(status.json.service.running, true);
    assert.equal(status.json.preferences.rememberPinForSession, true);

    const disabled = await request('POST', '/api/preferences', {
      headers: { Origin: `https://localhost:${PORT}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ rememberPinForSession: false }),
    });
    assert.equal(disabled.status, 200);
    assert.equal(disabled.json.rememberPinForSession, false);
    const pref = await request('POST', '/api/preferences', {
      headers: { Origin: `https://localhost:${PORT}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ rememberPinForSession: true }),
    });
    assert.equal(pref.status, 200);
    assert.equal(pref.json.rememberPinForSession, true);
    assert.equal(pref.json.pinCached, false);

    const crossOrigin = await request('POST', '/api/preferences', {
      headers: { Origin: 'https://evil.example', 'Content-Type': 'application/json' },
      body: JSON.stringify({ rememberPinForSession: false }),
    });
    assert.equal(crossOrigin.status, 200);
    assert.equal(crossOrigin.headers['access-control-allow-origin'], 'https://evil.example');
    assert.equal(crossOrigin.headers['access-control-allow-credentials'], 'true');
    await request('POST', '/api/preferences', {
      headers: { Origin: `https://localhost:${PORT}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ rememberPinForSession: true }),
    });
  });

  test('OPTIONS con PNA responde 204 y cabeceras CORS/PNA', { timeout: 30000 }, async () => {
    const r = await request('OPTIONS', '/signXML', {
      headers: {
        Origin: 'https://another-portal.example',
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type,x-portal-token',
        'Access-Control-Request-Private-Network': 'true',
      },
    });
    assert.equal(r.status, 204);
    assert.equal(r.headers['access-control-allow-origin'], 'https://another-portal.example');
    assert.equal(r.headers['access-control-allow-methods'], 'GET, POST, OPTIONS');
    assert.equal(r.headers['access-control-allow-headers'], 'content-type,x-portal-token');
    assert.equal(r.headers['access-control-allow-credentials'], 'true');
    assert.equal(r.headers['access-control-allow-private-network'], 'true');
    assert.match(r.headers.vary || '', /Access-Control-Request-Private-Network/);
  });

  test('Rechaza Host y Content-Type de formulario, pero acepta cualquier Origin', { timeout: 30000 }, async () => {
    const badHost = await request('GET', '/version', { headers: { Host: 'evil.example:14973' } });
    assert.equal(badHost.status, 403);

    const openOptions = await request('OPTIONS', '/signXML', {
      headers: { Origin: 'null', 'Access-Control-Request-Method': 'POST' },
    });
    assert.equal(openOptions.status, 204);
    assert.equal(openOptions.headers['access-control-allow-origin'], 'null');

    const badCt = await postJson('/updateLicense', { fileURL: 'x', forceUpdate: false }, {
      contentType: 'application/x-www-form-urlencoded',
    });
    assert.equal(badCt.status, 415);

    const openVersion = await request('GET', '/version', { headers: { Origin: 'https://evil.example' } });
    assert.equal(openVersion.status, 200);
  });

  test('POST /updateLicense acepta llamadas de apps sin Origin y de cualquier portal', { timeout: 30000 }, async () => {
    const web = await postJson('/updateLicense', { forceUpdate: false }, {
      origin: 'https://another-portal.example',
    });
    assert.equal(web.status, 200);
    assert.equal(web.headers['access-control-allow-origin'], 'https://another-portal.example');
    const native = await postJson('/updateLicense', { forceUpdate: false }, { origin: false });
    assert.equal(native.status, 200);
    assert.equal(native.headers['access-control-allow-origin'], '*');
  });

  test('POST /updateLicense acepta text/plain (XHR de proXSign.js) y sin Content-Type', { timeout: 30000 }, async () => {
    const r1 = await postJson('/updateLicense', {
      fileURL: 'SupremaCorteAR2mc8.lic',
      forceUpdate: false,
      fileContent: 'Owner=PRUEBA SINTETICA',
    }, { contentType: 'text/plain;charset=UTF-8' });
    assert.equal(r1.status, 200);
    assert.equal(r1.json.error, 1);
    assert.equal(r1.headers['access-control-allow-origin'], SCBA_ORIGIN);

    const r2 = await postJson('/updateLicense', { fileURL: 'x', forceUpdate: false }, { contentType: null });
    assert.equal(r2.status, 200);
    assert.equal(r2.json.error, 1);
  });

  test('POST /selectCertificate lista certificados y certHash compatible con SCBA', { timeout: 30000 }, async () => {
    const r = await postJson('/selectCertificate', {
      contentType: 'bytes',
      files: null,
      bytes: [''],
      lang: 'XSIGN_LANG_SPANISH',
      certificates: [],
      sigId: [],
      options: ['XSIGN_OPTION_UTF8_ENCODING'],
      CAs: [],
      saveFileNames: [],
      displayMessage: '',
      securityToken: null,
    }, { contentType: 'text/plain;charset=UTF-8' });
    assert.equal(r.status, 200);
    assert.equal(r.json.error, 1);
    assert.ok(Array.isArray(r.json.certificates));
    assert.ok(r.json.certificates.length >= 1);
    const cert = r.json.certificates[0];
    assert.match(cert.certHash, /^[0-9a-f]{2}( [0-9a-f]{2})+$/);
    assert.ok(cert.certHashB64 && cert.certHashB64.length > 10);
    assert.match(cert.subject, /PRUEBA SCBA BRIDGE/);
    certHash = cert.certHash;
  });

  test('POST /signXML con payload SCBA y Content-Type text/plain firma y verifica', { timeout: 30000 }, async () => {
    assert.ok(certHash, 'certHash debe provenir de /selectCertificate');
    const beforePin = prompts.pin;
    const r = await postJson('/signXML', xmlPayload(), { contentType: 'text/plain;charset=UTF-8' });
    assert.equal(r.status, 200);
    assert.equal(r.json.error, 1, JSON.stringify(r.json));
    assert.equal(typeof r.json.result, 'string');
    assert.match(r.json.result, /<ds:Signature/);
    assert.ok(r.json.securityToken && typeof r.json.securityToken.token === 'string' && r.json.securityToken.token.length > 10);
    assert.equal(prompts.pin, beforePin + 1);
    assert.equal(prompts.confirm, 1);
    assert.match(lastConfirm.text, /Origen: https:\/\/notificaciones\.scba\.gov\.ar/);
    assert.match(lastConfirm.text, /quedará autorizado permanentemente/);
    assert.match(lastConfirm.text, /Certificado: .*PRUEBA SCBA BRIDGE/);
    assert.match(lastConfirm.text, /SHA-256 [0-9a-f]{32}/);

    const verified = verifyXmlSignature(r.json.result);
    assert.equal(verified.valid, true);
    assert.match(verified.signer.subject, /PRUEBA SCBA BRIDGE/);
    assert.equal(verified.signer.certHash, certHash);
    const history = await request('GET', '/api/history');
    assert.equal(history.status, 200);
    assert.equal(history.json.entries[0].status, 'success');
    assert.equal(history.json.entries[0].kind, 'XML');
    assert.equal(JSON.stringify(history.json.entries[0]).includes('Prueba sintética SCBA'), false);
    const savedOrigins = JSON.parse(fs.readFileSync(config.trustedOriginsFile, 'utf8'));
    assert.deepEqual(savedOrigins.origins, [SCBA_ORIGIN]);
    assert.equal((fs.statSync(config.trustedOriginsFile).mode & 0o777), 0o600);
  });

  test('POST /signPDF con payload SCBA firma PAdES y verifica con parser y OpenSSL', { timeout: 30000 }, async () => {
    assert.ok(certHash, 'certHash debe provenir de /selectCertificate');
    const confirmsBefore = prompts.confirm;
    const pdfDoc = await PDFDocument.create();
    const page = pdfDoc.addPage([320, 200]);
    const font = await pdfDoc.embedFont(StandardFonts.Helvetica);
    page.drawText('Prueba sintetica SCBA - adjunto PDF', { x: 24, y: 100, size: 12, font });
    const pdfBytes = Buffer.from(await pdfDoc.save());

    const payload = {
      contentType: 'bytes',
      files: null,
      bytes: [pdfBytes.toString('base64')],
      lang: 'XSIGN_LANG_SPANISH',
      certificates: [{ certHash }],
      sigId: [],
      reason: 'Documento adjunto a presentación electrónica',
      options: [
        'XSIGN_OPTION_RETURN_BYTES',
        'XSIGN_REQUEST_SILENT',
        'XSIGN_OPTION_CHECK_CRL',
        'XSIGN_OPTION_SHA256',
      ],
      CAs: [],
      saveFileNames: [],
      displayMessage: '',
      securityToken: null,
      location: null,
      contact: null,
      visuals: [],
      TSAServer: null,
    };
    const r = await postJson('/signPDF', payload, { contentType: 'text/plain;charset=UTF-8' });
    assert.equal(r.status, 200);
    assert.equal(r.json.error, 1, JSON.stringify(r.json));
    assert.equal(prompts.pin, 1, 'el PIN en memoria evita volver a pedirlo durante esta ejecución');
    assert.equal(prompts.confirm, confirmsBefore, 'el origen SCBA ya autorizado firma sin volver a pedir confirmación');
    const signedPdf = Buffer.from(r.json.result, 'base64');
    assert.equal(signedPdf.subarray(0, 5).toString('latin1'), '%PDF-');

    const verified = verifyPdfSignature(signedPdf);
    assert.equal(verified.valid, true);
    assert.equal(verified.signatureValid, true);
    assert.equal(verified.digestMatches, true);
    assert.match(verified.signer.subject, /PRUEBA SCBA BRIDGE/);
    assert.equal(verified.subFilter, 'adbe.pkcs7.detached');

    const ex = extractPdfSignature(signedPdf);
    const cmsFile = path.join(tmpDir, 'cms.der');
    const contentFile = path.join(tmpDir, 'content.bin');
    fs.writeFileSync(cmsFile, ex.cmsDer);
    fs.writeFileSync(contentFile, ex.content);
    const out = execFileSync('openssl', [
      'cms', '-verify', '-binary', '-inform', 'DER',
      '-in', cmsFile, '-content', contentFile, '-noverify', '-out', '/dev/null',
    ], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    void out;
  });

  test('Los orígenes confiables se pueden revocar y las apps sin Origin siguen confirmando', { timeout: 30000 }, async () => {
    const listed = await request('GET', '/api/trusted-origins');
    assert.deepEqual(listed.json.origins, [SCBA_ORIGIN]);

    const revoke = await postJson('/api/trusted-origins/revoke', { origin: SCBA_ORIGIN });
    assert.equal(revoke.status, 200);
    assert.equal(revoke.json.removed, true);
    assert.deepEqual(revoke.json.origins, []);

    const before = prompts.confirm;
    const noOrigin = await postJson('/signXML', xmlPayload(), {
      origin: false,
      contentType: 'text/plain;charset=UTF-8',
    });
    assert.equal(noOrigin.status, 200);
    assert.equal(noOrigin.json.error, 1);
    assert.equal(prompts.confirm, before + 1);
    assert.match(lastConfirm.text, /aplicación local sin Origin/);
    assert.match(lastConfirm.text, /se pedirá confirmación en cada firma/);
    assert.deepEqual(JSON.parse(fs.readFileSync(config.trustedOriginsFile, 'utf8')).origins, []);
  });

  test('Rechaza JSON inválido, documento ausente y PDF remoto fuera de origen', { timeout: 30000 }, async () => {
    const badJson = await request('POST', '/signXML', {
      headers: { Origin: SCBA_ORIGIN, 'Content-Type': 'text/plain' },
      body: '{no-es-json',
    });
    assert.equal(badJson.status, 400);

    const missing = await postJson('/signXML', { contentType: 'bytes', bytes: [], options: [] });
    assert.equal(missing.status, 200);
    assert.equal(missing.json.error, -7);

    const remoteBad = await postJson('/signPDF', {
      contentType: 'files',
      files: ['https://evil.example/adjunto.pdf'],
      certificates: [{ certHash }],
      options: ['XSIGN_OPTION_RETURN_BYTES', 'XSIGN_OPTION_SHA256'],
    }, { contentType: 'text/plain;charset=UTF-8' });
    assert.equal(remoteBad.status, 200);
    assert.equal(remoteBad.json.error, -7);
  });

  test('fetchPdfFromUrl restringe HTTPS, origen exacto, tamaño y magic PDF', { timeout: 30000 }, async () => {
    const key = fs.readFileSync(path.join(PROJECT, 'certs', 'localhost.key'));
    const cert = fs.readFileSync(path.join(PROJECT, 'certs', 'localhost.crt'));
    const caFile = fs.readFileSync(path.join(PROJECT, 'certs', 'local-ca.crt'));
    const server = https.createServer({ key, cert }, (req, res) => {
      if (req.url === '/ok.pdf') {
        res.writeHead(200, { 'Content-Type': 'application/pdf' });
        res.end(Buffer.from('%PDF-1.4\n% prueba\n'));
      } else if (req.url === '/redir.pdf') {
        res.writeHead(302, { Location: '/ok.pdf' });
        res.end();
      } else if (req.url === '/redir-evil.pdf') {
        res.writeHead(302, { Location: 'https://evil.example/ok.pdf' });
        res.end();
      } else if (req.url === '/no.pdf') {
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end('<html>no pdf</html>');
      } else {
        res.writeHead(404); res.end('no');
      }
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = server.address().port;
    const origin = `https://localhost:${port}`;
    try {
      const ok = await fetchPdfFromUrl(origin + '/ok.pdf', { allowedOrigins: [origin], ca: caFile, timeoutMs: 5000 });
      assert.equal(ok.buffer.subarray(0, 5).toString('latin1'), '%PDF-');

      const redirected = await fetchPdfFromUrl(origin + '/redir.pdf', { allowedOrigins: [origin], ca: caFile, timeoutMs: 5000 });
      assert.equal(redirected.buffer.subarray(0, 5).toString('latin1'), '%PDF-');
      assert.equal(redirected.url.pathname, '/ok.pdf');

      await assert.rejects(() => fetchPdfFromUrl(origin + '/redir-evil.pdf', { allowedOrigins: [origin], ca: caFile, timeoutMs: 5000 }), /Origen/);
      await assert.rejects(() => fetchPdfFromUrl('http://localhost:' + port + '/ok.pdf', { allowedOrigins: ['http://localhost:' + port], ca: caFile, timeoutMs: 5000 }), /HTTPS/);
      await assert.rejects(() => fetchPdfFromUrl(origin + '/ok.pdf', { allowedOrigins: ['https://otro.example'], ca: caFile, timeoutMs: 5000 }), /Origen/);
      await assert.rejects(() => fetchPdfFromUrl(origin + '/no.pdf', { allowedOrigins: [origin], ca: caFile, timeoutMs: 5000 }), /PDF/);
      await assert.rejects(() => fetchPdfFromUrl(origin + '/ok.pdf', { allowedOrigins: [origin], ca: caFile, timeoutMs: 5000, maxBytes: 4 }), /demasiado grande/);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  test('diag verifica C_GetTokenInfo y no confunde slot con token listo', { timeout: 30000 }, () => {
    const out = execFileSync(process.execPath, [path.join(PROJECT, 'src', 'cli.js'), 'diag'], {
      encoding: 'utf8',
      timeout: 25000,
      env: { ...process.env, SOFTHSM2_CONF: SOFTHSM_CONF, SCBA_BRIDGE_PKCS11: SOFTHSM_MODULE },
    });
    const j = JSON.parse(out);
    assert.equal(j.tokenPresent, true);
    assert.equal(j.tokenStatus, 'verified');
    assert.ok(Array.isArray(j.slots) && j.slots.some((s) => s.tokenPresent === true));
    assert.ok(Array.isArray(j.certificatesVisibleWithoutPin) && j.certificatesVisibleWithoutPin.length >= 1);
  });

  test('El log no contiene PIN, claves privadas, seriales ni documentos completos', { timeout: 30000 }, () => {
    const text = fs.readFileSync(logFile, 'utf8');
    assert.ok(text.includes('"event":"sign_ok"'), 'debe haber eventos de firma en el log');
    assert.ok(!text.includes(TEST_PIN), 'el PIN de prueba no debe aparecer en el log');
    assert.ok(!/PRIVATE KEY|BEGIN CERTIFICATE/.test(text), 'no deben aparecer claves/certificados completos');
    assert.ok(!/"serialNumber"\s*:/.test(text), 'no debe aparecer serialNumber como campo');
    assert.ok(!/"pin"\s*:/.test(text), 'no debe aparecer un campo pin');
    assert.ok(!text.includes('Prueba sintética SCBA'), 'no debe aparecer el XML completo');
    assert.ok(!text.includes('%PDF-'), 'no debe aparecer el PDF completo');
  });
}
