'use strict';

const fs = require('fs');
const https = require('https');
const crypto = require('crypto');
const { Pkcs11Error, CKR } = require('./pkcs11');
const { certToInfo, matchCertFilter, hasCertFilter, certIsTimeValid } = require('./certutil');
const { signXmlEnveloped, verifyXmlSignature, pickHash } = require('./xmlsign');
const { signPdfDetached, verifyPdfSignature } = require('./pdfsign');
const { fetchPdfFromUrl } = require('./fetchpdf');
const { promptPin, confirmSign, confirmDownload, toSecretBuffer, zeroBuffer } = require('./pin');

function httpError(status, code, message) {
  const e = new Error(message);
  e.status = status;
  e.code = code;
  return e;
}

function sendJson(res, status, obj, extraHeaders = {}) {
  if (res.writableEnded) return;
  const body = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...extraHeaders,
  });
  res.end(body);
}

function hostAllowed(hostHeader, port) {
  if (!hostHeader) return false;
  const m = /^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d+))?$/.exec(String(hostHeader).trim());
  if (!m) return false;
  const host = m[1].toLowerCase();
  const p = m[2] ? Number(m[2]) : null;
  if (p !== null && p !== port) return false;
  return host === 'localhost' || host === '127.0.0.1' || host === '[::1]';
}

function normalizeWebOrigin(value) {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.origin !== value || url.origin === 'null') return null;
    return url.origin;
  } catch (_) {
    return null;
  }
}

function readJsonBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    req.on('data', (c) => {
      total += c.length;
      if (total > maxBytes) { tooLarge = true; return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (tooLarge) return reject(httpError(413, -7, 'Solicitud demasiado grande'));
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return reject(httpError(400, -7, 'Cuerpo JSON vacío'));
      try {
        const obj = JSON.parse(raw);
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('no objeto');
        resolve(obj);
      } catch (_) {
        reject(httpError(400, -7, 'JSON inválido'));
      }
    });
    req.on('error', () => reject(httpError(400, -7, 'Error leyendo solicitud')));
  });
}

function mapTokenError(e) {
  if (!(e instanceof Pkcs11Error)) return { code: -6, message: 'No se pudo completar la operación con el token' };
  switch (e.rv) {
    case CKR.TOKEN_NOT_PRESENT: return { code: -6, message: 'Token ePass2003 no presente' };
    case CKR.PIN_INCORRECT:
    case CKR.PIN_INVALID: return { code: -6, message: 'PIN incorrecto' };
    case CKR.PIN_LOCKED: return { code: -6, message: 'PIN bloqueado' };
    case CKR.MECHANISM_INVALID: return { code: -6, message: 'Mecanismo criptográfico no soportado por el token' };
    default: return { code: -6, message: 'Error del token PKCS#11 (' + (e.step || 'desconocido') + ')' };
  }
}

function createBridgeServer({ config, token, logger, pinProvider, confirmProvider, downloadConfirmProvider, httpsOptions }) {
  const log = logger || (() => {});
  const askPin = pinProvider || promptPin;
  const askConfirm = confirmProvider || confirmSign;
  const askDownloadConfirm = downloadConfirmProvider || confirmDownload;
  const history = [];
  const historyLimit = 200;
  const trustedOrigins = new Set();
  let rememberPinForSession = true;
  let cachedPin = null;
  let cachedTokenIdentity = null;

  function persistTrustedOrigins() {
    fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(config.dataDir, 0o700);
    const tmp = `${config.trustedOriginsFile}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    try {
      fs.writeFileSync(tmp, JSON.stringify({ origins: [...trustedOrigins].sort(), updatedAt: new Date().toISOString() }, null, 2) + '\n', { mode: 0o600, flag: 'wx' });
      fs.chmodSync(tmp, 0o600);
      fs.renameSync(tmp, config.trustedOriginsFile);
      fs.chmodSync(config.trustedOriginsFile, 0o600);
    } finally {
      try { fs.unlinkSync(tmp); } catch (_) { /* renamed or not created */ }
    }
  }

  function loadTrustedOrigins() {
    try {
      const saved = JSON.parse(fs.readFileSync(config.trustedOriginsFile, 'utf8'));
      if (Array.isArray(saved.origins)) {
        for (const value of saved.origins) {
          const normalized = normalizeWebOrigin(value);
          if (normalized === value) trustedOrigins.add(normalized);
        }
      }
    } catch (_) { /* first run or invalid local file */ }
  }

  function revokeTrustedOrigin(origin) {
    const normalized = normalizeWebOrigin(origin);
    if (!normalized || !trustedOrigins.delete(normalized)) return false;
    try {
      persistTrustedOrigins();
    } catch (e) {
      trustedOrigins.add(normalized);
      throw e;
    }
    return true;
  }

  loadTrustedOrigins();

  function recordHistory(entry) {
    const safe = {
      id: crypto.randomBytes(8).toString('hex'),
      at: new Date().toISOString(),
      ...entry,
    };
    history.unshift(safe);
    if (history.length > historyLimit) history.length = historyLimit;
    try {
      fs.mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
      fs.chmodSync(config.dataDir, 0o700);
      let persisted = [];
      try {
        persisted = fs.readFileSync(config.historyFile, 'utf8')
          .split('\n')
          .filter((line) => line.trim())
          .slice(-(historyLimit - 1));
      } catch (_) { /* first history entry */ }
      persisted.push(JSON.stringify(safe));
      fs.writeFileSync(config.historyFile, persisted.slice(-historyLimit).join('\n') + '\n', { mode: 0o600 });
      fs.chmodSync(config.historyFile, 0o600);
    } catch (e) {
      log('warn', 'history_write_failed', { errorType: e && e.name });
    }
  }

  function tokenSnapshot() {
    try {
      const selected = token.selectTokenSlot();
      if (!selected) {
        clearCachedPin();
        return { present: false, verified: true, certificates: [] };
      }
      const identity = [selected.info.serial, selected.info.label, selected.info.model].join('|');
      if (cachedPin && cachedTokenIdentity !== identity) clearCachedPin();
      const certs = token.listCertificatesPublic().certs;
      return {
        present: true,
        verified: true,
        label: selected.info.label || '',
        model: selected.info.model || '',
        certificates: certs.map((c) => ({
          subject: c.subject,
          issuer: c.issuer,
          validTo: c.validToISO,
          valid: certIsTimeValid(c),
          canSign: c.key ? Boolean(c.hasPrivateKey && c.key.canSign) : null,
          certHashPrefix: c.sha1.toString('hex').slice(0, 8),
        })),
      };
    } catch (e) {
      return {
        present: false,
        verified: false,
        error: e instanceof Pkcs11Error ? (e.ckr || 'PKCS11_ERROR') : 'TOKEN_CHECK_FAILED',
      };
    }
  }

  function loadHistory() {
    try {
      const lines = fs.readFileSync(config.historyFile, 'utf8').split('\n').filter(Boolean).slice(-historyLimit);
      for (const line of lines) {
        try {
          const item = JSON.parse(line);
          if (item && typeof item === 'object' && !history.some((h) => h.id === item.id)) history.push(item);
        } catch (_) { /* ignore a truncated final JSONL record */ }
      }
      history.sort((a, b) => String(b.at).localeCompare(String(a.at)));
      history.length = Math.min(history.length, historyLimit);
    } catch (_) { /* first run */ }
  }
  loadHistory();

  function clearCachedPin() {
    zeroBuffer(cachedPin);
    cachedPin = null;
    cachedTokenIdentity = null;
  }

  function applyCors(req, res, origin) {
    const requestedHeaders = req.headers['access-control-request-headers'];
    const vary = ['Origin'];
    if (typeof requestedHeaders === 'string') vary.push('Access-Control-Request-Headers');
    if (req.headers['access-control-request-private-network'] === 'true') vary.push('Access-Control-Request-Private-Network');
    const headers = {
      'Access-Control-Allow-Origin': typeof origin === 'string' ? origin : '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': typeof requestedHeaders === 'string'
        ? requestedHeaders
        : 'Origin, X-Requested-With, Content-Type, Accept',
      'Vary': vary.join(', '),
    };
    if (process.env.SCBA_BRIDGE_BUILD_ID) {
      headers['X-SCBA-Bridge-Build'] = process.env.SCBA_BRIDGE_BUILD_ID;
    }
    if (typeof origin === 'string') headers['Access-Control-Allow-Credentials'] = 'true';
    if (req.headers['access-control-request-private-network'] === 'true') {
      headers['Access-Control-Allow-Private-Network'] = 'true';
    }
    for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  }

  async function handleSelectCertificate(body, origin) {
    const filter = Array.isArray(body.certificates) && body.certificates[0] ? body.certificates[0] : null;
    let certs = [];
    try {
      const res = token.listCertificatesPublic();
      certs = res.certs;
    } catch (e) {
      const m = mapTokenError(e);
      log('warn', 'select_certificate_failed', { endpoint: '/selectCertificate', origin, outcome: 'error', code: m.code, ckr: e.ckr });
      return { error: m.code, errorMessage: m.message };
    }
    if (!certs.length) {
      // Algunos tokens ocultan los certificados hasta autenticar; intentar con PIN una sola vez.
      let pinBuf = null;
      try {
        pinBuf = toSecretBuffer(await Promise.resolve(askPin({
          title: 'ePass2003 — Seleccionar certificado',
          description: 'Ingrese el PIN del token ePass2003 para listar sus certificados',
        })));
        if (!pinBuf || !pinBuf.length) return { error: -3, errorMessage: 'No se seleccionó un certificado' };
        const sess = token.openLoggedSession(pinBuf);
        try { certs = sess.certs; } finally { token.closeSession(sess.session); }
      } catch (e) {
        const m = mapTokenError(e);
        log('warn', 'select_certificate_login_failed', { endpoint: '/selectCertificate', origin, outcome: 'error', code: m.code, ckr: e.ckr });
        return { error: m.code, errorMessage: m.message };
      } finally {
        zeroBuffer(pinBuf);
      }
    }
    const filtered = hasCertFilter(filter) ? certs.filter((c) => matchCertFilter(c, filter)) : certs;
    if (!filtered.length) {
      return { error: -3, errorMessage: 'No se seleccionó un certificado' };
    }
    log('info', 'select_certificate', {
      endpoint: '/selectCertificate', origin, outcome: 'ok', count: filtered.length,
      certHashPrefix: filtered[0].sha1.toString('hex').slice(0, 8),
    });
    return { error: 1, certificates: filtered.map(certToInfo) };
  }

  async function handleSign(body, kind, origin) {
    const started = Date.now();
    const endpoint = kind === 'xml' ? '/signXML' : '/signPDF';
    const options = Array.isArray(body.options) ? body.options.filter((x) => typeof x === 'string') : [];
    const filter = Array.isArray(body.certificates) && body.certificates[0] ? body.certificates[0] : null;
    const hashAlg = kind === 'xml' ? pickHash(options) : (options.includes('XSIGN_OPTION_SHA512') ? 'sha512' : options.includes('XSIGN_OPTION_SHA384') ? 'sha384' : 'sha256');
    const baseLog = { endpoint, origin, docKind: kind === 'xml' ? 'XML' : 'PDF' };

    let docBuffer;
    let xmlString = null;
    let docSource = 'bytes';
    let docUrlOrigin = null;
    let historyBase = {
      kind: kind === 'xml' ? 'XML' : 'PDF',
      origin,
      documentBytes: 0,
      documentSha256Prefix: null,
      certificateSubject: null,
    };
    const hasBytes = Array.isArray(body.bytes) && typeof body.bytes[0] === 'string' && body.bytes[0].length > 0;
    const hasFiles = kind === 'pdf' && body.contentType === 'files'
      && Array.isArray(body.files) && typeof body.files[0] === 'string' && body.files[0].length > 0;
    if (kind === 'xml') {
      if (!hasBytes) return { error: -7, errorMessage: 'Documento inválido' };
      xmlString = body.bytes[0];
      docBuffer = Buffer.from(xmlString, 'utf8');
      if (!xmlString.replace(/^XML:/, '').trim().startsWith('<')) {
        return { error: -7, errorMessage: 'El documento XML no es válido' };
      }
    } else if (hasBytes) {
      let b64 = body.bytes[0].trim();
      if (b64.startsWith('data:')) b64 = b64.slice(b64.indexOf(',') + 1);
      b64 = b64.replace(/\s+/g, '');
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64) || b64.length % 4 !== 0) {
        return { error: -7, errorMessage: 'El PDF en base64 no es válido' };
      }
      docBuffer = Buffer.from(b64, 'base64');
      if (docBuffer.subarray(0, 5).toString('latin1') !== '%PDF-') {
        return { error: -7, errorMessage: 'El documento no es un PDF válido' };
      }
    } else if (hasFiles) {
      if (!config.allowRemotePdf) {
        log('warn', 'sign_remote_pdf_disabled', { ...baseLog, outcome: 'error', code: -7 });
        return { error: -7, errorMessage: 'La firma de PDF remoto está deshabilitada' };
      }
      try {
        const remote = await fetchPdfFromUrl(body.files[0], {
          maxBytes: config.remotePdfMaxBytes,
          timeoutMs: config.remotePdfTimeoutMs,
          confirmDownload: ({ filename, origin: sourceOrigin }) => askDownloadConfirm({
            title: 'Descargar PDF remoto — FlameXSign',
            text: `Una página solicita descargar un PDF para firmar.\n\nArchivo: ${filename}\nOrigen: ${sourceOrigin}\n\n¿Permitir esta descarga?`,
          }),
        });
        docBuffer = remote.buffer;
        docSource = 'url';
        docUrlOrigin = remote.url.origin;
      } catch (e) {
        log('warn', 'sign_remote_pdf_failed', {
          ...baseLog,
          outcome: 'error',
          code: -7,
          error: e && e.message ? String(e.message).slice(0, 120) : 'desconocido',
        });
        return { error: -7, errorMessage: 'No se pudo obtener el PDF remoto para firmar' };
      }
    } else {
      return { error: -7, errorMessage: 'Documento inválido' };
    }
    const docSha = crypto.createHash('sha256').update(docBuffer).digest('hex');
    historyBase.documentBytes = docBuffer.length;
    historyBase.documentSha256Prefix = docSha.slice(0, 12);
    baseLog.docSha256Prefix = docSha.slice(0, 12);
    baseLog.docBytes = docBuffer.length;
    baseLog.docSource = docSource;
    if (docUrlOrigin) baseLog.docUrlOrigin = docUrlOrigin;

    let pinBuf = null;
    let session = null;
    let cert = null;
    let signInfo = null;
    try {
      const selectedBeforeLogin = token.selectTokenSlot();
      const tokenIdentity = selectedBeforeLogin
        ? [selectedBeforeLogin.info.serial, selectedBeforeLogin.info.label, selectedBeforeLogin.info.model].join('|')
        : '';
      if (cachedPin && cachedTokenIdentity !== tokenIdentity) clearCachedPin();
      let fromCache = Boolean(cachedPin && cachedPin.length);
      if (fromCache) pinBuf = Buffer.from(cachedPin);
      let sess;
      for (let attempt = 0; attempt < 2; attempt++) {
        if (!pinBuf || !pinBuf.length) {
          try {
            pinBuf = toSecretBuffer(await Promise.resolve(askPin({
              title: kind === 'xml' ? 'ePass2003 — Firmar escrito' : 'ePass2003 — Firmar adjunto PDF',
              description: attempt ? 'PIN anterior rechazado. Ingrese el PIN nuevamente' : 'Ingrese el PIN del token ePass2003 para firmar',
            })));
          } catch (_) {
            log('warn', 'sign_pin_prompt_failed', { ...baseLog, outcome: 'error', code: -6 });
            recordHistory({ ...historyBase, status: 'error', error: 'No se pudo solicitar el PIN' });
            return { error: -6, errorMessage: 'No se pudo solicitar el PIN' };
          }
        }
        if (!pinBuf || !pinBuf.length) {
          recordHistory({ ...historyBase, status: 'cancelled', error: 'PIN no ingresado' });
          return { error: -6, errorMessage: 'Operación cancelada: PIN no ingresado' };
        }
        try {
          sess = token.openLoggedSession(pinBuf);
          if (rememberPinForSession) {
            clearCachedPin();
            cachedPin = Buffer.from(pinBuf);
            cachedTokenIdentity = [selectedBeforeLogin && selectedBeforeLogin.info.serial,
              selectedBeforeLogin && selectedBeforeLogin.info.label,
              selectedBeforeLogin && selectedBeforeLogin.info.model].join('|');
          }
          break;
        } catch (e) {
          if (fromCache) {
            clearCachedPin();
            zeroBuffer(pinBuf);
            pinBuf = null;
            fromCache = false;
            if (e instanceof Pkcs11Error && [CKR.PIN_INCORRECT, CKR.PIN_INVALID].includes(e.rv)) continue;
          }
          const m = mapTokenError(e);
          log('warn', 'sign_login_failed', { ...baseLog, outcome: 'error', code: m.code, ckr: e.ckr });
          recordHistory({ ...historyBase, status: 'error', error: m.message });
          return { error: m.code, errorMessage: m.message };
        }
      }
      if (!sess) return { error: -6, errorMessage: 'No se pudo autenticar el token' };
      session = sess.session;

      const usable = sess.certs.filter((c) => c.hasPrivateKey && c.key && c.key.canSign);
      if (!usable.length) {
        log('warn', 'sign_no_key', { ...baseLog, outcome: 'error', code: -4 });
        return { error: -4, errorMessage: 'No se encontró una clave privada para el certificado' };
      }
      let matched = usable;
      let soleFallback = false;
      if (hasCertFilter(filter)) {
        matched = usable.filter((c) => matchCertFilter(c, filter));
        if (!matched.length) {
          if (config.allowSoleCertFallback && usable.length === 1) {
            matched = usable;
            soleFallback = true;
          } else {
            log('warn', 'sign_cert_not_found', { ...baseLog, outcome: 'error', code: -3 });
            return { error: -3, errorMessage: 'No se seleccionó un certificado' };
          }
        }
      }
      if (matched.length > 1) {
        // Preferir coincidencia exacta por hash si existe.
        const exact = matched.filter((c) => {
          if (!filter) return false;
          const h = String(filter.certHash || '').replace(/[\s:\-]/g, '').toLowerCase();
          return h && (h === c.sha1.toString('hex') || h === c.sha256.toString('hex'));
        });
        if (exact.length === 1) matched = exact;
        else {
          log('warn', 'sign_multiple_certs', { ...baseLog, outcome: 'error', code: -3, count: matched.length });
          return { error: -3, errorMessage: 'Múltiples certificados disponibles; especifique certHash' };
        }
      }
      cert = matched[0];
      historyBase.certificateSubject = cert.subject;
      baseLog.certHashPrefix = cert.sha1.toString('hex').slice(0, 8);
      if (soleFallback) baseLog.soleCertFallback = true;

      if (!certIsTimeValid(cert)) {
        log('warn', 'sign_cert_expired', { ...baseLog, outcome: 'error', code: -6 });
        return { error: -6, errorMessage: 'El certificado no está vigente' };
      }

      const opLabel = kind === 'xml' ? 'Firma de escrito (XML)' : 'Firma de adjunto (PDF)';
      const normalizedOrigin = normalizeWebOrigin(origin);
      const trusted = normalizedOrigin && trustedOrigins.has(normalizedOrigin);
      const confirmLines = [
        'Origen: ' + (origin || 'aplicación local sin Origin'),
        'Operación: ' + opLabel,
        'Documento: ' + baseLog.docKind + ' — ' + docBuffer.length + ' bytes — SHA-256 ' + docSha.slice(0, 32) + '…',
        'Certificado: ' + cert.subject,
        'Emisor: ' + cert.issuer,
        'Vigencia: ' + cert.validFromISO.slice(0, 10) + ' a ' + cert.validToISO.slice(0, 10),
      ];
      if (kind === 'pdf' && body.reason) confirmLines.push('Motivo: ' + String(body.reason).slice(0, 200));
      if (docUrlOrigin) confirmLines.push('Documento remoto: ' + docUrlOrigin + ' (descarga aprobada localmente)');
      if (soleFallback) confirmLines.push('Aviso: el certHash solicitado no coincidió; se usará el único certificado con clave del token.');
      confirmLines.push('', 'El PIN se usa solo en el token; la clave privada no sale del ePass2003.');
      if (!trusted) {
        if (normalizedOrigin) {
          confirmLines.push('', 'IMPORTANTE: si acepta, este origen exacto quedará autorizado permanentemente para futuras firmas automáticas. Puede revocarlo desde el panel local.');
        } else {
          confirmLines.push('', 'Esta aplicación no envía un Origin web identificable; se pedirá confirmación en cada firma.');
        }
        let ok = false;
        try {
          ok = Boolean(await Promise.resolve(askConfirm({ title: 'Confirmar firma — FlameXSign', text: confirmLines.join('\n') })));
        } catch (_) {
          log('warn', 'sign_confirm_failed', { ...baseLog, outcome: 'error', code: -6 });
          return { error: -6, errorMessage: 'No se pudo mostrar la confirmación de firma' };
        }
        if (!ok) {
          log('info', 'sign_cancelled', { ...baseLog, outcome: 'cancelled', code: -6 });
          recordHistory({ ...historyBase, status: 'cancelled', error: 'Firma cancelada por el usuario' });
          return { error: -6, errorMessage: 'Firma cancelada por el usuario' };
        }
        if (normalizedOrigin) {
          trustedOrigins.add(normalizedOrigin);
          try {
            persistTrustedOrigins();
            log('info', 'origin_trusted', { origin: normalizedOrigin, outcome: 'saved' });
          } catch (e) {
            trustedOrigins.delete(normalizedOrigin);
            log('warn', 'origin_trust_persist_failed', { origin: normalizedOrigin, errorType: e && e.name });
          }
        }
      } else {
        log('info', 'sign_auto_approved', { ...baseLog, trustedOrigin: normalizedOrigin, outcome: 'authorized' });
      }

      const tokenSigner = (data, alg) => {
        const r = token.sign(session, cert.key, data, {
          hashAlg: alg || hashAlg,
          scheme: 'pkcs1v15',
          pinBuf,
          cert,
        });
        signInfo = r;
        return r.signature;
      };

      let result;
      if (kind === 'xml') {
        const signed = signXmlEnveloped({
          xml: xmlString,
          certRecord: cert,
          signer: tokenSigner,
          options,
          xmlNodePaths: body.xmlNodePaths,
          URIId: body.URIId,
          sigId: Array.isArray(body.sigId) && body.sigId[0] ? body.sigId[0] : undefined,
        });
        verifyXmlSignature(signed.signedXml, cert.der);
        result = signed.signedXml;
      } else {
        const signedPdf = await signPdfDetached({
          pdfBuffer: docBuffer,
          certRecord: cert,
          signer: tokenSigner,
          hashAlg,
          reason: body.reason,
          signingTime: new Date(),
        });
        verifyPdfSignature(signedPdf, { expectedCertDer: cert.der });
        result = signedPdf.toString('base64');
      }

      const securityToken = crypto.randomBytes(32).toString('base64url');
      log('info', 'sign_ok', {
        ...baseLog,
        outcome: 'ok',
        code: 1,
        hashAlg,
        mechanism: signInfo ? signInfo.mechanism : undefined,
        fallback: signInfo ? signInfo.fallback : undefined,
        elapsedMs: Date.now() - started,
      });
      recordHistory({
        ...historyBase,
        status: 'success',
        algorithm: hashAlg,
        mechanism: signInfo ? signInfo.mechanism : undefined,
        elapsedMs: Date.now() - started,
      });
      return {
        error: 1,
        result,
        securityToken: { token: securityToken },
        certificates: [certToInfo(cert)],
      };
    } catch (e) {
      if (e instanceof Pkcs11Error) {
        const m = mapTokenError(e);
        if ([CKR.PIN_INCORRECT, CKR.PIN_INVALID, CKR.PIN_LOCKED, CKR.TOKEN_NOT_PRESENT, CKR.DEVICE_ERROR].includes(e.rv)) clearCachedPin();
        log('error', 'sign_failed', { ...baseLog, outcome: 'error', code: m.code, ckr: e.ckr, step: e.step });
        recordHistory({ ...historyBase, status: 'error', error: m.message });
        return { error: m.code, errorMessage: m.message };
      }
      log('error', 'sign_failed', {
        ...baseLog,
        outcome: 'error',
        code: -6,
        errorType: e && e.name,
        error: e && e.message ? String(e.message).slice(0, 160) : 'desconocido',
      });
      recordHistory({ ...historyBase, status: 'error', error: 'No se pudo completar la firma' });
      return { error: -6, errorMessage: 'No se pudo completar la firma del documento' };
    } finally {
      if (session) token.closeSession(session);
      zeroBuffer(pinBuf);
    }
  }

  async function handler(req, res) {
    const started = Date.now();
    try {
      const port = req.socket.localPort || config.port;
      if (!config.compatPorts.includes(port)) {
        return sendJson(res, 403, { error: -7, errorMessage: 'Puerto no permitido' });
      }
      const hostHeader = req.headers.host;
      if (!hostAllowed(hostHeader, port)) {
        log('warn', 'request_rejected_host', { outcome: 'rejected', status: 403 });
        return sendJson(res, 403, { error: -7, errorMessage: 'Host no permitido' });
      }
      const remote = req.socket.remoteAddress || '';
      if (!['127.0.0.1', '::ffff:127.0.0.1', '::1'].includes(remote)) {
        return sendJson(res, 403, { error: -7, errorMessage: 'Acceso solo local' });
      }
      const origin = req.headers.origin;
      // CORS is intentionally open: signing consent is the visible per-operation
      // confirmation. Host and remote-address checks above still keep this local.
      applyCors(req, res, origin);
      const url = new URL(req.url, `https://localhost:${port}`);
      const pathname = url.pathname;

      if (pathname === '/dashboard' && req.method === 'GET' && port === config.port) {
        const html = fs.readFileSync(config.dashboardFile, 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': Buffer.byteLength(html),
          'Cache-Control': 'no-store',
          'Content-Security-Policy': "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
          'X-Frame-Options': 'DENY',
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
        });
        return res.end(html);
      }

      if (pathname.startsWith('/api/') && port === config.port) {
        if (req.method === 'GET' && pathname === '/api/status') {
          return sendJson(res, 200, {
            service: { running: true, url: `https://localhost:${port}`, version: config.reportedVersion },
            device: tokenSnapshot(),
            preferences: { rememberPinForSession, pinCached: Boolean(cachedPin && cachedPin.length) },
            historyCount: history.length,
            at: new Date().toISOString(),
          });
        }
        if (req.method === 'GET' && pathname === '/api/history') {
          return sendJson(res, 200, { entries: history.slice(0, 100) });
        }
        if (req.method === 'GET' && pathname === '/api/trusted-origins') {
          return sendJson(res, 200, { origins: [...trustedOrigins].sort() });
        }
        if (req.method === 'POST' && pathname === '/api/trusted-origins/revoke') {
          const contentType = String(req.headers['content-type'] || '').toLowerCase();
          if (!contentType.startsWith('application/json')) {
            return sendJson(res, 415, { error: 'CONTENT_TYPE_NOT_ALLOWED' });
          }
          let body;
          try {
            body = await readJsonBody(req, 4096);
          } catch (e) {
            return sendJson(res, e.status || 400, { error: 'INVALID_JSON' });
          }
          if (!normalizeWebOrigin(body.origin)) {
            return sendJson(res, 400, { error: 'INVALID_ORIGIN' });
          }
          try {
            const removed = revokeTrustedOrigin(body.origin);
            return sendJson(res, 200, { removed, origins: [...trustedOrigins].sort() });
          } catch (e) {
            log('warn', 'origin_trust_revoke_failed', { errorType: e && e.name });
            return sendJson(res, 500, { error: 'PERSISTENCE_FAILED' });
          }
        }
        if (req.method === 'POST' && pathname === '/api/preferences') {
          const contentType = String(req.headers['content-type'] || '').toLowerCase();
          if (!contentType.startsWith('application/json')) {
            return sendJson(res, 415, { error: 'CONTENT_TYPE_NOT_ALLOWED' });
          }
          let body;
          try {
            body = await readJsonBody(req, 4096);
          } catch (e) {
            return sendJson(res, e.status || 400, { error: 'INVALID_JSON' });
          }
          rememberPinForSession = body.rememberPinForSession === true;
          if (!rememberPinForSession) clearCachedPin();
          return sendJson(res, 200, {
            rememberPinForSession,
            pinCached: Boolean(cachedPin && cachedPin.length),
          });
        }
        return sendJson(res, 404, { error: 'NOT_FOUND' });
      }

      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'Access-Control-Max-Age': '600',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end();
        return;
      }

      if (pathname === '/version' && req.method === 'GET') {
        return sendJson(res, 200, { identifier: config.identifier, version: config.reportedVersion });
      }

      if (!['/updateLicense', '/selectCertificate', '/signXML', '/signPDF'].includes(pathname)) {
        return sendJson(res, 404, { error: -7, errorMessage: 'Endpoint no encontrado' });
      }
      if (req.method !== 'POST') {
        return sendJson(res, 405, { error: -7, errorMessage: 'Método no permitido' });
      }
      // proXSign.js envía el cuerpo JSON con XMLHttpRequest.send(string) sin fijar
      // Content-Type; el navegador lo etiqueta como text/plain;charset=UTF-8.
      // Se acepta también sin Content-Type, pero no formularios ni multipart.
      const ct = String(req.headers['content-type'] || '').trim().toLowerCase();
      const ctAllowed = ct === '' || ct.startsWith('application/json') || ct.startsWith('text/plain');
      if (!ctAllowed) {
        return sendJson(res, 415, { error: -7, errorMessage: 'Content-Type no permitido' });
      }
      let body;
      try {
        body = await readJsonBody(req, config.maxBodyBytes);
      } catch (e) {
        return sendJson(res, e.status || 400, { error: e.code || -7, errorMessage: e.message });
      }

      let out;
      if (pathname === '/updateLicense') {
        // Implementación independiente: no usa licencias SETCCE; se acepta como no-op de compatibilidad.
        log('info', 'update_license_noop', { endpoint: pathname, origin, outcome: 'ok', code: 1 });
        out = { error: 1 };
      } else if (pathname === '/selectCertificate') {
        out = await handleSelectCertificate(body, origin);
      } else if (pathname === '/signXML') {
        out = await handleSign(body, 'xml', origin);
      } else if (pathname === '/signPDF') {
        out = await handleSign(body, 'pdf', origin);
      }
      return sendJson(res, 200, out);
    } catch (e) {
      log('error', 'request_failed', {
        outcome: 'error',
        status: e.status || 500,
        errorType: e && e.name,
        error: e && e.message ? String(e.message).slice(0, 160) : 'desconocido',
        elapsedMs: Date.now() - started,
      });
      if (!res.headersSent) {
        return sendJson(res, e.status || 500, { error: -7, errorMessage: e.status && e.status < 500 ? e.message : 'Error interno del servicio' });
      }
      try { res.end(); } catch (_) { /* ignore */ }
    }
  }

  function buildHttpsOptions() {
    if (httpsOptions) return httpsOptions;
    if (!fs.existsSync(config.tlsCert) || !fs.existsSync(config.tlsKey)) {
      throw new Error('Faltan certificados TLS locales; ejecute scripts/gen-certs.sh');
    }
    return {
      key: fs.readFileSync(config.tlsKey),
      cert: fs.readFileSync(config.tlsCert),
      minVersion: 'TLSv1.2',
    };
  }

  const ports = [...new Set([config.port, ...config.compatPorts])];
  const endpoints = ports.flatMap((port) => [
    { port, host: config.host, primary: port === config.port, server: https.createServer(buildHttpsOptions(), handler) },
    { port, host: '::1', primary: false, server: https.createServer(buildHttpsOptions(), handler) },
  ]);
  const server = endpoints.find((endpoint) => endpoint.primary).server;

  function start() {
    return Promise.all(endpoints.map((endpoint) => new Promise((resolve, reject) => {
      const onError = (error) => {
        endpoint.server.removeListener('listening', onListening);
        if (endpoint.primary) return reject(error);
        log('warn', 'listener_unavailable', {
          port: endpoint.port,
          bind: `${endpoint.host}:${endpoint.port}`,
          code: error.code || 'LISTEN_ERROR',
        });
        resolve(null);
      };
      const onListening = () => {
        endpoint.server.removeListener('error', onError);
        if (!endpoint.primary) {
          log('info', 'listener_started', { port: endpoint.port, bind: `${endpoint.host}:${endpoint.port}` });
        }
        resolve(endpoint.server.address());
      };
      endpoint.server.once('error', onError);
      endpoint.server.once('listening', onListening);
      endpoint.server.listen(endpoint.port, endpoint.host);
    }))).then(() => server.address());
  }

  function stop() {
    return new Promise(async (resolve) => {
      clearCachedPin();
      const all = endpoints.map((endpoint) => endpoint.server);
      for (const current of all) {
        if (!current.listening) continue;
        await new Promise((done) => {
          current.close(() => done());
          setTimeout(() => { try { current.closeAllConnections(); } catch (_) { /* ignore */ } }, 2000).unref();
        });
      }
      resolve();
    });
  }

  return { server, servers: endpoints.map((endpoint) => endpoint.server), start, stop, handler, config };
}

module.exports = { createBridgeServer, hostAllowed };
